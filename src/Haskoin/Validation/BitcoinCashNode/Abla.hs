{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Abla
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The adaptive block size limit of Bitcoin Cash (ABLA, CHIP-2023-04), a
-- port of @consensus\/abla.cpp@ of Bitcoin Cash Node 29.2.0.
--
-- Since May 2024 the largest block that the next block may be depends on
-- the sizes of the blocks before it: a control size follows the sizes
-- seen, and an elastic buffer above it grows when blocks are full and
-- decays slowly when they are not. Both start at half the default limit of
-- the network and never go below it.
--
-- The algorithm is a state that one block hands to the next. The node
-- keeps it in its index of blocks; this library keeps nothing, so the state
-- is a plain value, t'AblaState', and every function here is pure: a caller
-- stores the state of each block with the block, and hands the state of the
-- parent to 'nextBlockSizeLimit' to learn the limit of a new block.
--
-- = Where the state starts
--
-- At the activation block, the block at 'ablaActivationHeight' (the node's
-- @upgrade10Height@, the last block mined under the old limit), the state is
-- 'initialState' of the size of that block: control and buffer at their
-- floors. Each block after it gets 'nextBlockState' of the state of its
-- parent and its own size. The first block whose limit comes from the
-- state is the one above the activation block.
--
-- While no block is larger than the control size times 1 \/ 1.5 (10,666,667
-- bytes on the main network, where the control size starts at 16 MB), the
-- control size stays at its floor and the buffer decays to its floor, so
-- the state is the initial one with the size of the last block, and the
-- limit is the default 32 MB. On the test networks 3 and 4 the algorithm is
-- fixed: the limit never moves.
--
-- The main network did go over that size: of the blocks from 845890 to
-- 979775, 82 were larger than 10,666,667 bytes, the largest 15,999,372
-- bytes at 858928, the last near 958718 (sizes read from a public Haskoin
-- Store, December 2026, with @scripts\/bchn-mainnet-blocks.py@). After each
-- the state stayed above its floors for a block or two, and the limit rose
-- to at most 32,000,604 bytes, for the block after 858928. So the state of
-- a block cannot be assumed: it is the 'nextBlockState' of every block
-- since the activation block, and a caller that starts from a later block
-- must be given the state of that block.
module Haskoin.Validation.BitcoinCashNode.Abla
  ( -- * Configuration
    AblaConfig (..),
    makeDefaultConfig,
    setMax,
    configValid,
    isFixedSize,
    ablaConfig,
    ablaActivationHeight,
    defaultConsensusBlockSize,
    maxConsensusBlockSize,

    -- * State
    AblaState (..),
    initialState,
    blockSizeLimit,
    nextBlockState,
    nextBlockSizeLimit,
    lookaheadBlockSizeLimit,
    stateValid,
    nextBlockLimit,
    blockAblaState,
  )
where

import Data.Word (Word64)
import Haskoin.Block.Common (BlockHeight)
import Haskoin.Network.Data (Network (..))

-- | The parameters of the algorithm (@abla::Config@).
data AblaConfig = AblaConfig
  { -- | initial control block size, also its floor
    epsilon0 :: !Word64,
    -- | initial elastic buffer size, also its floor
    beta0 :: !Word64,
    -- | reciprocal of the forget factor of the control function
    gammaReciprocal :: !Word64,
    -- | asymmetry factor of the control function, times 2^7
    zetaXB7 :: !Word64,
    -- | reciprocal of the decay rate of the elastic buffer
    thetaReciprocal :: !Word64,
    -- | gear factor of the elastic buffer
    delta :: !Word64,
    -- | the largest control block size
    epsilonMax :: !Word64,
    -- | the largest elastic buffer size
    betaMax :: !Word64
  }
  deriving (Eq, Show)

-- | The state of the algorithm after one block (@abla::State@).
data AblaState = AblaState
  { -- | the size of that block, in bytes
    blockSize :: !Word64,
    -- | the control block size
    controlBlockSize :: !Word64,
    -- | the elastic buffer size
    elasticBufferSize :: !Word64
  }
  deriving (Eq, Ord, Show)

-- | @abla::B7@: 2^7, the fixed point of 'zetaXB7'.
b7 :: Word64
b7 = 128

-- | @DEFAULT_CONSENSUS_BLOCK_SIZE@: 32 MB.
defaultConsensusBlockSize :: Word64
defaultConsensusBlockSize = 32000000

-- | @MAX_CONSENSUS_BLOCK_SIZE@: 2 GB, a cap on the limit for now.
maxConsensusBlockSize :: Word64
maxConsensusBlockSize = 2000000000

-- | @muldiv@ of @abla.cpp@: @x * y \/ z@ in 128 bits. The node asserts that
-- the result fits in 64 bits and that @z@ is not zero; a valid
-- configuration makes both true, and here a zero divisor gives zero.
muldiv :: Word64 -> Word64 -> Word64 -> Word64
muldiv x y z
  | z == 0 = 0
  | otherwise = fromInteger ((toInteger x * toInteger y) `div` toInteger z)

-- | Division that gives zero for a zero divisor, which a valid
-- configuration never has.
quot' :: Word64 -> Word64 -> Word64
quot' _ 0 = 0
quot' a b = a `quot` b

-- | @Config::SetMax@: the largest control size and buffer for which the
-- arithmetic cannot overflow 64 bits.
setMax :: AblaConfig -> AblaConfig
setMax c = c {epsilonMax, betaMax}
  where
    maxSafe = quot' maxBound c.zetaXB7 * b7
    ratioNum = c.delta * quot' ((c.zetaXB7 - b7) * c.thetaReciprocal) c.gammaReciprocal
    ratioDen = quot' ((c.zetaXB7 - b7) * c.thetaReciprocal) c.gammaReciprocal + b7
    epsilonMax = quot' maxSafe (ratioNum + ratioDen) * ratioDen
    betaMax = maxSafe - epsilonMax

-- | @Config::MakeDefault@: the configuration of the specification for a
-- default limit, fixed (the limit never moves) or not.
makeDefaultConfig :: Word64 -> Bool -> AblaConfig
makeDefaultConfig size fixed
  | fixed = base {epsilonMax = base.epsilon0, betaMax = base.beta0}
  | otherwise = setMax base
  where
    base =
      AblaConfig
        { epsilon0 = size `quot` 2,
          beta0 = size `quot` 2,
          gammaReciprocal = 37938,
          zetaXB7 = 192,
          thetaReciprocal = 37938,
          delta = 10,
          epsilonMax = 0,
          betaMax = 0
        }

-- | @Config::IsValid@, with the message of the node.
configValid :: AblaConfig -> Either String ()
configValid c
  | c.epsilon0 > c.epsilonMax = Left "Error, initial control block size limit sanity check failed (epsilonMax)"
  | c.beta0 > c.betaMax = Left "Error, initial elastic buffer size sanity check failed (betaMax)"
  | c.zetaXB7 < 129 || c.zetaXB7 > 256 = Left "Error, zeta sanity check failed"
  | c.gammaReciprocal < 9484 || c.gammaReciprocal > 151744 =
      Left "Error, gammaReciprocal sanity check failed"
  | c.delta + 1 <= 0 || c.delta > 32 = Left "Error, delta sanity check failed"
  | c.thetaReciprocal < 9484 || c.thetaReciprocal > 151744 =
      Left "Error, thetaReciprocal sanity check failed"
  | c.epsilon0 < muldiv c.gammaReciprocal b7 (c.zetaXB7 - b7) =
      Left "Error, epsilon0 sanity check failed. Too low relative to gamma and zeta."
  | otherwise = Right ()

-- | @Config::IsFixedSize@
isFixedSize :: AblaConfig -> Bool
isFixedSize c = c.epsilon0 == c.epsilonMax && c.beta0 == c.betaMax

-- | The configuration of the node on each Bitcoin Cash network of the
-- library: fixed on the test networks 3 and 4, 2 MB on test network 4.
ablaConfig :: Network -> AblaConfig
ablaConfig net = case net.name of
  "bchtest3" -> makeDefaultConfig defaultConsensusBlockSize True
  "bchtest4" -> makeDefaultConfig 2000000 True
  _ -> makeDefaultConfig defaultConsensusBlockSize False

-- | The node's @upgrade10Height@: the activation block, the last mined
-- under the old limit, whose state is 'initialState' of its size.
ablaActivationHeight :: Network -> Maybe BlockHeight
ablaActivationHeight net = case net.name of
  "bch" -> Just 845890
  "bchtest3" -> Just 1605520
  "bchtest4" -> Just 200740
  "bchreg" -> Just 0
  _ -> Nothing

-- | @State(config, blockSize)@: the state of the activation block.
initialState :: AblaConfig -> Word64 -> AblaState
initialState c size = AblaState size c.epsilon0 c.beta0

-- | @State::GetBlockSizeLimit@: the limit of the block of this state,
-- capped at 'maxConsensusBlockSize' unless the flag says not to.
blockSizeLimit :: Bool -> AblaState -> Word64
blockSizeLimit disable2GBCap s
  | disable2GBCap = total
  | otherwise = min total maxConsensusBlockSize
  where
    total = s.controlBlockSize + s.elasticBufferSize

-- | @State::NextBlockState@: the state of the next block, given its size.
nextBlockState :: AblaConfig -> Word64 -> AblaState -> AblaState
nextBlockState c nextSize s =
  AblaState
    { blockSize = nextSize,
      controlBlockSize = min control c.epsilonMax,
      elasticBufferSize = min buffer c.betaMax
    }
  where
    eps = s.controlBlockSize
    beta = s.elasticBufferSize
    clamped = min s.blockSize (eps + beta)
    amplified = muldiv c.zetaXB7 clamped b7
    increase = amplified > eps
    control
      | increase =
          let bytesToAdd = amplified - eps
              amplifiedLimit = muldiv c.zetaXB7 (eps + beta) b7
              bytesMax = amplifiedLimit - eps
              scalingOffset = muldiv (muldiv c.zetaXB7 beta b7) bytesToAdd bytesMax
           in eps + quot' (bytesToAdd - scalingOffset) c.gammaReciprocal
      | otherwise =
          max (eps - quot' (eps - amplified) c.gammaReciprocal) c.epsilon0
    decay = quot' beta c.thetaReciprocal
    buffer
      | increase = max (beta - decay + (control - eps) * c.delta) c.beta0
      | otherwise = max (beta - decay) c.beta0

-- | @State::GetNextBlockSizeLimit@: the limit of the next block.
nextBlockSizeLimit :: AblaConfig -> Bool -> AblaState -> Word64
nextBlockSizeLimit c disable2GBCap s = blockSizeLimit disable2GBCap (nextBlockState c 0 s)

-- | @State::CalcLookaheadBlockSizeLimit@: the limit of the block this many
-- blocks ahead, if every block until then is full.
lookaheadBlockSizeLimit :: AblaConfig -> Int -> Bool -> AblaState -> Word64
lookaheadBlockSizeLimit c count disable2GBCap = go count
  where
    go n s
      | n <= 0 = blockSizeLimit disable2GBCap s
      | otherwise = go (n - 1) (nextBlockState c (nextBlockSizeLimit c disable2GBCap s) s)

-- | @State::IsValid@, with the message of the node.
stateValid :: AblaConfig -> AblaState -> Either String ()
stateValid c s
  | s.controlBlockSize < c.epsilon0 || s.controlBlockSize > c.epsilonMax =
      Left
        "Error, invalid controlBlockSize state. \
        \Can't be below initialization value nor above epsilonMax."
  | s.elasticBufferSize < c.beta0 || s.elasticBufferSize > c.betaMax =
      Left
        "Error, invalid elasticBufferSize state. \
        \Can't be below initialization value nor above betaMax."
  | otherwise = Right ()

-- | @GetNextBlockSizeLimit@ of @validation.cpp@: the limit of a block
-- whose parent has this state, never below the default limit of the
-- network. 'Nothing' is a parent below the activation block, whose child
-- has the default limit.
nextBlockLimit :: Network -> Maybe AblaState -> Word64
nextBlockLimit net parent = case parent of
  Nothing -> defaultSize
  Just s -> max defaultSize (nextBlockSizeLimit c False s)
  where
    c = ablaConfig net
    defaultSize = c.epsilon0 + c.beta0

-- | @MaintainAblaState@ of @validation.cpp@: the state after a block of
-- this height and size, given the state after its parent. The activation
-- block ('ablaActivationHeight') gets 'initialState'; a block above it the
-- 'nextBlockState' of its parent's. 'Nothing' below the activation, and
-- for a block above it whose parent has no state, as the node leaves it
-- undefined.
blockAblaState :: Network -> BlockHeight -> Maybe AblaState -> Word64 -> Maybe AblaState
blockAblaState net height parent size = case ablaActivationHeight net of
  Just activation
    | height == activation -> Just (initialState c size)
    | height > activation -> nextBlockState c size <$> parent
  _ -> Nothing
  where
    c = ablaConfig net
