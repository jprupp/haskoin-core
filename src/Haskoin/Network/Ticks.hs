{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Ticks
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The ticks of a chain, and what a block is worth in them: the subsidy of
-- Bitcoin Cash after its blocks become one minute apart.
--
-- = The problem
--
-- Bitcoin Cash changes the time between its blocks from ten minutes to
-- one in May 2027 (CHIP-2025-03 \"Faster Blocks\", version 1.3.1). What
-- was counted in blocks is then counted in /ticks/, seconds of the target
-- time between blocks: a block of ten minutes adds 600 ticks to its chain,
-- and a block of one minute 60. The /tick/ of a block is what the blocks up
-- to it add, its own included, the genesis block adding none: block 1 is
-- at tick 600. The subsidy is a tenth of what it was, and it halves at the
-- same ticks as before, every 210,000 times 600 ticks, so that the coins
-- made are the same in a year whatever the time between blocks.
--
-- A program that only reads the chain, such as an indexer, states the
-- subsidy of each block. Counted by height, it would be ten times too much
-- after the switch. This module counts it in ticks.
--
-- = Where the chain switched
--
-- The switch is not at a height that is known in advance. The block that
-- activates it, called @H_a@ here and in the specification, is the first
-- whose median time past is at or after @fasterBlocksTime@: that block
-- is still one of ten minutes, and the blocks after it are of one minute.
-- So its height depends on the times of the blocks, and may differ from
-- one branch of the chain to another until the chain is buried deep
-- enough. The functions here take the network and that height, or 'Nothing'
-- when the chain has not reached it, and 'fasterBlocksHeight' finds it from
-- the times of the blocks of a chain. The network decides: on one without
-- the upgrade the height given is ignored.
--
-- The median time past of a chain never goes back (each block must be
-- later than the median time past of its parent), so once a block has
-- reached the time, every block after it has too. That is why one height
-- is enough to say where a chain switched, and why a search by halves
-- finds it.
--
-- = Where the ticks come from
--
-- The pinned Bitcoin Cash Node does not give the tick of each block in its
-- answers (@ticks@ of @getblockheader@), so this module computes it from the
-- times of the headers, which are the same for every reader of the chain.
--
-- = What this is not
--
-- Not the rules of the upgrade: the target of proof of work, the size of
-- blocks, lock times and the maturity of coinbases are in ticks too, and
-- the node applies them. A future change of the time between blocks would
-- add an entry to the schedule of the specification; this module knows of
-- the one change that is decided, and 'blockInterval' is the one place
-- that would learn another.
module Haskoin.Network.Ticks
  ( -- * Where a chain switched
    fasterBlocksHeight,
    medianTimePast,

    -- * Ticks
    blockInterval,
    blockTicks,

    -- * The subsidy
    tickSubsidy,
    blockSubsidy,
  )
where

import Data.Bits (shiftR)
import Data.List.NonEmpty (NonEmpty (..))
import Data.List.NonEmpty qualified as NE
import Data.Word (Word32, Word64)
import Haskoin.Block.Common (BlockHeight)
import Haskoin.Network.Constants (KnownNetwork (..))
import Haskoin.Network.Data (Network)

-- | The median time past of a block, given the times of the blocks up to
-- it: the eleven of them, its own included, or all those of the chain
-- when it has fewer, near the genesis block. The middle one once sorted,
-- the later of the two middle ones for an even count, as
-- @GetMedianTimePast@ of both nodes.
medianTimePast :: NonEmpty Word32 -> Word32
medianTimePast times = NE.sort times NE.!! (length times `div` 2)

-- | The height of the block that activated the one-minute blocks of the
-- chain that ends at a block, @H_a@: the first whose median time past is at
-- or after @fasterBlocksTime@. 'Nothing' if no block of that chain has
-- reached it yet, and on a network without the upgrade, without a read.
--
-- The function given reads the time of the block of the chain at a height,
-- for every height from 0 to that of the block. It is called eleven times
-- when the chain has not switched, and some two hundred times on a main
-- network when it has: the median time past of about twenty blocks, which
-- a search by halves reads. A caller that has the whole chain in memory
-- passes a pure reader ('Data.Functor.Identity.Identity'); one that reads
-- a database passes its read.
--
-- The answer is that of the chain given, and only of it: a branch that
-- left the chain before @H_a@ may have switched at another height.
fasterBlocksHeight :: (Monad m) => Network n -> (BlockHeight -> m Word32) -> BlockHeight -> m (Maybe BlockHeight)
fasterBlocksHeight net timeAt tip = case net.fasterBlocksTime of
  Nothing -> pure Nothing
  Just time -> do
    reached <- (>= time) <$> mtpAt tip
    if reached then Just <$> search time 0 tip else pure Nothing
  where
    mtpAt h = medianTimePast <$> traverse timeAt (h :| [h - k | k <- [1 .. min h 10]])
    -- the first height from lo to hi that reached the time, which hi has
    search time lo hi
      | lo >= hi = pure hi
      | otherwise = do
          let mid = lo + (hi - lo) `div` 2
          reached <- (>= time) <$> mtpAt mid
          if reached then search time lo mid else search time (mid + 1) hi

-- | The height at which a chain switched, as the network allows it: the
-- height given when the network has the upgrade, 'Nothing' when it has not.
-- The one rule of the module, which the network decides: a height given on a
-- network without the upgrade is ignored, for that network has no other
-- answer.
switchOf :: Network n -> Maybe BlockHeight -> Maybe BlockHeight
switchOf net activation = net.fasterBlocksTime >> activation

-- | The target time of the block at a height, in seconds, on a chain that
-- switched at the height given ('fasterBlocksHeight'): 600 up to that block,
-- and 60 after it. 600 for the genesis block, for every block when the
-- chain has not switched, and on a network without the upgrade
-- (@fasterBlocksTime@ is 'Nothing'), where the height given is ignored.
-- @GetBlockIntervalTime@ of the specification; the interval of the block
-- after a tip, which a node mines next, is that of the height after it.
blockInterval :: Network n -> Maybe BlockHeight -> BlockHeight -> Word32
blockInterval net activation height = case switchOf net activation of
  Just a | height > a -> 60
  _ -> 600

-- | The tick of the block at a height, on a chain that switched at the
-- height given: what the blocks up to it add, its own included, 600 for
-- each block of ten minutes and 60 for each of one minute. 0 for the
-- genesis block, @600 * height@ on a chain that has not switched and on a
-- network without the upgrade, where the height given is ignored.
-- @HeightToTick@ of the specification.
blockTicks :: Network n -> Maybe BlockHeight -> BlockHeight -> Word64
blockTicks net activation height = case switchOf net activation of
  Just a | height > a -> 600 * fromIntegral a + 60 * fromIntegral (height - a)
  _ -> 600 * fromIntegral height

-- | The subsidy of a block, in satoshi, from its tick and its target time
-- ('blockTicks', 'blockInterval'): @GetBlockSubsidy@ of the specification.
-- The halvings are counted in chunks of 600 ticks, @halvingInterval@ of
-- them to each halving: a block is in the chunk that ends at or after its
-- tick, so that the ten blocks of one minute of a chunk are of the same
-- halving. Fifty coins are halved, then scaled to the target time, in that
-- order, as the specification fixes it: a block of one minute is worth a
-- tenth of a block of ten minutes, rounded down. Nothing after 64 halvings.
tickSubsidy :: forall n proxy. (KnownNetwork n) => proxy n -> Word64 -> Word32 -> Word64
tickSubsidy _ tick interval
  | halvings >= 64 = 0
  | otherwise = (5000000000 `shiftR` fromIntegral halvings) * fromIntegral interval `div` 600
  where
    chunk = (tick + 599) `div` 600
    halvings = chunk `div` fromIntegral (network :: Network n).halvingInterval

-- | The subsidy of the block at a height, in satoshi, on a chain that
-- switched at the height given ('fasterBlocksHeight'). On a chain that has
-- not switched, and on Bitcoin, it is 50 coins halved every @halvingInterval@
-- blocks, and nothing after 64 halvings, as @GetBlockSubsidy@ of Bitcoin Core
-- computes it. The network decides: on one without the upgrade
-- (@fasterBlocksTime@ is 'Nothing') the activation height given is ignored,
-- for that network has no other subsidy.
blockSubsidy :: (KnownNetwork n) => Network n -> Maybe BlockHeight -> BlockHeight -> Word64
blockSubsidy net activation height =
  tickSubsidy net (blockTicks net activation height) (blockInterval net activation height)
