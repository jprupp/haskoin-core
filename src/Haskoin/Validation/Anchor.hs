{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.Anchor
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The anchor of validation of each network: the first block mined under the
-- rules that this library implements, and what a caller needs to start
-- validating there.
--
-- = Why an anchor
--
-- The validation of this library carries the rules of today only (see
-- @doc\/validation\/README.md@). A block below the anchor is applied to the
-- coins without its rules, on the strength of its work and of the chain that
-- leads from it to the anchor; the anchor and every block above it are
-- validated in full. "Haskoin.Validation" makes that choice by height.
--
-- = Where it is kept
--
-- The block itself, height and hash, is the field 'anchor' of the
-- t'Network', so that a network that a caller makes has its own, and so that
-- "Haskoin.Block.Headers" can pin it as a checkpoint:
-- 'Haskoin.Block.Headers.connectBlocks' refuses
-- a header at its height with another hash. It cannot live here, since the
-- header chain does not depend on validation.
--
-- What a caller must carry across the anchor besides the coins lives here:
-- on Bitcoin Cash, the state of the adaptive block size limit after the
-- parent of the anchor ('anchorAblaState'). It is a value of
-- "Haskoin.Validation.BitcoinCashNode.Abla", which depends on t'Network', so
-- it cannot be a field of the network.
--
-- = The states at the anchor
--
-- On the main network of Bitcoin Cash, blocks larger than 10,666,667 bytes
-- moved the state off its floors 80 times between the activation of the
-- algorithm (845890) and the anchor (951145), so the state there is not
-- assumed but replayed: @scripts\/abla-anchor-state.py@ takes the size of
-- each of those 105,255 blocks from a public Haskoin Store and replays them.
-- The last such block before the anchor is 912251, and the state was back
-- on its floors two blocks later, so the state after 951144 is that of the
-- floors with the size of 951144. The test of this module replays the
-- blocks that matter, kept in @data\/bchn_abla_anchor_sizes.txt@, with the
-- functions of the library; its header explains why that short list is
-- enough.
--
-- On test networks 3 and 4 the algorithm is fixed by the node: the control
-- size and the buffer never leave their floors, so the state after any block
-- is that of the floors with the size of the block.
module Haskoin.Validation.Anchor
  ( -- * The anchor of a network
    anchorHeight,
    anchorHash,
    isBelowAnchor,

    -- * The adaptive block size limit at the anchor
    anchorAblaState,
    bchAnchorAblaState,
    bchTest3AnchorAblaState,
    bchTest4AnchorAblaState,
  )
where

import Haskoin.Block.Common (BlockHash, BlockHeight)
import Haskoin.Network.Data (Network (..))
import Haskoin.Validation.BitcoinCashNode.Abla (AblaState (..))

-- | The height of the anchor of the network. 0 where every rule applies
-- from the first block.
anchorHeight :: Network -> BlockHeight
anchorHeight net = fst net.anchor

-- | The hash of the anchor of the network.
anchorHash :: Network -> BlockHash
anchorHash net = snd net.anchor

-- | Whether a block at this height is below the anchor, and so applied to
-- the coins without its rules.
isBelowAnchor :: Network -> BlockHeight -> Bool
isBelowAnchor net height = height < anchorHeight net

-- | The state of the adaptive block size limit after the parent of the
-- anchor, which validation of the anchor takes, for the public networks of
-- Bitcoin Cash whose anchor is above the genesis block. 'Nothing' for any
-- other network: on Bitcoin there is no such state, on regtest the anchor is
-- the genesis block (whose state "Haskoin.Validation" computes), and on a
-- network made by hand the caller must replay its own chain.
--
-- The network is known by its 'name', as
-- 'Haskoin.Validation.BitcoinCashNode.Abla.ablaConfig' knows it.
anchorAblaState :: Network -> Maybe AblaState
anchorAblaState net = case net.name of
  "bch" -> Just bchAnchorAblaState
  "bchtest3" -> Just bchTest3AnchorAblaState
  "bchtest4" -> Just bchTest4AnchorAblaState
  _ -> Nothing

-- | The state after block 951144 of the main network of Bitcoin Cash, the
-- parent of the anchor: replayed with @scripts\/abla-anchor-state.py@ from
-- the sizes of every block from 845890, read from api.haskoin.com in
-- December 2026. Block 951144 is 92,287 bytes; control size and buffer are
-- at their floors of 16,000,000 bytes.
bchAnchorAblaState :: AblaState
bchAnchorAblaState =
  AblaState
    { blockSize = 92287,
      controlBlockSize = 16000000,
      elasticBufferSize = 16000000
    }

-- | The state after block 1710482 of test network 3 of Bitcoin Cash, the
-- parent of the anchor. The algorithm is fixed there, so the state is that
-- of the floors (16,000,000 bytes each) with the size of the block, 482
-- bytes, from the explorer tbch.loping.net (the only public source found;
-- api.haskoin.com serves no test network 3). The size of the block does
-- not change the limit of a fixed algorithm.
bchTest3AnchorAblaState :: AblaState
bchTest3AnchorAblaState =
  AblaState
    { blockSize = 482,
      controlBlockSize = 16000000,
      elasticBufferSize = 16000000
    }

-- | The state after block 305847 of test network 4 of Bitcoin Cash, the
-- parent of the anchor. The algorithm is fixed there, so the state is that
-- of the floors (1,000,000 bytes each) with the size of the block, 464
-- bytes, read from api.haskoin.com and replayed as on the main network.
bchTest4AnchorAblaState :: AblaState
bchTest4AnchorAblaState =
  AblaState
    { blockSize = 464,
      controlBlockSize = 1000000,
      elasticBufferSize = 1000000
    }
