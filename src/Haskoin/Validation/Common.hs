{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.Common
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- What validation needs to know that is not in the transaction or the block
-- itself: the coins that are spent, and where the chain stands.
--
-- Validation in this library is pure: it reads no database. The caller
-- fetches these facts first, from wherever it keeps them, and hands them
-- over as plain values. That is why they are plain records and functions
-- here, and not a class over a monad: a program with a database, a wallet
-- with a handful of coins and a test with a made-up chain all call the same
-- code.
--
-- Both chains use these types. What only one chain needs (the block size
-- limit of Bitcoin Cash, for instance) is an argument of the functions of
-- that chain.
module Haskoin.Validation.Common
  ( -- * Coins
    Utxo (..),
    UtxoView,

    -- * Changes to the coins
    CoinChanges (..),

    -- * The chain
    ChainContext (..),
  )
where

import Haskoin.Block.Common (BlockHeight, Timestamp)
import Haskoin.Transaction.Common (OutPoint, TxOut)

-- | An unspent output, with what the rules ask about where it came from.
-- This is @Coin@ of the reference nodes (@coins.h@). It is not named so
-- here because "Haskoin.Transaction.Builder" and
-- "Haskoin.Transaction.Judge" each have a @Coin@ already.
data Utxo = Utxo
  { -- | the output, as it is in the transaction that made it
    output :: !TxOut,
    -- | the height of the block that holds that transaction. For an output
    -- of a transaction that is not in a block yet, the height of the next
    -- block, as the mempool of a node does (@MEMPOOL_HEIGHT@ is not used
    -- here: give the height the transaction could be mined at).
    height :: !BlockHeight,
    -- | whether a coinbase transaction made it. Such an output cannot be
    -- spent for 100 blocks.
    coinbase :: !Bool
  }
  deriving (Eq, Show)

-- | The unspent outputs, as far as the transaction or block under
-- validation needs them. 'Nothing' means that the output does not exist or
-- is spent: validation does not tell the two apart, and neither does a
-- node (@bad-txns-inputs-missingorspent@).
--
-- A function, so that the caller can back it with a 'Data.Map.Map', a
-- 'Data.HashMap.Strict.HashMap' or anything else it has read in advance.
type UtxoView = OutPoint -> Maybe Utxo

-- | Where the chain stands for the block under validation, or for the next
-- block when a transaction is validated for the mempool.
data ChainContext = ChainContext
  { -- | the height of the block under validation. For a transaction that
    -- is not in a block, one above the height of the best block.
    height :: !BlockHeight,
    -- | the median time past of the parent of that block (of the best
    -- block, for a transaction that is not in a block). Lock times are
    -- compared with it (BIP 113).
    medianTimePast :: !Timestamp,
    -- | the median time past of the block of the same chain at a height,
    -- for every height below that of the block. A relative lock time in seconds
    -- (BIP 68) counts from the median time past of the block before the one
    -- that holds the coin. 'Nothing' fails validation of a transaction that
    -- has such a lock, so a caller that cannot answer refuses it.
    -- 'Haskoin.Validation.lockTimeHeights' names the heights that a block
    -- or a transaction asks about.
    medianTimeAt :: BlockHeight -> Maybe Timestamp
  }

-- | What a block does to the set of unspent outputs, as both chains give it:
-- enough to connect the block and to undo it.
--
-- Connect: remove every outpoint of 'spent', then add every coin of
-- 'created', replacing a coin of the same outpoint. Undo: remove every
-- outpoint of 'created', then put back every coin of 'spent'.
-- "Haskoin.Validation.UtxoMap" does both for a 'Data.Map.Map'.
--
-- Two coinbases of the main networks of both chains (blocks 91842 and 91880)
-- repeat earlier ones, and their coins replaced the earlier coins, which
-- the nodes lost for good. Undoing them removes the coin and does not bring
-- back the earlier one, as in the nodes. How the hash of the coin set
-- treats those blocks is in the header of "Haskoin.Validation.UtxoHash".
data CoinChanges = CoinChanges
  { -- | the coins of earlier blocks that the block spends, in the order of
    -- the inputs that spend them. A coin that the block makes and spends
    -- itself is in neither list.
    spent :: ![(OutPoint, Utxo)],
    -- | the coins that the block makes and leaves unspent. An output that no
    -- input can ever spend is no coin, as in the nodes.
    created :: ![(OutPoint, Utxo)]
  }
  deriving (Eq, Show)
