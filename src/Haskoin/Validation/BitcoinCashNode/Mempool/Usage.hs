{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Mempool.Usage
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The memory that Bitcoin Cash Node 29.2.0 counts for its mempool
-- (@memusage.h@, @core_memusage.h@, @CTxMemPool::DynamicMemoryUsage@).
--
-- The node limits its mempool by an estimate of the memory it takes, not
-- by the bytes of its transactions (@-maxmempool@, 10 MB per MB of block
-- size: 320 MB on the main network). Which transaction a full mempool
-- evicts, and when, depends on that estimate, and so does the minimum fee
-- it then asks for. So the library computes the same number: the sizes of
-- the node's C++ objects on a 64-bit Linux build, each allocation rounded
-- as @MallocUsage@ rounds it. @getmempoolinfo@ shows the node's number as
-- @usage@; the differential tests compare the two.
--
-- The sizes are those of the release builds for x86-64 and arm64 with
-- GCC and libstdc++, which the node ships: @CTransaction@ 88 bytes, an
-- input 80, an output 48, a script 32 with 28 bytes in place, token data
-- 96 with 40 bytes of commitment in place, a mempool entry 112.
module Haskoin.Validation.BitcoinCashNode.Mempool.Usage
  ( mallocUsage,
    txUsage,
    entryOverhead,
    linksOverhead,
    spendOverhead,
    deltaOverhead,
    setEntryUsage,
  )
where

import Data.Bits (shiftL, shiftR)
import Data.ByteString qualified as B
import Haskoin.Script.CashToken (NFToken (..), TokenData (..))
import Haskoin.Transaction.Common (Tx (..), TxIn (..), TxOut (..))
import Haskoin.Validation.BitcoinCashNode.Interpreter (OutputTokens (..), unwrapScriptPubKey)

-- | @memusage::MallocUsage@ on a 64-bit build: an allocation takes its
-- size plus 31 bytes, rounded down to 16, and nothing for zero bytes.
mallocUsage :: Int -> Int
mallocUsage 0 = 0
mallocUsage n = ((n + 31) `shiftR` 4) `shiftL` 4

-- | A @prevector@ of this many bytes in place: nothing allocated up to
-- that, the bytes themselves above.
prevectorUsage :: Int -> Int -> Int
prevectorUsage direct n
  | n > direct = mallocUsage n
  | otherwise = 0

-- | @RecursiveDynamicUsage@ of a @CTransactionRef@: the shared pointer
-- (the transaction and its counter), the vectors of inputs and outputs,
-- the scripts longer than 28 bytes, and the token data of each output with
-- its commitment when longer than 40 bytes. This is the @usage@ of a
-- mempool entry (@nUsageSize@).
txUsage :: Tx -> Int
txUsage tx =
  mallocUsage 88
    + mallocUsage 24
    + mallocUsage (80 * length tx.inputs)
    + mallocUsage (48 * length tx.outputs)
    + sum [prevectorUsage 28 (B.length i.script) | i <- tx.inputs]
    + sum (map outputUsage tx.outputs)
  where
    outputUsage :: TxOut -> Int
    outputUsage o =
      let (tokens, script) = unwrapScriptPubKey o.script
       in prevectorUsage 28 (B.length script) + tokenUsage tokens
    tokenUsage :: OutputTokens -> Int
    tokenUsage (Tokens t) = mallocUsage 96 + prevectorUsage 40 (maybe 0 (B.length . (.commitment)) t.nft)
    tokenUsage _ = 0

-- | What the node counts for each entry of its main index:
-- @MallocUsage(sizeof(CTxMemPoolEntry) + 9 * sizeof(void *))@.
entryOverhead :: Int
entryOverhead = mallocUsage (112 + 9 * 8)

-- | One node of @mapLinks@, a @std::map@ from an iterator to two sets.
linksOverhead :: Int
linksOverhead = mallocUsage (32 + 8 + 96)

-- | One spent outpoint of @mapNextTx@, a node of pointer pairs.
spendOverhead :: Int
spendOverhead = mallocUsage (32 + 16)

-- | One fee delta of @mapDeltas@, a node of a hash and an amount.
deltaOverhead :: Int
deltaOverhead = mallocUsage (32 + 32 + 8)

-- | One element of a set of parents or children (@setEntries@).
setEntryUsage :: Int
setEntryUsage = mallocUsage (32 + 8)
