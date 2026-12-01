{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Interface
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- What the relay rules of Bitcoin Core 32.1 ask of a mempool, and nothing
-- more: the class 'MempoolEngine'.
--
-- The node keeps its mempool in two layers. The lower one, @CTxMemPool@ with
-- its cluster graph (@txgraph.cpp@), stores transactions, knows which
-- spends which, groups them in clusters, orders each cluster, trims the pool
-- to its size and computes the fee rate that a full pool asks for. The upper
-- one, @MemPoolAccept@ of @validation.cpp@ and the files of @policy\/@,
-- decides what may enter and what a new transaction replaces. The rules
-- live in the upper layer: "Haskoin.Validation.BitcoinCore.Mempool.Accept"
-- and its neighbours. They need only the questions of this class from the
-- lower one, so any pool that answers them can run them: the engine of this
-- library, or a model of a few lines in a test.
--
-- = A change set, not a mutation
--
-- The node stages what a transaction would add and remove in a
-- @CTxMemPool::ChangeSet@, asks the graph about the staged result (the
-- limits on clusters, the feerate diagram before and after) and applies it
-- only if every rule passes. Here a t'ChangeSet' is a plain value that the
-- rules build, and the pool answers about it without changing:
-- 'withinClusterLimits' and 'changeDiagrams'. 'applyChangeSet' gives the
-- pool after it.
--
-- = Main and staged levels
--
-- Every question but those on a t'ChangeSet' is about the pool as it is
-- (the main level of the graph), as the node asks them: the parents of a
-- new transaction are those already in the pool, and its ancestors are
-- theirs.
module Haskoin.Validation.BitcoinCore.Mempool.Interface
  ( -- * The entries of a pool
    PoolEntry (..),
    LockPoints (..),
    RemovalReason (..),
    removalReasonString,

    -- * Changes to a pool
    ChangeSet (..),
    emptyChangeSet,
    FeeFrac (..),
    ReorgVerdict (..),

    -- * The questions the rules ask
    MempoolEngine (..),
    parentsInPool,
    ancestorsInPool,
    entryExists,
    poolGet,
  )
where

import Data.Int (Int64)
import Data.Maybe (mapMaybe)
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Word (Word64)
import Haskoin.Block.Common (BlockHash, BlockHeight)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..))

-- | @LockPoints@ of @kernel\/mempool_entry.h@: what the relative lock times
-- of a transaction ask of the chain, computed once when it enters, and the
-- block it was computed against. The node keeps them until a
-- reorganisation takes that block out of the chain
-- (@TestLockPointValidity@).
data LockPoints = LockPoints
  { -- | the last height at which the transaction may not be mined yet
    height :: !Int64,
    -- | the last median time past at which it may not be mined yet
    time :: !Int64,
    -- | the height of the block of the highest coin that a lock counts
    -- from, a coin of the pool excepted (@maxInputBlock@)
    maxInputHeight :: !BlockHeight,
    -- | that block, which must stay in the chain for the lock points to
    -- hold; 'Nothing' if the caller did not know it, and then the lock
    -- points are computed again after any reorganisation
    maxInputBlock :: !(Maybe BlockHash)
  }
  deriving (Eq, Show)

-- | One transaction of the pool: @CTxMemPoolEntry@ of
-- @kernel\/mempool_entry.h@, with what the rules read of it.
data PoolEntry = PoolEntry
  { tx :: !Tx,
    txid :: !TxHash,
    wtxid :: !TxHash,
    -- | the fee it pays (@GetFee@)
    fee :: !Int64,
    -- | the fee with the delta of @prioritisetransaction@
    -- (@GetModifiedFee@), which every rule on fees reads
    modifiedFee :: !Int64,
    -- | the virtual size adjusted for signature operations (@GetTxSize@)
    vsize :: !Int64,
    -- | the weight adjusted for signature operations, which the cluster
    -- graph counts (@GetSigOpsAdjustedWeight@)
    adjustedWeight :: !Int64,
    -- | the time it entered, in seconds (@GetTime@), which expiry reads
    time :: !Int64,
    -- | the height of the best block when it entered (@GetHeight@)
    entryHeight :: !BlockHeight,
    -- | its place in the order of entry (@GetSequence@); 0 for a
    -- transaction that came back from a block
    sequence :: !Word64,
    -- | whether it spends the output of a coinbase (@GetSpendsCoinbase@)
    spendsCoinbase :: !Bool,
    -- | its signature operation cost (@GetSigOpCost@)
    sigOpCost :: !Int64,
    lockPoints :: !LockPoints
  }
  deriving (Eq, Show)

-- | Why a transaction left the pool (@MemPoolRemovalReason@ of
-- @kernel\/mempool_removal_reason.h@).
data RemovalReason
  = -- | too old (@EXPIRY@)
    RemovedExpiry
  | -- | the pool was trimmed to its size (@SIZELIMIT@)
    RemovedSizeLimit
  | -- | a reorganisation made it invalid (@REORG@)
    RemovedReorg
  | -- | a block holds it (@BLOCK@)
    RemovedBlock
  | -- | a block holds a transaction that spends the same coin
    -- (@CONFLICT@)
    RemovedConflict
  | -- | a transaction of the pool replaced it (@REPLACED@)
    RemovedReplaced
  deriving (Eq, Show, Enum, Bounded)

-- | @RemovalReasonToString@.
removalReasonString :: RemovalReason -> Text
removalReasonString r = case r of
  RemovedExpiry -> "expiry"
  RemovedSizeLimit -> "sizelimit"
  RemovedReorg -> "reorg"
  RemovedBlock -> "block"
  RemovedConflict -> "conflict"
  RemovedReplaced -> "replaced"

-- | A fee and a size: @FeeFrac@ of @util\/feefrac.h@, a chunk of a
-- feerate diagram. The sizes of the diagrams of the cluster graph are in
-- weight adjusted for signature operations.
data FeeFrac = FeeFrac {fee :: !Int64, size :: !Int64}
  deriving (Eq, Show)

-- | What a transaction or package would do to the pool:
-- @CTxMemPool::ChangeSet@. The additions are in the order they were
-- staged, which is the order of the package; the removals are by id.
data ChangeSet = ChangeSet
  { additions :: ![PoolEntry],
    removals :: !(Set TxHash)
  }
  deriving (Eq, Show)

-- | A change set that changes nothing.
emptyChangeSet :: ChangeSet
emptyChangeSet = ChangeSet [] Set.empty

-- | The verdict of the filter of @removeForReorg@ on one entry of the pool
-- after a reorganisation.
data ReorgVerdict
  = -- | it stays, as it is
    KeepEntry
  | -- | it stays, with lock points computed again against the new chain
    KeepWithLockPoints !LockPoints
  | -- | it goes, and every descendant with it
    RemoveEntry
  deriving (Eq, Show)

-- | The questions that the relay rules ask of a pool, and the changes they
-- make to it. Each method names the function of the node it stands for.
-- A pool is a value: the changes give a new pool.
class MempoolEngine p where
  -- | @GetEntry@ by id (@mapTx@)
  entryByTxid :: p -> TxHash -> Maybe PoolEntry

  -- | @GetIter(const Wtxid&)@: the entry of this witness id
  entryByWtxid :: p -> TxHash -> Maybe PoolEntry

  -- | @GetConflictTx@: the id of the transaction of the pool that spends
  -- an output (@mapNextTx@)
  spenderOf :: p -> OutPoint -> Maybe TxHash

  -- | @ApplyDelta@: the fee delta of @prioritisetransaction@ for an id,
  -- known whether the transaction is in the pool or not (@mapDeltas@)
  feeDelta :: p -> TxHash -> Int64

  -- | @GetMinFee()@ at a time in seconds: the fee rate in satoshi per
  -- thousand virtual bytes that a full pool asks for, 0 when it is not
  -- full, and the pool with the rate decayed to that time (the node keeps
  -- the decay in @mutable@ fields, so that even a refused transaction
  -- moves it)
  minFeeRate :: Int64 -> p -> (Int64, p)

  -- | @GetSequence@: the place in the order of entry of the next
  -- transaction
  currentSequence :: p -> Word64

  -- | @GetAndIncrementSequence@, as the notice of a new transaction
  -- (@TransactionAddedToMempool@) takes a number
  bumpSequence :: p -> p

  -- | @GetAncestors@ at the main level: the ids of the entries the entry
  -- of this id descends from, itself included
  ancestorsOf :: p -> TxHash -> Set TxHash

  -- | @GetDescendants@ at the main level: the ids of the entries that
  -- descend from the entry of this id, itself included
  descendantsOf :: p -> TxHash -> Set TxHash

  -- | @CountDistinctClusters@: how many clusters the entries of these ids
  -- belong to
  distinctClusters :: p -> [TxHash] -> Int

  -- | every entry
  poolEntries :: p -> [PoolEntry]

  -- | @ChangeSet::CheckMemPoolPolicyLimits@: whether no cluster of the
  -- pool after the change is over the limits of count and size
  withinClusterLimits :: p -> ChangeSet -> Bool

  -- | @ChangeSet::CalculateChunksForRBF@: the chunks of the clusters that
  -- the change touches, before and after it, or why they cannot be
  -- computed
  changeDiagrams :: p -> ChangeSet -> Either Text ([FeeFrac], [FeeFrac])

  -- | @ChangeSet::Apply@: remove the removals (reason 'RemovedReplaced'),
  -- then add the additions in order
  applyChangeSet :: ChangeSet -> p -> p

  -- | @removeRecursive@: remove a transaction and its descendants; for a
  -- transaction that is not in the pool, the descendants of its outputs
  removeRecursive :: RemovalReason -> Tx -> p -> p

  -- | @removeForBlock@ at a time in seconds: remove the transactions of a
  -- block, and the transactions that spend what they spend (reason
  -- 'RemovedConflict'); gives the entries removed for being in the block
  removeForBlock :: Int64 -> [Tx] -> p -> (p, [PoolEntry])

  -- | @removeForReorg@: run the filter on every entry; remove those it
  -- refuses and their descendants, and update the lock points it computed
  removeForReorg :: (PoolEntry -> ReorgVerdict) -> p -> p

  -- | @UpdateTransactionsFromBlock@: link the transactions of these ids,
  -- back from blocks, with their children in the pool, then trim the
  -- clusters that this makes too large
  updateTransactionsFromBlock :: [TxHash] -> p -> p

  -- | @Expire@: remove the transactions that entered before this time,
  -- with their descendants; gives how many went
  expire :: Int64 -> p -> (p, Int)

  -- | @TrimToSize@: remove the worst chunks until the pool fits this many
  -- bytes; gives the outpoints that no transaction left in the pool spends
  -- any more
  trimToSize :: Int64 -> p -> (p, [OutPoint])

-- | Whether a transaction of this id is in the pool.
entryExists :: (MempoolEngine p) => p -> TxHash -> Bool
entryExists p h = maybe False (const True) (entryByTxid p h)

-- | @CTxMemPool::get@: the transaction of this id.
poolGet :: (MempoolEngine p) => p -> TxHash -> Maybe Tx
poolGet p h = (.tx) <$> entryByTxid p h

-- | @CTxMemPool::GetParents@ for a transaction that is not in the pool
-- yet: the entries of the pool whose outputs it spends, each once, in the
-- order of their ids.
parentsInPool :: (MempoolEngine p) => p -> Tx -> [PoolEntry]
parentsInPool p tx = mapMaybe (entryByTxid p) (Set.toAscList (Set.fromList [i.outpoint.hash | i <- tx.inputs]))

-- | @CTxMemPool::CalculateMemPoolAncestors@ for a transaction that is not
-- in the pool yet: the ancestors of its parents in the pool, the parents
-- included.
ancestorsInPool :: (MempoolEngine p) => p -> Tx -> Set TxHash
ancestorsInPool p tx = Set.unions [ancestorsOf p e.txid | e <- parentsInPool p tx]
