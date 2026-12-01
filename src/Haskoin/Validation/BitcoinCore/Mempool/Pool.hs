{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Pool
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- INTERFACE STUB. The types and signatures are those that the port of the
-- mempool of Bitcoin Core 32.1 (@txmempool.h@, @txmempool.cpp@) will have;
-- the bodies answer 'NotImplemented' or an empty value until the engine is
-- in. The acceptance policy is written against this file.
--
-- The pool is a value. Every operation that changes it returns the new
-- pool, and the old one stays valid: to give up a change, drop the new
-- value. Nothing here reads a clock: the callers pass the time.
module Haskoin.Validation.BitcoinCore.Mempool.Pool
  ( -- * Settings
    PoolOptions (..),
    Limits (..),
    defaultPoolOptions,
    defaultLimits,
    noLimits,
    acceptableCost,
    postChangeCost,
    rollingFeeHalflife,
    PoolError (..),

    -- * Entries
    Ref,
    LockPoints (..),
    NewEntry (..),
    Entry (..),
    entryFeerate,
    RemovalReason (..),
    removalReasonText,
    Removed (..),

    -- * The pool
    Pool,
    newPool,
    poolOptions,
    poolSize,
    totalTxSize,
    totalFee,
    dynamicMemoryUsage,
    transactionsUpdated,
    sequenceNumber,
    nextSequence,

    -- * Lookups
    lookupTxid,
    lookupWtxid,
    existsTxid,
    existsWtxid,
    spender,
    isSpent,
    hasNoInputsOf,
    entryAll,

    -- * Ancestors, descendants and clusters
    parents,
    children,
    ancestors,
    descendants,
    descendantsUnion,
    ancestorData,
    descendantData,
    hasDescendants,
    cluster,
    gatherClusters,
    uniqueClusterCount,
    transactionAncestry,
    chunkFeerate,
    compareMainOrder,
    feerateDiagram,
    checkPolicyLimits,

    -- * Changes that need no evaluation
    addUnchecked,
    removeRecursive,
    removeForBlock,
    ReorgVerdict (..),
    removeForReorg,
    updateTransactionsFromBlock,
    expire,
    trimToSize,
    getMinFee,
    doWork,

    -- * Priorities
    prioritiseTransaction,
    applyDelta,
    clearPrioritisation,
    PrioritisedTransaction (..),
    prioritisedTransactions,

    -- * The transactions not yet announced
    addUnbroadcast,
    removeUnbroadcast,
    unbroadcast,
    isUnbroadcast,

    -- * Change sets
    ChangeSet,
    openChangeSet,
    basePool,
    stageAddition,
    stageRemoval,
    stagedRemovals,
    stagedAdditions,
    lookupStaged,
    checkLimits,
    stagedAncestors,
    chunksForRbf,
    applyChangeSet,

    -- * Mining and eviction order
    BlockBuilder,
    startBlockBuilding,
    currentChunk,
    includeChunk,
    skipChunk,
    miningChunks,
    worstChunk,
    BlockOptions (..),
    defaultBlockOptions,
    assembleBlock,

    -- * Consistency
    check,
  )
where

import Data.Int (Int32, Int64)
import Data.Word (Word32, Word64)
import Haskoin.Block.Common (BlockHash)
import Haskoin.Transaction.Common (OutPoint, Tx, TxHash)
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac (FeeFrac (..), emptyFeeFrac)
import Haskoin.Validation.BitcoinCore.Policy (FeeRate (..))
import Haskoin.Validation.Common (UtxoView)

-- | @kernel::MemPoolLimits@.
data Limits = Limits
  { -- | @-limitclustercount@: the most transactions in a cluster (at most 64)
    clusterCount :: !Word32,
    -- | @-limitclustersize@ times 1000: the most virtual bytes in a cluster
    clusterSizeVBytes :: !Int64,
    -- | @-limitancestorcount@: read by the acceptance policy, not here
    ancestorCount :: !Int64,
    -- | @-limitdescendantcount@: read by the acceptance policy, not here
    descendantCount :: !Int64
  }
  deriving (Eq, Show)

-- | The limits of a node with default settings: 64, 101 000, 25, 25.
defaultLimits :: Limits
defaultLimits = Limits 64 101000 25 25

-- | @MemPoolLimits::NoLimits@, with the cluster count at the 64 that the
-- graph supports.
noLimits :: Limits
noLimits = Limits 64 maxBound maxBound maxBound

-- | @kernel::MemPoolOptions@, without the settings that only the relay
-- rules read (they are in @Policy@), and with what the node takes from
-- its globals and its random generator.
data PoolOptions = PoolOptions
  { -- | @-maxmempool@ in bytes (300 000 000)
    maxSizeBytes :: !Int64,
    -- | @-mempoolexpiry@ in seconds (336 hours)
    expiry :: !Int64,
    -- | @-incrementalrelayfee@ (100 satoshi for 1000 virtual bytes)
    incrementalRelayFeerate :: !FeeRate,
    -- | @-minrelaytxfee@ (100 satoshi for 1000 virtual bytes)
    minRelayFeerate :: !FeeRate,
    -- | @-bytespersigop@ (20)
    bytesPerSigOp :: !Int,
    limits :: !Limits,
    -- | @ACCEPTABLE_COST@: the work spent on a cluster before its order is
    -- taken as it is
    linearizeCost :: !Word64,
    -- | @POST_CHANGE_COST@: the work spent on improving orders after each
    -- change
    workCost :: !Word64,
    -- | The seed of the generator that the node seeds at random. It
    -- decides nothing as long as every cluster is ordered within
    -- 'linearizeCost'.
    seed :: !Word64
  }
  deriving (Eq, Show)

-- | @ACCEPTABLE_COST@ of @txmempool.h@.
acceptableCost :: Word64
acceptableCost = 75000

-- | @POST_CHANGE_COST@ of @txmempool.h@.
postChangeCost :: Word64
postChangeCost = 5 * acceptableCost

-- | @CTxMemPool::ROLLING_FEE_HALFLIFE@, in seconds.
rollingFeeHalflife :: Int64
rollingFeeHalflife = 60 * 60 * 12

-- | The settings of a node with default settings, and seed 0.
defaultPoolOptions :: PoolOptions
defaultPoolOptions =
  PoolOptions
    { maxSizeBytes = 300000000,
      expiry = 336 * 3600,
      incrementalRelayFeerate = FeeRate 100,
      minRelayFeerate = FeeRate 100,
      bytesPerSigOp = 20,
      limits = defaultLimits,
      linearizeCost = acceptableCost,
      workCost = postChangeCost,
      seed = 0
    }

-- | What an operation of the pool refuses.
data PoolError
  = -- | the stub
    NotImplemented
  | -- | @-maxmempool must be at least %d MB@, with the megabytes
    MaxSizeTooSmall !Int64
  | -- | a cluster count limit of zero or over 64
    BadClusterCount !Word32
  | -- | a transaction with this id is in the pool or the change set already
    DuplicateTransaction !TxHash
  | -- | the transaction is in neither the pool nor the change set
    UnknownTransaction !TxHash
  | -- | @cluster size limit exceeded@ (@CalculateChunksForRBF@)
    ClusterLimitExceeded
  | -- | 'check' found the pool inconsistent; the text says where
    Inconsistent !String
  deriving (Eq, Show)

-- | The handle of an entry in the transaction graph (@TxGraph::Ref@).
newtype Ref = Ref Int
  deriving (Eq, Ord, Show)

-- | @LockPoints@: the height and time from which the relative lock times
-- of a transaction are met, and the block they were computed on.
data LockPoints = LockPoints
  { height :: !Int32,
    time :: !Int64,
    maxInputBlock :: !(Maybe BlockHash)
  }
  deriving (Eq, Show)

-- | The arguments of @ChangeSet::StageAddition@.
data NewEntry = NewEntry
  { tx :: !Tx,
    -- | the fee paid, without any priority
    fee :: !Int64,
    -- | the time of entry, in seconds
    time :: !Int64,
    -- | the height of the chain at entry
    height :: !Word32,
    -- | 'sequenceNumber' at entry, or 0 when limits are bypassed
    sequence :: !Word64,
    spendsCoinbase :: !Bool,
    sigOpCost :: !Int64,
    lockPoints :: !LockPoints
  }
  deriving (Eq, Show)

-- | @CTxMemPoolEntry@.
data Entry = Entry
  { tx :: !Tx,
    txid :: !TxHash,
    wtxid :: !TxHash,
    -- | @GetFee@
    fee :: !Int64,
    -- | @GetModifiedFee@: the fee with the priority of
    -- 'prioritiseTransaction'
    modifiedFee :: !Int64,
    -- | @GetTxWeight@
    weight :: !Int32,
    -- | @GetAdjustedWeight@: the weight, or the signature operations
    -- times 'bytesPerSigOp' if that is more. The size of the fee rates of
    -- the graph.
    adjustedWeight :: !Int32,
    -- | @GetTxSize@: the virtual size, from the adjusted weight
    vsize :: !Int32,
    -- | @DynamicMemoryUsage@: the memory the node counts for the
    -- transaction
    usage :: !Word64,
    time :: !Int64,
    height :: !Word32,
    sequence :: !Word64,
    spendsCoinbase :: !Bool,
    sigOpCost :: !Int64,
    lockPoints :: !LockPoints,
    ref :: !Ref
  }
  deriving (Eq, Show)

-- | The modified fee over the adjusted weight: the fee rate of the entry
-- in the graph.
entryFeerate :: Entry -> FeeFrac
entryFeerate e = FeeFrac e.modifiedFee e.adjustedWeight

-- | @MemPoolRemovalReason@.
data RemovalReason
  = Expiry
  | SizeLimit
  | Reorg
  | InBlock
  | Conflict
  | Replaced
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | @RemovalReasonToString@.
removalReasonText :: RemovalReason -> String
removalReasonText r = case r of
  Expiry -> "expiry"
  SizeLimit -> "sizelimit"
  Reorg -> "reorg"
  InBlock -> "block"
  Conflict -> "conflict"
  Replaced -> "replaced"

-- | An entry that left the pool, with the reason and the sequence number
-- of the pool that the node gives to its notification.
data Removed = Removed
  { entry :: !Entry,
    reason :: !RemovalReason,
    sequence :: !Word64
  }
  deriving (Eq, Show)

-- | @CTxMemPool@.
data Pool = Pool
  { options :: !PoolOptions
  }

-- | @CTxMemPool::CTxMemPool@. Refuses a size under 40 times the cluster
-- size limit, as the node does at startup, and a cluster count that the
-- graph does not support.
newPool :: PoolOptions -> Either PoolError Pool
newPool o = Right (Pool o)

poolOptions :: Pool -> PoolOptions
poolOptions p = p.options

-- | @size@: the number of transactions.
poolSize :: Pool -> Int
poolSize _ = 0

-- | @GetTotalTxSize@: the sum of the virtual sizes.
totalTxSize :: Pool -> Word64
totalTxSize _ = 0

-- | @GetTotalFee@: the sum of the fees, without priorities.
totalFee :: Pool -> Int64
totalFee _ = 0

-- | @DynamicMemoryUsage@, as a node on 64-bit Linux counts it.
dynamicMemoryUsage :: Pool -> Word64
dynamicMemoryUsage _ = 0

-- | @GetTransactionsUpdated@.
transactionsUpdated :: Pool -> Word32
transactionsUpdated _ = 0

-- | @GetSequence@.
sequenceNumber :: Pool -> Word64
sequenceNumber _ = 1

-- | @GetAndIncrementSequence@.
nextSequence :: Pool -> (Word64, Pool)
nextSequence p = (1, p)

-- | @GetIter@ and @GetEntry@ by transaction id.
lookupTxid :: TxHash -> Pool -> Maybe Entry
lookupTxid _ _ = Nothing

-- | @GetIter@ by witness transaction id.
lookupWtxid :: TxHash -> Pool -> Maybe Entry
lookupWtxid _ _ = Nothing

existsTxid :: TxHash -> Pool -> Bool
existsTxid _ _ = False

existsWtxid :: TxHash -> Pool -> Bool
existsWtxid _ _ = False

-- | @mapNextTx@, @GetConflictTx@: the entry that spends an output.
spender :: OutPoint -> Pool -> Maybe Entry
spender _ _ = Nothing

-- | @isSpent@.
isSpent :: OutPoint -> Pool -> Bool
isSpent _ _ = False

-- | @HasNoInputsOf@: whether no input of the transaction is an output of
-- the pool.
hasNoInputsOf :: Tx -> Pool -> Bool
hasNoInputsOf _ _ = True

-- | @entryAll@: every entry, in mining order (@GetSortedScoreWithTopology@).
entryAll :: Pool -> [Entry]
entryAll _ = []

-- | @GetParents@: the entries whose outputs this one spends.
parents :: Entry -> Pool -> [Entry]
parents _ _ = []

-- | @GetChildren@: the entries that spend an output of this one, by id.
children :: Entry -> Pool -> [Entry]
children _ _ = []

-- | @CalculateMemPoolAncestors@: the ancestors in the pool, without the
-- entry. For an entry that is not in the pool (one staged in a change
-- set), the ancestors of its parents in the pool, with those parents.
ancestors :: Entry -> Pool -> [Entry]
ancestors _ _ = []

-- | @CalculateDescendants@: the descendants in the pool, with the entry.
descendants :: Entry -> Pool -> [Entry]
descendants _ _ = []

-- | @TxGraph::GetDescendantsUnion@ on the main graph: the descendants of
-- any of the entries, each once.
descendantsUnion :: [Entry] -> Pool -> [Entry]
descendantsUnion _ _ = []

-- | @CalculateAncestorData@: count, virtual size and modified fees of the
-- ancestors, with the entry.
ancestorData :: Entry -> Pool -> (Int, Word64, Int64)
ancestorData _ _ = (0, 0, 0)

-- | @CalculateDescendantData@: the same for the descendants.
descendantData :: Entry -> Pool -> (Int, Word64, Int64)
descendantData _ _ = (0, 0, 0)

-- | @HasDescendants@.
hasDescendants :: TxHash -> Pool -> Bool
hasDescendants _ _ = False

-- | @GetCluster@: the cluster of a transaction, in the order it would be
-- mined; empty when the transaction is not in the pool.
cluster :: TxHash -> Pool -> [Entry]
cluster _ _ = []

-- | @GatherClusters@: the clusters of the transactions, each once; empty
-- when they hold more than 500 transactions.
gatherClusters :: [TxHash] -> Pool -> [Entry]
gatherClusters _ _ = []

-- | @GetUniqueClusterCount@.
uniqueClusterCount :: [Entry] -> Pool -> Int
uniqueClusterCount _ _ = 0

-- | @GetTransactionAncestry@: the count of ancestors (with the
-- transaction), the size of its cluster, the virtual size and the
-- modified fees of the ancestors; zeros when it is not in the pool.
transactionAncestry :: TxHash -> Pool -> (Int, Int, Word64, Int64)
transactionAncestry _ _ = (0, 0, 0, 0)

-- | @GetMainChunkFeerate@: fee and adjusted weight of the chunk the entry
-- is mined in.
chunkFeerate :: Entry -> Pool -> FeeFrac
chunkFeerate _ _ = emptyFeeFrac

-- | @TxGraph::CompareMainOrder@: 'LT' when the first is mined first.
compareMainOrder :: Entry -> Entry -> Pool -> Ordering
compareMainOrder _ _ _ = EQ

-- | @GetFeerateDiagram@: the running sums of the chunks in mining order,
-- from an empty first point.
feerateDiagram :: Pool -> [FeeFrac]
feerateDiagram _ = [emptyFeeFrac]

-- | @CheckPolicyLimits@: whether the transaction could join the pool
-- without a cluster going over its limits.
checkPolicyLimits :: Tx -> Pool -> Bool
checkPolicyLimits _ _ = True

-- | A change set with one addition, applied (@TryAddToMempool@ of the
-- tests of the node): no check but the duplicate.
addUnchecked :: NewEntry -> Pool -> Either PoolError (Entry, Pool)
addUnchecked _ _ = Left NotImplemented

-- | @removeRecursive@: removes a transaction and its descendants, or the
-- descendants of its outputs when it is not in the pool.
removeRecursive :: Tx -> RemovalReason -> Pool -> (Pool, [Removed])
removeRecursive _ _ p = (p, [])

-- | @removeForBlock@ at a time in seconds: removes the transactions of a
-- connected block ('InBlock') and what conflicts with them ('Conflict',
-- with descendants), clears their priorities, and lets the minimum fee
-- decay again.
removeForBlock :: Int64 -> [Tx] -> Pool -> (Pool, [Removed])
removeForBlock _ _ p = (p, [])

-- | What the caller decides for an entry after a reorganisation.
data ReorgVerdict
  = -- | no longer final or mature: remove it with its descendants
    ReorgRemove
  | -- | keep it as it is
    ReorgKeep
  | -- | keep it with new lock points
    ReorgUpdate !LockPoints
  deriving (Eq, Show)

-- | @removeForReorg@: asks the caller about every entry.
removeForReorg :: (Entry -> ReorgVerdict) -> Pool -> (Pool, [Removed])
removeForReorg _ p = (p, [])

-- | @UpdateTransactionsFromBlock@: after the transactions of a
-- disconnected block came back, links them to their children in the pool,
-- then trims the clusters that went over the limits ('SizeLimit').
updateTransactionsFromBlock :: [TxHash] -> Pool -> (Pool, [Removed])
updateTransactionsFromBlock _ p = (p, [])

-- | @Expire@: removes the entries that entered before a time, with their
-- descendants.
expire :: Int64 -> Pool -> (Pool, [Removed])
expire _ p = (p, [])

-- | @TrimToSize@: removes the worst chunk until the memory is within a
-- limit in bytes, and raises the minimum fee. Also answers the outpoints
-- that the removed transactions spent and that no transaction of the pool
-- makes (@pvNoSpendsRemaining@).
trimToSize :: Int64 -> Pool -> (Pool, [Removed], [OutPoint])
trimToSize _ p = (p, [], [])

-- | @GetMinFee@ at a time in seconds: the fee rate under which the pool
-- takes nothing. It decays, so the pool changes.
getMinFee :: Int64 -> Pool -> (FeeRate, Pool)
getMinFee _ p = (FeeRate 0, p)

-- | @TxGraph::DoWork@ with a budget: improves the orders that are not
-- known to be the best. 'True' when nothing is left to do.
doWork :: Word64 -> Pool -> (Bool, Pool)
doWork _ p = (True, p)

-- | @PrioritiseTransaction@: adds to the priority of a transaction, in the
-- pool or not.
prioritiseTransaction :: TxHash -> Int64 -> Pool -> Pool
prioritiseTransaction _ _ p = p

-- | @ApplyDelta@: the priority of a transaction, 0 without one.
applyDelta :: TxHash -> Pool -> Int64
applyDelta _ _ = 0

-- | @ClearPrioritisation@.
clearPrioritisation :: TxHash -> Pool -> Pool
clearPrioritisation _ p = p

-- | @CTxMemPool::delta_info@.
data PrioritisedTransaction = PrioritisedTransaction
  { txid :: !TxHash,
    delta :: !Int64,
    -- | the modified fee when the transaction is in the pool
    modifiedFee :: !(Maybe Int64)
  }
  deriving (Eq, Show)

-- | @GetPrioritisedTransactions@, by id.
prioritisedTransactions :: Pool -> [PrioritisedTransaction]
prioritisedTransactions _ = []

-- | @AddUnbroadcastTx@: no effect when the transaction is not in the pool.
addUnbroadcast :: TxHash -> Pool -> Pool
addUnbroadcast _ p = p

-- | @RemoveUnbroadcastTx@.
removeUnbroadcast :: TxHash -> Pool -> Pool
removeUnbroadcast _ p = p

-- | @GetUnbroadcastTxs@, by id.
unbroadcast :: Pool -> [TxHash]
unbroadcast _ = []

-- | @IsUnbroadcastTx@.
isUnbroadcast :: TxHash -> Pool -> Bool
isUnbroadcast _ _ = False

-- | @CTxMemPool::ChangeSet@: additions and removals under evaluation. It
-- is built on a pool and leaves that pool untouched: 'applyChangeSet'
-- gives the pool with the change, and dropping the value gives it up.
data ChangeSet = ChangeSet
  { base :: !Pool
  }

-- | @GetChangeSet@.
openChangeSet :: Pool -> ChangeSet
openChangeSet = ChangeSet

-- | The pool the change set was opened on, for every query of the pool as
-- it is without the change.
basePool :: ChangeSet -> Pool
basePool c = c.base

-- | @StageAddition@. Additions of a package come parents first.
stageAddition :: NewEntry -> ChangeSet -> Either PoolError (Entry, ChangeSet)
stageAddition _ _ = Left NotImplemented

-- | @StageRemoval@ of an entry of the pool.
stageRemoval :: Entry -> ChangeSet -> ChangeSet
stageRemoval _ c = c

-- | @GetRemovals@, by id.
stagedRemovals :: ChangeSet -> [Entry]
stagedRemovals _ = []

-- | The staged additions, in the order they were staged (@GetAddedTxns@).
stagedAdditions :: ChangeSet -> [Entry]
stagedAdditions _ = []

-- | A staged addition by transaction id.
lookupStaged :: TxHash -> ChangeSet -> Maybe Entry
lookupStaged _ _ = Nothing

-- | @CheckMemPoolPolicyLimits@: whether no cluster is over the limits
-- with the change. The first call links the additions to their parents
-- (@ProcessDependencies@): stage every addition before it.
checkLimits :: ChangeSet -> (Bool, ChangeSet)
checkLimits c = (True, c)

-- | @ChangeSet::CalculateMemPoolAncestors@ of a staged addition: its
-- ancestors in the pool, not those in the change set.
stagedAncestors :: Entry -> ChangeSet -> [Entry]
stagedAncestors _ _ = []

-- | @CalculateChunksForRBF@: the fee rate diagrams of the clusters that
-- the change touches, before and after it, each from the best chunk to
-- the worst, for 'compareChunks'.
chunksForRbf :: ChangeSet -> (Either PoolError ([FeeFrac], [FeeFrac]), ChangeSet)
chunksForRbf c = (Left NotImplemented, c)

-- | @ChangeSet::Apply@: the pool with the removals ('Replaced') and the
-- additions.
applyChangeSet :: ChangeSet -> (Pool, [Removed])
applyChangeSet c = (c.base, [])

-- | @TxGraph::BlockBuilder@: a walk over the chunks of the pool from the
-- best to the worst.
data BlockBuilder = BlockBuilder

-- | @StartBlockBuilding@.
startBlockBuilding :: Pool -> BlockBuilder
startBlockBuilding _ = BlockBuilder

-- | @GetBlockBuilderChunk@: the chunk to consider, parents first, with its
-- fee and adjusted weight; 'Nothing' at the end.
currentChunk :: BlockBuilder -> Maybe ([Entry], FeeFrac)
currentChunk _ = Nothing

-- | @IncludeBuilderChunk@.
includeChunk :: BlockBuilder -> BlockBuilder
includeChunk b = b

-- | @SkipBuilderChunk@: leaves the chunk out, and with it the rest of its
-- cluster.
skipChunk :: BlockBuilder -> BlockBuilder
skipChunk b = b

-- | Every chunk in mining order, as a lazy list: the walk that includes
-- everything.
miningChunks :: Pool -> [([Entry], FeeFrac)]
miningChunks _ = []

-- | @TxGraph::GetWorstMainChunk@: the chunk that 'trimToSize' removes
-- first, children first; 'Nothing' for an empty pool.
worstChunk :: Pool -> Maybe ([Entry], FeeFrac)
worstChunk _ = Nothing

-- | The settings of @BlockAssembler@ that decide what a template holds.
data BlockOptions = BlockOptions
  { -- | @-blockmaxweight@ less the weight reserved for the header and the
    -- coinbase
    maxWeight :: !Int64,
    -- | @-blockmintxfee@
    minFeerate :: !FeeRate,
    -- | the weight the template starts with (@-blockreservedweight@)
    reservedWeight :: !Int64,
    -- | the signature operation cost the template starts with (400)
    reservedSigOps :: !Int64
  }
  deriving (Eq, Show)

-- | The settings of a node with default settings.
defaultBlockOptions :: BlockOptions
defaultBlockOptions = BlockOptions 4000000 (FeeRate 1) 8000 400

-- | @BlockAssembler::addChunks@: the transactions of a block template, in
-- its order, given a test that a transaction is final in the next block.
assembleBlock :: BlockOptions -> (Entry -> Bool) -> Pool -> [Entry]
assembleBlock _ _ _ = []

-- | @CTxMemPool::check@, whatever the check ratio: the consistency of the
-- pool with itself and with the coins of the chain, for the height of the
-- next block.
check :: UtxoView -> Word32 -> Pool -> Either PoolError ()
check _ _ _ = Left NotImplemented
