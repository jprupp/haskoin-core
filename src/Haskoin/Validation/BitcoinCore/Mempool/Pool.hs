{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Pool
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The mempool of Bitcoin Core 32.1 as a value: a port of the parts of
-- @txmempool.h@, @txmempool.cpp@ and @kernel\/mempool_*@ that are the pool
-- itself. What decides whether a transaction may enter (@MemPoolAccept@ of
-- @validation.cpp@, replacement, packages, TRUC, ephemeral dust) is not
-- here: it is written on top of this module.
--
-- = What the pool is
--
-- The transactions that could be in the next blocks, with for each what
-- the node keeps beside it, in an t'Entry'; four indexes (by id, by witness id,
-- by time of entry, by spent output), and the transaction graph
-- ("…Mempool.TxGraph"), which keeps them in the order a miner would take
-- them. From that order come the block template ('assembleBlock'), the
-- eviction of the worst when the pool is full ('trimToSize'), the fee rate
-- under which nothing enters ('getMinFee') and the comparison that
-- replacement by fee asks for ('chunksForRbf').
--
-- = A value
--
-- The node changes its pool in place under a lock. Here every change
-- returns a new t'Pool', and the old one stays what it was. A change under
-- evaluation is a t'ChangeSet' built on a pool that it leaves alone: apply
-- it for the new pool, or drop it. The node reads the clock in two places;
-- here the time is an argument ('removeForBlock', 'getMinFee').
--
-- The graph computes on demand and keeps what it computed (see
-- "…Mempool.TxGraph"). The functions that change the pool do that work at
-- the moments the node does it. The questions ('ancestors', 'cluster',
-- 'entryAll'…) answer from the pool as it is and keep nothing: after a
-- change that leaves work pending ('expire', 'trimToSize',
-- 'removeRecursive', 'prioritiseTransaction') each of them does that work
-- again. 'settle' does it once and keeps it.
--
-- = What is exact
--
-- * Which transactions are in the pool after every operation, the reason
--   of each removal, the totals, the minimum fee and the spent outputs.
-- * 'dynamicMemoryUsage', and so what 'trimToSize' evicts: the count of
--   a node built for 64-bit Linux with the GNU C++ library (the release
--   binaries), for transactions that reached it over the network or
--   through a raw transaction call. The node counts the capacity of its
--   vectors: a transaction that its wallet built can count for more.
-- * The order of mining, of eviction and of every cluster, the chunk fee
--   rates and the diagrams, for every cluster whose order the node proves
--   best within its budget (@ACCEPTABLE_COST@). For a cluster that is too
--   hard for that budget the node keeps an order that depends on its
--   random seed, and so does this module ('seed'): both are valid orders,
--   at least as good as the one before, and may differ.
-- * The order in which one call removes several transactions follows the
--   node where the node has one (by transaction id for 'expire',
--   'trimToSize' and replacements) and is this module's own elsewhere,
--   where the node follows the positions of its memory.
--
-- = Not ported
--
-- The persistence of the pool (@mempool.dat@), the signals to wallets and
-- indexes (the removals are returned instead), the random order of
-- @txns_randomized@ (only its memory is counted), and the lock.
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
    BlockRef (..),
    NewEntry (..),
    Entry (..),
    makeEntry,
    withModifiedFee,
    withLockPoints,
    entryFeerate,
    txMemoryUsage,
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
    settle,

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
    getMinFeeFor,
    getMinFeeStaged,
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

import Control.Monad (ap, foldM, forM, forM_, liftM, unless, when)
import Data.ByteString qualified as B
import Data.HashMap.Strict (HashMap)
import Data.HashMap.Strict qualified as HM
import Data.Int (Int32, Int64)
import Data.IntMap.Strict (IntMap)
import Data.IntMap.Strict qualified as IM
import Data.List (sortOn)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as M
import Data.Maybe (fromMaybe, mapMaybe)
import Data.Set (Set)
import Data.Set qualified as S
import Data.Word (Word32, Word64)
import Haskoin.Block.Common (BlockHash, BlockHeight)
import Haskoin.Transaction.Common
  ( OutPoint (..),
    Tx (..),
    TxHash,
    TxIn (..),
    TxOut (..),
    txHash,
    txWeight,
    txWitnessHash,
  )
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
import Haskoin.Validation.BitcoinCore.Mempool.TxGraph (Level (..), Ref (..), TxGraph)
import Haskoin.Validation.BitcoinCore.Mempool.TxGraph qualified as G
import Haskoin.Validation.BitcoinCore.Policy (FeeRate (..), sigOpsAdjustedWeight, virtualTransactionSize)
import Haskoin.Validation.BitcoinCore.Transaction (checkTxInputs)
import Haskoin.Validation.Common (Utxo (..), UtxoView)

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
-- graph supports, and a cluster size that its weight still fits 63 bits.
noLimits :: Limits
noLimits = Limits 64 (maxBound `div` 4) maxBound maxBound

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
  = -- | @-maxmempool must be at least %d MB@, with the megabytes
    MaxSizeTooSmall !Int64
  | -- | a cluster count limit of zero or over 64
    BadClusterCount !Word32
  | -- | a transaction with this id is in the pool or the change set already
    DuplicateTransaction !TxHash
  | -- | @cluster size limit exceeded@ (@CalculateChunksForRBF@)
    ClusterLimitExceeded
  | -- | 'check' found the pool inconsistent; the text says where
    Inconsistent !String
  deriving (Eq, Show)

-- | A block of the chain as the node points to it (@CBlockIndex*@): its
-- height and its hash. To know whether it is still in the chain, compare
-- the hash with that of the chain at the height.
data BlockRef = BlockRef
  { height :: !BlockHeight,
    hash :: !BlockHash
  }
  deriving (Eq, Show)

-- | @LockPoints@ of @kernel\/mempool_entry.h@: what the relative lock times
-- of a transaction ask of the chain, computed once when it enters, and the
-- block they were computed against. They hold for as long as that block
-- is in the chain (@TestLockPointValidity@); after a reorganisation that
-- takes it out they are computed again.
data LockPoints = LockPoints
  { -- | the last height at which the transaction may not be mined yet
    height :: !Int32,
    -- | the last median time past at which it may not be mined yet
    time :: !Int64,
    -- | the block of the highest coin that a lock counts from, a coin of
    -- the pool excepted (@maxInputBlock@); 'Nothing' if the caller did not
    -- know it, and then the lock points never hold after a reorganisation
    maxInputBlock :: !(Maybe BlockRef)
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
    -- transaction ('txMemoryUsage')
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

-- | The entry that @StageAddition@ makes (the constructor of
-- @CTxMemPoolEntry@, then @UpdateModifiedFee@): given @-bytespersigop@, the
-- priority of the transaction (@mapDeltas@) and its handle in the graph.
-- 'stageAddition' calls it; it is exported for a pool that is not this
-- one, such as the model of the tests.
makeEntry :: Int -> Int64 -> Ref -> NewEntry -> Entry
makeEntry bytesPerSigOp delta r n =
  Entry
    { tx = n.tx,
      txid = txHash n.tx,
      wtxid = txWitnessHash n.tx,
      fee = n.fee,
      modifiedFee = if delta /= 0 then saturatingAdd n.fee delta else n.fee,
      weight = fromIntegral w,
      adjustedWeight = fromIntegral (sigOpsAdjustedWeight w n.sigOpCost bytesPerSigOp),
      vsize = fromIntegral (virtualTransactionSize w n.sigOpCost bytesPerSigOp),
      usage = txMemoryUsage n.tx,
      time = n.time,
      height = n.height,
      sequence = n.sequence,
      spendsCoinbase = n.spendsCoinbase,
      sigOpCost = n.sigOpCost,
      lockPoints = n.lockPoints,
      ref = r
    }
  where
    w = fromIntegral (txWeight n.tx) :: Int64

-- | The modified fee over the adjusted weight: the fee rate of the entry
-- in the graph.
entryFeerate :: Entry -> FeeFrac
entryFeerate e = FeeFrac e.modifiedFee e.adjustedWeight

-- | The entry with another modified fee (@UpdateModifiedFee@).
withModifiedFee :: Int64 -> Entry -> Entry
withModifiedFee m (Entry t h w f _ wt aw vs u tm ht sq sc so lp r) = Entry t h w f m wt aw vs u tm ht sq sc so lp r

-- | The entry with its handle in the graph.
withRef :: Ref -> Entry -> Entry
withRef r (Entry t h w f m wt aw vs u tm ht sq sc so lp _) = Entry t h w f m wt aw vs u tm ht sq sc so lp r

-- | The entry with other lock points (@UpdateLockPoints@).
withLockPoints :: LockPoints -> Entry -> Entry
withLockPoints lp (Entry t h w f m wt aw vs u tm ht sq sc so _ r) = Entry t h w f m wt aw vs u tm ht sq sc so lp r

-- | @MallocUsage@ of @memusage.h@ on a 64-bit platform.
mallocUsage :: Word64 -> Word64
mallocUsage alloc
  | alloc == 0 = 0
  | otherwise = ((alloc + 31) `div` 16) * 16

-- | @RecursiveDynamicUsage@ of a shared transaction (@core_memusage.h@),
-- as a node on 64-bit Linux counts it for a transaction that it read from
-- its bytes: 144 for the object and 48 for its reference count, then the
-- inputs at 112 bytes each and the outputs at 48 each, the scripts longer
-- than the 36 bytes that a script holds in place, and for each input with
-- a witness its stack at 24 bytes an item and the bytes of each item.
-- Every allocation is rounded as the allocator of the node rounds it.
txMemoryUsage :: Tx -> Word64
txMemoryUsage t =
  mallocUsage 128
    + mallocUsage 24
    + mallocUsage (112 * len t.inputs)
    + mallocUsage (48 * len t.outputs)
    + sum [scriptUsage i.script | i <- t.inputs]
    + sum [scriptUsage o.script | o <- t.outputs]
    + sum [stackUsage stack | stack <- take (length t.inputs) t.witness]
  where
    len :: [a] -> Word64
    len = fromIntegral . length
    blen = fromIntegral . B.length
    scriptUsage s = if B.length s > 36 then mallocUsage (blen s) else 0
    stackUsage stack = mallocUsage (24 * len stack) + sum (map (mallocUsage . blen) stack)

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
  { options :: !PoolOptions,
    graph :: !(TxGraph TxHash),
    -- | @mapTx@ by transaction id
    entries :: !(HashMap TxHash Entry),
    -- | @mapTx@ by witness transaction id
    wtxids :: !(HashMap TxHash TxHash),
    -- | the entry of each handle of the graph
    refs :: !(IntMap TxHash),
    -- | @mapTx@ by time of entry
    byTime :: !(Set (Int64, TxHash)),
    -- | @mapNextTx@
    nextTx :: !(Map OutPoint TxHash),
    -- | @mapDeltas@
    deltas :: !(Map TxHash Int64),
    unbroadcastSet :: !(Set TxHash),
    totalSize :: !Word64,
    totalFees :: !Int64,
    -- | @cachedInnerUsage@
    innerUsage :: !Word64,
    -- | the capacity of @txns_randomized@, whose memory the node counts
    randomizedCapacity :: !Word64,
    updates :: !Word32,
    sequenceNo :: !Word64,
    lastRollingFeeUpdate :: !Int64,
    blockSinceLastRollingFeeBump :: !Bool,
    rollingMinimumFeeRate :: !Double
  }

-- | The computations on a pool: a function from the pool before to a
-- result and the pool after. It does what a state monad would, written out
-- so that the library needs no monad transformer.
newtype P a = P (Pool -> (a, Pool))

instance Functor P where
  fmap = liftM

instance Applicative P where
  pure a = P (\s -> (a, s))
  (<*>) = ap

instance Monad P where
  P f >>= k = P $ \s -> case f s of
    (a, s') -> case k a of
      P g -> g s'

-- | A step that reads and changes the state.
state :: (Pool -> (a, Pool)) -> P a
state = P

-- | A part of the state.
gets :: (Pool -> a) -> P a
gets f = P (\s -> (f s, s))

-- | Change the state, forcing the new one.
modify' :: (Pool -> Pool) -> P ()
modify' f = P (\s -> let !s' = f s in ((), s'))

-- | Run on a pool: the result and the pool after.
runState :: P a -> Pool -> (a, Pool)
runState (P f) = f

-- | Run on a pool: the result.
evalState :: P a -> Pool -> a
evalState m = fst . runState m

-- | @CTxMemPool::CTxMemPool@. Refuses a size under 40 times the cluster
-- size limit, as the node does at startup (a size of 0 is taken), and a
-- cluster count that the graph does not support.
newPool :: PoolOptions -> Either PoolError Pool
newPool o
  | o.limits.clusterCount < 1 || o.limits.clusterCount > fromIntegral G.maxClusterCountLimit =
      Left (BadClusterCount o.limits.clusterCount)
  | o.maxSizeBytes < 0 || (o.maxSizeBytes > 0 && o.maxSizeBytes < clusterBytes) =
      Left (MaxSizeTooSmall ((clusterBytes + 999999) `div` 1000000))
  | otherwise =
      Right
        Pool
          { options = o,
            graph =
              G.newTxGraph
                (fromIntegral o.limits.clusterCount)
                (fromIntegral (max 0 o.limits.clusterSizeVBytes) * 4)
                o.linearizeCost
                o.seed,
            entries = HM.empty,
            wtxids = HM.empty,
            refs = IM.empty,
            byTime = S.empty,
            nextTx = M.empty,
            deltas = M.empty,
            unbroadcastSet = S.empty,
            totalSize = 0,
            totalFees = 0,
            innerUsage = 0,
            randomizedCapacity = 0,
            updates = 0,
            sequenceNo = 1,
            lastRollingFeeUpdate = 0,
            blockSinceLastRollingFeeBump = False,
            rollingMinimumFeeRate = 0
          }
  where
    clusterBytes = o.limits.clusterSizeVBytes * 40

-- | The settings the pool was made with.
poolOptions :: Pool -> PoolOptions
poolOptions p = p.options

-- | @size@: the number of transactions. The index by time is counted, which
-- knows its size.
poolSize :: Pool -> Int
poolSize p = S.size p.byTime

-- | @GetTotalTxSize@: the sum of the virtual sizes.
totalTxSize :: Pool -> Word64
totalTxSize p = p.totalSize

-- | @GetTotalFee@: the sum of the fees, without priorities.
totalFee :: Pool -> Int64
totalFee p = p.totalFees

-- | @GetTransactionsUpdated@.
transactionsUpdated :: Pool -> Word32
transactionsUpdated p = p.updates

-- | @GetSequence@.
sequenceNumber :: Pool -> Word64
sequenceNumber p = p.sequenceNo

-- | @GetAndIncrementSequence@.
nextSequence :: Pool -> (Word64, Pool)
nextSequence p = (p.sequenceNo, p {sequenceNo = p.sequenceNo + 1})

-- ---------------------------------------------------------------------------
-- The graph inside the pool

liftG :: (TxGraph TxHash -> (a, TxGraph TxHash)) -> P a
liftG f = state (\p -> let (a, g) = f p.graph in (a, p {graph = g}))

modifyG :: (TxGraph TxHash -> TxGraph TxHash) -> P ()
modifyG f = modify' (\p -> p {graph = f p.graph})

entryOfRef :: Pool -> Ref -> Maybe Entry
entryOfRef p (Ref i) = IM.lookup i p.refs >>= (`HM.lookup` p.entries)

entriesOfRefs :: [Ref] -> P [Entry]
entriesOfRefs rs = gets (\p -> mapMaybe (entryOfRef p) rs)

-- | Applies what the graph has queued and orders every cluster, and keeps
-- it: what the node does when it builds a block or looks for the worst
-- chunk. After it every question is answered without work, until the next
-- change. It changes no answer.
settle :: Pool -> Pool
settle p = p {graph = G.makeAllAcceptable p.graph}

-- | @DynamicMemoryUsage@ with the work it makes the graph do.
memoryUsage :: P Word64
memoryUsage = do
  graphUsage <- liftG G.getMainMemoryUsage
  p <- gets id
  pure $
    mallocUsage (136 + 72) * fromIntegral (poolSize p)
      + mallocUsage 48 * fromIntegral (M.size p.nextTx)
      + mallocUsage 72 * fromIntegral (M.size p.deltas)
      + mallocUsage (40 * p.randomizedCapacity)
      + graphUsage
      + p.innerUsage

-- | @DynamicMemoryUsage@: the bytes that a node on 64-bit Linux counts
-- for the pool: 224 for each entry, 64 for each spent output, 96 for each
-- priority, 40 for each slot of its list of transactions in random order,
-- the graph, and the transactions themselves ('txMemoryUsage').
dynamicMemoryUsage :: Pool -> Word64
dynamicMemoryUsage = evalState memoryUsage

-- ---------------------------------------------------------------------------
-- Lookups

-- | @GetIter@ and @GetEntry@ by transaction id.
lookupTxid :: TxHash -> Pool -> Maybe Entry
lookupTxid h p = HM.lookup h p.entries

-- | @GetIter@ by witness transaction id.
lookupWtxid :: TxHash -> Pool -> Maybe Entry
lookupWtxid h p = HM.lookup h p.wtxids >>= (`HM.lookup` p.entries)

-- | @exists@ by transaction id.
existsTxid :: TxHash -> Pool -> Bool
existsTxid h p = HM.member h p.entries

-- | @exists@ by witness transaction id.
existsWtxid :: TxHash -> Pool -> Bool
existsWtxid h p = HM.member h p.wtxids

-- | @mapNextTx@, @GetConflictTx@: the entry that spends an output.
spender :: OutPoint -> Pool -> Maybe Entry
spender o p = M.lookup o p.nextTx >>= (`HM.lookup` p.entries)

-- | @isSpent@.
isSpent :: OutPoint -> Pool -> Bool
isSpent o p = M.member o p.nextTx

-- | @HasNoInputsOf@: whether no input of the transaction is an output of
-- the pool.
hasNoInputsOf :: Tx -> Pool -> Bool
hasNoInputsOf t p = not (any (\i -> HM.member i.outpoint.hash p.entries) t.inputs)

-- | The entries that spend an output of a transaction, each once for
-- each output it spends, by output (@mapNextTx.lower_bound@).
spendersOf :: TxHash -> Pool -> [Entry]
spendersOf h p =
  mapMaybe (`HM.lookup` p.entries) $
    M.elems $
      M.takeWhileAntitone (\o -> o.hash == h) $
        M.dropWhileAntitone (< OutPoint h 0) p.nextTx

-- | @GetParents@: the entries whose outputs this one spends, by id.
parents :: Entry -> Pool -> [Entry]
parents e p = mapMaybe (`HM.lookup` p.entries) (S.toAscList (S.fromList [i.outpoint.hash | i <- e.tx.inputs]))

-- | @GetChildren@: the entries that spend an output of this one, by id.
children :: Entry -> Pool -> [Entry]
children e p = M.elems (M.fromList [(c.txid, c) | c <- spendersOf e.txid p])

-- | @CalculateMemPoolAncestors@ with the work it makes the graph do.
ancestorsP :: Entry -> P [Entry]
ancestorsP e = do
  own <- liftG (G.getAncestors e.ref Main)
  if not (null own)
    then entriesOfRefs (filter (/= e.ref) own)
    else do
      ps <- gets (parents e)
      rs <- fmap concat $ forM ps $ \parent -> liftG (G.getAncestors parent.ref Main)
      es <- entriesOfRefs rs
      pure (M.elems (M.fromList [(a.txid, a) | a <- es]))

-- | @CalculateMemPoolAncestors@: the ancestors in the pool, without the
-- entry. For an entry that is not in the pool (one staged in a change
-- set), the ancestors of its parents in the pool, with those parents.
ancestors :: Entry -> Pool -> [Entry]
ancestors e = evalState (ancestorsP e)

descendantsP :: [Entry] -> P [Entry]
descendantsP es = liftG (G.getDescendantsUnion (map (.ref) es) Main) >>= entriesOfRefs

-- | @CalculateDescendants@: the descendants in the pool, with the entry.
descendants :: Entry -> Pool -> [Entry]
descendants e = evalState (descendantsP [e])

-- | @TxGraph::GetDescendantsUnion@ on the main graph: the descendants of
-- any of the entries, each once.
descendantsUnion :: [Entry] -> Pool -> [Entry]
descendantsUnion es = evalState (descendantsP es)

summed :: [Entry] -> (Int, Word64, Int64)
summed es = (length es, sum [fromIntegral e.vsize | e <- es], sum [e.modifiedFee | e <- es])

-- | @CalculateAncestorData@: count, virtual size and modified fees of the
-- ancestors, with the entry.
ancestorData :: Entry -> Pool -> (Int, Word64, Int64)
ancestorData e p = summed (evalState (liftG (G.getAncestors e.ref Main) >>= entriesOfRefs) p)

-- | @CalculateDescendantData@: the same for the descendants.
descendantData :: Entry -> Pool -> (Int, Word64, Int64)
descendantData e p = summed (descendants e p)

-- | @HasDescendants@.
hasDescendants :: TxHash -> Pool -> Bool
hasDescendants h p = case HM.lookup h p.entries of
  Nothing -> False
  Just e -> length (descendants e p) > 1

clusterP :: Entry -> P [Entry]
clusterP e = liftG (G.getCluster e.ref Main) >>= entriesOfRefs

-- | @GetCluster@: the cluster of a transaction, in the order it would be
-- mined; empty when the transaction is not in the pool.
cluster :: TxHash -> Pool -> [Entry]
cluster h p = maybe [] (\e -> evalState (clusterP e) p) (HM.lookup h p.entries)

-- | @GatherClusters@: the clusters of the transactions, each once; empty
-- when they hold more than 500 transactions.
gatherClusters :: [TxHash] -> Pool -> [Entry]
gatherClusters hs p = if length found > 500 then [] else found
  where
    found = evalState (go S.empty hs) p
    go _ [] = pure []
    go seen (h : rest) = do
      me <- gets (HM.lookup h . (.entries))
      case me of
        Nothing -> go seen rest
        Just e -> do
          c <- clusterP e
          case c of
            (first : _) | not (S.member first.txid seen) -> (c ++) <$> go (S.insert first.txid seen) rest
            _ -> go seen rest

-- | @GetUniqueClusterCount@.
uniqueClusterCount :: [Entry] -> Pool -> Int
uniqueClusterCount es p = fst (G.countDistinctClusters (map (.ref) es) Main p.graph)

-- | @GetTransactionAncestry@: the count of ancestors (with the
-- transaction), the size of its cluster, the virtual size and the
-- modified fees of the ancestors; zeros when it is not in the pool.
transactionAncestry :: TxHash -> Pool -> (Int, Int, Word64, Int64)
transactionAncestry h p = case HM.lookup h p.entries of
  Nothing -> (0, 0, 0, 0)
  Just e ->
    let (n, size, fees) = ancestorData e p
     in (n, length (cluster h p), size, fees)

-- | @GetMainChunkFeerate@: fee and adjusted weight of the chunk the entry
-- is mined in.
chunkFeerate :: Entry -> Pool -> FeeFrac
chunkFeerate e p = fst (G.getMainChunkFeerate e.ref p.graph)

-- | @TxGraph::CompareMainOrder@: 'LT' when the first is mined first. To
-- sort many entries, 'settle' the pool first, or take 'entryAll'.
compareMainOrder :: Entry -> Entry -> Pool -> Ordering
compareMainOrder a b p = fst (G.compareMainOrder a.ref b.ref p.graph)

-- | @entryAll@: every entry, in mining order (@GetSortedScoreWithTopology@).
entryAll :: Pool -> [Entry]
entryAll p = concatMap fst (miningChunks p)

-- | @GetFeerateDiagram@: the running sums of the chunks in mining order,
-- from an empty first point.
feerateDiagram :: Pool -> [FeeFrac]
feerateDiagram p = scanl addFeeFrac emptyFeeFrac (map snd (miningChunks p))

-- | @CheckPolicyLimits@: whether the transaction could join the pool
-- without a cluster going over its limits.
checkPolicyLimits :: Tx -> Pool -> Bool
checkPolicyLimits t p =
  case stageAddition (NewEntry t 0 0 0 0 False 0 (LockPoints 0 0 Nothing)) (openChangeSet p) of
    Left _ -> False
    Right (_, cs) -> fst (checkLimits cs)

-- ---------------------------------------------------------------------------
-- Additions and removals

-- | @addNewTransaction@: an entry whose handle the graph has already.
addNewTransaction :: Entry -> P ()
addNewTransaction e = modify' $ \p ->
  p
    { entries = HM.insert e.txid e p.entries,
      wtxids = HM.insert e.wtxid e.txid p.wtxids,
      refs = let Ref i = e.ref in IM.insert i e.txid p.refs,
      byTime = S.insert (e.time, e.txid) p.byTime,
      nextTx = foldl (\m i -> M.insert i.outpoint e.txid m) p.nextTx e.tx.inputs,
      innerUsage = p.innerUsage + e.usage,
      updates = p.updates + 1,
      totalSize = p.totalSize + fromIntegral e.vsize,
      totalFees = p.totalFees + e.fee,
      -- A vector that is full doubles.
      randomizedCapacity =
        if fromIntegral (poolSize p) == p.randomizedCapacity
          then max 1 (2 * p.randomizedCapacity)
          else p.randomizedCapacity
    }

-- | @removeUnchecked@ for each entry that is still in the pool.
removeAll :: RemovalReason -> [Entry] -> P [Removed]
removeAll why es = concat <$> mapM (removeUnchecked why) es

-- | @removeUnchecked@: drops an entry, and its handle with it. Nothing is
-- done, and nothing answered, for an entry that is not in the pool.
removeUnchecked :: RemovalReason -> Entry -> P [Removed]
removeUnchecked why e0 = do
  current <- gets (HM.lookup e0.txid . (.entries))
  case current of
    Nothing -> pure []
    Just e -> do
      sq <- state nextSequence
      removeEntry e
      pure [Removed e why sq]

-- | The entry out of every index, and its handle out of the graph.
removeEntry :: Entry -> P ()
removeEntry e = do
    modify' $ \p ->
      let size' = fromIntegral (poolSize p) - 1 :: Word64
       in p
            { entries = HM.delete e.txid p.entries,
              wtxids = HM.delete e.wtxid p.wtxids,
              refs = let Ref i = e.ref in IM.delete i p.refs,
              byTime = S.delete (e.time, e.txid) p.byTime,
              nextTx = foldl (\m i -> M.delete i.outpoint m) p.nextTx e.tx.inputs,
              unbroadcastSet = S.delete e.txid p.unbroadcastSet,
              innerUsage = p.innerUsage - e.usage,
              updates = p.updates + 1,
              totalSize = p.totalSize - fromIntegral e.vsize,
              totalFees = p.totalFees - e.fee,
              -- The vector gives its memory back when under half full; its
              -- last element is cleared without that.
              randomizedCapacity =
                if size' >= 1 && size' * 2 < p.randomizedCapacity then size' else p.randomizedCapacity
            }
    modifyG (G.unlinkRef e.ref)

-- | @RemoveStaged@: in the order of the node's set, by transaction id.
removeStaged :: RemovalReason -> [Entry] -> P [Removed]
removeStaged why es = removeAll why (M.elems (M.fromList [(e.txid, e) | e <- es]))

runP :: P a -> Pool -> (Pool, a)
runP m p = let (a, p') = runState m p in (p', a)

graphWork :: P ()
graphWork = do
  cost <- gets (.options.workCost)
  _ <- liftG (G.doWork cost)
  pure ()

-- | A change set with one addition, applied (@TryAddToMempool@ of the
-- tests of the node): no check but the duplicate.
addUnchecked :: NewEntry -> Pool -> Either PoolError (Entry, Pool)
addUnchecked n p = do
  (e, cs) <- stageAddition n (openChangeSet p)
  let (p', _) = applyChangeSet cs
  Right (fromMaybe e (lookupTxid e.txid p'), p')

removeRecursiveP :: Tx -> RemovalReason -> P [Removed]
removeRecursiveP t why = do
  let h = txHash t
  me <- gets (HM.lookup h . (.entries))
  targets <- case me of
    Just e -> descendantsP [e]
    Nothing -> gets (spendersOf h) >>= descendantsP
  removeAll why targets

-- | @removeRecursive@: removes a transaction and its descendants, or the
-- descendants of its outputs when it is not in the pool.
removeRecursive :: Tx -> RemovalReason -> Pool -> (Pool, [Removed])
removeRecursive t why = runP (removeRecursiveP t why)

-- | @removeForBlock@ at a time in seconds: removes the transactions of a
-- connected block ('InBlock') and what conflicts with them ('Conflict',
-- with descendants), clears their priorities, and lets the minimum fee
-- decay again.
removeForBlock :: Int64 -> [Tx] -> Pool -> (Pool, [Removed])
removeForBlock now txs = runP $ do
  p0 <- gets id
  out <-
    if HM.null p0.entries && M.null p0.nextTx && M.null p0.deltas
      then pure []
      else fmap concat $ forM txs $ \t -> do
        let h = txHash t
        me <- gets (HM.lookup h . (.entries))
        own <- maybe (pure []) (removeUnchecked InBlock) me
        -- @removeConflicts@
        conflicts <- fmap concat $ forM t.inputs $ \i -> do
          mc <- gets (spender i.outpoint)
          case mc of
            Just c | c.txid /= h -> do
              modify' (\p -> p {deltas = M.delete c.txid p.deltas})
              descendantsP [c] >>= removeAll Conflict
            _ -> pure []
        modify' (\p -> p {deltas = M.delete h p.deltas})
        pure (own ++ conflicts)
  modify' (\p -> p {lastRollingFeeUpdate = now, blockSinceLastRollingFeeBump = True})
  graphWork
  pure out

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
removeForReorg verdict = runP $ do
  es <- gets (HM.elems . (.entries))
  let verdicts = [(e, verdict e) | e <- es]
  forM_ verdicts $ \(e, v) -> case v of
    ReorgUpdate lp -> modify' (\p -> p {entries = HM.adjust (withLockPoints lp) e.txid p.entries})
    _ -> pure ()
  targets <- descendantsP [e | (e, ReorgRemove) <- verdicts]
  out <- removeAll Reorg targets
  graphWork
  pure out

-- | @UpdateTransactionsFromBlock@: after the transactions of a
-- disconnected block came back, links them to their children in the pool,
-- then trims the clusters that went over the limits ('SizeLimit').
updateTransactionsFromBlock :: [TxHash] -> Pool -> (Pool, [Removed])
updateTransactionsFromBlock hs = runP $ do
  forM_ (reverse hs) $ \h -> do
    me <- gets (HM.lookup h . (.entries))
    forM_ me $ \e -> do
      cs <- gets (spendersOf h)
      forM_ cs $ \c -> modifyG (G.addDependency e.ref c.ref)
  trimmed <- liftG G.trim >>= entriesOfRefs
  removeAll SizeLimit trimmed

-- | @Expire@: removes the entries that entered before a time, with their
-- descendants.
expire :: Int64 -> Pool -> (Pool, [Removed])
expire before = runP $ do
  p <- gets id
  let early = S.toAscList (S.takeWhileAntitone (\(t, _) -> t < before) p.byTime)
      old = mapMaybe ((`HM.lookup` p.entries) . snd) early
  stage <- fmap concat $ forM (sortOn (.txid) old) $ \e -> descendantsP [e]
  removeStaged Expiry stage

-- | @CFeeRate::GetFeePerK@ of a fee over virtual bytes.
feePerK :: Int64 -> Int32 -> Int64
feePerK f size
  | size > 0 = evaluateFeeDown (FeeFrac f size) 1000
  | otherwise = 0

-- | @TrimToSize@: removes the worst chunk until the memory is within a
-- limit in bytes, and raises the minimum fee. Also answers the outpoints
-- that the removed transactions spent and that no transaction of the pool
-- makes (@pvNoSpendsRemaining@).
trimToSize :: Int64 -> Pool -> (Pool, [Removed], [OutPoint])
trimToSize limit p0 = (p1, concat (reverse outs), concat (reverse points))
  where
    (p1, (outs, points)) = runP (loop [] []) p0
    sizeLimit = fromIntegral (max 0 limit) :: Word64
    -- Each round removes a chunk: at most as many as transactions.
    loop outs' points' = do
      n <- gets poolSize
      used <- memoryUsage
      if n == 0 || used <= sizeLimit
        then pure (outs', points')
        else do
          worst <- liftG G.getWorstMainChunk
          case worst of
            Nothing -> pure (outs', points')
            Just (rs, rate) -> do
              chunk <- entriesOfRefs rs
              incremental <- gets (.options.incrementalRelayFeerate.satsPerKvB)
              -- @ToFeePerVSize@, then the incremental relay fee on top.
              let vsize' = (rate.size + 3) `div` 4
                  removedRate = feePerK rate.fee vsize' + incremental
              modify' $ \p ->
                if fromIntegral removedRate > p.rollingMinimumFeeRate
                  then p {rollingMinimumFeeRate = fromIntegral removedRate, blockSinceLastRollingFeeBump = False}
                  else p
              out <- removeStaged SizeLimit chunk
              p <- gets id
              let free = [i.outpoint | e <- chunk, i <- e.tx.inputs, not (HM.member i.outpoint.hash p.entries)]
              if null chunk then pure (outs', points') else loop (out : outs') (free : points')

-- | @llround@: to the nearest integer, halves away from zero.
llround :: Double -> Int64
llround x
  | abs frac >= 0.5 = t + (if x < 0 then -1 else 1)
  | otherwise = t
  where
    t = truncate x :: Int64
    frac = x - fromIntegral t

-- | @GetMinFee@ at a time in seconds: the fee rate under which the pool
-- takes nothing. It is raised by 'trimToSize' and decays after the next
-- block, by half every twelve hours, or faster when the pool is under half
-- or a quarter of its size; under half the incremental relay fee it is
-- zero. It decays as it is read, so the pool changes.
getMinFee :: Int64 -> Pool -> (FeeRate, Pool)
getMinFee now p = getMinFeeFor (fromIntegral (max 0 p.options.maxSizeBytes)) now p

-- | @GetMinFee(sizelimit)@: 'getMinFee' for a pool of another size in
-- bytes than the one of its settings, as the tests of the node call it.
getMinFeeFor :: Word64 -> Int64 -> Pool -> (FeeRate, Pool)
getMinFeeFor sizeLimit now p0
  | not p0.blockSinceLastRollingFeeBump || p0.rollingMinimumFeeRate == 0 =
      (FeeRate (llround p0.rollingMinimumFeeRate), p0)
  | now > p0.lastRollingFeeUpdate + 10 =
      let (used, p1) = runState memoryUsage p0
          halflife0 = fromIntegral rollingFeeHalflife :: Double
          halflife
            | used < sizeLimit `div` 4 = halflife0 / 4
            | used < sizeLimit `div` 2 = halflife0 / 2
            | otherwise = halflife0
          rate = p1.rollingMinimumFeeRate / (2 ** (fromIntegral (now - p1.lastRollingFeeUpdate) / halflife))
          incremental = p1.options.incrementalRelayFeerate.satsPerKvB
       in if rate < fromIntegral incremental / 2
            then (FeeRate 0, p1 {rollingMinimumFeeRate = 0, lastRollingFeeUpdate = now})
            else
              ( FeeRate (max (llround rate) incremental),
                p1 {rollingMinimumFeeRate = rate, lastRollingFeeUpdate = now}
              )
  | otherwise = (FeeRate (max (llround p0.rollingMinimumFeeRate) p0.options.incrementalRelayFeerate.satsPerKvB), p0)

-- | @TxGraph::DoWork@ with a budget: improves the orders that are not
-- known to be the best. 'True' when nothing is left to do.
doWork :: Word64 -> Pool -> (Bool, Pool)
doWork cost p = let (done, g) = G.doWork cost p.graph in (done, p {graph = g})

-- ---------------------------------------------------------------------------
-- Priorities

-- | @SaturatingAdd@ of @util\/overflow.h@.
saturatingAdd :: Int64 -> Int64 -> Int64
saturatingAdd a b
  | s > toInteger (maxBound :: Int64) = maxBound
  | s < toInteger (minBound :: Int64) = minBound
  | otherwise = fromInteger s
  where
    s = toInteger a + toInteger b

-- | @PrioritiseTransaction@: adds to the priority of a transaction, in the
-- pool or not. A priority that comes back to zero is forgotten.
prioritiseTransaction :: TxHash -> Int64 -> Pool -> Pool
prioritiseTransaction h d p0 = p2 {deltas = if delta == 0 then M.delete h p2.deltas else M.insert h delta p2.deltas}
  where
    delta = saturatingAdd (M.findWithDefault 0 h p0.deltas) d
    p2 = case HM.lookup h p0.entries of
      Nothing -> p0
      Just e ->
        let e' = withModifiedFee (saturatingAdd e.modifiedFee d) e
         in p0
              { entries = HM.insert h e' p0.entries,
                graph = G.setTransactionFee e.ref e'.modifiedFee p0.graph,
                updates = p0.updates + 1
              }

-- | @ApplyDelta@: the priority of a transaction, 0 without one.
applyDelta :: TxHash -> Pool -> Int64
applyDelta h p = M.findWithDefault 0 h p.deltas

-- | @ClearPrioritisation@.
clearPrioritisation :: TxHash -> Pool -> Pool
clearPrioritisation h p = p {deltas = M.delete h p.deltas}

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
prioritisedTransactions p =
  [ PrioritisedTransaction h d ((\(e :: Entry) -> e.modifiedFee) <$> HM.lookup h p.entries)
  | (h, d) <- M.toAscList p.deltas
  ]

-- | @AddUnbroadcastTx@: no effect when the transaction is not in the pool.
addUnbroadcast :: TxHash -> Pool -> Pool
addUnbroadcast h p
  | HM.member h p.entries = p {unbroadcastSet = S.insert h p.unbroadcastSet}
  | otherwise = p

-- | @RemoveUnbroadcastTx@.
removeUnbroadcast :: TxHash -> Pool -> Pool
removeUnbroadcast h p = p {unbroadcastSet = S.delete h p.unbroadcastSet}

-- | @GetUnbroadcastTxs@, by id.
unbroadcast :: Pool -> [TxHash]
unbroadcast p = S.toAscList p.unbroadcastSet

-- | @IsUnbroadcastTx@.
isUnbroadcast :: TxHash -> Pool -> Bool
isUnbroadcast h p = S.member h p.unbroadcastSet

-- ---------------------------------------------------------------------------
-- Change sets

-- | @CTxMemPool::ChangeSet@: additions and removals under evaluation. It
-- is built on a pool and leaves that pool untouched: 'applyChangeSet'
-- gives the pool with the change, and dropping the value gives it up.
data ChangeSet = ChangeSet
  { -- | the pool with the staging graph open
    staged :: !Pool,
    added :: !(HashMap TxHash Entry),
    -- | the additions, the last first
    addedOrder :: ![TxHash],
    removing :: !(Map TxHash Entry),
    dependenciesProcessed :: !Bool
  }

-- | @GetChangeSet@. Opening the staging graph applies what the main graph
-- had queued; 'basePool' keeps that work.
openChangeSet :: Pool -> ChangeSet
openChangeSet p =
  ChangeSet
    { staged = p {graph = G.startStaging p.graph},
      added = HM.empty,
      addedOrder = [],
      removing = M.empty,
      dependenciesProcessed = False
    }

-- | The pool without the change (@ChangeSet::~ChangeSet@, which aborts the
-- staging graph): what is left when a change set is given up. It is the
-- pool the change set was opened on, with the work that opening it made
-- the main graph do and the minimum fee as 'getMinFeeStaged' left it,
-- which the node keeps too when it refuses a transaction.
basePool :: ChangeSet -> Pool
basePool c = c.staged {graph = G.abortStaging c.staged.graph}

-- | @GetMinFee@ of the pool while a change set is open on it, as
-- @MemPoolAccept::CheckFeeRate@ calls it after @StageAddition@: the change
-- set keeps the decay, whether it is applied or given up.
getMinFeeStaged :: Int64 -> ChangeSet -> (FeeRate, ChangeSet)
getMinFeeStaged now c = let (rate, p) = getMinFee now c.staged in (rate, c {staged = p})

-- | @StageAddition@. Additions of a package come parents first, and all
-- come before the first call of 'checkLimits', 'chunksForRbf' or
-- 'applyChangeSet'. The priority of the transaction, if it has one, is
-- applied.
stageAddition :: NewEntry -> ChangeSet -> Either PoolError (Entry, ChangeSet)
stageAddition n c
  | HM.member h c.added || HM.member h c.staged.entries = Left (DuplicateTransaction h)
  | otherwise = Right (e, c {staged = p2, added = HM.insert h e c.added, addedOrder = h : c.addedOrder})
  where
    h = txHash n.tx
    p = c.staged
    d = applyDelta h p
    -- the entry before it has a handle: the graph needs its weight to
    -- give one, and the fields of an entry are strict
    sized = makeEntry p.options.bytesPerSigOp d (Ref 0) n
    (r, g1) = G.addTransaction h (FeeFrac n.fee sized.adjustedWeight) p.graph
    g2 = if d /= 0 then G.setTransactionFee r sized.modifiedFee g1 else g1
    p2 = p {graph = g2}
    e = withRef r sized

-- | @StageRemoval@ of an entry of the pool.
stageRemoval :: Entry -> ChangeSet -> ChangeSet
stageRemoval e c =
  c
    { staged = c.staged {graph = G.removeTransaction e.ref c.staged.graph},
      removing = M.insert e.txid e c.removing
    }

-- | @GetRemovals@, by id.
stagedRemovals :: ChangeSet -> [Entry]
stagedRemovals c = M.elems c.removing

-- | The staged additions, in the order they were staged (@GetAddedTxns@).
stagedAdditions :: ChangeSet -> [Entry]
stagedAdditions c = mapMaybe (`HM.lookup` c.added) (reverse c.addedOrder)

-- | A staged addition by transaction id.
lookupStaged :: TxHash -> ChangeSet -> Maybe Entry
lookupStaged h c = HM.lookup h c.added

-- | @ProcessDependencies@: links each addition to its parents, in the
-- pool or in the change set.
processDependencies :: ChangeSet -> ChangeSet
processDependencies c
  | c.dependenciesProcessed = c
  | otherwise = c {staged = c.staged {graph = g}, dependenciesProcessed = True}
  where
    parentOf h = case HM.lookup h c.staged.entries of
      Just e -> Just e
      Nothing -> HM.lookup h c.added
    g =
      foldl
        (\gr (par, chl) -> G.addDependency par chl gr)
        c.staged.graph
        [ (parent.ref, child.ref)
        | child <- stagedAdditions c,
          i <- child.tx.inputs,
          Just parent <- [parentOf i.outpoint.hash]
        ]

-- | @CheckMemPoolPolicyLimits@: whether no cluster is over the limits
-- with the change. The first call links the additions to their parents
-- (@ProcessDependencies@): stage every addition before it.
checkLimits :: ChangeSet -> (Bool, ChangeSet)
checkLimits c0 = (not over, c {staged = c.staged {graph = g}})
  where
    c = processDependencies c0
    (over, g) = G.isOversized Top c.staged.graph

-- | @ChangeSet::CalculateMemPoolAncestors@ of a staged addition: its
-- ancestors in the pool, not those in the change set.
stagedAncestors :: Entry -> ChangeSet -> [Entry]
stagedAncestors e c = ancestors e c.staged

-- | @CalculateChunksForRBF@: the fee rate diagrams of the clusters that
-- the change touches, before and after it, each from the best chunk to
-- the worst, for 'compareChunks'. 'ClusterLimitExceeded' when the change
-- puts a cluster over the limits.
chunksForRbf :: ChangeSet -> (Either PoolError ([FeeFrac], [FeeFrac]), ChangeSet)
chunksForRbf c0
  | not ok = (Left ClusterLimitExceeded, c1)
  | otherwise = (Right diagrams, c1 {staged = c1.staged {graph = g}})
  where
    (ok, c1) = checkLimits c0
    (diagrams, g) = G.getMainStagingDiagrams c1.staged.graph

-- | @ChangeSet::Apply@: the pool with the removals ('Replaced', by id) and
-- the additions, in the order they were staged.
applyChangeSet :: ChangeSet -> (Pool, [Removed])
applyChangeSet c0 = runP apply c.staged
  where
    c = processDependencies c0
    apply = do
      modifyG G.commitStaging
      out <- removeStaged Replaced (M.elems c.removing)
      mapM_ addNewTransaction (stagedAdditions c)
      graphWork
      pure out

-- ---------------------------------------------------------------------------
-- Mining and eviction order

-- | @TxGraph::BlockBuilder@ with the entries of the pool: a walk over its
-- chunks from the best to the worst.
data BlockBuilder = BlockBuilder !Pool !(G.BlockBuilder TxHash)

-- | @StartBlockBuilding@.
startBlockBuilding :: Pool -> BlockBuilder
startBlockBuilding p = BlockBuilder p (fst (G.getBlockBuilder p.graph))

-- | @GetBlockBuilderChunk@: the chunk to consider, parents first, with its
-- fee and adjusted weight; 'Nothing' at the end.
currentChunk :: BlockBuilder -> Maybe ([Entry], FeeFrac)
currentChunk (BlockBuilder p b) = do
  (rs, rate) <- G.builderCurrentChunk b
  Just (mapMaybe (entryOfRef p) rs, rate)

-- | @IncludeBuilderChunk@.
includeChunk :: BlockBuilder -> BlockBuilder
includeChunk (BlockBuilder p b) = BlockBuilder p (G.builderInclude b)

-- | @SkipBuilderChunk@: leaves the chunk out, and with it the rest of its
-- cluster.
skipChunk :: BlockBuilder -> BlockBuilder
skipChunk (BlockBuilder p b) = BlockBuilder p (G.builderSkip b)

-- | Every chunk in mining order, as a lazy list: the walk that includes
-- everything.
miningChunks :: Pool -> [([Entry], FeeFrac)]
miningChunks = go . startBlockBuilding
  where
    go b = case currentChunk b of
      Nothing -> []
      Just c -> c : go (includeChunk b)

-- | @TxGraph::GetWorstMainChunk@: the chunk that 'trimToSize' removes
-- first, children first; 'Nothing' for an empty pool.
worstChunk :: Pool -> Maybe ([Entry], FeeFrac)
worstChunk p = do
  (rs, rate) <- fst (G.getWorstMainChunk p.graph)
  Just (mapMaybe (entryOfRef p) rs, rate)

-- | The settings of @BlockAssembler@ that decide what a template holds.
data BlockOptions = BlockOptions
  { -- | @-blockmaxweight@ (4 000 000)
    maxWeight :: !Int64,
    -- | @-blockmintxfee@ (1 satoshi for 1000 virtual bytes)
    minFeerate :: !FeeRate,
    -- | @-blockreservedweight@: the weight the template starts with, for
    -- the header and the coinbase (8000)
    reservedWeight :: !Int64,
    -- | the signature operation cost the template starts with (400)
    reservedSigOps :: !Int64
  }
  deriving (Eq, Show)

-- | The settings of a node with default settings.
defaultBlockOptions :: BlockOptions
defaultBlockOptions = BlockOptions 4000000 (FeeRate 1) 8000 400

-- | @BlockAssembler::addChunks@ of @node\/miner.cpp@: the transactions of
-- a block template, in its order, given a test that a transaction is
-- final in the next block. Chunks are taken from the best while they fit;
-- one that does not fit is skipped with the rest of its cluster; the walk
-- ends at a chunk under the minimum fee rate, or after a thousand skips
-- in a row once the block is within 4000 weight units of full.
assembleBlock :: BlockOptions -> (Entry -> Bool) -> Pool -> [Entry]
assembleBlock o final p = go (startBlockBuilding p) o.reservedWeight o.reservedSigOps (0 :: Int)
  where
    maxSigOps = 80000
    go b blockWeight blockSigOps failed = case currentChunk b of
      Nothing -> []
      Just (es, rate)
        | null es -> []
        | compareByRatio perVSize (FeeFrac o.minFeerate.satsPerKvB 1000) == LT -> []
        | fits && all final es ->
            es ++ go (includeChunk b) (blockWeight + chunkWeight) (blockSigOps + chunkSigOps) 0
        | failed + 1 > 1000 && blockWeight + 4000 > o.maxWeight -> []
        | otherwise -> go (skipChunk b) blockWeight blockSigOps (failed + 1)
        where
          perVSize = FeeFrac rate.fee ((rate.size + 3) `div` 4)
          chunkWeight = sum [fromIntegral e.weight | e <- es] :: Int64
          chunkSigOps = sum [e.sigOpCost | e <- es]
          fits = blockWeight + chunkWeight < o.maxWeight && blockSigOps + chunkSigOps < maxSigOps

-- ---------------------------------------------------------------------------
-- Consistency

-- | @CTxMemPool::check@, whatever the check ratio: the consistency of the
-- pool with itself and with the coins of the chain, for the height of the
-- next block. The view is that of the chain, without the pool.
check :: UtxoView -> Word32 -> Pool -> Either PoolError ()
check view spendHeight p0 = do
  let (over, g1) = G.isOversized Main p0.graph
  when over $ bad "the graph is oversized"
  either (bad . ("graph: " ++)) Right (G.sanityCheck g1)
  let p = settle p0 {graph = g1}
      ordered = entryAll p
      diagram = feerateDiagram p
      pairs = zip ordered (drop 1 ordered)
  unless (length ordered == poolSize p) $ bad "the order does not hold every entry"
  unless (all (\(a, b) -> compareMainOrder a b p == LT) pairs) $ bad "the order is not strict"
  _ <- foldM (step p) M.empty ordered
  forM_ (M.toList p.nextTx) $ \(_, h) -> unless (HM.member h p.entries) $ bad "a spent output names no entry"
  let adjusted = sum [fromIntegral e.adjustedWeight | e <- ordered] :: Int64
      modified = sum [e.modifiedFee | e <- ordered]
      points = scanl (\(f, s) e -> (f + e.modifiedFee, s + fromIntegral e.adjustedWeight)) (0, 0 :: Int64) ordered
  unless (all (\d -> (d.fee, fromIntegral d.size) `elem` points) diagram) $ bad "the diagram is not that of the order"
  unless (p.totalSize == sum [fromIntegral e.vsize | e <- ordered]) $ bad "total size"
  unless (p.totalFees == sum [e.fee | e <- ordered]) $ bad "total fee"
  case reverse diagram of
    (lastPoint : _) ->
      unless (lastPoint.fee == modified && fromIntegral lastPoint.size == adjusted) $ bad "the end of the diagram"
    [] -> bad "an empty diagram"
  unless (p.innerUsage == sum [e.usage | e <- ordered]) $ bad "inner usage"
  where
    bad = Left . Inconsistent
    -- The coins that the transactions before this one made, by outpoint.
    step p made e = do
      let name = show e.txid ++ ": "
      forM_ e.tx.inputs $ \i -> do
        case HM.lookup i.outpoint.hash p.entries of
          Just parent ->
            unless (fromIntegral i.outpoint.index < length parent.tx.outputs) $
              bad (name ++ "spends an output that its parent does not have")
          Nothing -> pure ()
        unless (M.lookup i.outpoint p.nextTx == Just e.txid) $ bad (name ++ "an input is not in the spent outputs")
      let stored = map (.txid) (parents e p)
          wanted = S.toAscList (S.fromList [i.outpoint.hash | i <- e.tx.inputs, HM.member i.outpoint.hash p.entries])
      unless (stored == wanted) $ bad (name ++ "parents")
      let look o = case M.lookup o made of
            Just out -> Just (Utxo out spendHeight False)
            Nothing -> view o
      either (\err -> bad (name ++ "inputs: " ++ show err)) (const (Right ())) (checkTxInputs look spendHeight e.tx)
      pure (foldl (\m (n, out) -> M.insert (OutPoint e.txid n) out m) made (zip [0 ..] e.tx.outputs))
