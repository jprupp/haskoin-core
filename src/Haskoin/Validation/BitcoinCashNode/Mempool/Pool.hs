{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Mempool.Pool
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The mempool of Bitcoin Cash Node 29.2.0 (@CTxMemPool@ of
-- @src\/txmempool.cpp@) as a persistent value: every operation returns a
-- new pool and leaves the old one as it was, and shares most of it.
--
-- = What the pool of Bitcoin Cash Node is
--
-- Bitcoin Cash Node took Bitcoin Core's mempool and removed most of it in
-- May 2021. What is left:
--
-- * Each entry has an entry id, given in the order the entries came, and
--   a transaction always comes after the transactions it spends: the order
--   of the ids is a topological order. It is the only order the pool keeps
--   besides the fee rate.
-- * Two indexes: by entry id ('entriesInOrder'), and by modified fee rate
--   by virtual size, the highest first, ties to the lower id. Mining walks
--   the second from the top ('blockTemplate'), eviction takes from its
--   bottom ('trimToSize').
-- * For each entry, its parents and children in the pool; the outpoints the
--   pool spends (@mapNextTx@); the fee deltas of @prioritisetransaction@.
-- * A size limit in memory (@-maxmempool@), an expiry (@-mempoolexpiry@,
--   two weeks), and the rolling minimum fee that a full pool asks for
--   ('getMinFee').
--
-- What it does not have, compared with Bitcoin Core's: no ancestor or
-- descendant counts, sizes or fees kept for each entry, and no limit on
-- them (@-limitancestorcount@ and the like are gone: a chain of
-- unconfirmed transactions can be of any length); no packages or
-- ancestor-fee mining, no cluster linearisation; no replace-by-fee of any
-- kind; no fee estimator; no @removeForReorg@: on a reorganisation the node
-- empties the pool and takes every transaction again
-- ("Haskoin.Validation.BitcoinCashNode.Mempool.Accept"). It has what
-- Bitcoin Core does not: double-spend proofs attached to entries, and
-- virtual sizes from the signature checks of a transaction
-- ('Haskoin.Validation.BitcoinCashNode.Policy.virtualTransactionSize').
--
-- = The operations
--
-- 'addUnchecked', 'removeRecursive', 'removeConflicts', 'removeForBlock',
-- 'trimToSize', 'expire', 'limitSize', 'getMinFee', 'prioritiseTransaction'
-- and 'check' port the functions of the same name, in the node's order, so
-- that the same calls give the same pool. Each removal returns the entries
-- removed and the reason (@MemPoolRemovalReason@), in the order the node
-- removes them, which is the order of their entry ids. Functions that read
-- the clock in the node take the time, in seconds, as an argument.
--
-- = Memory
--
-- The pool counts its memory as the node does
-- ("Haskoin.Validation.BitcoinCashNode.Mempool.Usage"): 'dynamicMemoryUsage'
-- is @getmempoolinfo@'s @usage@. The value itself takes more memory than
-- that in Haskell: maps of persistent trees, with the transactions as the
-- library reads them. Adding or removing one entry costs a few logarithmic
-- updates; see the benchmarks of @bench\/Bench.hs@.
module Haskoin.Validation.BitcoinCashNode.Mempool.Pool
  ( -- * Entries
    Entry (..),
    LockPoints (..),
    noLockPoints,
    newEntry,
    modifiedFee,
    modifiedFeeRate,
    feeRateOf,
    feeOfRate,
    compareByFeeRate,

    -- * The pool
    Pool,
    emptyPool,
    poolSize,
    totalTxSize,
    totalTxFee,
    transactionsUpdated,
    dynamicMemoryUsage,
    innerUsage,
    lookupEntry,
    member,
    lookupTx,
    spender,
    isSpent,
    spentCount,
    entriesInOrder,
    entriesByFeeRate,
    parentsOf,
    childrenOf,
    ancestorsOf,
    descendantsOf,
    entryById,
    feeDeltas,
    rollingMinimumFee,
    proofStorage,
    setProofStorage,
    poolCoin,
    poolView,

    -- * Changes
    RemovalReason (..),
    Removed,
    addUnchecked,
    removeRecursive,
    removeConflicts,
    removeForBlock,
    removeStaged,
    clearPool,
    prioritiseTransaction,
    applyDelta,
    clearPrioritisation,

    -- * Limits
    memFullFeeIncrement,
    rollingFeeHalflife,
    getMinFee,
    trimToSize,
    expire,
    limitSize,
    defaultMempoolExpiry,

    -- * Double-spend proofs
    addDoubleSpendProof,
    proofOfTx,
    proofByOutPoint,
    proofById,
    hasDoubleSpendProof,
    listDoubleSpendProofs,
    recursiveProofSearch,
    validateInPool,

    -- * Mining
    TemplateOptions (..),
    defaultTemplateOptions,
    blockTemplate,

    -- * Consistency
    check,
    topologicalOrder,
  )
where

import Control.DeepSeq (NFData (..))
import Control.Monad (forM_, unless, when)
import Data.HashMap.Strict qualified as HM
import Data.Int (Int64)
import Data.IntMap.Strict qualified as IM
import Data.IntSet qualified as IS
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust, mapMaybe)
import Data.Sequence (Seq (..), (|>))
import Data.Sequence qualified as Seq
import Data.Set qualified as Set
import Data.Word (Word32, Word64)
import Haskoin.Block.Common (BlockHeight)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..))
import Haskoin.Validation.BitcoinCashNode.Interpreter (ScriptFlags)
import Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof
  ( DoubleSpendProof (..),
    DspId,
    Validity,
    proofPossible,
    validateProof,
  )
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage (ProofStorage)
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage qualified as PS
import Haskoin.Validation.BitcoinCashNode.Mempool.Usage
import Haskoin.Validation.BitcoinCashNode.Transaction (checkTxInputs, isCoinbase, txId, txSize)
import Haskoin.Validation.Common (Utxo (..), UtxoView)

-- | The heights and times at which the relative lock times of an entry
-- pass (@LockPoints@), and the highest height of a confirmed coin it
-- spends (for @maxInputBlock@). Bitcoin Cash Node computes and keeps them,
-- and reads them nowhere since May 2021.
data LockPoints = LockPoints
  { height :: !Int64,
    time :: !Int64,
    maxInputHeight :: !(Maybe BlockHeight)
  }
  deriving (Eq, Show)

-- | The lock points of an entry with no relative lock time.
noLockPoints :: LockPoints
noLockPoints = LockPoints 0 0 Nothing

-- | A transaction of the pool, with what the pool keeps of it
-- (@CTxMemPoolEntry@).
data Entry = Entry
  { tx :: !Tx,
    txid :: !TxHash,
    -- | the fee, in satoshis
    fee :: !Int64,
    -- | the size, in bytes (@nTxSize@)
    size :: !Int,
    -- | the memory of the transaction ('txUsage', @nUsageSize@)
    usage :: !Int,
    -- | when it entered the pool, in seconds
    time :: !Int64,
    spendsCoinbase :: !Bool,
    sigChecks :: !Int,
    -- | 'Haskoin.Validation.BitcoinCashNode.Policy.virtualTransactionSize' of the size and the signature checks
    virtualSize :: !Int,
    -- | the delta of @prioritisetransaction@
    feeDelta :: !Int64,
    lockPoints :: !LockPoints,
    -- | the position in the order of arrival, from 1
    entryId :: !Word64,
    -- | the double-spend proof of this entry
    dspId :: !(Maybe DspId),
    -- | entry ids of the parents in the pool
    parents :: !IS.IntSet,
    -- | entry ids of the children in the pool
    children :: !IS.IntSet
  }
  deriving (Eq, Show)

-- | A new entry, before 'addUnchecked' gives it its id: the transaction,
-- the fee, the time, whether it spends a coinbase, its signature checks,
-- its lock points, and the bytes that one signature check weighs
-- (@-bytespersigcheck@).
newEntry :: Int -> Tx -> Int64 -> Int64 -> Bool -> Int -> LockPoints -> Entry
newEntry bytesPerSigCheck tx fee time spendsCoinbase sigChecks lockPoints =
  Entry
    { tx,
      txid = txId tx,
      fee,
      size,
      usage = txUsage tx,
      time,
      spendsCoinbase,
      sigChecks,
      virtualSize = max size (sigChecks * bytesPerSigCheck),
      feeDelta = 0,
      lockPoints,
      entryId = 0,
      dspId = Nothing,
      parents = IS.empty,
      children = IS.empty
    }
  where
    size = txSize tx

-- | The fee with its delta (@GetModifiedFee@).
modifiedFee :: Entry -> Int64
modifiedFee e = e.fee + e.feeDelta

-- | @CFeeRate(fee, size)@: satoshis per 1000 bytes, truncated toward zero.
feeRateOf :: Int64 -> Int -> Int64
feeRateOf fee size
  | size > 0 = (1000 * fee) `quot` fromIntegral size
  | otherwise = 0

-- | @CFeeRate::GetFee@: the fee at this rate for this size, truncated
-- toward zero, but one satoshi (or minus one) rather than zero for a size
-- and a rate that are not zero.
feeOfRate :: Int64 -> Int -> Int64
feeOfRate rate size
  | fee == 0 && size /= 0 && rate > 0 = 1
  | fee == 0 && size /= 0 && rate < 0 = -1
  | otherwise = fee
  where
    fee = fromIntegral size * rate `quot` 1000

-- | @GetModifiedFeeRate@: the modified fee by the virtual size.
modifiedFeeRate :: Entry -> Int64
modifiedFeeRate e = feeRateOf (modifiedFee e) e.virtualSize

-- | The key of the fee rate index: the highest rate first, then the lowest
-- entry id (@CompareTxMemPoolEntryByModifiedFeeRate@).
data RateKey = RateKey !Int64 !Word64
  deriving (Eq, Show)

instance Ord RateKey where
  compare (RateKey r1 i1) (RateKey r2 i2) = compare r2 r1 <> compare i1 i2

rateKey :: Entry -> RateKey
rateKey e = RateKey (modifiedFeeRate e) e.entryId

-- | The order of the fee rate index (@CompareTxMemPoolEntryByModifiedFeeRate@):
-- 'LT' for an entry that comes first.
compareByFeeRate :: Entry -> Entry -> Ordering
compareByFeeRate a b = compare (rateKey a) (rateKey b)

-- | Why an entry left the pool (@MemPoolRemovalReason@).
data RemovalReason
  = -- | by hand, or for no known reason
    RemovedUnknown
  | -- | older than the expiry
    RemovedExpiry
  | -- | evicted by the size limit
    RemovedSizeLimit
  | -- | a reorganisation
    RemovedReorg
  | -- | in a block
    RemovedBlock
  | -- | conflicts with a transaction of a block
    RemovedConflict
  | -- | replaced: the node never removes for this reason
    RemovedReplaced
  deriving (Eq, Show, Enum, Bounded)

-- | Entries that left the pool, and why, in the order they left.
type Removed = [(Entry, RemovalReason)]

-- | The mempool.
data Pool = Pool
  { entries :: !(HM.HashMap TxHash Entry),
    byId :: !(IM.IntMap TxHash),
    byRate :: !(Map.Map RateKey TxHash),
    spends :: !(Map.Map OutPoint TxHash),
    deltas :: !(Map.Map TxHash Int64),
    totalSize :: !Int,
    totalFee :: !Int64,
    cachedInnerUsage :: !Int,
    nextEntryId :: !Word64,
    updated :: !Word32,
    lastRollingFeeUpdate :: !Int64,
    blockSinceLastRollingFeeBump :: !Bool,
    rollingMinimumFeeRate :: !Double,
    proofs :: !ProofStorage
  }

-- | The spines of the indexes; the entries have strict fields.
instance NFData Pool where
  rnf p = rnf (HM.size p.entries, IM.size p.byId, Map.size p.byRate, Map.size p.spends)

instance Show Pool where
  show p = "Pool {size = " <> show (poolSize p) <> "}"

-- | An empty pool, made at this time, its store of proofs with this tweak
-- (@CTxMemPool@'s constructor).
emptyPool :: Int64 -> Word32 -> Pool
emptyPool now tweak =
  Pool
    { entries = HM.empty,
      byId = IM.empty,
      byRate = Map.empty,
      spends = Map.empty,
      deltas = Map.empty,
      totalSize = 0,
      totalFee = 0,
      cachedInnerUsage = 0,
      nextEntryId = 1,
      updated = 1,
      lastRollingFeeUpdate = now,
      blockSinceLastRollingFeeBump = False,
      rollingMinimumFeeRate = 0,
      proofs = PS.emptyStorage tweak
    }

-- | The number of transactions, in constant time: the index by fee rate
-- has one key for each.
poolSize :: Pool -> Int
poolSize p = Map.size p.byRate

-- | The sum of the sizes (@GetTotalTxSize@, @bytes@ of @getmempoolinfo@).
totalTxSize :: Pool -> Int
totalTxSize p = p.totalSize

-- | The sum of the fees (@GetTotalFee@).
totalTxFee :: Pool -> Int64
totalTxFee p = p.totalFee

-- | @GetTransactionsUpdated@: a counter of changes.
transactionsUpdated :: Pool -> Word32
transactionsUpdated p = p.updated

-- | @cachedInnerUsage@: the memory of the transactions and of the links.
innerUsage :: Pool -> Int
innerUsage p = p.cachedInnerUsage

-- | @DynamicMemoryUsage@: the memory the node counts for its pool, its
-- @usage@ in @getmempoolinfo@.
dynamicMemoryUsage :: Pool -> Int
dynamicMemoryUsage p =
  entryOverhead * n
    + spendOverhead * Map.size p.spends
    + deltaOverhead * Map.size p.deltas
    + linksOverhead * n
    + p.cachedInnerUsage
  where
    n = Map.size p.byRate

-- | The entry of a transaction.
lookupEntry :: TxHash -> Pool -> Maybe Entry
lookupEntry h p = HM.lookup h p.entries

-- | @exists@.
member :: TxHash -> Pool -> Bool
member h p = HM.member h p.entries

-- | @get@.
lookupTx :: TxHash -> Pool -> Maybe Tx
lookupTx h p = (.tx) <$> lookupEntry h p

-- | The transaction of the pool that spends an outpoint
-- (@GetConflictTx@).
spender :: OutPoint -> Pool -> Maybe TxHash
spender op p = Map.lookup op p.spends

-- | @isSpent@.
isSpent :: OutPoint -> Pool -> Bool
isSpent op p = Map.member op p.spends

-- | The number of outpoints the pool spends (@mapNextTx.size()@).
spentCount :: Pool -> Int
spentCount p = Map.size p.spends

-- | The entries in the order of their ids, a topological order
-- (@queryHashes@, @infoAll@, @getrawmempool@).
entriesInOrder :: Pool -> [Entry]
entriesInOrder p = map (indexedEntry "entriesInOrder" p) (IM.elems p.byId)

-- | The entries by modified fee rate, the highest first, ties to the
-- lower id: the order of mining.
entriesByFeeRate :: Pool -> [Entry]
entriesByFeeRate p = map (indexedEntry "entriesByFeeRate" p) (Map.elems p.byRate)

-- | The entry of a hash that an index of the pool holds. Every index holds
-- the hashes of the entries and no other (the pool keeps them together),
-- so a missing entry is a broken invariant: an error that names the
-- caller, where dropping it would have hidden a transaction.
indexedEntry :: String -> Pool -> TxHash -> Entry
indexedEntry caller p h =
  fromMaybe (error (caller <> ": an index of the pool names a transaction that it does not hold")) $
    HM.lookup h p.entries

-- | The entry of an id.
entryById :: Int -> Pool -> Maybe Entry
entryById i p = IM.lookup i p.byId >>= (`HM.lookup` p.entries)

-- | The entry of an id that a link or a set of the pool holds: the links
-- of an entry and the sets that the pool walks name entries of the pool,
-- so a missing one raises an error that names the caller.
linkedEntry :: String -> Pool -> Int -> Entry
linkedEntry caller p i =
  fromMaybe (error (caller <> ": no entry for the id " <> show i <> ", which the pool links")) $
    entryById i p

-- | The parents of an entry in the pool, by entry id.
parentsOf :: Entry -> Pool -> [Entry]
parentsOf e p = map (linkedEntry "parentsOf" p) (IS.toList e.parents)

-- | The children of an entry in the pool, by entry id.
childrenOf :: Entry -> Pool -> [Entry]
childrenOf e p = map (linkedEntry "childrenOf" p) (IS.toList e.children)

-- | @CalculateMemPoolAncestors@ of a transaction in the pool or not: the
-- entry ids of its ancestors in the pool, without itself.
ancestorsOf :: Tx -> Pool -> IS.IntSet
ancestorsOf tx p = go IS.empty start
  where
    start = IS.fromList [fromIntegral e.entryId | i <- tx.inputs, Just e <- [lookupEntry i.outpoint.hash p]]
    go !acc stage = case IS.minView stage of
      Nothing -> acc
      Just (i, rest) ->
        let acc' = IS.insert i acc
            ps = (linkedEntry "ancestorsOf" p i).parents
         in go acc' (IS.union rest (IS.difference ps acc'))

-- | @CalculateDescendants@: the entry and its descendants, added to a set
-- that holds all descendants of each of its members.
descendantsOf :: Entry -> Pool -> IS.IntSet -> IS.IntSet
descendantsOf e p known
  | IS.member (fromIntegral e.entryId) known = known
  | otherwise = go known (IS.singleton (fromIntegral e.entryId))
  where
    go !acc stage = case IS.minView stage of
      Nothing -> acc
      Just (i, rest) ->
        let acc' = IS.insert i acc
            cs = (linkedEntry "descendantsOf" p i).children
         in go acc' (IS.union rest (IS.difference cs acc'))

-- | The fee deltas (@mapDeltas@).
feeDeltas :: Pool -> Map.Map TxHash Int64
feeDeltas p = p.deltas

-- | The rolling minimum fee rate as stored, before decay.
rollingMinimumFee :: Pool -> Double
rollingMinimumFee p = p.rollingMinimumFeeRate

-- | The store of double-spend proofs (@doubleSpendProofStorage@).
proofStorage :: Pool -> ProofStorage
proofStorage p = p.proofs

-- | Replace the store of proofs, for the operations of
-- "Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage" that the
-- node calls on it directly.
setProofStorage :: ProofStorage -> Pool -> Pool
setProofStorage s p = p {proofs = s}

-- | The coin of an outpoint as the pool gives it (@CCoinsViewMemPool@):
-- an output of a transaction of the pool, with the height given (the next
-- block), or 'Nothing' if the pool has the transaction but not the output.
-- Outputs the pool spends are still given.
poolCoin :: BlockHeight -> OutPoint -> Pool -> Maybe (Maybe Utxo)
poolCoin height op p = case lookupEntry op.hash p of
  Nothing -> Nothing
  Just e -> Just $ case drop (fromIntegral op.index) e.tx.outputs of
    o : _ -> Just Utxo {output = o, height, coinbase = False}
    [] -> Nothing

-- | The coins of the chain with the outputs of the pool over them
-- (@CCoinsViewMemPool@), the coins of the pool at this height.
poolView :: BlockHeight -> UtxoView -> Pool -> UtxoView
poolView height chain p op = fromMaybe (chain op) (poolCoin height op p)

-- | @ApplyDelta@: the fee delta of a transaction.
applyDelta :: TxHash -> Pool -> Int64
applyDelta h p = Map.findWithDefault 0 h p.deltas

-- | Replace an entry, keeping the fee rate index in step.
putEntry :: Entry -> Entry -> Pool -> Pool
putEntry old new p =
  p
    { entries = HM.insert new.txid new p.entries,
      byRate =
        if rateKey old == rateKey new
          then p.byRate
          else Map.insert (rateKey new) new.txid (Map.delete (rateKey old) p.byRate)
    }

-- | @addUnchecked@: add an entry without any check, and return its entry
-- id. Its fee delta comes from 'prioritiseTransaction'; its parents are
-- the transactions of the pool that it spends, and it becomes their child.
-- The caller ("Haskoin.Validation.BitcoinCashNode.Mempool.Accept") makes
-- sure that the pool does not have it, that nothing in the pool spends its
-- outputs, and that it conflicts with nothing.
addUnchecked :: Entry -> Pool -> (Word64, Pool)
addUnchecked e0 p0 = (eid, p3)
  where
    eid = p0.nextEntryId
    key = fromIntegral eid
    parentIds =
      IS.fromList
        [ fromIntegral pe.entryId
        | h <- Set.toList (Set.fromList [i.outpoint.hash | i <- e0.tx.inputs]),
          Just pe <- [lookupEntry h p0]
        ]
    e1 =
      e0
        { entryId = eid,
          feeDelta = applyDelta e0.txid p0,
          parents = parentIds,
          children = IS.empty
        }
    p1 =
      p0
        { entries = HM.insert e1.txid e1 p0.entries,
          byId = IM.insert key e1.txid p0.byId,
          byRate = Map.insert (rateKey e1) e1.txid p0.byRate,
          spends = foldl' (\m i -> Map.insertWith (\_ old -> old) i.outpoint e1.txid m) p0.spends e1.tx.inputs,
          nextEntryId = eid + 1,
          cachedInnerUsage = p0.cachedInnerUsage + e1.usage + setEntryUsage * 2 * IS.size parentIds
        }
    p2 = IS.foldl' (\acc pid -> adjustById pid (\pe -> pe {children = IS.insert key pe.children}) acc) p1 parentIds
    p3 =
      p2
        { updated = p2.updated + 1,
          totalSize = p2.totalSize + e1.size,
          totalFee = p2.totalFee + e1.fee
        }

-- | Change the entry of an id (not its fee rate).
adjustById :: Int -> (Entry -> Entry) -> Pool -> Pool
adjustById i f p = case IM.lookup i p.byId of
  Nothing -> p
  Just h -> p {entries = HM.adjust f h p.entries}

-- | @RemoveStaged@: remove a set of entries (by entry id) for a reason.
-- Unless the reason is a block, the set must hold every descendant of its
-- members. The links of the entries that stay are cut; a removed entry
-- with a proof puts it back among the orphans, with this time stamp
-- (@removeUnchecked@).
removeStaged :: Int64 -> RemovalReason -> IS.IntSet -> Pool -> (Removed, Pool)
removeStaged now reason stage p0 = (removed, p2)
  where
    staged = map (linkedEntry "removeStaged" p0) (IS.toList stage)
    removed = [(e, reason) | e <- staged]
    -- cut the links of the entries that stay
    p1 = foldl' cut p0 staged
    cut :: Pool -> Entry -> Pool
    cut acc e =
      let key = fromIntegral e.entryId
          acc1 =
            IS.foldl'
              (\a pid -> if IS.member pid stage then a else unlinkChild pid key a)
              acc
              e.parents
       in IS.foldl'
            (\a cid -> if IS.member cid stage then a else unlinkParent cid key a)
            acc1
            e.children
    unlinkChild pid key a =
      (adjustById pid (\pe -> pe {children = IS.delete key pe.children}) a)
        { cachedInnerUsage = a.cachedInnerUsage - setEntryUsage
        }
    unlinkParent cid key a =
      (adjustById cid (\ce -> ce {parents = IS.delete key ce.parents}) a)
        { cachedInnerUsage = a.cachedInnerUsage - setEntryUsage
        }
    p2 = foldl' drop' p1 staged
    drop' acc e =
      acc
        { entries = HM.delete e.txid acc.entries,
          byId = IM.delete (fromIntegral e.entryId) acc.byId,
          byRate = Map.delete (rateKey e) acc.byRate,
          spends = foldl' (\m i -> Map.delete i.outpoint m) acc.spends e.tx.inputs,
          totalSize = acc.totalSize - e.size,
          totalFee = acc.totalFee - e.fee,
          cachedInnerUsage =
            acc.cachedInnerUsage
              - e.usage
              - setEntryUsage * (IS.size e.parents + IS.size e.children),
          updated = acc.updated + 1,
          proofs = maybe acc.proofs (\d -> PS.orphanExisting now d acc.proofs) e.dspId
        }

-- | @removeRecursive@: remove a transaction and its descendants. A
-- transaction that is not in the pool takes the transactions that spend its
-- outputs with it, and their descendants (a reorganisation can leave such
-- children behind).
removeRecursive :: Int64 -> RemovalReason -> Tx -> Pool -> (Removed, Pool)
removeRecursive now reason tx p = removeStaged now reason allRemoves p
  where
    h = txId tx
    roots = case lookupEntry h p of
      Just e -> [e]
      Nothing -> mapMaybe (`lookupEntry` p) (outputSpenders h p)
    allRemoves = foldl' (\acc e -> descendantsOf e p acc) IS.empty roots

-- | The transactions of the pool that spend an output of this id, in the
-- order of the outpoints (@mapNextTx.lower_bound(COutPoint(txid, 0))@).
outputSpenders :: TxHash -> Pool -> [TxHash]
outputSpenders h p = go (Map.lookupGE (OutPoint h 0) p.spends)
  where
    go (Just (op, s))
      | op.hash == h = s : go (Map.lookupGT op p.spends)
    go _ = []

-- | @removeConflicts@: remove the transactions of the pool that spend an
-- input of this transaction, with their descendants, and their fee deltas.
removeConflicts :: Int64 -> Tx -> Pool -> (Removed, Pool)
removeConflicts now tx p0 = foldl' step ([], p0) tx.inputs
  where
    h = txId tx
    step :: (Removed, Pool) -> TxIn -> (Removed, Pool)
    step (acc, p) i = case spender i.outpoint p of
      Just c
        | c /= h,
          Just ce <- lookupEntry c p ->
            let p' = clearPrioritisation c p
                (r, p'') = removeRecursive now RemovedConflict ce.tx p'
             in (acc <> r, p'')
      _ -> (acc, p)

-- | @removeForBlock@: the transactions of a block leave the pool, in a
-- topological order; for those the pool does not have, the transactions
-- that conflict with them leave with their descendants. Their fee deltas
-- are dropped, and the rolling minimum fee may decay again from this time.
-- An empty pool without fee deltas is left as it is, its clock included.
removeForBlock :: Int64 -> [Tx] -> Pool -> (Removed, Pool)
removeForBlock now vtx p0
  | HM.null p0.entries && Map.null p0.deltas = ([], p0)
  | otherwise = (removed, p2 {lastRollingFeeUpdate = now, blockSinceLastRollingFeeBump = True})
  where
    (removed, p1) = foldl' step ([], p0) (topologicalOrder vtx)
    step (acc, p) tx = case lookupEntry (txId tx) p of
      Just e ->
        let (r, p') = removeStaged now RemovedBlock (IS.singleton (fromIntegral e.entryId)) p
         in (acc <> r, p')
      Nothing ->
        let (r, p') = removeConflicts now tx p
         in (acc <> r, p')
    blockIds = Set.fromList (map txId vtx)
    p2 = p1 {deltas = Map.filterWithKey (\k _ -> not (Set.member k blockIds)) p1.deltas}

-- | A topological order of transactions, parents first (Kahn's algorithm
-- of @DisconnectedBlockTransactions::addNoLimit@). The node starts from a
-- hash table, so its order among independent transactions is not
-- specified; here it is the order given.
topologicalOrder :: [Tx] -> [Tx]
topologicalOrder txs = go (Seq.fromList roots) inDegree0 []
  where
    byHash = Map.fromList [(txId t, t) | t <- txs]
    ordered = Map.elems (Map.fromList [(i, txId t) | (i, t) <- zip [0 :: Int ..] txs])
    uniq = dedupe Set.empty ordered
    dedupe _ [] = []
    dedupe seen (x : xs)
      | Set.member x seen = dedupe seen xs
      | otherwise = x : dedupe (Set.insert x seen) xs
    parentsIn t =
      Set.fromList
        [i.outpoint.hash | i <- t.inputs, Map.member i.outpoint.hash byHash, i.outpoint.hash /= txId t]
    parentSets = Map.map parentsIn byHash
    childMap =
      Map.fromListWith
        (flip (<>))
        [(par, [c]) | c <- uniq, par <- maybe [] Set.toList (Map.lookup c parentSets)]
    inDegree0 = Map.map Set.size parentSets
    roots = [h | h <- uniq, Map.findWithDefault 0 h inDegree0 == 0]
    go Empty _ acc = mapMaybe (`Map.lookup` byHash) (reverse acc)
    go (h :<| queue) deg acc =
      let cs = Map.findWithDefault [] h childMap
          (deg', ready) = foldl' release (deg, []) cs
          release (d, rs) c =
            let n = Map.findWithDefault 0 c d - 1
             in (Map.insert c n d, if n == 0 then rs <> [c] else rs)
       in go (foldl' (|>) queue ready) deg' (h : acc)

-- | @clear@: an empty pool, the fee deltas kept, the rolling minimum fee
-- reset with its clock at this time, and the store of proofs cleared, with
-- or without its orphans, the filter of rejected proofs with this tweak.
clearPool :: Int64 -> Word32 -> Bool -> Pool -> Pool
clearPool now tweak withOrphans p =
  p
    { entries = HM.empty,
      byId = IM.empty,
      byRate = Map.empty,
      spends = Map.empty,
      totalSize = 0,
      totalFee = 0,
      cachedInnerUsage = 0,
      lastRollingFeeUpdate = now,
      blockSinceLastRollingFeeBump = False,
      rollingMinimumFeeRate = 0,
      proofs = PS.clear tweak withOrphans p.proofs,
      updated = p.updated + 1
    }

-- | @PrioritiseTransaction@: add to the fee delta of a transaction, in the
-- pool or not yet.
prioritiseTransaction :: TxHash -> Int64 -> Pool -> Pool
prioritiseTransaction h d p0 = case lookupEntry h p1 of
  Just e -> (putEntry e e {feeDelta = delta} p1) {updated = p1.updated + 1}
  Nothing -> p1
  where
    delta = Map.findWithDefault 0 h p0.deltas + d
    p1 = p0 {deltas = Map.insert h delta p0.deltas}

-- | @ClearPrioritisation@.
clearPrioritisation :: TxHash -> Pool -> Pool
clearPrioritisation h p = p {deltas = Map.delete h p.deltas}

-- | @MEMPOOL_FULL_FEE_INCREMENT@: 1000 satoshis per 1000 bytes, added to
-- the fee rate of what a full pool evicts.
memFullFeeIncrement :: Int64
memFullFeeIncrement = 1000

-- | @ROLLING_FEE_HALFLIFE@: twelve hours.
rollingFeeHalflife :: Int64
rollingFeeHalflife = 60 * 60 * 12

-- | @DEFAULT_MEMPOOL_EXPIRY@: 336 hours, in seconds.
defaultMempoolExpiry :: Int64
defaultMempoolExpiry = 336 * 60 * 60

-- | @GetMinFee@: the fee rate a pool limited to this many bytes asks for
-- at this time, in satoshis per 1000 bytes. After a block, the rate that an
-- eviction set halves every twelve hours, every six when the pool uses less
-- than half its limit, every three under a quarter. The node keeps the
-- decay in the pool, so the pool changes.
getMinFee :: Int64 -> Int -> Pool -> (Int64, Pool)
getMinFee now limit p
  | not p.blockSinceLastRollingFeeBump || p.rollingMinimumFeeRate == 0 = (ceilRate p.rollingMinimumFeeRate, p)
  | now > p.lastRollingFeeUpdate + 10 =
      let usage = dynamicMemoryUsage p
          halflife
            | usage < limit `div` 4 = fromIntegral rollingFeeHalflife / 4
            | usage < limit `div` 2 = fromIntegral rollingFeeHalflife / 2
            | otherwise = fromIntegral rollingFeeHalflife :: Double
          rate = p.rollingMinimumFeeRate / (2.0 ** (fromIntegral (now - p.lastRollingFeeUpdate) / halflife))
       in (ceilRate rate, p {rollingMinimumFeeRate = rate, lastRollingFeeUpdate = now})
  | otherwise = (ceilRate p.rollingMinimumFeeRate, p)
  where
    ceilRate :: Double -> Int64
    ceilRate = ceiling

-- | @trackPackageRemoved@.
trackPackageRemoved :: Int64 -> Pool -> Pool
trackPackageRemoved rate p
  | fromIntegral rate > p.rollingMinimumFeeRate =
      p {rollingMinimumFeeRate = fromIntegral rate, blockSinceLastRollingFeeBump = False}
  | otherwise = p

-- | @TrimToSize@: while the pool uses more memory than the limit, evict the
-- entry of the lowest modified fee rate with its descendants, and raise
-- the rolling minimum fee to its rate plus 'memFullFeeIncrement'. Returns
-- the entries removed and the outpoints of the chain that no transaction
-- of the pool spends any more (@pvNoSpendsRemaining@).
trimToSize :: Int64 -> Int -> Pool -> (Removed, [OutPoint], Pool)
trimToSize now limit = go [] []
  where
    go removed noSpends p
      | HM.null p.entries || dynamicMemoryUsage p <= limit = (removed, noSpends, p)
      | otherwise = case Map.lookupMax p.byRate >>= (`HM.lookup` p.entries) . snd of
          Nothing -> (removed, noSpends, p)
          Just worst ->
            let rate = modifiedFeeRate worst + memFullFeeIncrement
                p1 = trackPackageRemoved rate p
                stage = descendantsOf worst p1 IS.empty
                staged = map (linkedEntry "trimToSize" p1) (IS.toList stage)
                gone = [i.outpoint | e <- staged, i <- e.tx.inputs, not (member i.outpoint.hash p1)]
                (r, p2) = removeStaged now RemovedSizeLimit stage p1
             in go (removed <> r) (noSpends <> gone) p2

-- | @Expire@: remove the entries that entered before this time, with their
-- descendants, walking the entries in the order of their ids and stopping
-- at the first that is not older (@fast@, the only way the node calls it).
expire :: Int64 -> Int64 -> Pool -> (Removed, Pool)
expire now cutoff p = removeStaged now RemovedExpiry stage p
  where
    stage = go IS.empty (entriesInOrder p)
    go acc (e : rest)
      | e.time < cutoff = go (descendantsOf e p acc) rest
    go acc _ = acc

-- | @LimitSize@: expire what is older than the age given (in seconds),
-- then trim to the limit.
limitSize :: Int64 -> Int -> Int64 -> Pool -> (Removed, Pool)
limitSize now limit age p0 = (r1 <> r2, p2)
  where
    (r1, p1) = expire now (now - age) p0
    (r2, _, p2) = trimToSize now limit p1

-- | @addDoubleSpendProof@: attach a proof to the transaction of the pool
-- that spends its outpoint (or to the one given), and store it, claiming
-- it if it was an orphan. Returns that transaction, or 'Nothing' when no
-- transaction of the pool spends the outpoint or the one that does already
-- has a proof.
addDoubleSpendProof :: DoubleSpendProof -> Maybe TxHash -> Pool -> (Maybe Tx, Pool)
addDoubleSpendProof proof given p = case target >>= (`lookupEntry` p) of
  Nothing -> (Nothing, p)
  Just e
    | isJust e.dspId -> (Nothing, p)
    | otherwise ->
        let (_, store) = PS.add proof p.proofs
         in (Just e.tx, p {entries = HM.insert e.txid (setDsp proof.dspId e) p.entries, proofs = store})
  where
    target = maybe (spender proof.outPoint p) Just given

-- | Attach a proof id to an entry.
setDsp :: DspId -> Entry -> Entry
setDsp d e = e {Haskoin.Validation.BitcoinCashNode.Mempool.Pool.dspId = Just d}

-- | The proof of a transaction of the pool (@getDoubleSpendProof(txId)@),
-- not searching its ancestors.
proofOfTx :: TxHash -> Pool -> Maybe DoubleSpendProof
proofOfTx h p = lookupEntry h p >>= (.dspId) >>= (`PS.lookupProof` p.proofs)

-- | @getDoubleSpendProof(outpoint)@: the proof of the transaction of the
-- pool that spends the outpoint, with its id; or, if no transaction
-- spends it, the first orphan proof of the outpoint, without one.
proofByOutPoint :: OutPoint -> Pool -> Maybe (DoubleSpendProof, Maybe TxHash)
proofByOutPoint op p = case spender op p of
  Just h -> (\d -> (d, Just h)) <$> proofOfTx h p
  Nothing -> case PS.findOrphans op p.proofs of
    (i, _) : _ -> (\d -> (d, Nothing)) <$> PS.lookupProof i p.proofs
    [] -> Nothing

-- | @getDoubleSpendProof(dspId)@: the proof, and the transaction of the
-- pool that spends its outpoint, if any.
proofById :: DspId -> Pool -> Maybe (DoubleSpendProof, Maybe TxHash)
proofById i p = do
  d <- PS.lookupProof i p.proofs
  return (d, spender d.outPoint p)

-- | @hasDoubleSpendProof@: does the transaction of the pool that spends the
-- outpoint have a proof?
hasDoubleSpendProof :: OutPoint -> Pool -> Bool
hasDoubleSpendProof op p = case spender op p >>= (`lookupEntry` p) of
  Just e -> isJust e.dspId
  Nothing -> False

-- | @listDoubleSpendProofs@: every proof with its transaction, orphans
-- (with 'Nothing') if asked for, in the order of their ids.
listDoubleSpendProofs :: Bool -> Pool -> [(DoubleSpendProof, Maybe TxHash)]
listDoubleSpendProofs withOrphans p =
  [ (d, if o then Nothing else spender d.outPoint p)
  | (d, o) <- PS.getAll withOrphans p.proofs
  ]

-- | @recursiveDSProofSearch@: the first proof of the transaction or of one
-- of its ancestors in the pool, searched depth first through the parents
-- in the order of their entry ids, with the path from the transaction to
-- the one with the proof. With a view of coins, the search also gives the
-- confidence score of @getdsproofscore@: -1 for a transaction not in the
-- pool, 0 when a proof is found or an ancestor cannot have one, 0.25 when
-- an ancestor is not protected or the search is too deep (more than 1,000
-- deep or 20,000 ancestors: the node then fails the call), 1 otherwise.
-- 'Left' is that failure (@RecursionLimitReached@), with the score when a
-- view was given; without a view the node computes no score, and neither
-- does this function.
recursiveProofSearch ::
  Maybe UtxoView ->
  TxHash ->
  Pool ->
  Either (Maybe Double) (Maybe (DoubleSpendProof, [TxHash]), Maybe Double)
recursiveProofSearch mview h p = case lookupEntry h p of
  Nothing -> Right (Nothing, (-1.0) <$ mview)
  Just e -> case search e [] IS.empty (1.0 <$ mview) of
    Left sc -> Left sc
    Right (found, _, sc) -> Right (found, sc)
  where
    search ::
      Entry ->
      [TxHash] ->
      IS.IntSet ->
      Maybe Double ->
      Either (Maybe Double) (Maybe (DoubleSpendProof, [TxHash]), IS.IntSet, Maybe Double)
    search e path seen score = do
      let path' = path <> [e.txid]
      when (length path' > 1000 || IS.size seen > 20000) $ Left (min 0.25 <$> score)
      case proofOfTx e.txid p of
        Just d -> Right (Just (d, path'), seen, 0.0 <$ score)
        Nothing -> case (mview, score) of
          (Just view, Just sc) ->
            let (possible, protected) = proofPossible view e.tx
             in if not possible
                  then Right (Nothing, seen, Just 0.0)
                  else parentsLoop e path' seen (Just (if protected then sc else min 0.25 sc))
          _ -> parentsLoop e path' seen score
    parentsLoop ::
      Entry ->
      [TxHash] ->
      IS.IntSet ->
      Maybe Double ->
      Either (Maybe Double) (Maybe (DoubleSpendProof, [TxHash]), IS.IntSet, Maybe Double)
    parentsLoop e path' seen0 score0 = go (IS.toList e.parents) seen0 score0
      where
        go [] seen score = Right (Nothing, seen, score)
        go (pid : rest) seen score
          | IS.member pid seen = go rest seen score
          | otherwise = do
              let pe = linkedEntry "recursiveProofSearch" p pid
              (found, seen', score') <- search pe path' (IS.insert pid seen) score
              case found of
                Just _ -> Right (found, seen', score')
                Nothing
                  | maybe False (< 0.001) score' -> Right (Nothing, seen', score')
                  | otherwise -> go rest seen' score'

-- | @DoubleSpendProof::validate@ against this pool: the coin from the pool
-- over the chain (at this height), and the transaction of the pool that
-- spends the outpoint, unless one is given.
validateInPool :: ScriptFlags -> BlockHeight -> UtxoView -> Maybe Tx -> DoubleSpendProof -> Pool -> Validity
validateInPool flags height chain given d p = validateProof flags coin spending d
  where
    coin = poolView height chain p d.outPoint
    spending = case given of
      Just t -> Just t
      Nothing -> spender d.outPoint p >>= (`lookupTx` p)

-- | The limits of a block template (@BlockAssembler::Options@).
data TemplateOptions = TemplateOptions
  { -- | @nMaxGeneratedBlockSize@: at most the size limit less 1,000 bytes
    maxBlockSize :: !Int,
    -- | @nMaxGeneratedBlockSigChecks@: the size limit by 141
    maxBlockSigChecks :: !Int,
    -- | @blockMinFeeRate@ (@-blockmintxfee@), satoshis per 1000 bytes
    blockMinFeeRate :: !Int64
  }
  deriving (Eq, Show)

-- | The options for a block size limit of 32 MB, the default of the node.
defaultTemplateOptions :: TemplateOptions
defaultTemplateOptions =
  TemplateOptions
    { maxBlockSize = 32000000 - 1000,
      maxBlockSigChecks = 32000000 `div` 141,
      blockMinFeeRate = 1000
    }

-- | @BlockAssembler::addTxs@: the transactions of a block template, in the
-- order the node picks them. It walks the pool by modified fee rate and
-- stops at the first entry under the minimum rate; it skips an entry until
-- its parents are in, and then takes it from a backlog before going on;
-- it skips what does not fit (the coinbase is counted as 1,000 bytes and
-- 100 signature checks) or is not final (the predicate given:
-- @ContextualCheckTransaction@ at the height and median time past of the
-- block), and gives up after 1,000 failures in a row when the block is
-- within 1,000 bytes of full. The block holds them in the order of their
-- ids ('Haskoin.Validation.BitcoinCashNode.Transaction.txIdKey'), after the coinbase.
blockTemplate :: TemplateOptions -> (Tx -> Bool) -> Pool -> [Entry]
blockTemplate opts final p = reverse (go (Map.elems p.byRate) Seq.empty IM.empty IS.empty 1000 100 0 [])
  where
    go cursor backlog missing skipped !size !checks !failures acc =
      case backlog of
        e :<| rest -> consider e True cursor rest
        Empty -> case cursor of
          [] -> acc
          h : more -> case lookupEntry h p of
            Nothing -> go more backlog missing skipped size checks failures acc
            Just e -> consider e False more backlog
      where
        consider e fromBacklog cursor' backlog'
          | modifiedFeeRate e < opts.blockMinFeeRate = acc
          | not fromBacklog && missingParents e =
              go cursor' backlog' missing (IS.insert (key e) skipped) size checks failures acc
          | size + e.size >= opts.maxBlockSize || checks + e.sigChecks >= opts.maxBlockSigChecks =
              let failures' = failures + 1 :: Int
               in if failures' > 1000 && size > opts.maxBlockSize - 1000
                    then acc
                    else go cursor' backlog' missing skipped size checks failures' acc
          | not (final e.tx) = go cursor' backlog' missing skipped size checks failures acc
          | otherwise =
              let (missing', ready) = foldl' release (missing, []) (IS.toList e.children)
                  backlog'' = foldl' (|>) backlog' [c | c <- ready, IS.member (key c) skipped]
               in go cursor' backlog'' missing' skipped (size + e.size) (checks + e.sigChecks) 0 (e : acc)
        missingParents :: Entry -> Bool
        missingParents e = case IM.lookup (key e) missing of
          Just n -> n /= 0
          Nothing -> not (IS.null e.parents)
        release (m, rs) cid = case entryById cid p of
          Nothing -> (m, rs)
          Just c ->
            let n = IM.findWithDefault (IS.size c.parents) cid m - 1
             in (IM.insert cid n m, if n == 0 then rs <> [c] else rs)
    key :: Entry -> Int
    key e = fromIntegral e.entryId

-- | @CTxMemPool::check@: the invariants of the pool, against the coins of
-- the chain, with the height of the next block. 'Left' names the first one
-- broken: every input spends a coin of the chain or an output of an earlier
-- entry and is marked spent by its transaction; the parents and children
-- are those the transactions say; every transaction passes
-- @CheckTxInputs@ in order; the totals and the memory are the sums of the
-- entries.
check :: UtxoView -> BlockHeight -> Pool -> Either String ()
check chain height p = do
  forM_ (entriesInOrder p) $ \e -> do
    let parentIds =
          IS.fromList
            [ fromIntegral pe.entryId
            | i <- e.tx.inputs,
              Just pe <- [lookupEntry i.outpoint.hash p]
            ]
    forM_ e.tx.inputs $ \i -> do
      case lookupEntry i.outpoint.hash p of
        Just pe -> do
          unless (fromIntegral i.outpoint.index < length pe.tx.outputs) $
            Left ("input of " <> show e.txid <> " spends no output of its parent")
          unless (pe.entryId < e.entryId) $ Left ("parent after child: " <> show e.txid)
        Nothing ->
          unless (isJust (chain i.outpoint)) $ Left ("input of " <> show e.txid <> " spends no coin")
      unless (spender i.outpoint p == Just e.txid) $
        Left ("input of " <> show e.txid <> " not marked spent by it")
    unless (parentIds == e.parents) $ Left ("parents of " <> show e.txid)
    unless (all (< fromIntegral e.entryId) (IS.toList (ancestorsOf e.tx p))) $
      Left ("ancestor after " <> show e.txid)
    let childIds = IS.fromList [fromIntegral c.entryId | s <- outputSpenders e.txid p, Just c <- [lookupEntry s p]]
    unless (childIds == e.children) $ Left ("children of " <> show e.txid)
  _ <- foldlM' checkInputs Map.empty (entriesInOrder p)
  forM_ (Map.toList p.spends) $ \(_, h) ->
    unless (member h p) $ Left ("spent by a transaction not in the pool: " <> show h)
  let es = HM.elems p.entries
  unless (p.totalSize == sum (map (.size) es)) $ Left "total size"
  unless (p.totalFee == sum (map (.fee) es)) $ Left "total fee"
  let inner = sum [e.usage + setEntryUsage * (IS.size e.parents + IS.size e.children) | e <- es]
  unless (p.cachedInnerUsage == inner) $ Left "inner usage"
  unless (IM.size p.byId == HM.size p.entries && Map.size p.byRate == HM.size p.entries) $ Left "indexes"
  where
    -- @CheckInputsAndUpdateCoins@ with the coins of the chain and of the
    -- entries before
    checkInputs :: Map.Map OutPoint (Maybe Utxo) -> Entry -> Either String (Map.Map OutPoint (Maybe Utxo))
    checkInputs overlay e = do
      let view op = fromMaybe (chain op) (Map.lookup op overlay)
      unless (isCoinbase e.tx) $
        case checkTxInputs view height e.tx of
          Left err -> Left ("CheckTxInputs of " <> show e.txid <> ": " <> show err)
          Right _ -> return ()
      let spent = foldl' (\m i -> Map.insert i.outpoint Nothing m) overlay e.tx.inputs
          made =
            foldl'
              (\m (n, o) -> Map.insert (OutPoint e.txid n) (Just (Utxo o height False)) m)
              spent
              (zip [0 ..] e.tx.outputs)
      return made
    foldlM' f = go'
      where
        go' !acc [] = Right acc
        go' !acc (x : xs) = f acc x >>= \a -> go' a xs
