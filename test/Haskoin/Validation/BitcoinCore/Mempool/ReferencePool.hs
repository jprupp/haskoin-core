{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | A mempool of a few lines that is a 'MempoolEngine' by brute force: the
-- model that the relay rules run on beside the pool of the library, so
-- that the two can be compared step by step.
--
-- It is a map of entries. Clusters are found by walking the graph of
-- spends; the chunks of a cluster are found by taking, again and again,
-- the set of the highest fee rate that holds the parents of each of its
-- transactions, among every such set (exponential: for the small clusters
-- of the tests, at most 16 transactions). That gives the diagram of an
-- optimal order, which is the one the node computes for clusters this
-- small. A change set is the pool it was opened on, a list of additions
-- and a set of removals: every question about it builds the pool after
-- it. The pool is never full: its minimum fee rate is a field that a test
-- sets, and trimming removes nothing.
module Haskoin.Validation.BitcoinCore.Mempool.ReferencePool
  ( RefPool (..),
    RefStaged,
    emptyRefPool,
    refTxids,
    prioritise,
  )
where

import Data.Bits (shiftL, testBit)
import Data.Int (Int64)
import Data.List (maximumBy, sortBy)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Ord (comparing)
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Word (Word64)
import Haskoin.Transaction.Common
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac (FeeFrac (..))
import Haskoin.Validation.BitcoinCore.Mempool.Interface
import Haskoin.Validation.BitcoinCore.Mempool.Pool
  ( Entry (..),
    NewEntry (..),
    PoolError (..),
    PoolOptions (..),
    RemovalReason (..),
    Removed (..),
    ReorgVerdict (..),
    makeEntry,
    withLockPoints,
    withModifiedFee,
  )
import Haskoin.Validation.BitcoinCore.Mempool.TxGraph (Ref (..))
import Haskoin.Validation.BitcoinCore.Policy (FeeRate (..))

data RefPool = RefPool
  { options :: !PoolOptions,
    entries :: !(Map TxHash Entry),
    spenders :: !(Map OutPoint TxHash),
    deltas :: !(Map TxHash Int64),
    seqNo :: !Word64,
    -- | what 'getMinFee' answers
    minFee :: !Int64,
    -- | @-limitclustercount@
    clusterCountLimit :: !Int,
    -- | @-limitclustersize@ in weight units
    clusterWeightLimit :: !Int64
  }

-- | A change under evaluation: the pool, what it adds in order, and what
-- it removes.
data RefStaged = RefStaged
  { base :: !RefPool,
    additions :: ![Entry],
    removals :: !(Map TxHash Entry)
  }

emptyRefPool :: PoolOptions -> RefPool
emptyRefPool o = RefPool o Map.empty Map.empty Map.empty 1 0 64 (101000 * 4)

refTxids :: RefPool -> [TxHash]
refTxids p = Map.keys p.entries

-- | @prioritisetransaction@: a fee delta for an id.
prioritise :: TxHash -> Int64 -> RefPool -> RefPool
prioritise h d p =
  p
    { deltas = Map.insertWith (+) h d p.deltas,
      entries = Map.adjust (\e -> withModifiedFee (e.modifiedFee + d) e) h p.entries
    }

addEntryUnchecked :: Entry -> RefPool -> RefPool
addEntryUnchecked e p =
  p
    { entries = Map.insert e.txid e p.entries,
      spenders = foldl' (\m i -> Map.insert i.outpoint e.txid m) p.spenders e.tx.inputs
    }

-- | Remove these, by id; each takes a sequence number.
removeAll :: RemovalReason -> Set TxHash -> RefPool -> (RefPool, [Removed])
removeAll why hs p0 = foldl' one (p0, []) (Set.toAscList hs)
  where
    one (p, out) h = case Map.lookup h p.entries of
      Nothing -> (p, out)
      Just e ->
        ( p
            { entries = Map.delete h p.entries,
              spenders = foldl' (\m i -> Map.delete i.outpoint m) p.spenders e.tx.inputs,
              seqNo = p.seqNo + 1
            },
          out <> [Removed e why p.seqNo]
        )

-- | The graph of a set of entries: the parents and children of each, by
-- id, among them.
data Graph = Graph
  { nodes :: !(Map TxHash Entry),
    parentsOf :: !(Map TxHash (Set TxHash)),
    childrenOf :: !(Map TxHash (Set TxHash))
  }

graphOf :: Map TxHash Entry -> Graph
graphOf nodes = Graph nodes parentsOf childrenOf
  where
    parentsOf =
      Map.map (\e -> Set.fromList [i.outpoint.hash | i <- e.tx.inputs, Map.member i.outpoint.hash nodes]) nodes
    childrenOf =
      Map.unionWith
        Set.union
        (Map.map (const Set.empty) nodes)
        (Map.fromListWith Set.union [(par, Set.singleton c) | (c, ps) <- Map.toList parentsOf, par <- Set.toList ps])

-- | Every node reachable from these by a step function, them included.
reach :: (TxHash -> Set TxHash) -> [TxHash] -> Set TxHash
reach next = go Set.empty
  where
    go seen [] = seen
    go seen (h : hs)
      | Set.member h seen = go seen hs
      | otherwise = go (Set.insert h seen) (Set.toList (next h) <> hs)

clusterIn :: Graph -> TxHash -> Set TxHash
clusterIn g h = reach (\x -> Set.union (look g.parentsOf x) (look g.childrenOf x)) [h]

look :: Map TxHash (Set TxHash) -> TxHash -> Set TxHash
look m h = Map.findWithDefault Set.empty h m

-- | The chunks of a cluster, by repeated choice of the closed set of the
-- best fee rate (of the smallest size among equals).
chunksOf :: Graph -> Set TxHash -> [FeeFrac]
chunksOf g cluster = go cluster
  where
    go left
      | Set.null left = []
      | otherwise =
          let items = Set.toList left
              n = length items
              closed s = all (\h -> Set.isSubsetOf (Set.intersection (look g.parentsOf h) left) s) (Set.toList s)
              candidates
                | n <= 16 =
                    [ s
                    | m <- [1 .. (1 `shiftL` n) - 1 :: Int],
                      let s = Set.fromList [h | (k, h) <- zip [0 ..] items, testBit m k],
                      closed s
                    ]
                | otherwise = [Set.intersection left (reach (look g.parentsOf) [h]) | h <- items]
              members s = [e | h <- Set.toList s, Just e <- [Map.lookup h g.nodes]]
              rate s = FeeFrac (sum (map (.modifiedFee) (members s))) (sum (map (.adjustedWeight) (members s)))
              better a b = case compareRate (rate a) (rate b) of
                EQ -> comparing (negate . Set.size) a b
                o -> o
              best = maximumBy better candidates
           in rate best : go (Set.difference left best)

compareRate :: FeeFrac -> FeeFrac -> Ordering
compareRate a b = compare (toInteger a.fee * toInteger b.size) (toInteger b.fee * toInteger a.size)

-- | The pool after a change, as a map of entries.
after :: RefStaged -> Map TxHash Entry
after c =
  Map.union
    (Map.fromList [(e.txid, e) | e <- c.additions])
    (Map.withoutKeys c.base.entries (Map.keysSet c.removals))

entriesOf :: RefPool -> Set TxHash -> [Entry]
entriesOf p hs = [e | h <- Set.toAscList hs, Just e <- [Map.lookup h p.entries]]

descendantIds :: RefPool -> [TxHash] -> Set TxHash
descendantIds p = reach (look (graphOf p.entries).childrenOf)

withinLimits :: RefStaged -> Bool
withinLimits c = all ok [clusterIn g e.txid | e <- c.additions]
  where
    pool = after c
    g = graphOf pool
    ok cl =
      Set.size cl <= c.base.clusterCountLimit
        && sum [fromIntegral e.adjustedWeight | h <- Set.toList cl, Just e <- [Map.lookup h pool]]
          <= c.base.clusterWeightLimit

instance MempoolEngine RefPool where
  type Staged RefPool = RefStaged
  poolOptions p = p.options
  lookupTxid h p = Map.lookup h p.entries
  lookupWtxid w p = case [e | e <- Map.elems p.entries, e.wtxid == w] of
    e : _ -> Just e
    [] -> Nothing
  spender o p = Map.lookup o p.spenders >>= (`Map.lookup` p.entries)
  applyDelta h p = Map.findWithDefault 0 h p.deltas
  getMinFee _ p = (FeeRate p.minFee, p)
  sequenceNumber p = p.seqNo
  nextSequence p = (p.seqNo, p {seqNo = p.seqNo + 1})
  ancestors e p =
    entriesOf p (Set.delete e.txid (reach (look (graphOf (Map.insert e.txid e p.entries)).parentsOf) [e.txid]))
  descendants e p = entriesOf p (descendantIds p [e.txid])
  uniqueClusterCount es p =
    let g = graphOf p.entries
     in Set.size (Set.fromList [Set.lookupMin (clusterIn g e.txid) | e <- es, Map.member e.txid p.entries])
  entryAll p = Map.elems p.entries
  openChangeSet p = RefStaged p [] Map.empty
  basePool c = c.base
  stageAddition n c
    | Map.member h c.base.entries || any (\a -> a.txid == h) c.additions = Left (DuplicateTransaction h)
    | otherwise = Right (e, c {additions = c.additions <> [e]})
    where
      h = txHash n.tx
      e = makeEntry c.base.options.bytesPerSigOp (Map.findWithDefault 0 h c.base.deltas) (Ref 0) n
  stageRemoval e c = c {removals = Map.insert e.txid e c.removals}
  checkLimits c = (withinLimits c, c)
  stagedAncestors e c = ancestors e c.base
  chunksForRbf c
    | not (withinLimits c) = (Left ClusterLimitExceeded, c)
    | otherwise =
        let p = c.base
            main = graphOf p.entries
            new = graphOf (after c)
            gone = Map.keysSet c.removals
            parentsOfAdded =
              [i.outpoint.hash | e <- c.additions, i <- e.tx.inputs, Map.member i.outpoint.hash p.entries]
            oldClusters = Set.toList (Set.fromList [clusterIn main h | h <- Set.toList gone <> parentsOfAdded])
            oldTxs = Set.unions oldClusters
            newSeeds = Set.toList (Set.difference oldTxs gone) <> map (.txid) c.additions
            newClusters = Set.toList (Set.fromList [clusterIn new h | h <- newSeeds])
            sortChunks = sortBy (flip compareRate)
         in ( Right
                ( sortChunks (concatMap (chunksOf main) oldClusters),
                  sortChunks (concatMap (chunksOf new) newClusters)
                ),
              c
            )
  getMinFeeStaged now c = let (r, p) = getMinFee now c.base in (r, c {base = p})
  applyChangeSet c =
    let (p, out) = removeAll Replaced (Map.keysSet c.removals) c.base
     in (foldl' (flip addEntryUnchecked) p c.additions, out)
  removeRecursive tx why p
    | Map.member h p.entries = removeAll why (descendantIds p [h]) p
    | otherwise = removeAll why (descendantIds p [c | (o, c) <- Map.toList p.spenders, o.hash == h]) p
    where
      h = txHash tx
  removeForBlock _ txs p0 = foldl' step (p0, []) txs
    where
      step (p, out) tx =
        let h = txHash tx
            (p1, own) = removeAll InBlock (Set.singleton h) p
            conflicts = [c | i <- tx.inputs, Just c <- [Map.lookup i.outpoint p1.spenders]]
            (p2, lost) = removeAll Conflict (descendantIds p1 conflicts) p1
         in (p2 {deltas = Map.delete h p2.deltas}, out <> own <> lost)
  removeForReorg f p =
    let verdicts = [(e, f e) | e <- Map.elems p.entries]
        gone = descendantIds p [e.txid | (e, ReorgRemove) <- verdicts]
        updated =
          foldl'
            ( \q (e, v) -> case v of
                ReorgUpdate lp -> q {entries = Map.adjust (withLockPoints lp) e.txid q.entries}
                _ -> q
            )
            p
            verdicts
     in removeAll Reorg gone updated
  updateTransactionsFromBlock _ p = (p, [])
  expire cutoff p = removeAll Expiry (descendantIds p [e.txid | e <- Map.elems p.entries, e.time < cutoff]) p
  trimToSize _ p = (p, [], [])
