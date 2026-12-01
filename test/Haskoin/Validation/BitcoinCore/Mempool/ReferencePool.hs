{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | A mempool of a few lines that answers the questions of
-- 'MempoolEngine' by brute force: the model that the relay rules are
-- tested with, apart from the engine of the library.
--
-- Clusters are found by walking the graph of spends; the chunks of a
-- cluster are found by taking, again and again, the set of the highest fee
-- rate that holds the parents of each of its transactions, among every
-- such set (exponential: for the small clusters of the tests, at most 16
-- transactions). That gives the diagram of an optimal order, which is the
-- one the node computes for clusters this small. The pool is never full: its
-- minimum fee rate is a field that a test sets, and trimming removes
-- nothing.
module Haskoin.Validation.BitcoinCore.Mempool.ReferencePool
  ( RefPool (..),
    emptyRefPool,
    refTxids,
    prioritise,
    addEntryUnchecked,
  )
where

import Data.Bits (shiftL, testBit)
import Data.Int (Int64)
import Data.List (maximumBy, sortBy)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (mapMaybe)
import Data.Ord (comparing)
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Word (Word64)
import Haskoin.Transaction.Common
import Haskoin.Validation.BitcoinCore.Mempool.Interface

data RefPool = RefPool
  { entries :: !(Map TxHash PoolEntry),
    spenders :: !(Map OutPoint TxHash),
    deltas :: !(Map TxHash Int64),
    seqNo :: !Word64,
    -- | what 'minFeeRate' answers
    minFee :: !Int64,
    -- | @-limitclustercount@
    clusterCountLimit :: !Int,
    -- | @-limitclustersize@ in weight units
    clusterWeightLimit :: !Int64
  }

emptyRefPool :: RefPool
emptyRefPool = RefPool Map.empty Map.empty Map.empty 1 0 64 (101000 * 4)

refTxids :: RefPool -> [TxHash]
refTxids p = Map.keys p.entries

-- | @prioritisetransaction@: a fee delta for an id.
prioritise :: TxHash -> Int64 -> RefPool -> RefPool
prioritise h d p =
  p
    { deltas = Map.insertWith (+) h d p.deltas,
      entries = Map.adjust (\e -> e {modifiedFee = e.modifiedFee + d}) h p.entries
    }

-- | Add an entry, as the change set does.
addEntryUnchecked :: PoolEntry -> RefPool -> RefPool
addEntryUnchecked e p =
  p
    { entries = Map.insert e.txid e p.entries,
      spenders = foldl' (\m i -> Map.insert i.outpoint e.txid m) p.spenders e.tx.inputs
    }

removeOne :: TxHash -> RefPool -> RefPool
removeOne h p = case Map.lookup h p.entries of
  Nothing -> p
  Just e ->
    p
      { entries = Map.delete h p.entries,
        spenders = foldl' (\m i -> Map.delete i.outpoint m) p.spenders e.tx.inputs,
        seqNo = p.seqNo + 1
      }

removeAll :: Set TxHash -> RefPool -> RefPool
removeAll hs p = foldl' (flip removeOne) p (Set.toList hs)

-- | The graph of a set of entries: the parents and children of each, by
-- id, among them.
data Graph = Graph
  { nodes :: !(Map TxHash PoolEntry),
    parentsOf :: !(Map TxHash (Set TxHash)),
    childrenOf :: !(Map TxHash (Set TxHash))
  }

graphOf :: Map TxHash PoolEntry -> Graph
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
staged :: RefPool -> ChangeSet -> Map TxHash PoolEntry
staged p cs =
  Map.union
    (Map.fromList [(e.txid, e) | e <- cs.additions])
    (Map.withoutKeys p.entries cs.removals)

instance MempoolEngine RefPool where
  entryByTxid p h = Map.lookup h p.entries
  entryByWtxid p w = case [e | e <- Map.elems p.entries, e.wtxid == w] of
    e : _ -> Just e
    [] -> Nothing
  spenderOf p o = Map.lookup o p.spenders
  feeDelta p h = Map.findWithDefault 0 h p.deltas
  minFeeRate _ p = (p.minFee, p)
  currentSequence p = p.seqNo
  bumpSequence p = p {seqNo = p.seqNo + 1}
  ancestorsOf p h = let g = graphOf p.entries in reach (look g.parentsOf) [h]
  descendantsOf p h = let g = graphOf p.entries in reach (look g.childrenOf) [h]
  distinctClusters p hs =
    let g = graphOf p.entries
     in Set.size (Set.fromList [Set.lookupMin (clusterIn g h) | h <- hs, Map.member h p.entries])
  poolEntries p = Map.elems p.entries
  withinClusterLimits p cs =
    let g = graphOf (staged p cs)
        touched = [clusterIn g e.txid | e <- cs.additions]
     in all ok touched
    where
      ok c =
        Set.size c <= p.clusterCountLimit
          && sum [e.adjustedWeight | h <- Set.toList c, Just e <- [Map.lookup h (staged p cs)]] <= p.clusterWeightLimit
  changeDiagrams p cs
    | not (withinClusterLimits p cs) = Left "cluster size limit exceeded"
    | otherwise =
        let main = graphOf p.entries
            new = graphOf (staged p cs)
            parentsOfAdded =
              [i.outpoint.hash | e <- cs.additions, i <- e.tx.inputs, Map.member i.outpoint.hash p.entries]
            oldClusters = Set.toList (Set.fromList [clusterIn main h | h <- Set.toList cs.removals <> parentsOfAdded])
            oldTxs = Set.unions oldClusters
            newSeeds = Set.toList (Set.difference oldTxs cs.removals) <> map (.txid) cs.additions
            newClusters = Set.toList (Set.fromList [clusterIn new h | h <- newSeeds])
            sortChunks = sortBy (flip compareRate)
         in Right
              ( sortChunks (concatMap (chunksOf main) oldClusters),
                sortChunks (concatMap (chunksOf new) newClusters)
              )
  applyChangeSet cs p = foldl' (flip addEntryUnchecked) (removeAll cs.removals p) cs.additions
  removeRecursive _ tx p
    | Map.member (txHash tx) p.entries = removeAll (descendantsOf p (txHash tx)) p
    | otherwise =
        let h = txHash tx
            children = [c | (o, c) <- Map.toList p.spenders, o.hash == h]
         in removeAll (Set.unions (map (descendantsOf p) children)) p
  removeForBlock _ txs p0 = foldl' step (p0, []) txs
    where
      step (p, removed) tx =
        let h = txHash tx
            (p1, removed1) = case Map.lookup h p.entries of
              Just e -> (removeOne h p, removed <> [e])
              Nothing -> (p, removed)
            conflicts = mapMaybe (\i -> Map.lookup i.outpoint p1.spenders) tx.inputs
            p2 = foldl' (\q c -> removeAll (descendantsOf q c) q) p1 conflicts
         in (p2 {deltas = Map.delete h p2.deltas}, removed1)
  removeForReorg f p =
    let verdicts = [(e, f e) | e <- Map.elems p.entries]
        gone = Set.unions [descendantsOf p e.txid | (e, RemoveEntry) <- verdicts]
        updated =
          foldl'
            ( \q (e, v) -> case v of
                KeepWithLockPoints lp -> q {entries = Map.adjust (\x -> x {lockPoints = lp}) e.txid q.entries}
                _ -> q
            )
            p
            verdicts
     in removeAll gone updated
  updateTransactionsFromBlock _ p = p
  expire cutoff p =
    let old = [e.txid | e <- Map.elems p.entries, e.time < cutoff]
        gone = Set.unions (map (descendantsOf p) old)
     in (removeAll gone p, Set.size gone)
  trimToSize _ p = (p, [])
