{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.TxGraph
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The graph of the transactions of a mempool, with their fees, sizes and
-- dependencies, cut into clusters that are each kept in mining order: a
-- port of @txgraph.h@ and @txgraph.cpp@ of Bitcoin Core 32.1. It knows
-- nothing of Bitcoin: a transaction is a handle, a t'Ref', with a fee, a size and
-- a key that orders it among equals.
--
-- = What it keeps
--
-- * The /clusters/: the connected components of the graph. A cluster holds
--   at most 64 transactions and at most a set size; a graph in which some
--   component would be larger is /oversized/, and answers few questions
--   until it is trimmed or the change is given up.
-- * For each cluster a /linearization/ ("…Mempool.Linearize") and its
--   /quality/: whether the order is known to be the best, good enough, or
--   still to compute.
-- * The chunk index of the main graph: every chunk of every cluster,
--   from the one a miner takes first to the one a full mempool evicts
--   first. Mining walks it forwards, with a t'BlockBuilder', and eviction takes
--   its last entry ('getWorstMainChunk').
-- * Two /levels/: the main graph and, while a change is under evaluation,
--   a staging graph that is the main graph with that change. Staging
--   copies only the clusters it touches. It is committed or aborted.
--
-- = A value, with the laziness of the node
--
-- The node computes nothing before it is asked: removals and dependencies
-- are queued, clusters are split, merged and ordered when a question needs
-- them. This port does the same, in the same order, because two things
-- that the mempool shows depend on it: the memory it counts, and the
-- moment at which the generator is drawn from. So every question returns
-- the graph with what it computed: keep that graph to keep the work. To
-- drop it changes no answer, only repeats the work at the next question.
--
-- The graph is a persistent value: a copy costs nothing, an older value
-- stays valid, and a change costs the logarithm of the size of the pool
-- outside the clusters it touches.
--
-- = Where this port differs from the node
--
-- * A t'Ref' is a number that is never used again, where the node moves
--   its entries to fill holes. Nothing that the node documents depends on
--   those positions, with one exception: 'trim' breaks ties between
--   transactions of equal chunk fee rate and size by them, through the
--   heap of the C++ library. Here the older transaction wins such a tie.
-- * The order of transactions in a list that the node calls unspecified
--   (ancestors, descendants, what 'trim' removed) is the order of this
--   port, not that of the node.
-- * The order of equal transactions is given by a key with an 'Ord'
--   instance, where the node takes a function (@fallback_order@): the
--   mempool gives the transaction id.
-- * The node seeds its generator at random. Here the seed is an argument
--   of 'newTxGraph'. It decides the order of a cluster only when that
--   order could not be proved best within the budget (see
--   "…Mempool.Linearize").
-- * A block builder is a value taken from the graph: it does not lock it.
--
-- Everything else is the behaviour of the node, function by function. The
-- names of the node are in the comments.
module Haskoin.Validation.BitcoinCore.Mempool.TxGraph
  ( -- * Graphs
    TxGraph,
    Ref (..),
    Level (..),
    maxClusterCountLimit,
    newTxGraph,

    -- * Changes
    addTransaction,
    removeTransaction,
    unlinkRef,
    addDependency,
    setTransactionFee,
    doWork,
    trim,

    -- * Staging
    startStaging,
    abortStaging,
    commitStaging,
    haveStaging,

    -- * Questions
    isOversized,
    exists,
    getIndividualFeerate,
    getMainChunkFeerate,
    getCluster,
    getAncestors,
    getDescendants,
    getAncestorsUnion,
    getDescendantsUnion,
    getTransactionCount,
    compareMainOrder,
    countDistinctClusters,
    getMainStagingDiagrams,
    getWorstMainChunk,
    getMainMemoryUsage,
    makeAllAcceptable,

    -- * Mining order
    BlockBuilder,
    getBlockBuilder,
    builderCurrentChunk,
    builderInclude,
    builderSkip,

    -- * Consistency
    sanityCheck,
  )
where

import Control.Monad (ap, forM, forM_, liftM, unless, when)
import Data.Int (Int32, Int64)
import Data.IntMap.Strict (IntMap)
import Data.IntMap.Strict qualified as IM
import Data.IntSet (IntSet)
import Data.IntSet qualified as IS
import Data.List (sortBy, sortOn)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as M
import Data.Maybe (fromMaybe, isJust, isNothing, mapMaybe)
import Data.Set qualified as S
import Data.Vector.Unboxed qualified as VU
import Data.Word (Word64)
import Haskoin.Validation.BitcoinCore.Mempool.BitSet (BitSet)
import Haskoin.Validation.BitcoinCore.Mempool.BitSet qualified as BS
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
import Haskoin.Validation.BitcoinCore.Mempool.Linearize
  ( DepGraph,
    SetInfo (..),
    chunkLinearization,
    chunkLinearizationInfo,
    emptyDepGraph,
    findConnectedComponent,
    isAcyclic,
    isConnected,
    linearize,
    postLinearize,
  )
import Haskoin.Validation.BitcoinCore.Mempool.Linearize qualified as L
import Haskoin.Validation.BitcoinCore.Mempool.Random

-- | @TxGraph::Ref@: the handle of a transaction in a graph. The number is
-- given by 'addTransaction' and never given again.
newtype Ref = Ref Int
  deriving (Eq, Ord, Show)

-- | @TxGraph::Level@.
data Level
  = -- | the staging graph when there is one, the main graph otherwise
    Top
  | -- | the main graph
    Main
  deriving (Eq, Show)

-- | @MAX_CLUSTER_COUNT_LIMIT@: the most transactions that a cluster can
-- hold, whatever the settings.
maxClusterCountLimit :: Int
maxClusterCountLimit = 64

-- | @QualityLevel@, in the order of the node.
data Quality
  = -- | one transaction that is over the size limit by itself
    OversizedSingleton
  | -- | may be several components, and its order may not put parents first
    NeedsSplitFix
  | -- | may be several components
    NeedsSplit
  | -- | its order may not put parents first
    NeedsFix
  | -- | changed since it was ordered
    NeedsRelinearize
  | -- | ordered with the least work asked for, not known to be the best
    Acceptable
  | -- | its order is known to be the best
    Optimal
  deriving (Eq, Ord, Enum, Bounded, Show)

-- | The two implementations of @Cluster@: one transaction
-- (@SingletonClusterImpl@), where no graph is kept, or any number
-- (@GenericClusterImpl@).
data Body
  = -- | the transaction, or -1 for none, and its fee and size
    Singleton !Int !FeeFrac
  | -- | the graph, the transaction of each position (-1 for a hole) and
    -- the linearization
    Generic !DepGraph !(VU.Vector Int) !(VU.Vector Int)

-- | @Cluster@. The sequence number names it.
data Cluster = Cluster
  { sequence :: !Int,
    quality :: !Quality,
    body :: !Body
  }

isPresent :: Locator -> Bool
isPresent loc = case loc of
  Present _ _ -> True
  _ -> False

-- | @Locator@: where a transaction is at one level.
data Locator
  = -- | not at this level; in staging, as in the main graph
    Missing
  | -- | in the main graph and removed in staging
    Removed
  | -- | in a cluster, at a position
    Present !Int !Int
  deriving (Eq, Show)

-- | The place of a chunk in mining order (@CompareMainTransactions@): by
-- fee rate from the best, then by the size of the chunks of that rate up
-- to it in its cluster, then by the last key of the chunk. The cluster
-- and the position of its last transaction end the comparison of entries
-- of one cluster.
data ChunkKey k = ChunkKey !FeeFrac !Int32 !k !Int !Int

instance (Ord k) => Eq (ChunkKey k) where
  a == b = compare a b == EQ

instance (Ord k) => Ord (ChunkKey k) where
  compare (ChunkKey fa pa ka ca la) (ChunkKey fb pb kb cb lb) =
    compareByRatio fb fa
      <> compare pa pb
      <> (if ca == cb then compare la lb else compare ka kb <> compare ca cb)

-- | @ChunkData@: the last transaction of a chunk and the number of its
-- transactions, or -1 for a chunk of one that ends its cluster.
data ChunkData = ChunkData !Int !Int

-- | @Entry@: what the graph knows of a transaction outside its cluster.
data Entry k = Entry
  { key :: !k,
    -- | whether the handle is alive (@m_ref@)
    linked :: !Bool,
    locMain :: !Locator,
    locStaging :: !Locator,
    chunkFeerate :: !FeeFrac,
    prefixSize :: !Int32,
    linIndex :: !Int,
    maxFallback :: !Int,
    -- | its entry in the chunk index, when it ends a chunk
    chunkKey :: !(Maybe (ChunkKey k))
  }

-- | @GroupEntry@: clusters that pending dependencies will merge, with
-- those dependencies as parent and child.
data Group = Group
  { members :: ![Int],
    deps :: ![(Int, Int)]
  }

-- | @ClusterSet@: one level.
data ClusterSet = ClusterSet
  { clusters :: !(IntMap Cluster),
    -- | the clusters of each quality (@m_clusters@)
    queues :: !(IntMap IntSet),
    toRemove :: ![Int],
    depsToAdd :: ![(Int, Int)],
    groupData :: !(Maybe [Group]),
    removed :: ![Int],
    txCount :: !Int,
    txCountOversized :: !Int,
    oversized :: !(Maybe Bool),
    -- | the memory of the clusters, as the node counts it
    usage :: !Int
  }

emptyClusterSet :: ClusterSet
emptyClusterSet =
  ClusterSet
    { clusters = IM.empty,
      queues = IM.empty,
      toRemove = [],
      depsToAdd = [],
      groupData = Just [],
      removed = [],
      txCount = 0,
      txCountOversized = 0,
      oversized = Just False,
      usage = 0
    }

-- | @TxGraphImpl@.
data TxGraph k = TxGraph
  { rng :: !Rng,
    maxCount :: !Int,
    maxSize :: !Word64,
    acceptable :: !Word64,
    mainSet :: !ClusterSet,
    stagingSet :: !(Maybe ClusterSet),
    nextSequence :: !Int,
    nextIndex :: !Int,
    chunkIndex :: !(Map (ChunkKey k) ChunkData),
    entries :: !(IntMap (Entry k)),
    unlinked :: ![Int]
  }

-- | The computations on a graph: a function from the graph before to a
-- result and the graph after. It does what a state monad would, written
-- out so that the library needs no monad transformer.
newtype G k a = G (TxGraph k -> (a, TxGraph k))

instance Functor (G k) where
  fmap = liftM

instance Applicative (G k) where
  pure a = G (\s -> (a, s))
  (<*>) = ap

instance Monad (G k) where
  G f >>= k = G $ \s -> case f s of
    (a, s') -> case k a of
      G g -> g s'

-- | A step that reads and changes the state.
state :: (TxGraph k -> (a, TxGraph k)) -> G k a
state = G

-- | A part of the state.
gets :: (TxGraph k -> a) -> G k a
gets f = G (\s -> (f s, s))

-- | Change the state, forcing the new one.
modify' :: (TxGraph k -> TxGraph k) -> G k ()
modify' f = G (\s -> let !s' = f s in ((), s'))

-- | @MakeTxGraph@: an empty graph with a limit on the transactions of a
-- cluster (taken between 1 and 64), a limit on the sum of their sizes, the
-- work after which the order of a cluster is taken as acceptable, and the
-- seed of the generator.
newTxGraph :: Int -> Word64 -> Word64 -> Word64 -> TxGraph k
newTxGraph count size cost seed =
  TxGraph
    { rng = newRng seed,
      maxCount = max 1 (min maxClusterCountLimit count),
      maxSize = size,
      acceptable = cost,
      mainSet = emptyClusterSet,
      stagingSet = Nothing,
      nextSequence = 0,
      nextIndex = 0,
      chunkIndex = M.empty,
      entries = IM.empty,
      unlinked = []
    }

-- ---------------------------------------------------------------------------
-- Clusters

clusterTxCount :: Cluster -> Int
clusterTxCount c = case c.body of
  Singleton idx _ -> if idx >= 0 then 1 else 0
  Generic _ _ lin -> VU.length lin

clusterTotalSize :: Cluster -> Word64
clusterTotalSize c = case c.body of
  Singleton idx f -> if idx >= 0 then fromIntegral f.size else 0
  Generic g _ lin -> VU.foldl' (\acc i -> acc + fromIntegral (L.feeRate g i).size) 0 lin

-- | The transaction at a position of a generic cluster. The mapping has an
-- entry for every position below the range of the graph, and every caller
-- passes a position of the graph (of its linearization, of a chunk, of a
-- component): a position past the mapping is a broken invariant, which
-- raises an error where -1 would have read as a hole.
mappingAt :: VU.Vector Int -> Int -> Int
mappingAt mapping pos = case mapping VU.!? pos of
  Just idx -> idx
  Nothing -> error ("TxGraph: the position " <> show pos <> " is past the mapping of " <> show (VU.length mapping))
{-# INLINE mappingAt #-}

-- | A lookup in a map that the caller has filled with every key it asks
-- for: a missing key raises an error that names the function, where a
-- default would have stood for a transaction or a count that is not there.
known :: String -> Int -> IntMap a -> a
known what k m = case IM.lookup k m of
  Just v -> v
  Nothing -> error (what <> ": no entry for " <> show k)
{-# INLINE known #-}

-- | The transactions of a cluster in its order, each with its position.
clusterTxs :: Cluster -> [(Int, Int)]
clusterTxs c = case c.body of
  Singleton idx _ -> [(0, idx) | idx >= 0]
  Generic _ mapping lin -> [(pos, mappingAt mapping pos) | pos <- VU.toList lin]

-- | @GetClusterEntry@.
clusterEntryAt :: Cluster -> Int -> Int
clusterEntryAt c pos = case c.body of
  Singleton idx _ -> idx
  Generic _ mapping _ -> mappingAt mapping pos

clusterFeerateAt :: Cluster -> Int -> FeeFrac
clusterFeerateAt c pos = case c.body of
  Singleton _ f -> f
  Generic g _ _ -> L.feeRate g pos

-- | @AppendChunkFeerates@.
clusterChunkFeerates :: Cluster -> [FeeFrac]
clusterChunkFeerates c = case c.body of
  Singleton idx f -> [f | idx >= 0]
  Generic g _ lin -> chunkLinearization g (VU.toList lin)

mallocUsage :: Int -> Int
mallocUsage alloc
  | alloc <= 0 = 0
  | otherwise = ((alloc + 31) `div` 16) * 16

-- | @TotalMemoryUsage@ on 64-bit Linux, where a singleton is an object of
-- 48 bytes, a generic cluster one of 104 with three vectors of 4, 4 and
-- 32 bytes an element, and the pointer that owns either takes 8.
clusterMemory :: Cluster -> Int
clusterMemory c = case c.body of
  Singleton _ _ -> mallocUsage 48 + 8
  Generic g mapping lin ->
    mallocUsage (4 * VU.length mapping)
      + mallocUsage (4 * VU.length lin)
      + mallocUsage (L.depGraphBytes g)
      + mallocUsage 104
      + 8

isAcceptable :: Cluster -> Bool
isAcceptable c = c.quality == Acceptable || c.quality == Optimal

isTopological :: Cluster -> Bool
isTopological c = c.quality /= NeedsFix && c.quality /= NeedsSplitFix

needsSplitting :: Cluster -> Bool
needsSplitting c = c.quality == NeedsSplit || c.quality == NeedsSplitFix

-- ---------------------------------------------------------------------------
-- Access to the state

topLevel :: G k Int
topLevel = gets (\g -> if isJust g.stagingSet then 1 else 0)

specifiedLevel :: Level -> G k Int
specifiedLevel Main = pure 0
specifiedLevel Top = topLevel

getSet :: Int -> G k ClusterSet
getSet level = gets $ \g -> case g.stagingSet of
  _ | level == 0 -> g.mainSet
  Just s -> s
  -- the node only assumes that the staging set is there
  Nothing -> error "getSet: the staging level, with no staging set"

modifySet :: Int -> (ClusterSet -> ClusterSet) -> G k ()
modifySet level f = modify' $ \g -> case g.stagingSet of
  _ | level == 0 -> g {mainSet = f g.mainSet}
  Just s -> g {stagingSet = Just (f s)}
  Nothing -> error "modifySet: the staging level, with no staging set"

getEntry :: Int -> G k (Maybe (Entry k))
getEntry idx = gets (IM.lookup idx . (.entries))

modifyEntry :: Int -> (Entry k -> Entry k) -> G k ()
modifyEntry idx f = modify' (\g -> g {entries = IM.adjust f idx g.entries})

locatorAt :: Int -> Entry k -> Locator
locatorAt level e = if level == 0 then e.locMain else e.locStaging

setLocator :: Int -> Locator -> Entry k -> Entry k
setLocator level loc e = if level == 0 then e {locMain = loc} else e {locStaging = loc}

lookupCluster :: Int -> Int -> G k (Maybe Cluster)
lookupCluster level sq = IM.lookup sq . (.clusters) <$> getSet level

-- | @InsertCluster@, or the replacement of a cluster by its new state:
-- keeps the lists by quality and the memory count.
putCluster :: Int -> Cluster -> G k ()
putCluster level c = modifySet level $ \s ->
  let old = IM.lookup c.sequence s.clusters
      queues1 = case old of
        Just o | o.quality /= c.quality -> IM.adjust (IS.delete c.sequence) (fromEnum o.quality) s.queues
        _ -> s.queues
      queues2 = IM.insertWith IS.union (fromEnum c.quality) (IS.singleton c.sequence) queues1
   in s
        { clusters = IM.insert c.sequence c s.clusters,
          queues = queues2,
          usage = s.usage - maybe 0 clusterMemory old + clusterMemory c
        }

-- | @DeleteCluster@.
deleteCluster :: Int -> Int -> G k ()
deleteCluster level sq = modifySet level $ \s ->
  case IM.lookup sq s.clusters of
    Nothing -> s
    Just o ->
      s
        { clusters = IM.delete sq s.clusters,
          queues = IM.adjust (IS.delete sq) (fromEnum o.quality) s.queues,
          usage = s.usage - clusterMemory o
        }

-- | The last cluster of a quality, as the node takes the back of its
-- vector.
queueBack :: Int -> Quality -> G k (Maybe Int)
queueBack level q = do
  s <- getSet level
  pure (IM.lookup (fromEnum q) s.queues >>= fmap fst . IS.maxView)

queueOf :: ClusterSet -> Quality -> [Int]
queueOf s q = maybe [] IS.toAscList (IM.lookup (fromEnum q) s.queues)

newSequence :: G k Int
newSequence = state (\g -> (g.nextSequence, g {nextSequence = g.nextSequence + 1}))

-- | @FindClusterAndLevel@: the cluster a transaction is in at a level,
-- with its position and the level at which that cluster is kept.
findClusterAndLevel :: Int -> Int -> G k (Maybe (Int, Int, Int))
findClusterAndLevel idx level = do
  me <- getEntry idx
  pure $ case me of
    Nothing -> Nothing
    Just e -> go e level
  where
    go e l
      | l < 0 = Nothing
      | otherwise = case locatorAt l e of
          Missing -> go e (l - 1)
          Removed -> Nothing
          Present sq pos -> Just (sq, pos, l)

findCluster :: Int -> Int -> G k (Maybe Int)
findCluster idx level = fmap (\(sq, _, _) -> sq) <$> findClusterAndLevel idx level

-- | The level at which a cluster is kept (@GetLevel@).
clusterLevel :: Int -> G k Int
clusterLevel sq = gets $ \g -> case g.stagingSet of
  Just s | IM.member sq s.clusters -> 1
  _ -> 0

fallbackOrder :: (Ord k) => IntMap (Entry k) -> Int -> Int -> Ordering
fallbackOrder es a b = case (IM.lookup a es, IM.lookup b es) of
  (Just ea, Just eb) -> compare ea.key eb.key
  -- the transactions of a cluster are entries of the graph
  _ -> error ("fallbackOrder: no entry for " <> show (a, b))

-- ---------------------------------------------------------------------------
-- The chunk index

-- | @ClearChunkData@.
clearChunkData :: (Ord k) => Int -> G k ()
clearChunkData idx = modify' $ \g ->
  case IM.lookup idx g.entries >>= (.chunkKey) of
    Nothing -> g
    Just ck ->
      g
        { chunkIndex = M.delete ck g.chunkIndex,
          entries = IM.adjust (\e -> e {chunkKey = Nothing}) idx g.entries
        }

-- | @CreateChunkData@, from what the entry holds.
createChunkData :: (Ord k) => Int -> Int -> Int -> G k ()
createChunkData sq idx count = modify' $ \g ->
  case IM.lookup idx g.entries of
    Nothing -> g
    Just e ->
      let maxKey = maybe e.key (.key) (IM.lookup e.maxFallback g.entries)
          ck = ChunkKey e.chunkFeerate e.prefixSize maxKey sq e.linIndex
       in g
            { chunkIndex = M.insert ck (ChunkData idx count) g.chunkIndex,
              entries = IM.insert idx e {chunkKey = Just ck} g.entries
            }

-- | @RemoveChunkData@: drops the index entries of a cluster.
removeChunkData :: (Ord k) => Cluster -> G k ()
removeChunkData c = forM_ (clusterTxs c) $ \(_, idx) -> clearChunkData idx

-- | @Updated@: writes to the entries where the transactions of a cluster
-- are, and for an ordered cluster of the main graph its chunks.
updated :: (Ord k) => Int -> Cluster -> G k ()
updated level c = do
  let txs = clusterTxs c
  forM_ txs $ \(pos, idx) -> do
    when (level == 0) (clearChunkData idx)
    modifyEntry idx (setLocator level (Present c.sequence pos))
  when (level == 0 && isAcceptable c) $ case c.body of
    Singleton idx f -> when (idx >= 0) $ do
      modifyEntry idx $ \e ->
        e {linIndex = 0, chunkFeerate = f, prefixSize = f.size, maxFallback = idx}
      createChunkData c.sequence idx (-1)
    Generic g mapping lin -> do
      es <- gets (.entries)
      let chunks = chunkLinearizationInfo g (VU.toList lin)
          numChunks = length chunks
          at pos = mappingAt mapping pos
          go _ _ _ [] = pure ()
          go !chunkNo !linPos equalRate ((chunk :: SetInfo) : rest) = do
            let count = BS.count chunk.transactions
                equalRate'
                  | ratioLT chunk.feerate equalRate = chunk.feerate
                  | otherwise = addFeeFrac equalRate chunk.feerate
                maxElement = case map at (BS.toList chunk.transactions) of
                  [] -> -1
                  (x : xs) -> foldl' (\best i -> if fallbackOrder es i best == GT then i else best) x xs
                positions = VU.toList (VU.take count (VU.drop linPos lin))
            forM_ (zip [linPos ..] positions) $ \(li, pos) ->
              modifyEntry (at pos) $ \e ->
                e
                  { linIndex = li,
                    chunkFeerate = chunk.feerate,
                    prefixSize = equalRate'.size,
                    maxFallback = maxElement
                  }
            case reverse positions of
              (lastPos : _) ->
                createChunkData
                  c.sequence
                  (at lastPos)
                  (if count == 1 && chunkNo + 1 == numChunks then -1 else count)
              [] -> pure ()
            go (chunkNo + 1) (linPos + count) equalRate' rest
      go (0 :: Int) (0 :: Int) emptyFeeFrac chunks

-- | @ClearLocator@: a transaction leaves a level.
clearLocator :: (Ord k) => Int -> Int -> Bool -> G k ()
clearLocator level idx oversizedTx = do
  me <- getEntry idx
  top <- topLevel
  forM_ me $ \e -> do
    let below = level > 0 && case e.locMain of
          Present _ _ -> True
          _ -> False
        over = if oversizedTx then 1 else 0
    if below
      then do
        modifyEntry idx (setLocator level Removed)
        modifySet level (\s -> s {removed = idx : s.removed})
      else modifyEntry idx (setLocator level Missing)
    modifySet level (\s -> s {txCount = s.txCount - 1, txCountOversized = s.txCountOversized - over})
    when (level == 0 && top == 1) $ case e.locStaging of
      Removed -> modifyEntry idx (setLocator 1 Missing)
      Present _ _ -> pure ()
      Missing -> modifySet 1 (\s -> s {txCount = s.txCount - 1, txCountOversized = s.txCountOversized - over})
    when (level == 0) (clearChunkData idx)

-- ---------------------------------------------------------------------------
-- Removals, splits, merges

-- | @Compact@: forgets the entries whose handle is gone, once nothing
-- queued names them.
compact :: G k ()
compact = modify' $ \g ->
  if setBusy g.mainSet || maybe False setBusy g.stagingSet || null g.unlinked
    then g
    else
      let gone i = maybe True entryGone (IM.lookup i g.entries)
       in g
            { entries = foldl' (flip IM.delete) g.entries (filter gone g.unlinked),
              unlinked = filter (not . gone) g.unlinked
            }

-- | Whether a level has queued work that names entries.
setBusy :: ClusterSet -> Bool
setBusy s = not (null s.depsToAdd && null s.toRemove && null s.removed)

-- | Whether an entry is in no cluster.
entryGone :: Entry k -> Bool
entryGone e = not (isPresent e.locMain || isPresent e.locStaging)

-- | @PullIn@: a copy in staging of a cluster of the main graph, or the
-- cluster itself when it is in staging already.
pullIn :: (Ord k) => Int -> Int -> G k Int
pullIn sq level
  | level /= 0 = pure sq
  | otherwise = do
      makeAcceptable sq 0
      mc <- lookupCluster 0 sq
      case mc of
        Nothing -> pure sq
        Just c -> do
          -- @CopyToStaging@
          sq' <- newSequence
          let copy = c {sequence = sq'}
          putCluster 1 copy
          updated 1 copy
          pure sq'

-- | @Cluster::ApplyRemovals@ for the transactions of one cluster.
clusterApplyRemovals :: (Ord k) => Int -> Cluster -> [Int] -> G k ()
clusterApplyRemovals level c idxs = case c.body of
  Singleton idx _ -> when (idx >= 0 && idx `elem` idxs) $ do
    clearLocator level idx (c.quality == OversizedSingleton)
    putCluster level c {quality = NeedsSplit, body = Singleton (-1) emptyFeeFrac}
  Generic g mapping lin -> do
    es <- gets (.entries)
    let here idx = case locatorAt level <$> IM.lookup idx es of
          Just (Present sq pos) | sq == c.sequence -> Just (idx, pos)
          _ -> Nothing
        found = mapMaybe here idxs
        todo = BS.fromList (map snd found)
    unless (null found) $ do
      forM_ found $ \(idx, _) -> do
        when (level == 0) $ modifyEntry idx (\e -> e {linIndex = -1})
        clearLocator level idx (c.quality == OversizedSingleton)
      let g' = L.removeTransactions todo g
          mapping' =
            VU.take (L.positionRange g') $
              VU.imap (\i m -> if BS.member i todo then -1 else m) mapping
          lin' = VU.filter (\pos -> not (BS.member pos todo)) lin
          c' =
            c
              { quality = if isTopological c then NeedsSplit else NeedsSplitFix,
                body = Generic g' mapping' lin'
              }
      putCluster level c'
      updated level c'

-- | @ApplyRemovals@: applies the queued removals of every level up to
-- one.
applyRemovals :: (Ord k) => Int -> G k ()
applyRemovals upTo = do
  forM_ [0 .. upTo] $ \level -> do
    s <- getSet level
    unless (null s.toRemove) $ do
      when (level == 1) $ forM_ s.toRemove $ \idx -> do
        found <- findClusterAndLevel idx level
        forM_ found $ \(sq, _, clevel) -> pullIn sq clevel
      es <- gets (.entries)
      let byCluster =
            IM.fromListWith
              (++)
              [ (sq, [idx])
              | idx <- s.toRemove,
                Just (Present sq _) <- [locatorAt level <$> IM.lookup idx es]
              ]
      forM_ (IM.toAscList byCluster) $ \(sq, idxs) -> do
        mc <- lookupCluster level sq
        forM_ mc $ \c -> clusterApplyRemovals level c idxs
      modifySet level (\s' -> s' {toRemove = []})
  compact

-- | @Cluster::Split@ and the deletion that follows it: cuts a cluster
-- that needs it into its components.
splitCluster :: (Ord k) => Int -> Int -> G k ()
splitCluster sq level = do
  applyRemovals level
  mc <- lookupCluster level sq
  forM_ mc $ \c -> case c.body of
    Singleton _ _ -> deleteCluster level sq
    Generic g mapping lin -> do
      let newQuality = if isTopological c then NeedsRelinearize else NeedsFix
          components todo
            | BS.isEmpty todo = []
            | otherwise =
                let comp = findConnectedComponent g todo
                 in comp : components (BS.difference todo comp)
          comps = components (L.positions g)
          splitQuality comp = if BS.count comp <= 1 then Optimal else newQuality
      case comps of
        [whole]
          | BS.fill (BS.count whole) == whole && BS.count whole >= 2 -> do
              -- One component without holes: the cluster stays.
              let c' = c {quality = splitQuality whole}
              putCluster level c'
              updated level c'
        _ -> do
          forM_ comps $ \comp -> do
            sq' <- newSequence
            let members = [pos | pos <- VU.toList lin, BS.member pos comp]
                idxOf pos = mappingAt mapping pos
                body' = case members of
                  [pos] | BS.count comp == 1 -> Singleton (idxOf pos) (L.feeRate g pos)
                  _ ->
                    let -- Positions are given in the order of the old
                        -- linearization.
                        remap = IM.fromList (zip members [0 ..])
                        -- the parents of a member are in its component
                        to pos = known "splitCluster: a parent outside the component" pos remap
                        g1 = foldl' (\acc pos -> snd (L.addTransaction (L.feeRate g pos) acc)) emptyDepGraph members
                        g2 =
                          foldl'
                            ( \acc pos ->
                                L.addDependencies
                                  (BS.fromList (map to (BS.toList (L.reducedParents g pos))))
                                  (to pos)
                                  acc
                            )
                            g1
                            members
                        n = length members
                     in Generic g2 (VU.fromListN n (map idxOf members)) (VU.enumFromN 0 n)
                new = Cluster {sequence = sq', quality = splitQuality comp, body = body'}
            putCluster level new
            updated level new
          deleteCluster level sq

-- | @SplitAll@.
splitAll :: (Ord k) => Int -> G k ()
splitAll upTo = do
  applyRemovals upTo
  forM_ [0 .. upTo] $ \level ->
    forM_ [NeedsSplitFix, NeedsSplit] $ \q ->
      -- Each round takes a cluster out of this quality.
      let loop = do
            back <- queueBack level q
            forM_ back $ \sq -> splitCluster sq level >> loop
       in loop

-- | @GroupClusters@: finds which clusters the queued dependencies would
-- merge, and whether one of the results would be over the limits.
groupClusters :: (Ord k) => Int -> G k ()
groupClusters level = do
  s0 <- getSet level
  when (isNothing s0.groupData) $ do
    splitAll level
    s <- getSet level
    below <- forM [0 .. level] getSet
    -- Every oversized singleton, of this level or inherited.
    overs <- fmap concat $ forM below $ \ls ->
      fmap concat $ forM (queueOf ls OversizedSingleton) $ \sq ->
        case IM.lookup sq ls.clusters of
          Nothing -> pure []
          Just c -> maybe [] (: []) <$> findCluster (clusterEntryAt c 0) level
    annotated <- fmap concat $ forM s.depsToAdd $ \(par, chl) -> do
      pc <- findCluster par level
      cc <- findCluster chl level
      pure [((par, chl), p, c) | Just p <- [pc], Just c <- [cc]]
    let involved = IS.fromList (overs ++ concat [[p, c] | (_, p, c) <- annotated])
        -- Union-find by rank over the sequence numbers, as the node.
        find ps x = case IM.lookup x ps of
          Just p | p /= x -> find ps p
          _ -> x
        union (ps, ranks) (a, b) =
          let ra = find ps a
              rb = find ps b
              rankOf r = IM.findWithDefault (0 :: Int) r ranks
           in if ra == rb
                then (ps, ranks)
                else
                  let (hi, lo) = if rankOf ra < rankOf rb then (rb, ra) else (ra, rb)
                      ranks' = if rankOf hi == rankOf lo then IM.insert hi (rankOf hi + 1) ranks else ranks
                   in (IM.insert lo hi ps, ranks')
        byChild = sortOn (\(_, _, c) -> c) annotated
        (parents, _) = foldl' union (IM.empty, IM.empty) [(p, c) | (_, p, c) <- byChild, p /= c]
        rep = find parents
        groupsOf =
          IM.fromListWith
            (\new old -> Group (old.members ++ new.members) (old.deps ++ new.deps))
            ( [(rep sq, Group [sq] []) | sq <- IS.toAscList involved]
                ++ [(rep c, Group [] [d]) | (d, _, c) <- byChild]
            )
        groups = IM.elems groupsOf
    sizes <- forM groups $ \grp -> do
      cs <- forM grp.members $ \sq -> do
        l <- clusterLevel sq
        lookupCluster l sq
      let found = mapMaybe id cs
      pure (sum (map clusterTxCount found), sum (map clusterTotalSize found))
    g <- gets id
    let over = any (\(n, sz) -> n > g.maxCount || sz > g.maxSize) sizes
    modifySet level $ \s' ->
      s'
        { groupData = Just groups,
          depsToAdd = concatMap (.deps) groups,
          oversized = Just over
        }
    compact

-- | @Merge@: moves the transactions of a group of clusters into one of
-- them, the largest, or into a new one when that one is a singleton.
-- Answers the cluster that holds them all.
mergeClusters :: (Ord k) => [Int] -> Int -> G k (Maybe Int)
mergeClusters [] _ = pure Nothing
mergeClusters [single] _ = pure (Just single)
mergeClusters sqs level = do
  cs <- mapMaybe id <$> forM sqs (lookupCluster level)
  case cs of
    [] -> pure Nothing
    (c0 : rest) -> do
      let largest = foldl' (\best c -> if clusterTxCount c > clusterTxCount best then c else best) c0 rest
          -- The node swaps the largest with the first.
          others = case break (\c -> c.sequence == largest.sequence) cs of
            (before, _ : after) -> case before of
              [] -> after
              (firstOne : mid) -> mid ++ [firstOne] ++ after
            (before, []) -> before
      -- the cluster that takes the others in is generic, with its parts
      (into, (g0, mapping0, lin0), toMerge) <- case largest.body of
        Generic g m l -> pure (largest, (g, m, l), others)
        Singleton {} -> do
          sq <- newSequence
          pure
            ( Cluster {sequence = sq, quality = Optimal, body = Generic emptyDepGraph VU.empty VU.empty},
              (emptyDepGraph, VU.empty, VU.empty),
              cs
            )
      let absorb (g, mapping, lin) other =
              let txs = clusterTxs other
                  (g1, placed) =
                    foldl'
                      ( \(gr, done) (pos, idx) ->
                          let (new, gr') = L.addTransaction (clusterFeerateAt other pos) gr
                           in (gr', (pos, idx, new) : done)
                      )
                      (g, [])
                      txs
                  placedInOrder = reverse placed
                  remap = IM.fromList [(pos, new) | (pos, _, new) <- placedInOrder]
                  -- the parents of a transaction are in its cluster
                  to pos = known "mergeClusters: a parent outside the cluster" pos remap
                  parentsOf pos = case other.body of
                    Singleton {} -> BS.empty
                    Generic og _ _ -> BS.fromList (map to (BS.toList (L.reducedParents og pos)))
                  g2 = foldl' (\gr (pos, _, new) -> L.addDependencies (parentsOf pos) new gr) g1 placedInOrder
               in ( g2,
                    mapping VU.++ VU.fromList [idx | (_, idx, _) <- placedInOrder],
                    lin VU.++ VU.fromList [new | (_, _, new) <- placedInOrder]
                  )
          (gM, mappingM, linM) = foldl' absorb (g0, mapping0, lin0) toMerge
          merged = into {body = Generic gM mappingM linM}
      forM_ toMerge $ \other -> deleteCluster level other.sequence
      putCluster level merged
      -- The locators of every transaction; the chunks follow when the
      -- dependencies are applied.
      forM_ (clusterTxs merged) $ \(pos, idx) -> do
        when (level == 0) (clearChunkData idx)
        modifyEntry idx (setLocator level (Present merged.sequence pos))
      pure (Just merged.sequence)

-- | @ApplyDependencies@: merges the clusters that queued dependencies
-- link, and adds those dependencies, unless the result would be over the
-- limits.
applyDependencies :: (Ord k) => Int -> G k ()
applyDependencies level = do
  s0 <- getSet level
  unless (s0.oversized == Just True) $ do
    groupClusters level
    s <- getSet level
    unless (null s.depsToAdd || s.oversized == Just True) $ do
      forM_ (fromMaybe (error "applyDependencies: no groups after groupClusters") s.groupData) $ \grp -> do
        members <-
          if level == 1
            then forM grp.members $ \sq -> clusterLevel sq >>= pullIn sq
            else pure grp.members
        target <- mergeClusters members level
        forM_ target $ \sq -> do
          mc <- lookupCluster level sq
          es <- gets (.entries)
          forM_ mc $ \c -> case c.body of
            Singleton {} -> pure ()
            Generic g mapping lin -> unless (null grp.deps) $ do
              let posOf idx = case locatorAt level <$> IM.lookup idx es of
                    Just (Present csq pos) | csq == sq -> Just pos
                    _ -> Nothing
                  byChild =
                    IM.fromListWith
                      BS.union
                      [(cp, BS.singleton pp) | (par, chl) <- grp.deps, Just pp <- [posOf par], Just cp <- [posOf chl]]
                  g' = IM.foldlWithKey' (\gr child parents -> L.addDependencies parents child gr) g byChild
                  c' = c {quality = NeedsFix, body = Generic g' mapping lin}
              putCluster level c'
              updated level c'
      modifySet level (\s' -> s' {depsToAdd = [], groupData = Just []})
      compact

-- | @Cluster::Relinearize@: improves the order of a cluster with a budget.
-- Answers the cost spent and whether the quality improved.
relinearize :: (Ord k) => Int -> Int -> Word64 -> G k (Word64, Bool)
relinearize sq level maxCost = do
  mc <- lookupCluster level sq
  case mc of
    -- the callers pass a cluster of the set, of a queue of the set
    Nothing -> error ("relinearize: no cluster " <> show sq <> " at level " <> show level)
    Just c -> case c.body of
      Singleton {} -> pure (0, False)
      Generic g mapping lin
        | c.quality == Optimal || needsSplitting c -> pure (0, False)
        | otherwise -> do
            seed <- state (\gr -> let (x, r) = rand64 gr.rng in (x, gr {rng = r}))
            es <- gets (.entries)
            acceptableCost <- gets (.acceptable)
            let at pos = mappingAt mapping pos
                fallback a b = fallbackOrder es (at a) (at b)
                (lin1, optimal, cost) = linearize g maxCost seed fallback (VU.toList lin) (isTopological c)
                lin2 = postLinearize g lin1
                (quality', improved)
                  | optimal = (Optimal, True)
                  | maxCost >= acceptableCost && not (isAcceptable c) = (Acceptable, True)
                  | not (isTopological c) = (NeedsRelinearize, True)
                  | otherwise = (c.quality, False)
                c' = c {quality = quality', body = Generic g mapping (VU.fromList lin2)}
            putCluster level c'
            updated level c'
            pure (cost, improved)

-- | @MakeAcceptable@.
makeAcceptable :: (Ord k) => Int -> Int -> G k ()
makeAcceptable sq level = do
  mc <- lookupCluster level sq
  acceptableCost <- gets (.acceptable)
  forM_ mc $ \c ->
    unless (needsSplitting c || isAcceptable c || c.quality == OversizedSingleton) $
      () <$ relinearize sq level acceptableCost

-- | @MakeAllAcceptable@ at a level.
makeAllAcceptableAt :: (Ord k) => Int -> G k ()
makeAllAcceptableAt level = do
  applyDependencies level
  s <- getSet level
  unless (s.oversized == Just True) $
    forM_ [NeedsFix, NeedsRelinearize] $ \q ->
      -- With the acceptable budget a cluster always leaves this quality.
      let loop n = do
            back <- queueBack level q
            forM_ back $ \sq -> when (n > (0 :: Int)) $ makeAcceptable sq level >> loop (n - 1)
       in do
            size <- IS.size . IM.findWithDefault IS.empty (fromEnum q) . (.queues) <$> getSet level
            loop size

-- ---------------------------------------------------------------------------
-- The interface

run :: G k a -> TxGraph k -> (a, TxGraph k)
run (G f) = f

run_ :: G k () -> TxGraph k -> TxGraph k
run_ m g = snd (run m g)

-- | @AddTransaction@: a new transaction with a key, a fee and a size (the
-- size must be positive), in a cluster of its own. With a staging graph
-- it is added there only.
addTransaction :: (Ord k) => k -> FeeFrac -> TxGraph k -> (Ref, TxGraph k)
addTransaction k f = run $ do
  idx <- state (\g -> (g.nextIndex, g {nextIndex = g.nextIndex + 1}))
  sq <- newSequence
  level <- topLevel
  limit <- gets (.maxSize)
  let over = fromIntegral (max 0 f.size) > limit
      e =
        Entry
          { key = k,
            linked = True,
            locMain = Missing,
            locStaging = Missing,
            chunkFeerate = emptyFeeFrac,
            prefixSize = 0,
            linIndex = 0,
            maxFallback = idx,
            chunkKey = Nothing
          }
      c = Cluster {sequence = sq, quality = if over then OversizedSingleton else Optimal, body = Singleton idx f}
  modify' (\g -> g {entries = IM.insert idx e g.entries})
  putCluster level c
  updated level c
  modifySet level $ \s ->
    if over
      then
        s
          { txCount = s.txCount + 1,
            txCountOversized = s.txCountOversized + 1,
            oversized = Just True,
            groupData = Nothing
          }
      else s {txCount = s.txCount + 1}
  pure (Ref idx)

-- | @RemoveTransaction@: queues the removal of a transaction from the top
-- level. No effect when it is not there.
removeTransaction :: Ref -> TxGraph k -> TxGraph k
removeTransaction (Ref idx) = run_ $ do
  level <- topLevel
  found <- findCluster idx level
  forM_ found $ \_ ->
    modifySet level $ \s ->
      s
        { toRemove = idx : s.toRemove,
          groupData = Nothing,
          oversized = if s.oversized == Just True then Nothing else s.oversized
        }

-- | The end of a @Ref@ (@UnlinkRef@): the transaction is removed from
-- every level it is in, and its handle means nothing after that. The
-- mempool does this when it drops an entry.
unlinkRef :: (Ord k) => Ref -> TxGraph k -> TxGraph k
unlinkRef (Ref idx) = run_ $ do
  me <- getEntry idx
  forM_ me $ \e -> when e.linked $ do
    case e.locMain of
      Present sq _ -> lookupCluster 0 sq >>= mapM_ removeChunkData
      _ -> pure ()
    modifyEntry idx (\e' -> e' {linked = False})
    top <- topLevel
    -- Whether it exists at each level: in a cluster there, or below and
    -- not removed.
    let inMain = isPresent e.locMain
        inStaging = case e.locStaging of
          Present _ _ -> True
          Removed -> False
          Missing -> inMain
        existsAt = (0 :: Int, inMain) : [(1, inStaging) | top == 1]
    forM_ existsAt $ \(level, there) -> when there $
      modifySet level $ \s ->
        s
          { toRemove = idx : s.toRemove,
            groupData = Nothing,
            oversized = if level == top && s.oversized == Just True then Nothing else s.oversized
          }
    modify' (\g -> g {unlinked = idx : g.unlinked})
    unless (inMain || (top == 1 && isPresent e.locStaging)) compact

-- | @AddDependency@: queues a dependency of a child on a parent at the top
-- level. The parent must not be a descendant of the child. No effect when
-- either is not there.
addDependency :: Ref -> Ref -> TxGraph k -> TxGraph k
addDependency (Ref par) (Ref chl) = run_ $
  unless (par == chl) $ do
    level <- topLevel
    pc <- findCluster par level
    cc <- findCluster chl level
    when (isJust pc && isJust cc) $
      modifySet level $ \s ->
        s
          { depsToAdd = s.depsToAdd ++ [(par, chl)],
            groupData = Nothing,
            oversized = if s.oversized == Just False then Nothing else s.oversized
          }

-- | @SetTransactionFee@: changes the fee of a transaction at every level
-- where it is in a cluster.
setTransactionFee :: (Ord k) => Ref -> Int64 -> TxGraph k -> TxGraph k
setTransactionFee (Ref idx) fee = run_ $ do
  me <- getEntry idx
  forM_ me $ \e -> forM_ [0, 1] $ \level -> case locatorAt level e of
    Present sq pos -> do
      mc <- lookupCluster level sq
      forM_ mc $ \c -> case c.body of
        Singleton i f -> do
          let c' = c {body = Singleton i f {fee = fee}}
          putCluster level c'
          updated level c'
        Generic g mapping lin -> unless ((L.feeRate g pos).fee == fee) $ do
          let c' =
                c
                  { quality = if isAcceptable c then NeedsRelinearize else c.quality,
                    body = Generic (L.setFee pos fee g) mapping lin
                  }
          putCluster level c'
          updated level c'
    _ -> pure ()

-- | @DoWork@: spends a budget on the orders that are not known to be the
-- best, first up to the acceptable budget on those that need it, then on
-- the others. 'True' when nothing is left to do.
doWork :: (Ord k) => Word64 -> TxGraph k -> (Bool, TxGraph k)
doWork maxCost = run (go [(q, l) | q <- [NeedsFix, NeedsRelinearize, Acceptable], l <- [1, 0]] 0)
  where
    go [] _ = pure True
    go ((q, level) : rest) done = do
      top <- topLevel
      if level > top
        then go rest done
        else do
          applyDependencies level
          s <- getSet level
          if s.oversized == Just True
            then go rest done
            else queue q level rest done
    -- Each round improves a cluster or ends the work.
    queue q level rest done = do
      s <- getSet level
      let members = IM.findWithDefault IS.empty (fromEnum q) s.queues
      if IS.null members
        then go rest done
        else
          if done >= maxCost
            then pure False
            else do
              pos <- state (\g -> let (x, r) = randRange (fromIntegral (IS.size members)) g.rng in (x, g {rng = r}))
              acceptableCost <- gets (.acceptable)
              -- pos is below the size of the queue
              let sq = fromMaybe (error "makeAcceptable: a draw below the size of the queue past it") $
                    lookupNth (fromIntegral pos) members
                  left = maxCost - done
                  costNow = if q == Acceptable then left else min left acceptableCost
              (cost, improved) <- relinearize sq level costNow
              if improved then queue q level rest (done + cost) else pure False
    lookupNth n s = case drop n (IS.toAscList s) of
      (x : _) -> Just x
      [] -> Nothing

-- | @StartStaging@: opens a staging graph, which must not exist.
startStaging :: (Ord k) => TxGraph k -> TxGraph k
startStaging = run_ $ do
  have <- gets (isJust . (.stagingSet))
  unless have $ do
    splitAll 0
    applyDependencies 0
    modify' $ \g ->
      let m = g.mainSet
       in g
            { stagingSet =
                Just
                  emptyClusterSet
                    { txCount = m.txCount,
                      txCountOversized = m.txCountOversized,
                      depsToAdd = m.depsToAdd,
                      groupData = m.groupData,
                      oversized = m.oversized
                    }
            }

-- | @AbortStaging@: drops the staging graph.
abortStaging :: TxGraph k -> TxGraph k
abortStaging = run_ $ do
  ms <- gets (.stagingSet)
  forM_ ms $ \s -> do
    forM_ s.removed $ \idx -> modifyEntry idx (setLocator 1 Missing)
    forM_ (IM.elems s.clusters) $ \c ->
      forM_ (clusterTxs c) $ \(_, idx) -> modifyEntry idx (setLocator 1 Missing)
    modify' (\g -> g {stagingSet = Nothing})
    compact
    modifySet 0 $ \m ->
      if isNothing m.groupData
        then m {oversized = if null m.toRemove && m.txCountOversized > 0 then Just True else Nothing}
        else m

-- | @CommitStaging@: the staging graph becomes the main graph.
commitStaging :: (Ord k) => TxGraph k -> TxGraph k
commitStaging = run_ $ do
  have <- gets (isJust . (.stagingSet))
  when have $ do
    applyRemovals 1
    conflicts <- getConflicts
    forM_ conflicts $ \sq -> do
      mc <- lookupCluster 0 sq
      forM_ mc $ \c -> do
        forM_ (clusterTxs c) $ \(_, idx) -> clearLocator 0 idx (c.quality == OversizedSingleton)
        deleteCluster 0 sq
    s <- getSet 1
    forM_ s.removed $ \idx -> modifyEntry idx (setLocator 1 Missing)
    -- @MoveToMain@, by quality and from the back of each list.
    forM_ [minBound .. maxBound] $ \q -> forM_ (reverse (queueOf s q)) $ \sq ->
      forM_ (IM.lookup sq s.clusters) $ \c -> do
        forM_ (clusterTxs c) $ \(_, idx) -> modifyEntry idx (setLocator 1 Missing)
        putCluster 0 c
        updated 0 c
    modify' $ \g ->
      g
        { mainSet =
            g.mainSet
              { depsToAdd = s.depsToAdd,
                toRemove = s.toRemove,
                groupData = s.groupData,
                oversized = s.oversized,
                txCount = s.txCount,
                txCountOversized = s.txCountOversized
              },
          stagingSet = Nothing
        }
    compact

-- | @HaveStaging@.
haveStaging :: TxGraph k -> Bool
haveStaging g = isJust g.stagingSet

-- | @GetConflicts@: the clusters of the main graph that staging replaces
-- or removes from.
getConflicts :: G k [Int]
getConflicts = do
  s <- getSet 1
  es <- gets (.entries)
  let mainOf idx = case (.locMain) <$> IM.lookup idx es of
        Just (Present sq _) -> Just sq
        _ -> Nothing
      fromRemoved = mapMaybe mainOf s.removed
      fromClusters = [sq | c <- IM.elems s.clusters, (_, idx) <- clusterTxs c, Just sq <- [mainOf idx]]
  pure (IS.toAscList (IS.fromList (fromRemoved ++ fromClusters)))

-- | @IsOversized@: whether a cluster of a level would be over the limits
-- once its queued dependencies are applied.
isOversized :: (Ord k) => Level -> TxGraph k -> (Bool, TxGraph k)
isOversized lv = run $ do
  level <- specifiedLevel lv
  isOversizedAt level

isOversizedAt :: (Ord k) => Int -> G k Bool
isOversizedAt level = do
  s <- getSet level
  case s.oversized of
    Just o -> pure o
    Nothing -> do
      applyRemovals level
      s' <- getSet level
      if s'.txCountOversized > 0
        then modifySet level (\x -> x {oversized = Just True}) >> pure True
        else do
          groupClusters level
          (== Just True) . (.oversized) <$> getSet level

-- | @Exists@.
exists :: (Ord k) => Ref -> Level -> TxGraph k -> (Bool, TxGraph k)
exists (Ref idx) lv = run $ do
  level <- specifiedLevel lv
  applyRemovals level
  isJust <$> findCluster idx level

-- | @GetIndividualFeerate@: the fee and size of a transaction, empty when
-- it is at no level.
getIndividualFeerate :: (Ord k) => Ref -> TxGraph k -> (FeeFrac, TxGraph k)
getIndividualFeerate (Ref idx) = run $ do
  top <- topLevel
  let go level
        | level > top = pure emptyFeeFrac
        | otherwise = do
            applyRemovals level
            me <- getEntry idx
            case locatorAt level <$> me of
              Just (Present sq pos) -> maybe emptyFeeFrac (`clusterFeerateAt` pos) <$> lookupCluster level sq
              _ -> go (level + 1)
  go 0

-- | @GetMainChunkFeerate@: the fee and size of the chunk of a transaction
-- in the main graph, which must not be oversized; empty when it is not
-- there.
getMainChunkFeerate :: (Ord k) => Ref -> TxGraph k -> (FeeFrac, TxGraph k)
getMainChunkFeerate (Ref idx) = run $ do
  applyDependencies 0
  found <- findClusterAndLevel idx 0
  case found of
    Nothing -> pure emptyFeeFrac
    Just (sq, _, level) -> do
      makeAcceptable sq level
      maybe emptyFeeFrac (.chunkFeerate) <$> getEntry idx

refsOf :: Cluster -> BitSet -> [Ref]
refsOf c set = [Ref (clusterEntryAt c pos) | pos <- BS.toList set]

-- | The ancestors or the descendants of transactions, by cluster.
relatives :: (Ord k) => (DepGraph -> Int -> BitSet) -> [Ref] -> Level -> G k [Ref]
relatives select refs lv = do
  level <- specifiedLevel lv
  applyDependencies level
  found <- mapMaybe id <$> forM refs (\(Ref idx) -> findClusterAndLevel idx level)
  let byCluster = IM.fromListWith (++) [(sq, [(pos, clevel)]) | (sq, pos, clevel) <- found]
  fmap concat $ forM (IM.toAscList byCluster) $ \(sq, places) -> do
    mc <- lookupCluster (maximum (0 : map snd places)) sq
    pure $ case mc of
      Nothing -> []
      Just c -> case c.body of
        Singleton i _ -> [Ref i | i >= 0]
        Generic g _ _ -> refsOf c (foldl' (\acc (pos, _) -> BS.union acc (select g pos)) BS.empty places)

-- | @GetAncestors@: the ancestors of a transaction, with itself; empty
-- when it is not at the level. The level must not be oversized.
getAncestors :: (Ord k) => Ref -> Level -> TxGraph k -> ([Ref], TxGraph k)
getAncestors ref lv = run (relatives L.ancestors [ref] lv)

-- | @GetDescendants@: the descendants of a transaction, with itself.
getDescendants :: (Ord k) => Ref -> Level -> TxGraph k -> ([Ref], TxGraph k)
getDescendants ref lv = run (relatives L.descendants [ref] lv)

-- | @GetAncestorsUnion@: the ancestors of any of the transactions, each
-- once.
getAncestorsUnion :: (Ord k) => [Ref] -> Level -> TxGraph k -> ([Ref], TxGraph k)
getAncestorsUnion refs lv = run (relatives L.ancestors refs lv)

-- | @GetDescendantsUnion@: the descendants of any of the transactions,
-- each once.
getDescendantsUnion :: (Ord k) => [Ref] -> Level -> TxGraph k -> ([Ref], TxGraph k)
getDescendantsUnion refs lv = run (relatives L.descendants refs lv)

-- | @GetCluster@: the cluster of a transaction in its order, which is the
-- order it would be mined in. The level must not be oversized.
getCluster :: (Ord k) => Ref -> Level -> TxGraph k -> ([Ref], TxGraph k)
getCluster (Ref idx) lv = run $ do
  level <- specifiedLevel lv
  applyDependencies level
  found <- findClusterAndLevel idx level
  case found of
    Nothing -> pure []
    Just (sq, _, clevel) -> do
      makeAcceptable sq clevel
      maybe [] (map (Ref . snd) . clusterTxs) <$> lookupCluster clevel sq

-- | @GetTransactionCount@.
getTransactionCount :: (Ord k) => Level -> TxGraph k -> (Int, TxGraph k)
getTransactionCount lv = run $ do
  level <- specifiedLevel lv
  applyRemovals level
  (.txCount) <$> getSet level

-- | @CompareMainTransactions@.
compareMainTransactions :: (Ord k) => TxGraph k -> Int -> Int -> Ordering
compareMainTransactions g a b
  | a == b = EQ
  | otherwise = case (IM.lookup a g.entries, IM.lookup b g.entries) of
      (Just ea, Just eb) -> compare (entryChunkKey g ea) (entryChunkKey g eb)
      _ -> compare a b

-- | The place in mining order of an entry of the main graph.
entryChunkKey :: TxGraph k -> Entry k -> ChunkKey k
entryChunkKey g e =
  ChunkKey
    e.chunkFeerate
    e.prefixSize
    (maybe e.key (.key) (IM.lookup e.maxFallback g.entries))
    (case e.locMain of Present sq _ -> sq; _ -> -1)
    e.linIndex

-- | @CompareMainOrder@: 'LT' when the first transaction is mined before
-- the second. Both must be in the main graph, which must not be
-- oversized.
compareMainOrder :: (Ord k) => Ref -> Ref -> TxGraph k -> (Ordering, TxGraph k)
compareMainOrder (Ref a) (Ref b) = run $ do
  applyDependencies 0
  forM_ [a, b] $ \idx -> do
    me <- getEntry idx
    case (.locMain) <$> me of
      Just (Present sq _) -> makeAcceptable sq 0
      _ -> pure ()
  gets (\g -> compareMainTransactions g a b)

-- | @CountDistinctClusters@.
countDistinctClusters :: (Ord k) => [Ref] -> Level -> TxGraph k -> (Int, TxGraph k)
countDistinctClusters refs lv = run $ do
  level <- specifiedLevel lv
  applyDependencies level
  found <- forM refs (\(Ref idx) -> findCluster idx level)
  pure (IS.size (IS.fromList (mapMaybe id found)))

-- | @GetMainStagingDiagrams@: the chunks of the clusters of the main graph
-- that staging changes, and the chunks of the clusters of staging, each
-- from the best fee rate. Both levels must exist and not be oversized.
getMainStagingDiagrams :: (Ord k) => TxGraph k -> (([FeeFrac], [FeeFrac]), TxGraph k)
getMainStagingDiagrams = run $ do
  makeAllAcceptableAt 0
  have <- gets (isJust . (.stagingSet))
  if not have
    then pure ([], [])
    else do
      makeAllAcceptableAt 1
      conflicts <- getConflicts
      mainClusters <- mapMaybe id <$> forM conflicts (lookupCluster 0)
      s <- getSet 1
      let order = sortBy (flip compareByRatioNegSize)
      pure
        ( order (concatMap clusterChunkFeerates mainClusters),
          order (concatMap clusterChunkFeerates (IM.elems s.clusters))
        )

-- | @MakeAllAcceptable@ on the main graph: applies everything that is
-- queued and orders every cluster, as the node does before it builds a
-- block or evicts. Every later question about the main graph is then
-- answered without work.
makeAllAcceptable :: (Ord k) => TxGraph k -> TxGraph k
makeAllAcceptable = run_ (makeAllAcceptableAt 0)

-- | The transactions of a chunk of the main graph, parents first.
chunkRefs :: TxGraph k -> ChunkData -> [Ref]
chunkRefs g (ChunkData idx count)
  | count == -1 || count == 1 = [Ref idx]
  | otherwise = fromMaybe (error "chunkRefs: a chunk of several transactions outside a generic cluster") $ do
      e <- IM.lookup idx g.entries
      sq <- case e.locMain of
        Present sq _ -> Just sq
        _ -> Nothing
      c <- IM.lookup sq g.mainSet.clusters
      case c.body of
        Singleton {} -> Nothing
        Generic _ mapping lin ->
          Just
            [ Ref (mappingAt mapping pos)
            | pos <- VU.toList (VU.take count (VU.drop (e.linIndex + 1 - count) lin))
            ]

-- | @GetWorstMainChunk@: the last chunk in mining order, children first,
-- with its fee and size; 'Nothing' for an empty graph. The main graph
-- must not be oversized.
getWorstMainChunk :: (Ord k) => TxGraph k -> (Maybe ([Ref], FeeFrac), TxGraph k)
getWorstMainChunk = run $ do
  makeAllAcceptableAt 0
  g <- gets id
  pure $ do
    (_, cd@(ChunkData idx _)) <- M.lookupMax g.chunkIndex
    e <- IM.lookup idx g.entries
    Just (reverse (chunkRefs g cd), e.chunkFeerate)

-- | @GetMainMemoryUsage@: the bytes that a node on 64-bit Linux counts for
-- the main graph: its clusters, 80 for each transaction and 64 for each
-- chunk in the index.
getMainMemoryUsage :: (Ord k) => TxGraph k -> (Word64, TxGraph k)
getMainMemoryUsage = run $ do
  splitAll 0
  applyDependencies 0
  g <- gets id
  pure (fromIntegral (g.mainSet.usage + 80 * g.mainSet.txCount + mallocUsage 40 * M.size g.chunkIndex))

-- | @Trim@: removes transactions, each with its descendants, so that no
-- cluster of the top level is over the limits, and answers them. It keeps
-- the transactions of the best chunks first. No effect unless the level
-- is oversized.
trim :: (Ord k) => TxGraph k -> ([Ref], TxGraph k)
trim = run $ do
  level <- topLevel
  s0 <- getSet level
  if s0.oversized == Just False
    then pure []
    else do
      groupClusters level
      s <- getSet level
      if s.oversized /= Just True
        then pure []
        else do
          let groups = fromMaybe (error "trim: no groups after groupClusters") s.groupData
          out <- fmap concat $ forM groups $ \grp -> do
            cs <- fmap (mapMaybe id) $ forM grp.members $ \sq -> do
              clevel <- clusterLevel sq
              makeAcceptable sq clevel
              lookupCluster clevel sq
            limitCount <- gets (.maxCount)
            limitSize <- gets (.maxSize)
            pure (trimGroup limitCount limitSize cs grp.deps)
          modifySet level $ \s' ->
            s' {toRemove = out ++ s'.toRemove, groupData = Nothing, oversized = Just False}
          pure (map Ref out)

-- | The transactions that 'trim' removes from one group of clusters. The
-- transactions are taken by chunk fee rate, each after the one before it
-- in its cluster and after its new parents; one that would make its
-- would-be cluster too large is left out, with all that depends on it.
trimGroup :: Int -> Word64 -> [Cluster] -> [(Int, Int)] -> [Int]
trimGroup limitCount limitSize cs explicit
  | length txs <= limitCount && total <= limitSize = []
  | otherwise = [idx | (idx, _, _) <- txs, not (IS.member idx included)]
  where
    -- Every transaction with the fee and size of its chunk and its own
    -- size, and a dependency on the one before it in its cluster.
    perCluster (c :: Cluster) = case c.body of
      Singleton idx f -> ([(idx, f, f.size) | idx >= 0], [])
      Generic g mapping lin ->
        let at pos = mappingAt mapping pos
            chunks = chunkLinearizationInfo g (VU.toList lin)
            ordered = VU.toList lin
            rates = concat [replicate (BS.count ch.transactions) ch.feerate | ch <- chunks]
            items = [(at pos, r, (L.feeRate g pos).size) | (pos, r) <- zip ordered rates]
            idxs = map (\(i, _, _) -> i) items
         in (items, zip idxs (drop 1 idxs))
    parts = map perCluster cs
    txs = concatMap fst parts
    total = sum [fromIntegral sz | (_, _, sz) <- txs] :: Word64
    allDeps = concatMap snd parts ++ explicit
    info = IM.fromList [(idx, (r, sz)) | (idx, r, sz) <- txs]
    parentsOf = IM.fromListWith (++) [(chl, [par]) | (par, chl) <- allDeps]
    childrenOf = IM.fromListWith (++) [(par, [chl]) | (par, chl) <- allDeps]
    depsLeft0 = IM.fromList [(idx, length (IM.findWithDefault [] idx parentsOf)) | (idx, _, _) <- txs]
    -- The heap: by chunk fee rate from the best, the smaller chunk first,
    -- then the older transaction.
    -- every transaction of a dependency is one of the group
    heapKey idx = let (r, _) = known "trimGroup: a transaction outside the group" idx info in HeapKey r idx
    ready0 =
      S.fromList
        [ heapKey idx
        | (idx, _, sz) <- txs,
          known "trimGroup: a transaction without a count" idx depsLeft0 == 0,
          fromIntegral sz <= limitSize
        ]
    included = go ready0 depsLeft0 IM.empty IM.empty IS.empty
    find parents x = case IM.lookup x parents of
      Just p | p /= x -> find parents p
      _ -> x
    -- Each round takes a transaction out of the heap for good.
    go ready depsLeft parents stats done = case S.minView ready of
      Nothing -> done
      Just (HeapKey _ idx, ready') ->
        let (_, sz) = known "trimGroup: a transaction outside the group" idx info
            reps = IS.toList (IS.fromList (map (find parents) (IM.findWithDefault [] idx parentsOf)))
            -- a transaction is ready only when every parent was taken
            statOf r = known "trimGroup: a parent that was not taken" r stats
            newCount = 1 + sum (map (fst . statOf) reps)
            newSize = fromIntegral sz + sum (map (snd . statOf) reps)
         in if newCount > limitCount || newSize > limitSize
              then go ready' depsLeft parents stats done
              else
                let parents' = foldl' (\p r -> IM.insert r idx p) (IM.insert idx idx parents) reps
                    stats' = IM.insert idx (newCount, newSize) stats
                    (depsLeft', ready'') =
                      foldl'
                        ( \(dl, rd) chl ->
                            let left = known "trimGroup: a child outside the group" chl dl - 1
                             in (IM.insert chl left dl, if left == 0 then S.insert (heapKey chl) rd else rd)
                        )
                        (depsLeft, ready')
                        (IM.findWithDefault [] idx childrenOf)
                 in go ready'' depsLeft' parents' stats' (IS.insert idx done)

-- | The order of the heap of 'trimGroup', smallest first: the best chunk
-- fee rate, the smaller chunk among equals, then the older transaction.
data HeapKey = HeapKey !FeeFrac !Int

instance Eq HeapKey where
  a == b = compare a b == EQ

instance Ord HeapKey where
  compare (HeapKey fa ia) (HeapKey fb ib) = compareByRatioNegSize fb fa <> compare ia ib

-- ---------------------------------------------------------------------------
-- Mining order

-- | @TxGraph::BlockBuilder@: a walk over the chunks of the main graph from
-- the best. It is a value taken from a graph, which it does not change
-- nor lock.
data BlockBuilder k = BlockBuilder
  { graph :: !(TxGraph k),
    -- | the chunks that are left, the current one first
    left :: ![ChunkData],
    -- | the clusters of which a chunk was skipped
    excluded :: !IntSet
  }

-- | @GetBlockBuilder@: orders every cluster of the main graph, which must
-- not be oversized, and starts a walk.
getBlockBuilder :: (Ord k) => TxGraph k -> (BlockBuilder k, TxGraph k)
getBlockBuilder g0 = (BlockBuilder g (M.elems g.chunkIndex) IS.empty, g)
  where
    g = makeAllAcceptable g0

chunkCluster :: TxGraph k -> ChunkData -> Int
chunkCluster g (ChunkData idx _) = case (.locMain) <$> IM.lookup idx g.entries of
  Just (Present sq _) -> sq
  -- a chunk of the index is of an entry present in the main graph
  _ -> error ("chunkCluster: the chunk of the entry " <> show idx <> ", absent from the main graph")

-- | @GetCurrentChunk@: the chunk to consider, parents first, with its fee
-- and size; 'Nothing' at the end.
builderCurrentChunk :: BlockBuilder k -> Maybe ([Ref], FeeFrac)
builderCurrentChunk b = case b.left of
  [] -> Nothing
  (cd@(ChunkData idx _) : _) ->
    Just (chunkRefs b.graph cd, (known "builderCurrentChunk: the chunk of no entry" idx b.graph.entries).chunkFeerate)

-- | @Next@: moves to the next chunk whose cluster is not excluded.
builderNext :: BlockBuilder k -> BlockBuilder k
builderNext b = b {left = dropWhile (\cd -> IS.member (chunkCluster b.graph cd) b.excluded) (drop 1 b.left)}

-- | @Include@: the current chunk is taken; moves to the next.
builderInclude :: BlockBuilder k -> BlockBuilder k
builderInclude = builderNext

-- | @Skip@: the current chunk is left out, and with it the rest of its
-- cluster, which could not be mined without it.
builderSkip :: BlockBuilder k -> BlockBuilder k
builderSkip b = case b.left of
  [] -> b
  (cd@(ChunkData idx count) : _) ->
    let sq = chunkCluster b.graph cd
        e = known "builderSkip: the chunk of no entry" idx b.graph.entries
        c = known "builderSkip: the chunk of no cluster" sq b.graph.mainSet.clusters
        endOfCluster = count == -1 || e.linIndex + 1 == clusterTxCount c
     in builderNext (if endOfCluster then b else b {excluded = IS.insert sq b.excluded})

-- ---------------------------------------------------------------------------
-- Consistency

-- | @SanityCheck@: 'Left' with the first inconsistency found.
sanityCheck :: TxGraph k -> Either String ()
sanityCheck g = case filter (not . snd) checks of
  [] -> Right ()
  ((failed, _) : _) -> Left failed
  where
    levels = (0 :: Int, g.mainSet) : [(1, s) | Just s <- [g.stagingSet]]
    present loc = case loc of
      Present _ _ -> True
      _ -> False
    entryChecks =
      concat
        [ [ ("entry " ++ show idx ++ ": removed in main", e.locMain /= Removed),
            ("entry " ++ show idx ++ ": removed without main", e.locStaging /= Removed || present e.locMain),
            ("entry " ++ show idx ++ ": chunk index without main", isNothing e.chunkKey || present e.locMain),
            ( "entry " ++ show idx ++ ": locator points back",
              and
                [ maybe False (\c -> clusterEntryAt c pos == idx) (IM.lookup sq s.clusters)
                | (level, s) <- levels,
                  Present sq pos <- [locatorAt level e]
                ]
            ),
            ("entry " ++ show idx ++ ": unlinked list", e.linked /= (idx `elem` g.unlinked))
          ]
        | (idx, e) <- IM.toList g.entries
        ]
    expectedClusters level =
      IS.fromList [sq | e <- IM.elems g.entries, Present sq _ <- [locatorAt level e]]
    expectedRemoved = IS.fromList [idx | (idx, e) <- IM.toList g.entries, e.locStaging == Removed]
    unlinkedSet = IS.fromList g.unlinked
    allSequences = concat [IM.keys s.clusters | (_, s) <- levels]
    levelChecks =
      concat
        [ [ (name level "sequence numbers", all (< g.nextSequence) (IM.keys s.clusters)),
            ( name level "clusters of entries",
              IS.fromList [c.sequence | c <- IM.elems s.clusters, clusterTxCount c > 0] == expectedClusters level
            ),
            (name level "memory", s.usage == sum (map clusterMemory (IM.elems s.clusters))),
            ( name level "lists by quality",
              and
                [ IS.member c.sequence (IM.findWithDefault IS.empty (fromEnum c.quality) s.queues)
                | c <- IM.elems s.clusters
                ]
                && sum (map IS.size (IM.elems s.queues)) == IM.size s.clusters
            ),
            ( name level "dependencies name entries",
              and [p /= c && IM.member p g.entries && IM.member c g.entries | (p, c) <- s.depsToAdd]
            ),
            (name level "removals name entries", all (`IM.member` g.entries) s.toRemove),
            ( name level "removed list",
              IS.fromList s.removed `IS.difference` unlinkedSet
                == (if level == 0 then IS.empty else expectedRemoved `IS.difference` unlinkedSet)
            ),
            (name level "oversized known under staging", level == length levels - 1 || isJust s.oversized)
          ]
            ++ concat [clusterChecks level c | c <- IM.elems s.clusters]
        | (level, s) <- levels
        ]
    name level what = "level " ++ show level ++ ": " ++ what
    clusterChecks level c =
      let n = clusterTxCount c
          cname what = "cluster " ++ show c.sequence ++ ": " ++ what
          common =
            [ (cname "count limit", n <= g.maxCount),
              (cname "size limit", c.quality == OversizedSingleton || clusterTotalSize c <= g.maxSize),
              (cname "oversized is a singleton", c.quality /= OversizedSingleton || n == 1)
            ]
       in common ++ case c.body of
            Singleton _ _ ->
              [ (cname "singleton quality", c.quality `elem` [Optimal, OversizedSingleton, NeedsSplit, NeedsSplitFix]),
                (cname "singleton count", needsSplitting c || n == 1),
                ( cname "singleton chunk",
                  level /= 0 || not (isAcceptable c) || not (null g.mainSet.toRemove)
                    || and
                      [ e.linIndex == 0 && e.chunkFeerate == clusterFeerateAt c 0 && isJust e.chunkKey
                      | (_, idx) <- clusterTxs c,
                        Just e <- [IM.lookup idx g.entries]
                      ]
                )
              ]
            Generic dg mapping lin ->
              let linL = VU.toList lin
                  chunks = chunkLinearizationInfo dg linL
                  topoOk =
                    snd $
                      foldl'
                        ( \(done, ok) pos ->
                            let done' = BS.insert pos done
                             in (done', ok && BS.isSupersetOf done' (L.ancestors dg pos))
                        )
                        (BS.empty, True)
                        linL
                  ends = scanl1 (+) (map (BS.count . (.transactions)) chunks)
                  entryOf pos = (mapping VU.!? pos) >>= \idx -> IM.lookup idx g.entries
                  mainOk =
                    and
                      [ maybe
                          False
                          (\e -> e.linIndex == li && isJust e.chunkKey == ((li + 1) `elem` ends))
                          (entryOf pos)
                      | (li, pos) <- zip [0 ..] linL
                      ]
                      && and
                        [ maybe False (\e -> e.chunkFeerate == ch.feerate) (entryOf pos)
                        | ch <- chunks,
                          pos <- BS.toList ch.transactions
                        ]
               in [ (cname "mapping size", L.positionRange dg == VU.length mapping),
                    (cname "linearization size", L.txCount dg == VU.length lin),
                    (cname "no holes", needsSplitting c || L.positions dg == BS.fill (L.txCount dg)),
                    (cname "at least two", needsSplitting c || n >= 2),
                    (cname "acyclic", isAcyclic dg),
                    (cname "complete", BS.fromList linL == L.positions dg),
                    (cname "topological", not (isTopological c) || topoOk),
                    ( cname "main chunks",
                      level /= 0 || not (isAcceptable c) || not (null g.mainSet.toRemove) || mainOk
                    ),
                    ( cname "connected chunks",
                      level /= 0 || not (isAcceptable c) || all (isConnected dg . (.transactions)) chunks
                    )
                  ]
    chunkList = M.toAscList g.chunkIndex
    checks =
      entryChecks
        ++ levelChecks
        ++ [ ("sequence numbers are unique", IS.size (IS.fromList allSequences) == length allSequences),
             ( "chunk index matches the entries",
               IS.fromList [idx | (_, ChunkData idx _) <- chunkList]
                 == IS.fromList [idx | (idx, e) <- IM.toList g.entries, isJust e.chunkKey]
             ),
             ( "chunk index is ordered by fee rate",
               and
                 ( zipWith
                     (\(ChunkKey a _ _ _ _, _) (ChunkKey b _ _ _ _, _) -> compareByRatio a b /= LT)
                     chunkList
                     (drop 1 chunkList)
                 )
             ),
             ( "compaction done",
               null g.unlinked || any (setBusy . snd) levels
             )
           ]
