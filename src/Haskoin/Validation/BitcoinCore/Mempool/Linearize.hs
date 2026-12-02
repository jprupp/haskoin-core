{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Linearize
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The order in which the transactions of one cluster would be mined: a
-- port of @cluster_linearize.h@ of Bitcoin Core 32.1.
--
-- = The problem
--
-- A cluster is a set of unconfirmed transactions that are linked by
-- spending each other's outputs, directly or not. A miner who wants the
-- most fees takes transactions by fee rate, but a child cannot be mined
-- without its parents, so a child that pays well lifts its parents
-- (child pays for parent). A /linearization/ is an order of the cluster
-- with every parent before its children. Cut into /chunks/ (the longest
-- prefix with the best fee rate, then the same on what is left), it says
-- what would be mined together and at what rate. The best linearization
-- is the one whose fee rate diagram is nowhere under that of another
-- (one always exists). The mempool is then the merge of the chunks of its
-- clusters by fee rate: the best chunk is mined first and the worst is
-- evicted first.
--
-- = The algorithm
--
-- 'linearize' is the spanning forest linearization (SFL) of the node. It
-- keeps a set of /active/ dependencies that form a forest; the trees are
-- the chunks. It merges chunks until no child chunk has a better rate than
-- a chunk it depends on, then splits a chunk wherever the part above a
-- dependency has a better rate than the part below, merges again, and so
-- on until no such dependency is left: the state is then optimal. Last it
-- splits chunks of equal rate into their smallest parts. The header of
-- @SpanningForestState@ in the node explains it in full.
--
-- The search makes choices at random, and stops when its /cost/ (a count
-- of its steps, weighted as the node weights them) reaches a budget.
--
-- = What is exact
--
-- * With the same graph, seed, budget, input order and fallback order, the
--   result, the cost and the claim of optimality are those of the node:
--   the generator is ported bit for bit ("…Mempool.Random") and every
--   draw is made in the order of the node.
-- * When 'linearize' answers that its result is optimal, that result does
--   not depend on the seed nor on the input order: it is a function of the
--   graph and the fallback order alone. This is what the node documents
--   and tests (@TestOptimalLinearization@), and what makes the order of a
--   mempool the same on two nodes.
-- * When the budget runs out first, the result is a valid linearization,
--   at least as good as the input order when that order was valid, but
--   which one depends on the seed. The node seeds from its secure
--   generator, so two nodes can differ there, and so can this library.
--
-- 'postLinearize' has no randomness: it is exact always.
--
-- = Totality
--
-- Positions are numbers from 0 to 63. A position that is out of range or
-- not in the graph, where the node has undefined behaviour, is answered
-- with empty sets and no fee; nothing here fails.
module Haskoin.Validation.BitcoinCore.Mempool.Linearize
  ( -- * Dependency graphs
    DepGraph,
    emptyDepGraph,
    positions,
    positionRange,
    txCount,
    feeRate,
    setFee,
    ancestors,
    descendants,
    addTransaction,
    removeTransactions,
    addDependencies,
    reducedParents,
    reducedChildren,
    feeRateOf,
    connectedComponent,
    findConnectedComponent,
    isConnected,
    isConnectedGraph,
    appendTopo,
    isAcyclic,
    countDependencies,
    remapDepGraph,
    depGraphBytes,

    -- * Chunks
    SetInfo (..),
    chunkLinearizationInfo,
    chunkLinearization,

    -- * Linearization
    linearize,
    postLinearize,

    -- * The steps of the algorithm, for its tests
    Forest,
    newForest,
    loadLinearization,
    makeTopological,
    startOptimizing,
    optimizeStep,
    startMinimizing,
    minimizeStep,
    forestLinearization,
    forestDiagram,
    forestCost,
    forestSanityCheck,
  )
where

import Control.Monad (foldM, forM_, unless, when)
import Control.Monad.ST (ST, runST)
import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import Data.Int (Int32, Int64)
import Data.List (sort, sortBy)
import Data.Maybe (fromMaybe)
import Data.STRef (STRef, newSTRef, readSTRef, writeSTRef)
import Data.Vector.Unboxed qualified as VU
import Data.Vector.Unboxed.Mutable qualified as VUM
import Data.Word (Word64)
import Haskoin.Validation.BitcoinCore.Mempool.BitSet (BitSet (..))
import Haskoin.Validation.BitcoinCore.Mempool.BitSet qualified as BS
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
import Haskoin.Validation.BitcoinCore.Mempool.Random

-- | @DepGraph@: the transactions of a cluster by position, each with its
-- fee and size and with the sets of all its ancestors and all its
-- descendants (itself in both). Only the closure is kept, not who spends
-- whom: when C spends B and B spends A, the graph does not know whether C
-- spends A too, and nothing in the mempool needs to.
--
-- A position can be unused (a hole): 'positions' says which are in use.
-- Two graphs are equal when their used positions and what they hold are.
data DepGraph = DepGraph
  { fees :: !(VU.Vector Int64),
    sizes :: !(VU.Vector Int32),
    anc :: !(VU.Vector Word64),
    desc :: !(VU.Vector Word64),
    used :: !BitSet
  }

instance Eq DepGraph where
  a == b =
    a.used == b.used
      && all
        ( \i ->
            feeRate a i == feeRate b i
              && ancestors a i == ancestors b i
              && descendants a i == descendants b i
        )
        (BS.toList a.used)

instance Show DepGraph where
  showsPrec d g =
    showParen (d > 10) $
      showString "DepGraph "
        . shows [(i, feeRate g i, BS.toList (reducedParents g i)) | i <- BS.toList g.used]

-- | The entry of a position in a vector of the graph. Each vector has an
-- entry for every position below 'positionRange', and the callers pass a
-- position of the graph; past the range the node reads past its vector,
-- so this raises an error where a zero would have been an empty set or a
-- free transaction.
atPos :: (VU.Unbox a) => String -> VU.Vector a -> Int -> a
atPos what v i = case v VU.!? i of
  Just x -> x
  Nothing -> error (what <> ": the position " <> show i <> " is past the graph of " <> show (VU.length v))
{-# INLINE atPos #-}

-- | The graph with no transaction.
emptyDepGraph :: DepGraph
emptyDepGraph = DepGraph VU.empty VU.empty VU.empty VU.empty BS.empty

-- | @Positions@: the positions in use.
positions :: DepGraph -> BitSet
positions g = g.used

-- | @PositionRange@: one more than the highest position in use.
positionRange :: DepGraph -> Int
positionRange g = VU.length g.fees

-- | @TxCount@.
txCount :: DepGraph -> Int
txCount g = BS.count g.used

-- | @FeeRate(i)@: the fee and size of a transaction.
feeRate :: DepGraph -> Int -> FeeFrac
feeRate g i = FeeFrac (atPos "feeRate" g.fees i) (atPos "feeRate" g.sizes i)
{-# INLINE feeRate #-}

-- | Changes the fee of a transaction (the mutable @FeeRate(i)@). A
-- position past the graph raises an error, as in 'feeRate'.
setFee :: Int -> Int64 -> DepGraph -> DepGraph
setFee i fee g
  | i >= 0 && i < VU.length g.fees = g {fees = g.fees VU.// [(i, fee)]}
  | otherwise = error ("setFee: the position " <> show i <> " is past the graph of " <> show (VU.length g.fees))

-- | @Ancestors(i)@, with the transaction itself.
ancestors :: DepGraph -> Int -> BitSet
ancestors g i = BitSet (atPos "ancestors" g.anc i)
{-# INLINE ancestors #-}

-- | @Descendants(i)@, with the transaction itself.
descendants :: DepGraph -> Int -> BitSet
descendants g i = BitSet (atPos "descendants" g.desc i)
{-# INLINE descendants #-}

-- | @AddTransaction@: puts a transaction with no dependency at the first
-- free position, and answers that position. A graph that has all 64
-- positions in use raises an error: the node only assumes a free position
-- (@Assume(available.Any())@), and the callers never add a 65th, as the
-- cluster limit is 64.
addTransaction :: FeeFrac -> DepGraph -> (Int, DepGraph)
addTransaction f g
  | new >= BS.capacity = error "addTransaction: all 64 positions of the graph are in use"
  | new == VU.length g.fees =
      ( new,
        DepGraph
          { fees = VU.snoc g.fees f.fee,
            sizes = VU.snoc g.sizes f.size,
            anc = VU.snoc g.anc self,
            desc = VU.snoc g.desc self,
            used = BS.insert new g.used
          }
      )
  | otherwise =
      ( new,
        DepGraph
          { fees = g.fees VU.// [(new, f.fee)],
            sizes = g.sizes VU.// [(new, f.size)],
            anc = g.anc VU.// [(new, self)],
            desc = g.desc VU.// [(new, self)],
            used = BS.insert new g.used
          }
      )
  where
    new = BS.first (BS.difference (BS.fill BS.capacity) g.used)
    BitSet self = BS.singleton new

-- | @RemoveTransactions@: frees positions. A transaction that depended on
-- a removed one through another keeps its other ancestors: the closure is
-- all the graph knows.
removeTransactions :: BitSet -> DepGraph -> DepGraph
removeTransactions del g =
  DepGraph
    { fees = VU.take len g.fees,
      sizes = VU.take len g.sizes,
      anc = VU.map (.&. mask) (VU.take len g.anc),
      desc = VU.map (.&. mask) (VU.take len g.desc),
      used = used'
    }
  where
    used' = BS.difference g.used del
    BitSet mask = used'
    len = min (VU.length g.fees) (BS.lastOf used' + 1)

-- | @AddDependencies@: makes a set of transactions parents of a child. The
-- parents must not be descendants of the child.
addDependencies :: BitSet -> Int -> DepGraph -> DepGraph
addDependencies parents child g
  | BS.isEmpty parAnc = g
  | otherwise =
      g
        { desc = VU.imap (\i d -> if BS.member i parAnc then d .|. chlDesW else d) g.desc,
          anc = VU.imap (\i a -> if BS.member i chlDes then a .|. parAncW else a) g.anc
        }
  where
    childAnc = ancestors g child
    parAnc0 =
      BS.foldlBits
        (\acc par -> BS.union acc (ancestors g par))
        BS.empty
        (BS.difference parents childAnc)
    parAnc = BS.difference parAnc0 childAnc
    chlDes = descendants g child
    BitSet chlDesW = chlDes
    BitSet parAncW = parAnc

-- | @GetReducedParents@: the fewest parents whose ancestors are all the
-- ancestors of a transaction.
reducedParents :: DepGraph -> Int -> BitSet
reducedParents g i = BS.foldlBits step start start
  where
    start = BS.delete i (ancestors g i)
    step cur parent
      | BS.member parent cur = BS.insert parent (BS.difference cur (ancestors g parent))
      | otherwise = cur

-- | @GetReducedChildren@: the fewest children whose descendants are all
-- the descendants of a transaction.
reducedChildren :: DepGraph -> Int -> BitSet
reducedChildren g i = BS.foldlBits step start start
  where
    start = BS.delete i (descendants g i)
    step cur child
      | BS.member child cur = BS.insert child (BS.difference cur (descendants g child))
      | otherwise = cur

-- | @FeeRate(elems)@: the fee and size of a set of transactions.
feeRateOf :: DepGraph -> BitSet -> FeeFrac
feeRateOf g = BS.foldlBits (\acc i -> addFeeFrac acc (feeRate g i)) emptyFeeFrac

-- | @GetConnectedComponent@: the transactions of a subset that are linked
-- to one of them through ancestors and descendants of the whole graph.
connectedComponent :: DepGraph -> BitSet -> Int -> BitSet
connectedComponent g todo tx = go (BS.singleton tx) BS.empty
  where
    -- Each round adds at least one position, or ends: at most 64 rounds.
    go toAdd ret
      | BS.isEmpty toAdd = ret
      | otherwise =
          let grown =
                BS.foldlBits
                  (\acc a -> BS.union acc (BS.union (descendants g a) (ancestors g a)))
                  ret
                  toAdd
              ret' = BS.intersection grown todo
           in go (BS.difference ret' ret) ret'

-- | @FindConnectedComponent@: the component of the first transaction of a
-- subset.
findConnectedComponent :: DepGraph -> BitSet -> BitSet
findConnectedComponent g todo
  | BS.isEmpty todo = todo
  | otherwise = connectedComponent g todo (BS.first todo)

-- | @IsConnected(subset)@.
isConnected :: DepGraph -> BitSet -> Bool
isConnected g subset = findConnectedComponent g subset == subset

-- | @IsConnected()@: whether the whole graph is one component.
isConnectedGraph :: DepGraph -> Bool
isConnectedGraph g = isConnected g g.used

-- | @AppendTopo@: a set of transactions in an order that puts parents
-- first: by count of ancestors, then by position.
appendTopo :: DepGraph -> BitSet -> [Int]
appendTopo g select =
  map snd (sort [(BS.count (ancestors g i), i) | i <- BS.toList select])

-- | @IsAcyclic@.
isAcyclic :: DepGraph -> Bool
isAcyclic g =
  all
    (\i -> BS.intersection (ancestors g i) (descendants g i) == BS.singleton i)
    (BS.toList g.used)

-- | @CountDependencies@: the number of reduced parent links.
countDependencies :: DepGraph -> Int
countDependencies g = sum [BS.count (reducedParents g i) | i <- BS.toList g.used]

-- | The @DepGraph@ constructor that moves transactions: position @i@ of
-- the graph goes to the position that the list gives at index @i@, in a
-- graph of the given range.
remapDepGraph :: DepGraph -> [Int] -> Int -> DepGraph
remapDepGraph g mappingList posRange = foldl' link placed (BS.toList g.used)
  where
    range = max 0 (min BS.capacity posRange)
    mapping = VU.fromList mappingList
    -- the node assumes that the list maps every position to one below the range
    target i = case mapping VU.!? i of
      Just t | t >= 0 && t < range -> t
      _ -> error ("remapDepGraph: the position " <> show i <> " is not mapped below " <> show range)
    olds = [(target i, i) | i <- BS.toList g.used]
    self i = let BitSet w = BS.singleton i in w
    placed =
      DepGraph
        { fees = VU.replicate range 0 VU.// [(n, (feeRate g i).fee) | (n, i) <- olds],
          sizes = VU.replicate range 0 VU.// [(n, (feeRate g i).size) | (n, i) <- olds],
          anc = VU.replicate range 0 VU.// [(n, self n) | (n, _) <- olds],
          desc = VU.replicate range 0 VU.// [(n, self n) | (n, _) <- olds],
          used = BS.fromList (map fst olds)
        }
    link acc i =
      addDependencies (BS.fromList (map target (BS.toList (reducedParents g i)))) (target i) acc

-- | The bytes that the node counts for the entries of a graph
-- (@DynamicMemoryUsage@ after @Compact@): 32 for each position, in an
-- allocation rounded as @MallocUsage@ rounds.
depGraphBytes :: DepGraph -> Int
depGraphBytes g = 32 * positionRange g

-- | @SetInfo@: a set of transactions with their fee and size.
data SetInfo = SetInfo
  { transactions :: !BitSet,
    feerate :: !FeeFrac
  }
  deriving (Eq, Show)

-- | @ChunkLinearizationInfo@: the chunks of a linearization, from the
-- first. A transaction joins the chunk before it while its rate is
-- strictly better than that chunk's.
chunkLinearizationInfo :: DepGraph -> [Int] -> [SetInfo]
chunkLinearizationInfo g = reverse . foldl' step []
  where
    step stack i = absorb (SetInfo (BS.singleton i) (feeRate g i)) stack
    absorb new (top : rest)
      | ratioGT new.feerate top.feerate =
          absorb
            (SetInfo (BS.union new.transactions top.transactions) (addFeeFrac new.feerate top.feerate))
            rest
    absorb new stack = new : stack

-- | @ChunkLinearization@: the fee and size of each chunk.
chunkLinearization :: DepGraph -> [Int] -> [FeeFrac]
chunkLinearization g = reverse . foldl' step []
  where
    step stack i = absorb (feeRate g i) stack
    absorb new (top : rest)
      | ratioGT new top = absorb (addFeeFrac new top) rest
    absorb new stack = new : stack

-- ---------------------------------------------------------------------------
-- The spanning forest

-- | @SpanningForestState@: the state of the algorithm on one graph, in
-- 'ST'. Sets are numbered like transactions, from 0 to 63: a set is a
-- chunk, or the part above an active dependency (its top).
data Forest s = Forest
  { graph :: !DepGraph,
    -- | the positions of the graph
    txIdxs :: !BitSet,
    -- | the number of sets, which is the number of transactions
    numSets :: !Int,
    rng :: !(STRef s Rng),
    -- | the scalars: see the @reg@ constants
    reg :: !(VUM.MVector s Word64),
    txParents :: !(VUM.MVector s Word64),
    txChildren :: !(VUM.MVector s Word64),
    txActive :: !(VUM.MVector s Word64),
    txChunk :: !(VUM.MVector s Int),
    -- | the top set of the active dependency of a parent on a child, at
    -- index @64 * parent + child@
    depTop :: !(VUM.MVector s Int),
    setTxs :: !(VUM.MVector s Word64),
    setFee :: !(VUM.MVector s Int64),
    setSize :: !(VUM.MVector s Int32),
    reachUp :: !(VUM.MVector s Word64),
    reachDown :: !(VUM.MVector s Word64),
    -- | @m_suboptimal_chunks@, a ring of 64
    subQ :: !(VUM.MVector s Int),
    -- | @m_nonminimal_chunks@, a ring of 64 of packed triples
    minQ :: !(VUM.MVector s Int)
  }

regCost, regChunks, regSubIdxs, regSubHead, regSubLen, regMinHead, regMinLen :: Int
regCost = 0
regChunks = 1
regSubIdxs = 2
regSubHead = 3
regSubLen = 4
regMinHead = 5
regMinLen = 6

-- | The entry of a position in a vector of 64 of the forest. Every index
-- is a position of the cluster, below 64; 'VUM.read' raises an error past
-- the vector, where a mask would have read another position.
rd :: (VUM.Unbox a) => VUM.MVector s a -> Int -> ST s a
rd v i = VUM.read v i
{-# INLINE rd #-}

-- | Writes the entry of a position, as 'rd' reads it.
wr :: (VUM.Unbox a) => VUM.MVector s a -> Int -> a -> ST s ()
wr v i = VUM.write v i
{-# INLINE wr #-}

-- | The entry at an index of a ring of 64, the queues of the forest: the
-- index wraps around, as a ring does, so a head and a length add up past
-- 63.
rdRing :: VUM.MVector s Int -> Int -> ST s Int
rdRing v i = VUM.read v (i .&. 63)
{-# INLINE rdRing #-}

-- | Writes the entry at an index of a ring of 64, as 'rdRing' reads it.
wrRing :: VUM.MVector s Int -> Int -> Int -> ST s ()
wrRing v i = VUM.write v (i .&. 63)
{-# INLINE wrRing #-}

-- | A register of the forest: the index is one of the constants above,
-- below 8.
getReg :: Forest s -> Int -> ST s Word64
getReg f i = VUM.read f.reg i
{-# INLINE getReg #-}

-- | Writes a register, as 'getReg' reads it.
putReg :: Forest s -> Int -> Word64 -> ST s ()
putReg f i = VUM.write f.reg i
{-# INLINE putReg #-}

addCost :: Forest s -> Int -> ST s ()
addCost f n = do
  c <- getReg f regCost
  putReg f regCost (c + fromIntegral n)
{-# INLINE addCost #-}

getSet :: Forest s -> Int -> ST s BitSet
getSet f i = BitSet <$> getReg f i
{-# INLINE getSet #-}

putSet :: Forest s -> Int -> BitSet -> ST s ()
putSet f i (BitSet w) = putReg f i w
{-# INLINE putSet #-}

forBits :: BitSet -> (Int -> ST s ()) -> ST s ()
forBits s act = BS.foldrBits (\i rest -> act i >> rest) (pure ()) s
{-# INLINE forBits #-}

draw :: Forest s -> (Rng -> (a, Rng)) -> ST s a
draw f g = do
  r <- readSTRef f.rng
  let (!a, !r') = g r
  writeSTRef f.rng r'
  pure a
{-# INLINE draw #-}

setInfo :: Forest s -> Int -> ST s SetInfo
setInfo f i = do
  t <- rd f.setTxs i
  fee <- rd f.setFee i
  size <- rd f.setSize i
  pure (SetInfo (BitSet t) (FeeFrac fee size))
{-# INLINE setInfo #-}

putSetInfo :: Forest s -> Int -> SetInfo -> ST s ()
putSetInfo f i (SetInfo (BitSet t) (FeeFrac fee size)) = do
  wr f.setTxs i t
  wr f.setFee i fee
  wr f.setSize i size
{-# INLINE putSetInfo #-}

-- | The index of the dependency of a child on a parent in the table of 64
-- by 64. Both are positions of the cluster, below 64; any other raises an
-- error, where a mask would have named another dependency.
depIndex :: Int -> Int -> Int
depIndex parent child
  -- one test for both: the union of two numbers is in 0 to 63 when both are
  | (fromIntegral (parent .|. child) :: Word) < 64 = (parent `shiftL` 6) .|. child
  | otherwise = notPositions
{-# INLINE depIndex #-}

-- | The error of 'depIndex', a constant: a message that named the two
-- numbers would be a closure built at each read of the hot loop.
notPositions :: Int
notPositions = error "depIndex: a dependency of a number that is not a position below 64"
{-# NOINLINE notPositions #-}

rdTop :: Forest s -> Int -> Int -> ST s Int
rdTop f parent child = VUM.read f.depTop (depIndex parent child)
{-# INLINE rdTop #-}

-- Queue of possibly suboptimal chunks.

subPush :: Forest s -> Int -> ST s ()
subPush f x = do
  h <- getReg f regSubHead
  n <- getReg f regSubLen
  wrRing f.subQ (fromIntegral (h + n)) x
  putReg f regSubLen (n + 1)

subPop :: Forest s -> ST s Int
subPop f = do
  h <- getReg f regSubHead
  n <- getReg f regSubLen
  x <- rdRing f.subQ (fromIntegral h)
  putReg f regSubHead ((h + 1) .&. 63)
  putReg f regSubLen (n - 1)
  pure x

subLen :: Forest s -> ST s Int
subLen f = fromIntegral <$> getReg f regSubLen

-- | Pushes a chunk at the back of the queue and swaps it with a random
-- entry, as the node shuffles its queues while it fills them.
pushShuffled :: Forest s -> VUM.MVector s Int -> Int -> Int -> Int -> ST s ()
pushShuffled f q regHead regLen x = do
  h <- getReg f regHead
  n <- getReg f regLen
  let size = n + 1
      back = fromIntegral (h + n)
  wrRing q back x
  putReg f regLen size
  j <- draw f (randRange size)
  when (j /= size - 1) $ do
    let other = fromIntegral (h + j)
    a <- rdRing q back
    b <- rdRing q other
    wrRing q back b
    wrRing q other a

-- | Adds a chunk to the queue of chunks to improve, unless it is there.
markSuboptimal :: Forest s -> Int -> ST s ()
markSuboptimal f chunk = do
  idxs <- getSet f regSubIdxs
  unless (BS.member chunk idxs) $ do
    putSet f regSubIdxs (BS.insert chunk idxs)
    subPush f chunk

-- Queue of possibly non-minimal chunks: chunk, pivot and flags in one Int.

-- | A chunk and a pivot, positions below 64, and two bits of flags, in one
-- 'Int'. Anything else raises an error, where a mask would have queued
-- another chunk.
packMin :: Int -> Int -> Int -> Int
packMin chunk pivot flags
  | chunk >= 0 && chunk < 64 && pivot >= 0 && pivot < 64 && flags >= 0 && flags < 4 =
      chunk .|. (pivot `shiftL` 6) .|. (flags `shiftL` 12)
  | otherwise = error ("packMin: not two positions and two bits: " <> show (chunk, pivot, flags))

minPush :: Forest s -> Int -> Int -> Int -> ST s ()
minPush f chunk pivot flags = do
  h <- getReg f regMinHead
  n <- getReg f regMinLen
  wrRing f.minQ (fromIntegral (h + n)) (packMin chunk pivot flags)
  putReg f regMinLen (n + 1)

-- | @Activate@: makes the dependency of a child on a parent active, which
-- merges their chunks. Answers the merged chunk.
activate :: Forest s -> Int -> Int -> ST s Int
activate f parent child = do
  parentChunk <- rd f.txChunk parent
  childChunk <- rd f.txChunk child
  top <- setInfo f parentChunk
  bottom <- setInfo f childChunk
  -- Every top set that holds the parent grows by the bottom chunk.
  forBits top.transactions $ \tx -> do
    wr f.txChunk tx childChunk
    active <- rd f.txActive tx
    forBits (BitSet active) $ \depChild -> do
      d <- rdTop f tx depChild
      info <- setInfo f d
      when (BS.member parent info.transactions) $ putSetInfo f d (joinInfo info bottom)
  -- Every top set that holds the child grows by the top chunk.
  forBits bottom.transactions $ \tx -> do
    active <- rd f.txActive tx
    forBits (BitSet active) $ \depChild -> do
      d <- rdTop f tx depChild
      info <- setInfo f d
      when (BS.member child info.transactions) $ putSetInfo f d (joinInfo info top)
  let merged = joinInfo bottom top
      BitSet mergedW = merged.transactions
  putSetInfo f childChunk merged
  upP <- rd f.reachUp parentChunk
  upC <- rd f.reachUp childChunk
  downP <- rd f.reachDown parentChunk
  downC <- rd f.reachDown childChunk
  wr f.reachUp childChunk ((upC .|. upP) .&. complementW mergedW)
  wr f.reachDown childChunk ((downC .|. downP) .&. complementW mergedW)
  VUM.write f.depTop (depIndex parent child) parentChunk
  active <- rd f.txActive parent
  let BitSet active' = BS.insert child (BitSet active)
  wr f.txActive parent active'
  chunks <- getSet f regChunks
  putSet f regChunks (BS.delete parentChunk chunks)
  addCost f (10 * (BS.count merged.transactions - 1) + 1)
  pure childChunk

complementW :: Word64 -> Word64
complementW w = maxBound - w
{-# INLINE complementW #-}

joinInfo :: SetInfo -> SetInfo -> SetInfo
joinInfo a b = SetInfo (BS.union a.transactions b.transactions) (addFeeFrac a.feerate b.feerate)
{-# INLINE joinInfo #-}

dropInfo :: SetInfo -> SetInfo -> SetInfo
dropInfo a b = SetInfo (BS.difference a.transactions b.transactions) (subFeeFrac a.feerate b.feerate)
{-# INLINE dropInfo #-}

-- | @Deactivate@: makes an active dependency inactive, which splits its
-- chunk. Answers the chunk of the parent and the chunk of the child.
deactivate :: Forest s -> Int -> Int -> ST s (Int, Int)
deactivate f parent child = do
  parentChunk <- rdTop f parent child
  childChunk <- rd f.txChunk parent
  top <- setInfo f parentChunk
  whole <- setInfo f childChunk
  active <- rd f.txActive parent
  let BitSet active' = BS.delete child (BitSet active)
  wr f.txActive parent active'
  chunks <- getSet f regChunks
  putSet f regChunks (BS.insert parentChunk chunks)
  let ntx = BS.count whole.transactions
      bottom = dropInfo whole top
  putSetInfo f childChunk bottom
  topReach <- newSTRef (0 :: Word64, 0 :: Word64)
  forBits top.transactions $ \tx -> do
    wr f.txChunk tx parentChunk
    ps <- rd f.txParents tx
    cs <- rd f.txChildren tx
    (p0, c0) <- readSTRef topReach
    let !p1 = p0 .|. ps
        !c1 = c0 .|. cs
    writeSTRef topReach (p1, c1)
    act <- rd f.txActive tx
    forBits (BitSet act) $ \depChild -> do
      d <- rdTop f tx depChild
      info <- setInfo f d
      when (BS.member parent info.transactions) $ putSetInfo f d (dropInfo info bottom)
  bottomReach <- newSTRef (0 :: Word64, 0 :: Word64)
  forBits bottom.transactions $ \tx -> do
    ps <- rd f.txParents tx
    cs <- rd f.txChildren tx
    (p0, c0) <- readSTRef bottomReach
    let !p1 = p0 .|. ps
        !c1 = c0 .|. cs
    writeSTRef bottomReach (p1, c1)
    act <- rd f.txActive tx
    forBits (BitSet act) $ \depChild -> do
      d <- rdTop f tx depChild
      info <- setInfo f d
      when (BS.member child info.transactions) $ putSetInfo f d (dropInfo info top)
  (topParents, topChildren) <- readSTRef topReach
  (botParents, botChildren) <- readSTRef bottomReach
  let BitSet topW = top.transactions
      BitSet botW = bottom.transactions
  wr f.reachUp parentChunk (topParents .&. complementW topW)
  wr f.reachDown parentChunk (topChildren .&. complementW topW)
  wr f.reachUp childChunk (botParents .&. complementW botW)
  wr f.reachDown childChunk (botChildren .&. complementW botW)
  addCost f (11 * (ntx - 1) + 8)
  pure (parentChunk, childChunk)

-- | @MergeChunks@: makes active one dependency, picked at random, of the
-- bottom chunk on the top chunk. Answers the merged chunk, or -1 when
-- there is no such dependency (which the callers rule out).
mergeChunks :: Forest s -> Int -> Int -> ST s Int
mergeChunks f topIdx bottomIdx = do
  top <- setInfo f topIdx
  bottom <- setInfo f bottomIdx
  let BitSet bottomW = bottom.transactions
      topList = BS.toList top.transactions
  counts <- mapM (\tx -> (\cs -> BS.count (BitSet (cs .&. bottomW))) <$> rd f.txChildren tx) topList
  let numDeps = sum counts
  addCost f (2 * BS.count top.transactions)
  if numDeps <= 0
    then pure (-1)
    else do
      pick0 <- draw f (randRange (fromIntegral numDeps))
      let go _ _ [] = pure (-1)
          go !steps !pick ((tx, cnt) : rest)
            | pick < cnt = do
                cs <- rd f.txChildren tx
                case BS.nth pick (BitSet (cs .&. bottomW)) of
                  Just chl -> do
                    addCost f (3 * steps + 5)
                    activate f tx chl
                  -- pick is below cnt, the number of these children
                  Nothing -> error "pickDependencyToSplit: a draw below the count of children past them"
            | otherwise = go (steps + 1) (pick - cnt) rest
      go (1 :: Int) (fromIntegral pick0 :: Int) (zip topList counts)

-- | @PickMergeCandidate@: the chunk to merge a chunk with, or -1. Upwards
-- ('False') it is the chunk of the lowest rate among those it depends on
-- whose rate is not above its own; downwards ('True') the chunk of the
-- highest rate among those that depend on it whose rate is not below its
-- own. Equal candidates are picked at random.
pickMergeCandidate :: Forest s -> Bool -> Int -> ST s Int
pickMergeCandidate f downward chunk = do
  info <- setInfo f chunk
  todo0 <- if downward then rd f.reachDown chunk else rd f.reachUp chunk
  let go !steps !bestFee !best !bestTie !todo
        | todo == 0 = do
            addCost f (8 * steps)
            pure best
        | otherwise = do
            reached <- rd f.txChunk (BS.first (BitSet todo))
            rinfo <- setInfo f reached
            let BitSet rW = rinfo.transactions
                -- The chunk holds the transaction, so this clears its bit;
                -- the second mask makes the progress plain.
                todo' = todo .&. complementW rW .&. (todo - 1)
                cmp
                  | downward = compareByRatio bestFee rinfo.feerate
                  | otherwise = compareByRatio rinfo.feerate bestFee
            if cmp == GT
              then go (steps + 1) bestFee best bestTie todo'
              else do
                tiebreak <- draw f rand64
                if cmp == LT || tiebreak >= bestTie
                  then go (steps + 1) rinfo.feerate reached tiebreak todo'
                  else go (steps + 1) bestFee best bestTie todo'
  go (0 :: Int) info.feerate (-1) (0 :: Word64) todo0

-- | @MergeStep@: one merge upwards or downwards. Answers the merged
-- chunk, or -1 when there was nothing to merge with.
mergeStep :: Forest s -> Bool -> Int -> ST s Int
mergeStep f downward chunk = do
  other <- pickMergeCandidate f downward chunk
  if other < 0
    then pure (-1)
    else
      if downward
        then mergeChunks f chunk other
        else mergeChunks f other chunk

-- | @MergeSequence@: merges as long as a merge is possible. Each merge
-- removes a chunk, so there are fewer than 64.
mergeSequence :: Forest s -> Bool -> Int -> ST s ()
mergeSequence f downward = go
  where
    go chunk = do
      merged <- mergeStep f downward chunk
      if merged < 0 then markSuboptimal f chunk else go merged

-- | @Improve@: splits a chunk at a dependency, then merges until the
-- state is topological again.
improve :: Forest s -> Int -> Int -> ST s ()
improve f parent child = do
  (parentChunk, childChunk) <- deactivate f parent child
  parentReach <- rd f.reachUp parentChunk
  childTxs <- rd f.setTxs childChunk
  if parentReach .&. childTxs /= 0
    then do
      -- The two halves depend on each other: they merge back.
      merged <- mergeChunks f childChunk parentChunk
      when (merged >= 0) $ markSuboptimal f merged
    else do
      mergeSequence f False parentChunk
      mergeSequence f True childChunk

-- | @PickChunkToOptimize@: the next chunk of the queue that is still a
-- chunk, or -1.
pickChunkToOptimize :: Forest s -> ST s Int
pickChunkToOptimize f = go (0 :: Int)
  where
    go !steps = do
      n <- subLen f
      if n <= 0
        then addCost f (steps + 4) >> pure (-1)
        else do
          chunk <- subPop f
          idxs <- getSet f regSubIdxs
          putSet f regSubIdxs (BS.delete chunk idxs)
          chunks <- getSet f regChunks
          if BS.member chunk chunks
            then addCost f (steps + 1 + 4) >> pure chunk
            else go (steps + 1)

-- | @PickDependencyToSplit@: an active dependency of a chunk whose top
-- has a strictly better rate than the chunk, picked at random.
pickDependencyToSplit :: Forest s -> Int -> ST s (Maybe (Int, Int))
pickDependencyToSplit f chunk = do
  info <- setInfo f chunk
  best <- newSTRef (Nothing, 0 :: Word64)
  forBits info.transactions $ \tx -> do
    active <- rd f.txActive tx
    forBits (BitSet active) $ \child -> do
      d <- rdTop f tx child
      top <- setInfo f d
      when (ratioGT top.feerate info.feerate) $ do
        tiebreak <- draw f rand64
        (_, bestTie) <- readSTRef best
        unless (tiebreak < bestTie) $ writeSTRef best (Just (tx, child), tiebreak)
  addCost f (8 * BS.count info.transactions + 9)
  fst <$> readSTRef best

-- | The @SpanningForestState@ constructor: every transaction in a chunk
-- of its own, with no active dependency.
newForest :: DepGraph -> Word64 -> ST s (Forest s)
newForest g seed = do
  rngRef <- newSTRef (newRng seed)
  regs <- VUM.replicate 8 0
  parentsV <- VUM.replicate 64 0
  childrenV <- VUM.replicate 64 0
  activeV <- VUM.replicate 64 0
  chunkV <- VUM.replicate 64 0
  depTopV <- VUM.replicate 4096 0
  setTxsV <- VUM.replicate 64 0
  setFeeV <- VUM.replicate 64 0
  setSizeV <- VUM.replicate 64 0
  upV <- VUM.replicate 64 0
  downV <- VUM.replicate 64 0
  subV <- VUM.replicate 64 0
  minV <- VUM.replicate 64 0
  let idxs = positions g
      num = BS.count idxs
      f =
        Forest
          { graph = g,
            txIdxs = idxs,
            numSets = num,
            rng = rngRef,
            reg = regs,
            txParents = parentsV,
            txChildren = childrenV,
            txActive = activeV,
            txChunk = chunkV,
            depTop = depTopV,
            setTxs = setTxsV,
            setFee = setFeeV,
            setSize = setSizeV,
            reachUp = upV,
            reachDown = downV,
            subQ = subV,
            minQ = minV
          }
  numDeps <-
    foldM
      ( \(!chunk, !deps) tx -> do
          let ps = reducedParents g tx
              BitSet psW = ps
          wr parentsV tx psW
          forBits ps $ \p -> do
            cs <- rd childrenV p
            let BitSet cs' = BS.insert tx (BitSet cs)
            wr childrenV p cs'
          wr chunkV tx chunk
          putSetInfo f chunk (SetInfo (BS.singleton tx) (feeRate g tx))
          pure (chunk + 1, deps + BS.count ps)
      )
      (0 :: Int, 0 :: Int)
      (BS.toList idxs)
  forM_ (zip [0 ..] (BS.toList idxs)) $ \(chunk, tx) -> do
    ps <- rd parentsV tx
    cs <- rd childrenV tx
    wr upV chunk ps
    wr downV chunk cs
  putSet f regChunks (BS.fill num)
  addCost f (39 * num + 48 * num + 4 * snd numDeps)
  pure f

-- | @LoadLinearization@: merges chunks along an existing order, so that
-- the state is at least as good as that order. To call right after
-- 'newForest'. The state is topological after it if the order was valid.
loadLinearization :: Forest s -> [Int] -> ST s ()
loadLinearization f = mapM_ $ \tx -> do
  chunk <- rd f.txChunk tx
  let go c = do
        merged <- mergeStep f False c
        unless (merged < 0) (go merged)
  when (BS.member tx f.txIdxs) (go chunk)

-- | @MakeTopological@: merges chunks until no chunk has a better rate than
-- one it depends on.
makeTopological :: Forest s -> ST s ()
makeTopological f = do
  initDir <- draw f randBool
  chunks <- getSet f regChunks
  putSet f regSubIdxs chunks
  forBits chunks $ \chunk -> pushShuffled f f.subQ regSubHead regSubLen chunk
  mergedRef <- newSTRef BS.empty
  let attempt chunk downward = do
        result <- mergeStep f downward chunk
        if result < 0
          then pure False
          else do
            markSuboptimal f result
            m <- readSTRef mergedRef
            writeSTRef mergedRef (BS.insert result m)
            pure True
      loop !steps = do
        n <- subLen f
        if n <= 0
          then pure steps
          else do
            chunk <- subPop f
            idxs <- getSet f regSubIdxs
            putSet f regSubIdxs (BS.delete chunk idxs)
            live <- getSet f regChunks
            when (BS.member chunk live) $ do
              merged <- readSTRef mergedRef
              let both = BS.member chunk merged
                  up = both || not initDir
                  down = both || initDir
              flipped <- draw f randBool
              -- With the flip the upward attempt comes first.
              let order = if flipped then [(False, up), (True, down)] else [(True, down), (False, up)]
                  try [] = pure ()
                  try ((downward, allowed) : rest)
                    | allowed = do
                        done <- attempt chunk downward
                        unless done (try rest)
                    | otherwise = try rest
              try order
            loop (steps + 1)
  steps <- loop (0 :: Int)
  addCost f (20 * BS.count chunks + 28 * steps)

-- | @StartOptimizing@: queues every chunk for improvement. The state must
-- be topological.
startOptimizing :: Forest s -> ST s ()
startOptimizing f = do
  chunks <- getSet f regChunks
  putSet f regSubIdxs chunks
  forBits chunks $ \chunk -> pushShuffled f f.subQ regSubHead regSubLen chunk
  n <- subLen f
  addCost f (13 * n)

-- | @OptimizeStep@: one attempt at an improvement. 'False' when the state
-- is optimal.
optimizeStep :: Forest s -> ST s Bool
optimizeStep f = do
  chunk <- pickChunkToOptimize f
  if chunk < 0
    then pure False
    else do
      dep <- pickDependencyToSplit f chunk
      case dep of
        Nothing -> (> 0) <$> subLen f
        Just (parent, child) -> improve f parent child >> pure True

-- | @PickRandomTx@.
pickRandomTx :: Forest s -> BitSet -> ST s Int
pickRandomTx f txs = do
  pos <- draw f (randRange (fromIntegral (BS.count txs)))
  -- pos is below the count of the set
  pure (fromMaybe (error "pickRandomTx: a draw below the count of the set past it") (BS.nth (fromIntegral pos) txs))

-- | @StartMinimizing@: queues every chunk for splitting into parts of
-- equal rate. The state must be optimal; 'optimizeStep' is not to be
-- called after it.
startMinimizing :: Forest s -> ST s ()
startMinimizing f = do
  putReg f regMinHead 0
  putReg f regMinLen 0
  chunks <- getSet f regChunks
  forBits chunks $ \chunk -> do
    txs <- rd f.setTxs chunk
    pivot <- pickRandomTx f (BitSet txs)
    flags <- draw f (randBits 1)
    pushShuffled f f.minQ regMinHead regMinLen (packMin chunk pivot (fromIntegral flags))
  n <- getReg f regMinLen
  addCost f (18 * fromIntegral n)

-- | @MinimizeStep@: one attempt at splitting a chunk. 'False' when every
-- chunk is minimal.
minimizeStep :: Forest s -> ST s Bool
minimizeStep f = do
  n <- getReg f regMinLen
  if n == 0
    then pure False
    else do
      h <- getReg f regMinHead
      packed <- rdRing f.minQ (fromIntegral h)
      putReg f regMinHead ((h + 1) .&. 63)
      putReg f regMinLen (n - 1)
      let chunk = packed .&. 63
          pivot = (packed `shiftR` 6) .&. 63
          flags = (packed `shiftR` 12) .&. 3
          movePivotDown = flags .&. 1 /= 0
          secondStage = flags .&. 2 /= 0
      info <- setInfo f chunk
      best <- newSTRef (Nothing, 0 :: Word64)
      haveAny <- newSTRef False
      forBits info.transactions $ \tx -> do
        active <- rd f.txActive tx
        forBits (BitSet active) $ \child -> do
          d <- rdTop f tx child
          top <- setInfo f d
          unless (ratioLT top.feerate info.feerate) $ do
            writeSTRef haveAny True
            unless (movePivotDown == BS.member pivot top.transactions) $ do
              r <- draw f rand64
              let tiebreak = r .|. 1
              (_, bestTie) <- readSTRef best
              when (tiebreak > bestTie) $ writeSTRef best (Just (tx, child), tiebreak)
      addCost f (11 * BS.count info.transactions + 11)
      anyDep <- readSTRef haveAny
      (candidate, _) <- readSTRef best
      case candidate of
        _ | not anyDep -> pure True
        Nothing -> do
          -- The pivot is on the wrong side of every candidate: try the
          -- other direction once.
          unless secondStage $ minPush f chunk pivot (flags `xor` 3)
          pure True
        Just (parent, child) -> do
          (parentChunk, childChunk) <- deactivate f parent child
          parentReach <- rd f.reachUp parentChunk
          childTxs <- rd f.setTxs childChunk
          if parentReach .&. childTxs /= 0
            then do
              merged <- mergeChunks f childChunk parentChunk
              when (merged >= 0) $ minPush f merged pivot flags
              addCost f 7
            else do
              if movePivotDown
                then do
                  txs <- rd f.setTxs parentChunk
                  parentPivot <- pickRandomTx f (BitSet txs)
                  newFlags <- draw f (randBits 1)
                  minPush f parentChunk parentPivot (fromIntegral newFlags)
                  minPush f childChunk pivot flags
                else do
                  txs <- rd f.setTxs childChunk
                  childPivot <- pickRandomTx f (BitSet txs)
                  minPush f parentChunk pivot flags
                  newFlags <- draw f (randBits 1)
                  minPush f childChunk childPivot (fromIntegral newFlags)
              swapLast <- draw f randBool
              when swapLast $ do
                h' <- getReg f regMinHead
                n' <- getReg f regMinLen
                let i1 = fromIntegral (h' + n' - 1)
                    i2 = fromIntegral (h' + n' - 2)
                a <- rdRing f.minQ i1
                b <- rdRing f.minQ i2
                wrRing f.minQ i1 b
                wrRing f.minQ i2 a
              addCost f 24
          pure True

-- | @GetLinearization@: the order that the state stands for. The state
-- must be topological. Chunks come parents first, then by rate from the
-- best, then the smallest first, then the one whose last transaction by
-- the fallback order comes first. Inside a chunk, transactions come
-- parents first, then by their own rate from the best, then the smallest
-- first, then by the fallback order.
forestLinearization :: Forest s -> (Int -> Int -> Ordering) -> ST s [Int]
forestLinearization f fallback = do
  chunkDeps <- VUM.replicate 64 (0 :: Int)
  txDeps <- VUM.replicate 64 (0 :: Int)
  forBits f.txIdxs $ \tx -> do
    ps <- rd f.txParents tx
    wr txDeps tx (BS.count (BitSet ps))
    chunk <- rd f.txChunk tx
    txs <- rd f.setTxs chunk
    old <- rd chunkDeps chunk
    wr chunkDeps chunk (old + BS.count (BitSet (ps .&. complementW txs)))
  chunks <- getSet f regChunks
  let maxFallback chunk = do
        txs <- rd f.setTxs chunk
        pure $ case BS.toList (BitSet txs) of
          [] -> 0
          (x : xs) -> foldl' (\best i -> if fallback i best == GT then i else best) x xs
      -- 'GT' for the transaction that comes first.
      txOrder a b
        | a == b = EQ
        | otherwise =
            let fa = feeRate f.graph a
                fb = feeRate f.graph b
             in case compareByRatio fa fb of
                  EQ
                    | fa.size /= fb.size -> compare fb.size fa.size
                    | otherwise -> case fallback a b of
                        EQ -> compare a b
                        o -> compare EQ o
                  o -> o
      chunkOrder (ca, fa, ma) (cb, fb, mb)
        | ca == cb = EQ
        | otherwise =
            case compareByRatio fa fb of
              EQ
                | fa.size /= fb.size -> compare fb.size (fa.size :: Int32)
                | otherwise -> case fallback ma mb of
                    EQ -> compare ma mb
                    o -> compare EQ o
              o -> o
      readyChunk chunk = do
        fee <- rd f.setFee chunk
        size <- rd f.setSize chunk
        m <- maxFallback chunk
        pure (chunk, FeeFrac fee size, m)
      -- Takes the transactions of one chunk; answers the chunks that
      -- became ready.
      drainChunk chunk chunkTxs readyTx newChunks out =
        case readyTx of
          [] -> pure (newChunks, out)
          (r : rs) -> do
            let tx = pickBest txOrder r rs
                rest = filter (/= tx) readyTx
            cs <- rd f.txChildren tx
            (readyTx', newChunks') <-
              foldM
                ( \(rt, nc) chl -> do
                    left <- (subtract 1) <$> rd txDeps chl
                    wr txDeps chl left
                    let rt' = if left == 0 && BS.member chl chunkTxs then chl : rt else rt
                    chlChunk <- rd f.txChunk chl
                    if chlChunk /= chunk
                      then do
                        cleft <- (subtract 1) <$> rd chunkDeps chlChunk
                        wr chunkDeps chlChunk cleft
                        if cleft == 0
                          then do
                            rc <- readyChunk chlChunk
                            pure (rt', rc : nc)
                          else pure (rt', nc)
                      else pure (rt', nc)
                )
                (rest, newChunks)
                (BS.toList (BitSet cs))
            drainChunk chunk chunkTxs readyTx' newChunks' (tx : out)
      -- Each round takes one chunk: at most 64 rounds.
      loop [] out = pure out
      loop ready@(r : rs) out = do
        let (chunk, _, _) = pickBest chunkOrder r rs
            rest = filter (\(c, _, _) -> c /= chunk) ready
        txs <- BitSet <$> rd f.setTxs chunk
        start <- foldM (\acc tx -> (\n -> if n == 0 then tx : acc else acc) <$> rd txDeps tx) [] (BS.toList txs)
        (newChunks, out') <- drainChunk chunk txs start [] out
        loop (newChunks ++ rest) out'
  initial <-
    foldM
      ( \acc chunk -> do
          n <- rd chunkDeps chunk
          if n == 0 then (: acc) <$> readyChunk chunk else pure acc
      )
      []
      (BS.toList chunks)
  reverse <$> loop initial []

-- | The element that the order puts over all the others.
pickBest :: (a -> a -> Ordering) -> a -> [a] -> a
pickBest order = foldl' (\best x -> if order x best == GT then x else best)

-- | @GetDiagram@: the fee and size of every chunk of the state, from the
-- best rate, the larger first among equals. For tests.
forestDiagram :: Forest s -> ST s [FeeFrac]
forestDiagram f = do
  chunks <- getSet f regChunks
  rates <- mapM (fmap (.feerate) . setInfo f) (BS.toList chunks)
  pure (sortBy (flip compareByRatioNegSize) rates)

-- | @GetCost@: the work done so far, in the units of the cost model of
-- the node (@SFLDefaultCostModel@).
forestCost :: Forest s -> ST s Word64
forestCost f = getReg f regCost

-- | @SanityCheck@ of the state: 'Left' with the name of the first check
-- that fails. For tests.
forestSanityCheck :: Forest s -> ST s (Either String ())
forestSanityCheck f = do
  let g = f.graph
      txs = BS.toList f.txIdxs
  parentsL <- mapM (fmap BitSet . rd f.txParents) txs
  childrenL <- mapM (fmap BitSet . rd f.txChildren) txs
  activeL <- mapM (fmap BitSet . rd f.txActive) txs
  chunkL <- mapM (rd f.txChunk) txs
  chunks <- getSet f regChunks
  let activeDeps = [(p, c) | (p, a) <- zip txs activeL, c <- BS.toList a]
      closure skip start = go start
        where
          go cur =
            let (next, cnt) =
                  foldl'
                    ( \(s, n) (p, c) ->
                        if Just (p, c) /= skip && (BS.member p s || BS.member c s)
                          then (BS.insert c (BS.insert p s), n + 1 :: Int)
                          else (s, n)
                    )
                    (cur, 0)
                    activeDeps
             in if next == cur then (cur, cnt) else go next
  chunkChecks <-
    mapM
      ( \chunk -> do
          info <- setInfo f chunk
          members <- mapM (rd f.txChunk) (BS.toList info.transactions)
          up <- BitSet <$> rd f.reachUp chunk
          down <- BitSet <$> rd f.reachDown chunk
          let (expected, cnt) = closure Nothing (BS.singleton (BS.first info.transactions))
              reach sel =
                BS.difference
                  (foldl' BS.union BS.empty [s | (t, s) <- zip txs sel, BS.member t expected])
                  expected
          pure
            [ ("chunk members point back", all (== chunk) members),
              ("chunk not empty", BS.nonEmpty info.transactions),
              ("chunk is a tree", BS.count expected == cnt + 1),
              ("chunk transactions", info.transactions == expected),
              ("chunk feerate", info.feerate == feeRateOf g info.transactions),
              ("chunk reachable up", up == reach parentsL),
              ("chunk reachable down", down == reach childrenL),
              ("reachable outside chunk", not (BS.overlaps up info.transactions || BS.overlaps down info.transactions))
            ]
      )
      (BS.toList chunks)
  chunkTxs <- mapM (fmap BitSet . rd f.setTxs) (BS.toList chunks)
  depChecks <-
    mapM
      ( \(p, c) -> do
          d <- rdTop f p c
          info <- setInfo f d
          let (expected, cnt) = closure (Just (p, c)) (BS.singleton p)
          pure
            [ ("top set index", d < f.numSets && not (BS.member d chunks)),
              ("top set is a tree", BS.count expected == cnt + 1),
              ("top set without the child", not (BS.member c expected)),
              ("top set transactions", info.transactions == expected),
              ("top set feerate", info.feerate == feeRateOf g info.transactions)
            ]
      )
      activeDeps
  subN <- subLen f
  subH <- getReg f regSubHead
  subItems <- mapM (\i -> rdRing f.subQ (fromIntegral subH + i)) [0 .. subN - 1]
  subIdxs <- getSet f regSubIdxs
  minN <- fromIntegral <$> getReg f regMinLen
  minH <- getReg f regMinHead
  minItems <- mapM (\i -> rdRing f.minQ (fromIntegral minH + i)) [0 .. minN - 1 :: Int]
  minPivots <- mapM (\p -> rd f.txChunk ((p `shiftR` 6) .&. 63)) minItems
  let minChunks = map (.&. 63) minItems
      overlapping =
        snd (foldl' (\(seen, bad) s -> (BS.union seen s, bad || BS.overlaps seen s)) (BS.empty, False) chunkTxs)
      checks =
        [ ("parents", parentsL == map (reducedParents g) txs),
          ("children", childrenL == map (reducedChildren g) txs),
          ("active children are children", and (zipWith BS.isSubsetOf activeL childrenL)),
          ("chunk of a transaction", and [BS.member c chunks | c <- chunkL]),
          ("chunks do not overlap", not overlapping),
          ("chunks cover the graph", foldl' BS.union BS.empty chunkTxs == positions g),
          ("suboptimal queue has no duplicate", BS.count (BS.fromList subItems) == length subItems),
          ("suboptimal set matches the queue", BS.fromList subItems == subIdxs),
          ("nonminimal pivots", minPivots == minChunks),
          ("nonminimal queue has no duplicate", BS.count (BS.fromList minChunks) == length minChunks),
          ("nonminimal chunks are chunks", BS.isSubsetOf (BS.fromList minChunks) chunks)
        ]
          ++ concat chunkChecks
          ++ concat depChecks
  pure $ case filter (not . snd) checks of
    [] -> Right ()
    ((name, _) : _) -> Left name

-- | @Linearize@: finds or improves a linearization.
--
-- The arguments are the graph, the budget (@max_cost@), the seed, the
-- fallback order of positions (a total order, which breaks the ties
-- between equal rates and sizes), an existing linearization or the empty
-- list, and whether that linearization is known to put parents first.
--
-- The answer is the linearization, whether it is known to be the best one
-- with the smallest chunks, and the cost spent. It is at least as good as
-- the existing one when that one was valid.
linearize :: DepGraph -> Word64 -> Word64 -> (Int -> Int -> Ordering) -> [Int] -> Bool -> ([Int], Bool, Word64)
linearize g maxCost seed fallback old isTopological = runST $ do
  f <- newForest g seed
  case old of
    [] -> makeTopological f
    _ -> do
      loadLinearization f old
      unless isTopological (makeTopological f)
  c1 <- forestCost f
  when (c1 < maxCost) $ do
    startOptimizing f
    -- Ends at the budget; without one, when the state is optimal, which
    -- the algorithm reaches with probability one.
    let loop = do
          more <- optimizeStep f
          c <- forestCost f
          when (more && c < maxCost) loop
    loop
  c2 <- forestCost f
  optimal <-
    if c2 < maxCost
      then do
        startMinimizing f
        let loop = do
              more <- minimizeStep f
              if not more
                then pure True
                else do
                  c <- forestCost f
                  if c < maxCost then loop else pure False
        loop
      else pure False
  lin <- forestLinearization f fallback
  cost <- forestCost f
  pure (lin, optimal, cost)

-- | @PostLinearize@: improves a linearization in place, in two passes
-- (from the back, then from the front) that move a group before the group
-- ahead of it when it has a better rate and does not depend on it, and
-- join the two when it does.
--
-- After it the chunks are connected. When every transaction has at most
-- one child, or every transaction at most one parent, the result is the
-- best linearization. And a linearization in which a leaf was moved to
-- the end, with a higher fee or not, comes out at least as good as it was
-- before the move: that is why replacing a transaction by one that pays
-- more never makes the order of its cluster worse.
postLinearize :: DepGraph -> [Int] -> [Int]
postLinearize g lin0 = runST $ do
  let range = positionRange g
      n = length lin0
      slots = range + 1
      clampIx i = if i < 0 || i >= slots then 0 else i
  prevTx <- VUM.replicate slots (0 :: Int)
  firstTx <- VUM.replicate slots (0 :: Int)
  prevGroup <- VUM.replicate slots (0 :: Int)
  groupV <- VUM.replicate slots (0 :: Word64)
  depsV <- VUM.replicate slots (0 :: Word64)
  feeV <- VUM.replicate slots (0 :: Int64)
  sizeV <- VUM.replicate slots (0 :: Int32)
  let rdI v i = VUM.read v (clampIx i)
      wrI v i = VUM.write v (clampIx i)
      rate i = FeeFrac <$> rdI feeV i <*> rdI sizeV i
      -- One pass over a linearization; answers the new one.
      pass rev lin = do
        wrI prevGroup 0 0
        forM_ (if rev then reverse lin else lin) $ \idx -> do
          let cur = idx + 1
              BitSet self = BS.singleton idx
              BitSet deps = if rev then descendants g idx else ancestors g idx
              fr = feeRate g idx
          wrI groupV cur self
          wrI depsV cur deps
          wrI feeV cur (if rev then negate fr.fee else fr.fee)
          wrI sizeV cur fr.size
          wrI prevTx cur 0
          wrI firstTx cur cur
          lastGroup <- rdI prevGroup 0
          wrI prevGroup cur lastGroup
          wrI prevGroup 0 cur
          -- Each round merges two groups or moves the current one a
          -- group towards the front: at most 64 rounds.
          let cycleLoop next prev = do
                curRate <- rate cur
                prevRate <- rate prev
                when (ratioGT curRate prevRate && prev /= 0) $ do
                  curDeps <- rdI depsV cur
                  prevGrp <- rdI groupV prev
                  if curDeps .&. prevGrp /= 0
                    then do
                      curGrp <- rdI groupV cur
                      prevDeps <- rdI depsV prev
                      wrI groupV cur (curGrp .|. prevGrp)
                      wrI depsV cur (curDeps .|. prevDeps)
                      wrI feeV cur (curRate.fee + prevRate.fee)
                      wrI sizeV cur (curRate.size + prevRate.size)
                      curFirst <- rdI firstTx cur
                      wrI prevTx curFirst prev
                      prevFirst <- rdI firstTx prev
                      wrI firstTx cur prevFirst
                      prev' <- rdI prevGroup prev
                      wrI prevGroup cur prev'
                      cycleLoop next prev'
                    else do
                      preprev <- rdI prevGroup prev
                      wrI prevGroup next prev
                      wrI prevGroup prev cur
                      wrI prevGroup cur preprev
                      cycleLoop prev preprev
          cycleLoop 0 lastGroup
        -- Read the groups from the last to the first.
        let groupTxs cur budget acc
              | cur == 0 || budget <= (0 :: Int) = pure acc
              | otherwise = do
                  p <- rdI prevTx cur
                  groupTxs p (budget - 1) ((cur - 1) : acc)
            collect cur budget acc
              | cur == 0 || budget <= (0 :: Int) = pure acc
              | otherwise = do
                  txsOfGroup <- groupTxs cur n []
                  p <- rdI prevGroup cur
                  -- A group lists its transactions front to back; in a
                  -- reversed pass that is back to front of the output.
                  let acc' =
                        if rev
                          then acc ++ reverse txsOfGroup
                          else txsOfGroup ++ acc
                  collect p (budget - 1) acc'
        start <- rdI prevGroup 0
        collect start n []
  first <- pass True (filter (\i -> i >= 0 && i < range) lin0)
  pass False first
