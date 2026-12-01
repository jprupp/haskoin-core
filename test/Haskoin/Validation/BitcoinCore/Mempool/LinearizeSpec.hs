{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- | The linearization of clusters, against @cluster_linearize_tests.cpp@ of
-- Bitcoin Core 32.1 with its vectors (@data\/cluster_linearize_optimal.txt@
-- holds those of @depgraph_optimal_tests@), and the invariants of the fuzz
-- targets of @fuzz\/cluster_linearize.cpp@ as properties, with the models
-- of that file: a search of every topological subset and, for small
-- clusters, of every order.
module Haskoin.Validation.BitcoinCore.Mempool.LinearizeSpec
  ( spec,
    genDepGraph,
    genConnectedDepGraph,
    genLinearization,
    isLinearization,
    makeConnected,
    exhaustiveLinearize,
  )
where

import Control.Monad (foldM, foldM_, forM_, unless)
import Control.Monad.ST (runST)
import Data.Bits (shiftL, shiftR, testBit, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Int (Int32, Int64)
import Data.List (permutations, sort, sortOn)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64, Word8)
import Haskoin.Util (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCore.Mempool.BitSet (BitSet)
import Haskoin.Validation.BitcoinCore.Mempool.BitSet qualified as BS
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
import Haskoin.Validation.BitcoinCore.Mempool.Linearize
import Test.Hspec
import Test.Hspec.QuickCheck (modifyMaxSuccess, prop)
import Test.QuickCheck hiding ((.&.))

-- ---------------------------------------------------------------------------
-- The encoding of DepGraphFormatter (src/test/util/cluster_linearize.h)

-- | @WriteVarInt@ of @serialize.h@.
putVarInt :: Word64 -> [Word8]
putVarInt = go [] 0
  where
    go acc (len :: Int) n =
      let byte = fromIntegral (n .&. 0x7f) .|. (if len > 0 then 0x80 else 0)
       in if n <= 0x7f then byte : acc else go (byte : acc) (len + 1) ((n `shiftR` 7) - 1)

-- | @ReadVarInt@ of @serialize.h@ for a type with the given largest value:
-- 'Nothing' where the node throws.
getVarInt :: Word64 -> ByteString -> Maybe (Word64, ByteString)
getVarInt maxval = go 0
  where
    go n bytes = do
      (byte, rest) <- B.uncons bytes
      if n > maxval `shiftR` 7
        then Nothing
        else do
          let n' = (n `shiftL` 7) .|. fromIntegral (byte .&. 0x7f)
          if byte .&. 0x80 /= 0
            then if n' == maxval then Nothing else go (n' + 1) rest
            else Just (n', rest)

getVarInt64 :: ByteString -> Maybe (Word64, ByteString)
getVarInt64 = getVarInt maxBound

signedToUnsigned :: Int64 -> Word64
signedToUnsigned x
  | x < 0 = 2 * fromIntegral (negate (x + 1)) + 1
  | otherwise = 2 * fromIntegral x

unsignedToSigned :: Word64 -> Int64
unsignedToSigned x
  | testBit x 0 = negate (fromIntegral (x `div` 2)) - 1
  | otherwise = fromIntegral (x `div` 2)

-- | @DepGraphFormatter::Ser@.
encodeDepGraph :: DepGraph -> ByteString
encodeDepGraph g = B.pack (go BS.empty [] topoOrder ++ [0])
  where
    topoOrder = map snd (sort [(BS.count (ancestors g i), i) | i <- BS.toList (positions g)])
    go _ _ [] = []
    go done earlier (idx : rest) =
      let f = feeRate g idx
          (depBytes, diff) = deps idx (reverse earlier) BS.empty 0
          addHoles = BS.difference (BS.difference (BS.fill idx) done) (positions g)
          (posBytes, done')
            | BS.isEmpty addHoles =
                (putVarInt (diff + fromIntegral (BS.count (BS.difference done (BS.fill idx)))), done)
            | otherwise =
                ( putVarInt (diff + fromIntegral (BS.count done + BS.count addHoles)),
                  BS.union done addHoles
                )
       in putVarInt (fromIntegral f.size)
            ++ putVarInt (signedToUnsigned f.fee)
            ++ depBytes
            ++ posBytes
            ++ go (BS.insert idx done') (earlier ++ [idx]) rest
    -- The earlier transactions, from the last: a skip count for each
    -- parent that the parents written so far do not imply.
    deps _ [] _ diff = ([], diff)
    deps idx (d : ds) written (diff :: Word64)
      | BS.overlaps (descendants g d) written = deps idx ds written diff
      | BS.member d (ancestors g idx) =
          let (more, diff') = deps idx ds (BS.insert d written) 0
           in (putVarInt diff ++ more, diff')
      | otherwise = deps idx ds written (diff + 1)

-- | @DepGraphFormatter::Unser@ for a set type of the given size (32 or
-- 64): the graph, and the bytes that were not read.
decodeDepGraph :: Int -> ByteString -> (DepGraph, ByteString)
decodeDepGraph setSize = go emptyDepGraph [] 0
  where
    finish topo reordering width rest = (remapDepGraph topo reordering width, rest)
    go topo reordering width bytes =
      case readTx topo (length reordering) bytes of
        Nothing -> finish topo reordering width (leftover bytes)
        Just (f, newAnc, diff, readError, rest) ->
          let (topoIdx, topo1) = addTransaction f topo
              topo2 = addDependencies newAnc topoIdx topo1
              (reordering', width')
                | width < setSize =
                    let d = fromIntegral (diff `mod` fromIntegral setSize) :: Int
                     in if d <= width
                          then
                            ( map (\p -> if p >= width - d then p + 1 else p) reordering ++ [width - d],
                              width + 1
                            )
                          else (reordering ++ [d], d + 1)
                | otherwise =
                    let d = fromIntegral (diff `mod` fromIntegral (setSize - length reordering)) :: Int
                        holes = BS.toList (BS.difference (BS.fill setSize) (BS.fromList reordering))
                     in (reordering ++ take 1 (drop d holes), width)
           in if readError
                then finish topo2 reordering' width' rest
                else go topo2 reordering' width' rest
    -- What is left when the end of the graph was read, or nothing.
    leftover bytes = case getVarInt 0x7fffffff bytes of
      Just (_, rest) -> rest
      Nothing -> B.empty
    -- One transaction: its fee and size, its ancestors, the last skip
    -- count, whether a read failed, and the rest. 'Nothing' at the end.
    readTx topo topoIdx bytes = do
      (size0, r1) <- getVarInt 0x7fffffff bytes
      let size = fromIntegral (size0 .&. 0x3fffff) :: Int32
      if size == 0 || txCount topo == setSize
        then Nothing
        else do
          (coded, r2) <- getVarInt64 r1
          let f = FeeFrac (unsignedToSigned (coded .&. 0xfffffffffffff)) size
          Just $ case getVarInt64 r2 of
            Nothing -> (f, BS.empty, 0, True, B.empty)
            Just (diff0, r3) -> readDeps f (reverse [0 .. topoIdx - 1]) BS.empty diff0 r3
      where
        readDeps f [] anc diff rest = (f, anc, diff, False, rest)
        readDeps f (d : ds) anc diff rest
          | BS.member d anc = readDeps f ds anc diff rest
          | diff == 0 =
              let anc' = BS.union anc (ancestors topo d)
               in case getVarInt64 rest of
                    Nothing -> (f, anc', 0, True, B.empty)
                    Just (diff', rest') -> readDeps f ds anc' diff' rest'
          | otherwise = readDeps f ds anc (diff - 1) rest

-- ---------------------------------------------------------------------------
-- Checks and models of the tests of the node

-- | @SanityCheck(depgraph)@.
depGraphSane :: DepGraph -> Property
depGraphSane g =
  conjoin $
    [ counterexample "position range" $
        positionRange g === (if BS.isEmpty ps then 0 else BS.lastOf ps + 1),
      counterexample "count" $ txCount g === length idxs
    ]
      ++ [ counterexample ("transaction " ++ show i) $
             conjoin
               [ BS.member i (ancestors g i),
                 and [BS.isSupersetOf (ancestors g i) (ancestors g a) | a <- BS.toList (ancestors g i)],
                 and [BS.member j (ancestors g i) == BS.member i (descendants g j) | j <- idxs],
                 not (BS.member i (reducedParents g i)),
                 not (BS.member i (reducedChildren g i)),
                 and
                   [ BS.isSubsetOf (BS.intersection (ancestors g p) parents) (BS.singleton p)
                   | let parents = reducedParents g i,
                     p <- BS.toList parents
                   ],
                 and
                   [ BS.isSubsetOf (BS.intersection (descendants g c) childs) (BS.singleton c)
                   | let childs = reducedChildren g i,
                     c <- BS.toList childs
                   ]
               ]
         | i <- idxs
         ]
      ++ [ counterexample "acyclic graph" $
             conjoin
               [ counterexample "round trip" $ fst (decodeDepGraph 64 enc) == g,
                 counterexample "nothing left" $ B.null (snd (decodeDepGraph 64 enc)),
                 counterexample "round trip without the end" $
                   fst (decodeDepGraph 64 (B.take (B.length enc - 1) enc)) == g,
                 counterexample "parents" $ and [closure reducedParents i == ancestors g i | i <- idxs],
                 counterexample "children" $ and [closure reducedChildren i == descendants g i | i <- idxs]
               ]
         | isAcyclic g,
           let enc = encodeDepGraph g
         ]
  where
    ps = positions g
    idxs = BS.toList ps
    closure step i = go (BS.singleton i)
      where
        go s =
          let s' = BS.foldlBits (\acc j -> BS.union acc (step g j)) s s
           in if s' == s then s else go s'

-- | @SanityCheck(depgraph, linearization)@.
isLinearization :: DepGraph -> [Int] -> Bool
isLinearization g lin = length lin == txCount g && go BS.empty lin
  where
    go _ [] = True
    go done (i : rest) =
      BS.member i (positions g)
        && BS.difference (ancestors g i) done == BS.singleton i
        && go (BS.insert i done) rest

-- | @MaxOptimalLinearizationCost@.
maxOptimalCost :: Int -> Word64
maxOptimalCost n = 2 * fromMaybe 0 (lookup n (zip [0 ..] costs))
  where
    costs =
      [ 0,
        0, 545, 928, 1633, 2647, 4065, 5598, 8258,
        9505, 11471, 14137, 19553, 20460, 26191, 28397, 32599,
        41631, 47419, 56329, 57767, 72196, 63652, 95366, 96537,
        115653, 125407, 131734, 145090, 156349, 164665, 194224, 203953,
        207710, 225878, 239971, 252284, 256534, 222142, 251332, 357098,
        325788, 295867, 410053, 497483, 533892, 576572, 577845, 572400,
        592536, 455082, 609249, 659130, 714091, 544507, 718788, 562378,
        601926, 1025081, 732725, 708896, 738224, 900445, 1092519, 1139946
      ]

-- | @MakeConnected@.
makeConnected :: DepGraph -> DepGraph
makeConnected g0 = go g0 (BS.difference (positions g0) first0) first0
  where
    first0 = findConnectedComponent g0 (positions g0)
    go g todo comp
      | BS.isEmpty todo = g
      | otherwise =
          let next = findConnectedComponent g todo
              g' = addDependencies (BS.singleton (BS.lastOf comp)) (BS.first next) g
           in go g' (BS.difference todo next) next

-- | @SimpleCandidateFinder::FindCandidateSet@: the best topological
-- subset of what is left, and the iterations used.
findCandidate :: DepGraph -> BitSet -> Int -> (SetInfo, Int)
findCandidate g todo maxIter = go [(BS.empty, todo)] maxIter start
  where
    info s = SetInfo s (feeRateOf g s)
    start = info (BS.intersection (ancestors g (BS.first todo)) todo)
    go [] left best = (best, maxIter - left)
    go _ 0 best = (best, maxIter)
    go ((inc, und) : queue) left best =
      case [s | s <- BS.toList und, BS.isEmpty inc || BS.overlaps inc (ancestors g s)] of
        [] -> go queue left best
        (split : _) ->
          let new = info (BS.union inc (BS.intersection todo (ancestors g split)))
              best' = if compareByRatioNegSize new.feerate best.feerate == GT then new else best
              queue' =
                (inc, BS.difference und (descendants g split))
                  : (new.transactions, BS.difference und new.transactions)
                  : queue
           in go queue' (left - 1) best'

-- | @SimpleLinearize@: a linearization, and whether it is known to be
-- the best.
simpleLinearize :: DepGraph -> Int -> ([Int], Bool)
simpleLinearize g = go (positions g) [] True
  where
    go todo acc optimal budget
      | BS.isEmpty todo = (concat (reverse acc), optimal)
      | otherwise =
          let (cand, used) = findCandidate g todo budget
           in go
                (BS.difference todo cand.transactions)
                (appendTopo g cand.transactions : acc)
                (optimal && used /= budget)
                (budget - used)

-- | @ExhaustiveLinearize@: the best of all orders, with the most chunks
-- among the best. For small graphs.
exhaustiveLinearize :: DepGraph -> [Int]
exhaustiveLinearize g = go [] [] (filter (isLinearization g) (permutations (BS.toList (positions g))))
  where
    go best _ [] = best
    go best chunking (p : ps) =
      let c = chunkLinearization g p
          cmp = compareChunks c chunking
       in if null best || cmp == Just GT || (cmp == Just EQ && length c > length chunking)
            then go p c ps
            else go best chunking ps

atLeastAsGood :: [FeeFrac] -> [FeeFrac] -> Bool
atLeastAsGood a b = compareChunks a b `elem` [Just GT, Just EQ]

-- ---------------------------------------------------------------------------
-- Generators

genFeeFrac :: Gen FeeFrac
genFeeFrac =
  frequency
    [ (3, FeeFrac <$> choose (0, 8) <*> choose (1, 4)),
      (2, FeeFrac <$> choose (-20, 200) <*> choose (1, 40)),
      (1, FeeFrac <$> choose (-0x8000000000000, 0x7ffffffffffff) <*> choose (1, 0x3fffff))
    ]

-- | A graph of up to the given number of transactions, in positions that
-- need not put parents first and that can leave holes.
genDepGraph :: Int -> Gen DepGraph
genDepGraph maxN = do
  n <- choose (0, maxN)
  topo <- foldM addOne emptyDepGraph [0 .. n - 1]
  holes <- frequency [(3, pure 0), (1, choose (0, min 5 (64 - n)))]
  places <- take n <$> shuffle [0 .. n + holes - 1]
  let range = if null places then 0 else maximum places + 1
  pure (remapDepGraph topo places range)
  where
    addOne g i = do
      f <- genFeeFrac
      k <- frequency [(2, pure 0), (4, pure 1), (2, pure 2), (1, choose (0, 4))]
      parents <- if i == 0 then pure [] else vectorOf k (choose (0, i - 1))
      let (idx, g') = addTransaction f g
      pure (addDependencies (BS.fromList parents) idx g')

genConnectedDepGraph :: Int -> Gen DepGraph
genConnectedDepGraph maxN = makeConnected <$> genDepGraph maxN

-- | @ReadLinearization@: an order of the transactions, with parents first
-- or not.
genLinearization :: Bool -> DepGraph -> Gen [Int]
genLinearization topological g = go (positions g)
  where
    go todo
      | BS.isEmpty todo = pure []
      | otherwise = do
          let ready
                | topological =
                    [j | j <- BS.toList todo, BS.intersection (ancestors g j) todo == BS.singleton j]
                | otherwise = BS.toList todo
          case ready of
            [] -> pure []
            _ -> do
              j <- elements ready
              (j :) <$> go (BS.delete j todo)

-- | @BuildTreeGraph@: the graph with only the first parent, or the first
-- child, of each transaction.
buildTreeGraph :: DepGraph -> Bool -> DepGraph
buildTreeGraph g childDirection = foldl link base (BS.toList (positions g))
  where
    range = positionRange g
    filled =
      foldl
        (\acc i -> snd (addTransaction (if BS.member i (positions g) then feeRate g i else emptyFeeFrac) acc))
        emptyDepGraph
        [0 .. range - 1]
    base = removeTransactions (BS.difference (BS.fill range) (positions g)) filled
    link acc i
      | childDirection =
          let cs = reducedChildren g i
           in if BS.nonEmpty cs then addDependencies (BS.singleton i) (BS.first cs) acc else acc
      | otherwise =
          let ps = reducedParents g i
           in if BS.nonEmpty ps then addDependencies (BS.singleton (BS.first ps)) i acc else acc

-- ---------------------------------------------------------------------------

hex :: Text -> ByteString
hex = fromMaybe B.empty . decodeHex

-- | @TestDepGraphSerialization@: a cluster given as fee, size and parents
-- for each position ('Nothing' for a hole) and its encoding.
serializes :: [Maybe (Int64, Int32, [Int])] -> Text -> Expectation
serializes clusterTxs expected = do
  let n = length clusterTxs
      feeOf = maybe (FeeFrac 0 0x3fffff) (\(f, s, _) -> FeeFrac f s)
      added = foldl (\acc t -> snd (addTransaction (feeOf t) acc)) emptyDepGraph clusterTxs
      linked =
        foldl
          (\acc (i, t) -> maybe acc (\(_, _, ps) -> addDependencies (BS.fromList ps) i acc) t)
          added
          (zip [0 ..] clusterTxs)
      g = removeTransactions (BS.fromList [i | (i, Nothing) <- zip [0 .. n - 1] clusterTxs]) linked
  encodeHex (encodeDepGraph g) `shouldBe` expected
  (fst (decodeDepGraph 32 (hex expected)) == g) `shouldBe` True

readVectors :: IO [(ByteString, [Int])]
readVectors = do
  content <- C.readFile "data/cluster_linearize_optimal.txt"
  pure
    [ (hex (T.pack (C.unpack h)), map (read . C.unpack) (C.split ',' l))
    | line <- C.lines content,
      not (C.null line),
      C.head line /= '#',
      [h, l] <- [C.words line]
    ]

-- | The steps of the algorithm one by one with the checks of the fuzz
-- target @clusterlin_sfl@. Answers the failed check, if any.
sflSteps :: DepGraph -> Word64 -> Maybe ([Int], Bool) -> Either String ()
sflSteps g seed input = runST $ do
  f <- newForest g seed
  let check lastDiagram wasOptimal isOptimal isMinimal = do
        sane <- forestSanityCheck f
        diagram <- forestDiagram f
        lin <- forestLinearization f compare
        let linDiagram = chunkLinearization g lin
            cmpLin = compareChunks linDiagram diagram
            cmpLast = compareChunks diagram lastDiagram
            problems =
              [ either id (const "") sane,
                if isLinearization g lin then "" else "not a linearization",
                if cmpLin `elem` [Just GT, Just EQ] then "" else "linearization worse than the state",
                if isOptimal && cmpLin /= Just EQ then "optimal state and linearization differ" else "",
                if isMinimal && length diagram /= length linDiagram then "minimal state: chunk count" else "",
                if null lastDiagram || cmpLast `elem` [Just GT, Just EQ] then "" else "diagram got worse",
                if wasOptimal && not (null lastDiagram) && cmpLast /= Just EQ then "optimal diagram changed" else "",
                if wasOptimal && length diagram < length lastDiagram then "optimal diagram lost chunks" else ""
              ]
        pure (diagram, filter (not . null) problems)
      -- Runs a step until it answers False, checking after each.
      steps step lastDiagram wasOptimal isOptimal = do
        (diagram, problems) <- check lastDiagram wasOptimal isOptimal False
        if not (null problems)
          then pure (diagram, problems)
          else do
            more <- step
            if more then steps step diagram isOptimal isOptimal else pure (diagram, [])
  start <- case input of
    Just (lin, True) -> loadLinearization f lin >> pure (chunkLinearization g lin)
    Just (lin, False) -> loadLinearization f lin >> makeTopological f >> pure []
    Nothing -> makeTopological f >> pure []
  (d0, p0) <- check start False False False
  startOptimizing f
  (d1, p1) <- steps (optimizeStep f) d0 False False
  (d2, p2) <- check d1 False True False
  startMinimizing f
  (d3, p3) <- steps (minimizeStep f) d2 True True
  (d4, p4) <- check d3 True True True
  cost <- forestCost f
  let (simpleLin, simpleOptimal) = simpleLinearize g 30000
      simpleDiagram = chunkLinearization g simpleLin
      simpleCmp = compareChunks d4 simpleDiagram
      final =
        [ if cost <= maxOptimalCost (txCount g) then "" else "cost " ++ show cost,
          if simpleCmp `elem` [Just GT, Just EQ] then "" else "worse than the simple search",
          if simpleOptimal && simpleCmp /= Just EQ then "differs from the optimal simple search" else "",
          if simpleCmp == Just EQ && length d4 < length simpleDiagram
            then "fewer chunks than the simple search"
            else ""
        ]
  pure $ case concat [p0, p1, p2, p3, p4, filter (not . null) final] of
    [] -> Right ()
    (p : _) -> Left p

spec :: Spec
spec = describe "Linearize" $ do
  describe "depgraph_ser_tests (cluster_linearize_tests.cpp)" $ do
    it "the empty cluster" $ serializes [] "00"
    it "one transaction" $ serializes [Just (0, 1, [])] "01000000"
    it "a child" $ serializes [Just (42, 11, []), Just (-13, 7, [0])] "0b54000719000000"
    it "two parents" $
      serializes
        [Just (64, 128, []), Just (128, 256, []), Just (1, 1, [0, 1])]
        "80008000008100810001010200000000"
    it "an order that does not put parents first" $
      serializes
        [Just (57, 114, [1]), Just (-57, 113, []), Just (-58, 115, [1]), Just (58, 116, [2])]
        "71710072720001737301007474000100"
    it "five transactions" $
      serializes
        [Just (1, 3, [1, 2]), Just (1, 2, []), Just (3, 1, []), Just (1, 1, [0]), Just (2, 1, [1])]
        "0202000106010104010003020100030102000200"
    it "holes" $
      serializes
        [ Nothing,
          Just (1, 3, [4, 6]),
          Nothing,
          Nothing,
          Just (1, 2, []),
          Nothing,
          Just (3, 1, []),
          Nothing,
          Nothing,
          Nothing,
          Just (1, 1, [1]),
          Nothing,
          Nothing,
          Just (2, 1, [4])
        ]
        "0202030106060104010b030201000b0102000400"

  describe "depgraph_optimal_tests (cluster_linearize_tests.cpp)" $ do
    vectors <- runIO readVectors
    it "reads the 227 vectors of the node" $ length vectors `shouldBe` 227
    it "finds the linearization of the node from every start and with every seed" $
      forM_ (zip [0 :: Int ..] vectors) $ \(n, (enc, expected)) -> do
        let (g, _) = decodeDepGraph 64 enc
            run lin (iter :: Int) = do
              let seed = fromIntegral (n * 7919 + iter * 104729) `xor` 0x9e3779b97f4a7c15
                  (old, topo) = case iter `mod` 4 of
                    0 -> ([], True)
                    1 -> (lin, True)
                    2 -> (sortOn (BS.count . ancestors g) (reverse lin), True)
                    _ -> (reverse lin, False)
                  (lin', optimal, cost) = linearize g 1000000000000 seed compare old topo
              unless (optimal && lin' == expected && cost <= maxOptimalCost (txCount g)) $
                expectationFailure
                  ("vector " ++ show n ++ " iteration " ++ show iter ++ ": " ++ show (lin', optimal, cost))
              pure lin'
        foldM_ run [] [0 .. 7]

  describe "dependency graphs (fuzz targets clusterlin_depgraph_*, clusterlin_components)" $ do
    prop "a generated graph is sane and acyclic" $
      forAll (genDepGraph 20) $ \g -> depGraphSane g .&&. isAcyclic g
    prop "a decoded graph is sane and acyclic" $
      forAll (B.pack <$> listOf arbitrary) $ \bytes ->
        let g = fst (decodeDepGraph 64 bytes) in depGraphSane g .&&. isAcyclic g
    prop "a dependency of an ancestor on a descendant is a cycle" $
      forAll (genDepGraph 12) $ \g ->
        let pairs = [(p, c) | p <- BS.toList (positions g), c <- BS.toList (BS.delete p (ancestors g p))]
         in not (null pairs) ==>
              forAll (elements pairs) $ \(p, c) ->
                not (isAcyclic (addDependencies (BS.singleton p) c g))
    prop "operations match a simulation with closures" $
      forAll (listOf (choose (0, 3 :: Int)) >>= mapM genOp) $ \ops ->
        let (real, sim) = foldl applyOp (emptyDepGraph, []) ops
            closed = closeSim sim
         in conjoin
              [ counterexample "positions" $ BS.toList (positions real) === sort (map (\(i, _, _) -> i) closed),
                counterexample "transactions" $
                  and [feeRate real i == f && ancestors real i == a | (i, f, a) <- closed],
                depGraphSane real
              ]
    prop "connected components" $
      forAll (genDepGraph 20) $ \g ->
        forAll (sublistOf (BS.toList (positions g))) $ \sub ->
          let todo = BS.fromList sub
              comp = findConnectedComponent g todo
              near j = BS.intersection todo (BS.union (ancestors g j) (descendants g j))
              reach i = fixed (\s -> BS.foldlBits (\acc j -> BS.union acc (near j)) s s) (BS.singleton i)
           in if BS.isEmpty todo
                then BS.isEmpty comp
                else
                  and
                    [ BS.isSubsetOf comp todo,
                      BS.nonEmpty comp,
                      (comp == todo) == isConnected g todo,
                      todo /= positions g || (comp == todo) == isConnectedGraph g,
                      and [reach i == comp | i <- BS.toList comp],
                      and [connectedComponent g todo i == comp | i <- BS.toList comp]
                    ]
    prop "makeConnected connects" $
      forAll (genDepGraph 20) $ \g -> isConnectedGraph (makeConnected g)

  describe "chunks (fuzz target clusterlin_chunking)" $
    prop "are the best prefixes of what is left" $
      forAll (genDepGraph 20) $ \g ->
        forAll (genLinearization True g) $ \lin ->
          let chunks = chunkLinearization g lin
              infos = chunkLinearizationInfo g lin
              naive todo
                | BS.isEmpty todo = []
                | otherwise =
                    let prefixes = drop 1 (scanl (\s i -> BS.insert i s) BS.empty (filter (`BS.member` todo) lin))
                        better b s = if ratioGT (feeRateOf g s) (feeRateOf g b) then s else b
                        best = foldl better (headOr prefixes) prefixes
                     in best : naive (BS.difference todo best)
           in conjoin
                [ chunks === map (.feerate) infos,
                  property (and [feeRateOf g i.transactions == i.feerate | i <- infos]),
                  property (and (zipWith (\a b -> compareByRatio b a /= GT) chunks (drop 1 chunks))),
                  map (.transactions) infos === naive (positions g)
                ]

  describe "the steps of the algorithm (fuzz target clusterlin_sfl)" $
    modifyMaxSuccess (const 300) $ do
      prop "keep every invariant, from scratch" $
        forAll ((,) <$> genConnectedDepGraph 14 <*> arbitrary) $ \(g, seed) ->
          txCount g > 1 ==> sflSteps g seed Nothing === Right ()
      prop "keep every invariant, from an order" $
        forAll ((,,) <$> genDepGraph 14 <*> arbitrary <*> arbitrary) $ \(g, seed, topo) ->
          forAll (genLinearization topo g) $ \lin ->
            txCount g > 1 ==> sflSteps g seed (Just (lin, topo)) === Right ()

  describe "linearize (fuzz target clusterlin_linearize)" $
    modifyMaxSuccess (const 300) $ do
      prop "is a linearization, never worse than a valid input, optimal with enough budget" $
        forAll ((,,,) <$> genDepGraph 16 <*> arbitrary <*> choose (0, 6 :: Int) <*> genBudget) $
          \(g, seed, mode, budget) ->
            forAll (genLinearization (mode >= 4) g) $ \old0 ->
              let old = if mode < 2 then [] else old0
                  (lin, optimal, _) = linearize g budget seed compare old (mode >= 6)
                  chunks = chunkLinearization g lin
               in txCount g > 1 ==>
                    conjoin
                      [ counterexample "linearization" $ isLinearization g lin,
                        counterexample "input" $
                          mode < 4 || atLeastAsGood chunks (chunkLinearization g old),
                        counterexample "budget" $ budget <= maxOptimalCost (txCount g) || optimal
                      ]
      prop "an optimal result is the best, ordered by the rules, and the same for every seed" $
        forAll ((,,) <$> genDepGraph 12 <*> arbitrary <*> arbitrary) $ \(g, seed, seed2) ->
          forAll (genLinearization True g) $ \other ->
            let big = maxOptimalCost 64
                (lin, optimal, _) = linearize g big seed compare [] True
                (lin2, optimal2, _) = linearize g big seed2 compare other True
                chunks = chunkLinearization g lin
                (simpleLin, simpleOptimal) = simpleLinearize g 300000
                simpleChunks = chunkLinearization g simpleLin
                cmp = compareChunks chunks simpleChunks
             in txCount g > 1 ==>
                  conjoin
                    [ counterexample "optimal" $ optimal && optimal2,
                      counterexample "deterministic" $ lin === lin2,
                      counterexample "simple search" $ cmp `elem` [Just GT, Just EQ],
                      counterexample "simple search optimal" $ not simpleOptimal || cmp == Just EQ,
                      counterexample "chunk count" $ cmp /= Just EQ || length chunks >= length simpleChunks,
                      counterexample "other" $ atLeastAsGood chunks (chunkLinearization g other),
                      counterexample "order inside chunks" $ orderInsideChunks g lin,
                      counterexample "order of chunks" $ orderOfChunks g lin
                    ]
      prop "matches the search of every order on small clusters" $
        forAll ((,) <$> genDepGraph 7 <*> arbitrary) $ \(g, seed) ->
          let (lin, optimal, _) = linearize g 1000000 seed compare [] True
              best = exhaustiveLinearize g
              chunks = chunkLinearization g lin
              bestChunks = chunkLinearization g best
           in conjoin
                [ counterexample "optimal" optimal,
                  counterexample "diagram" $ compareChunks chunks bestChunks === Just EQ,
                  counterexample "chunk count" $ length chunks === length bestChunks
                ]
      prop "the simple search matches the search of every order" $
        forAll (genDepGraph 7) $ \g ->
          let (lin, optimal) = simpleLinearize g 1000000
           in optimal
                .&&. compareChunks (chunkLinearization g lin) (chunkLinearization g (exhaustiveLinearize g))
                === Just EQ

  describe "postLinearize (fuzz targets clusterlin_postlinearize*)" $ do
    prop "is a linearization, never worse, again and again, with connected chunks" $
      forAll (genDepGraph 20) $ \g ->
        forAll (genLinearization True g) $ \lin ->
          let post = postLinearize g lin
              post2 = postLinearize g post
              c0 = chunkLinearization g lin
              c1 = chunkLinearization g post
              c2 = chunkLinearization g post2
           in conjoin
                [ counterexample "linearization" $ isLinearization g post && isLinearization g post2,
                  counterexample "first pass" $ atLeastAsGood c1 c0,
                  counterexample "second pass" $ atLeastAsGood c2 c1,
                  counterexample "connected" $
                    and [isConnected g i.transactions | i <- chunkLinearizationInfo g post]
                ]
    prop "is optimal on trees" $
      forAll ((,,) <$> genDepGraph 20 <*> arbitrary <*> arbitrary) $ \(g0, direction, seed) ->
        let g = buildTreeGraph g0 direction
         in forAll (genLinearization True g) $ \lin ->
              let post = postLinearize g lin
                  post2 = postLinearize g post
                  c1 = chunkLinearization g post
                  (opt, _, _) = linearize g 1000000 seed compare post True
               in conjoin
                    [ counterexample "linearization" $ isLinearization g post,
                      counterexample "never worse" $ atLeastAsGood c1 (chunkLinearization g lin),
                      counterexample "stable" $ compareChunks (chunkLinearization g post2) c1 === Just EQ,
                      counterexample "optimal" $ compareChunks (chunkLinearization g opt) c1 === Just EQ
                    ]
    prop "a leaf moved to the end with a higher fee is never worse" $
      forAll ((,) <$> genDepGraph 20 <*> choose (0, 0x3ffff)) $ \(g, feeInc) ->
        txCount g > 0 ==>
          forAll ((,) <$> genLinearization True g <*> genLinearization True g) $ \(lin, linLeaf) ->
            let leaf = lastOr linLeaf
                moved = postLinearize g (filter (/= leaf) lin ++ [leaf])
                g' = setFee leaf ((feeRate g leaf).fee + feeInc) g
             in conjoin
                  [ counterexample "linearization" $ isLinearization g moved,
                    counterexample "never worse" $
                      atLeastAsGood (chunkLinearization g' moved) (chunkLinearization g lin)
                  ]
  where
    headOr xs = case xs of
      (x : _) -> x
      [] -> BS.empty
    lastOr xs = case reverse xs of
      (x : _) -> x
      [] -> 0
    fixed f x = let x' = f x in if x' == x then x else fixed f x'
    genBudget = oneof [choose (0, 3000), choose (0, 100000), pure (maxOptimalCost 64 + 1)]

-- | Inside every chunk, no transaction could have been taken earlier
-- against the order by rate, size and position.
orderInsideChunks :: DepGraph -> [Int] -> Bool
orderInsideChunks g lin = go BS.empty lin (chunkLinearizationInfo g lin)
  where
    go :: BitSet -> [Int] -> [SetInfo] -> Bool
    go _ _ [] = True
    go done rest (c : cs) =
      let n = BS.count c.transactions
          (chunk, rest') = splitAt n rest
       in pairs done chunk && go (BS.union done c.transactions) rest' cs
    pairs _ [] = True
    pairs done (t1 : ts) =
      and
        [ compareByRatioNegSize f1 f2 /= LT && (f1 /= f2 || t1 < t2)
        | t2 <- ts,
          BS.count (BS.difference (ancestors g t2) done) == 1,
          let f1 = feeRate g t1,
          let f2 = feeRate g t2
        ]
        && pairs (BS.insert t1 done) ts

-- | No chunk could have been taken earlier against the order by rate,
-- size and last position.
orderOfChunks :: DepGraph -> [Int] -> Bool
orderOfChunks g lin = go BS.empty (chunkLinearizationInfo g lin)
  where
    go :: BitSet -> [SetInfo] -> Bool
    go _ [] = True
    go done (c1 : cs) =
      and
        [ compareByRatioNegSize c1.feerate c2.feerate /= LT
            && (c1.feerate /= c2.feerate || BS.lastOf c1.transactions < BS.lastOf c2.transactions)
        | c2 <- cs,
          let anc = BS.foldlBits (\acc t -> BS.union acc (ancestors g t)) BS.empty c2.transactions,
          BS.isSubsetOf (BS.difference anc done) c2.transactions
        ]
        && go (BS.union done c1.transactions) cs

-- | An operation of the simulation of @clusterlin_depgraph_sim@.
data Op
  = OpAdd FeeFrac
  | OpDeps Int Word64
  | OpRemove Word64
  deriving (Show)

genOp :: Int -> Gen Op
genOp n = case n of
  0 -> OpAdd <$> genFeeFrac
  1 -> OpAdd <$> genFeeFrac
  2 -> OpDeps <$> choose (0, 63) <*> arbitrary
  _ -> OpRemove <$> frequency [(3, (\a b -> a .&. b) <$> arbitrary <*> arbitrary), (1, arbitrary)]

-- | Applies an operation to the graph and to its simulation: a list of
-- position, fee and size, and the ancestors given so far (not closed).
applyOp :: (DepGraph, [(Int, FeeFrac, BitSet)]) -> Op -> (DepGraph, [(Int, FeeFrac, BitSet)])
applyOp (real, sim) op = case op of
  OpAdd f
    | length sim >= 64 -> (real, sim)
    | otherwise ->
        let (idx, real') = addTransaction f real
         in (real', (idx, f, BS.singleton idx) : sim)
  OpDeps pick mask
    | null sim -> (real, sim)
    | otherwise ->
        let used = sort (map (\(i, _, _) -> i) sim)
            child = fromMaybe 0 (lookup (pick `mod` length used) (zip [0 ..] used))
            -- No descendant of the child as a parent: the node asks for it.
            parents =
              BS.fromList
                [ i
                | (k, i) <- zip [0 ..] used,
                  testBit mask k,
                  not (BS.member i (descendants real child))
                ]
         in ( addDependencies parents child real,
              [(i, f, if i == child then BS.union a parents else a) | (i, f, a) <- sim]
            )
  OpRemove mask ->
    let del = BS.fromList [i | i <- [0 .. 63], testBit mask i]
        closed = closeSim sim
     in ( removeTransactions del real,
          [(i, f, BS.difference a del) | (i, f, a) <- closed, not (BS.member i del)]
        )

-- | The simulation with the ancestors of ancestors added.
closeSim :: [(Int, FeeFrac, BitSet)] -> [(Int, FeeFrac, BitSet)]
closeSim sim
  | sim' == map (\(_, _, a) -> a) sim = sim
  | otherwise = closeSim [(i, f, a') | ((i, f, _), a') <- zip sim sim']
  where
    ancOf i = fromMaybe BS.empty (lookup i [(j, a) | (j, _, a) <- sim])
    sim' = [BS.foldlBits (\acc p -> BS.union acc (ancOf p)) a a | (_, _, a) <- sim]
