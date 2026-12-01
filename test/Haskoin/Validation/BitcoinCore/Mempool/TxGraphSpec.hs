{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- | The transaction graph, against @txgraph_tests.cpp@ of Bitcoin Core 32.1
-- with its values, and the fuzz target @txgraph@ (@fuzz\/txgraph.cpp@) as a
-- property: random operations on the graph and on a naive model of it (the
-- ancestors of every transaction, as sets), compared at each step and in
-- full at the end.
module Haskoin.Validation.BitcoinCore.Mempool.TxGraphSpec (spec) where

import Control.Monad (forM_, unless, when)
import Data.IntMap.Strict qualified as IM
import Data.IntSet qualified as IS
import Data.List (nub, sort, sortBy, (\\))
import Data.Maybe (fromMaybe, isJust)
import Data.Word (Word64)
import Haskoin.Validation.BitcoinCore.Mempool.BitSet qualified as BS
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
import Haskoin.Validation.BitcoinCore.Mempool.Linearize qualified as L
import Haskoin.Validation.BitcoinCore.Mempool.TxGraph
import Test.Hspec
import Test.Hspec.QuickCheck (modifyMaxSuccess, prop)
import Test.QuickCheck

-- | @HIGH_ACCEPTABLE_COST@ of the tests of the node.
highCost :: Word64
highCost = 100000000

type Graph = TxGraph Int

sane :: TxGraph k -> Expectation
sane g = sanityCheck g `shouldBe` Right ()

-- | Adds transactions whose keys are their numbers, as the tests of the
-- node order their handles by address.
addAll :: [FeeFrac] -> Graph -> ([Ref], Graph)
addAll fs g0 = (reverse refs, g)
  where
    (refs, g) = foldl' addOne ([], g0) (zip [0 ..] fs)
    addOne (acc, gr) (k, f) = let (r, gr') = addTransaction k f gr in (r : acc, gr')

existsTop :: Ref -> Graph -> Bool
existsTop r g = fst (exists r Top g)

countTop :: Graph -> Int
countTop g = fst (getTransactionCount Top g)

add2 :: FeeFrac -> FeeFrac -> Graph -> (Ref, Ref, Graph)
add2 f1 f2 g0 = (a, b, g2)
  where
    (a, g1) = addTransaction 0 f1 g0
    (b, g2) = addTransaction 1 f2 g1

-- | Every chunk of a walk that includes everything.
allChunks :: (Ord k) => TxGraph k -> [([Ref], FeeFrac)]
allChunks g = go (fst (getBlockBuilder g))
  where
    go b = case builderCurrentChunk b of
      Nothing -> []
      Just c -> c : go (builderInclude b)

-- | @block_builder_checker@ of @txgraph_chunk_chain@.
checkChunks :: Graph -> [[Ref]] -> Expectation
checkChunks g expected = do
  let chunks = allChunks g
  map fst chunks `shouldBe` expected
  forM_ chunks $ \(refs, rate) -> do
    forM_ refs $ \r -> fst (getMainChunkFeerate r g) `shouldBe` rate
    foldl' addFeeFrac emptyFeeFrac [fst (getIndividualFeerate r g) | r <- refs] `shouldBe` rate
  case reverse chunks of
    ((refs, rate) : _) -> fst (getWorstMainChunk g) `shouldBe` Just (reverse refs, rate)
    [] -> fst (getWorstMainChunk g) `shouldBe` Nothing

-- ---------------------------------------------------------------------------
-- The model of the fuzz target

-- | @SimTxGraph@: one level, as the ancestors of each transaction.
data Sim = Sim
  { txs :: !(IM.IntMap (FeeFrac, IS.IntSet)),
    -- | removed and not destroyed yet
    gone :: ![Int],
    oversized :: !(Maybe Bool),
    modified :: !IS.IntSet,
    realOptimal :: !Bool
  }

data World = World
  { real :: !(TxGraph Word64),
    -- | the main graph, then staging if any
    sims :: ![Sim],
    keys :: !(IM.IntMap Word64),
    maxCount :: !Int,
    maxSize :: !Word64,
    acceptable :: !Word64
  }

simAnc :: Sim -> Int -> IS.IntSet
simAnc s i = maybe IS.empty snd (IM.lookup i s.txs)

simDesc :: Sim -> Int -> IS.IntSet
simDesc s i = IS.fromList [j | (j, (_, a)) <- IM.toList s.txs, IS.member i a]

simFee :: Sim -> Int -> FeeFrac
simFee s i = maybe emptyFeeFrac fst (IM.lookup i s.txs)

simComponent :: Sim -> Int -> IS.IntSet
simComponent s i = go (IS.singleton i)
  where
    go set =
      let set' = IS.unions (set : [IS.union (simAnc s j) (simDesc s j) | j <- IS.toList set])
       in if set' == set then set else go set'

simComponents :: Sim -> [IS.IntSet]
simComponents s = go (IM.keysSet s.txs)
  where
    go todo = case IS.minView todo of
      Nothing -> []
      Just (i, _) -> let c = simComponent s i in c : go (IS.difference todo c)

simSize :: Sim -> IS.IntSet -> Word64
simSize s set = sum [fromIntegral (simFee s i).size | i <- IS.toList set]

componentOver :: World -> Sim -> IS.IntSet -> Bool
componentOver w s c = IS.size c > w.maxCount || simSize s c > w.maxSize

-- | @IsOversized@ of the model, with its cache.
simOversized :: World -> Sim -> (Bool, Sim)
simOversized w s = case s.oversized of
  Just o -> (o, s)
  Nothing -> let o = any (componentOver w s) (simComponents s) in (o, s {oversized = Just o})

simSum :: Sim -> FeeFrac
simSum s = foldl' addFeeFrac emptyFeeFrac (map fst (IM.elems s.txs))

makeModified :: Int -> Sim -> Sim
makeModified i s = s {modified = IS.union s.modified (simComponent s i)}

simAdd :: Int -> FeeFrac -> Sim -> Sim
simAdd i f s =
  makeModified
    i
    s
      { txs = IM.insert i (f, IS.singleton i) s.txs,
        realOptimal = False,
        oversized = if s.oversized == Just False then Nothing else s.oversized
      }

simAddDep :: Int -> Int -> Sim -> Sim
simAddDep par chl s
  | IM.member par s.txs && IM.member chl s.txs =
      let more = simAnc s par
          desc = simDesc s chl
          s' = s {txs = IM.mapWithKey (\j (f, a) -> if IS.member j desc then (f, IS.union a more) else (f, a)) s.txs}
       in (makeModified par s')
            { realOptimal = False,
              oversized = if s.oversized == Just False then Nothing else s.oversized
            }
  | otherwise = s

simDrop :: Int -> Sim -> Sim
simDrop i s = s {txs = IM.map (\(f, a) -> (f, IS.delete i a)) (IM.delete i s.txs)}

simRemove :: Int -> Sim -> Sim
simRemove i s
  | IM.member i s.txs =
      (simDrop i (makeModified i s))
        { realOptimal = False,
          gone = i : s.gone,
          oversized = if s.oversized == Just True then Nothing else s.oversized
        }
  | otherwise = s

simDestroy :: Bool -> Int -> Sim -> Sim
simDestroy resetOversize i s
  | IM.member i s.txs =
      (simDrop i (makeModified i s))
        { realOptimal = False,
          oversized = if resetOversize && s.oversized == Just True then Nothing else s.oversized
        }
  | otherwise = s {gone = filter (/= i) s.gone}

-- | A set grown by the ancestors or the descendants of its members.
includeAncDesc :: Bool -> Sim -> [Int] -> [Int]
includeAncDesc desc s = nub . concatMap grow
  where
    grow i
      | IM.member i s.txs = IS.toList (if desc then simDesc s i else simAnc s i)
      | otherwise = [i]

-- | Every handle that some level still holds.
held :: World -> IS.IntSet
held w = IS.unions [IS.union (IM.keysSet s.txs) (IS.fromList s.gone) | s <- w.sims]

topSim :: World -> Sim
topSim w = case reverse w.sims of
  (s : _) -> s
  [] -> emptySim

mainSim :: World -> Sim
mainSim w = case w.sims of
  (s : _) -> s
  [] -> emptySim

emptySim :: Sim
emptySim = Sim IM.empty [] Nothing IS.empty False

setTop :: Sim -> World -> World
setTop s w = w {sims = reverse (s : drop 1 (reverse w.sims))}

setMain :: Sim -> World -> World
setMain s w = w {sims = s : drop 1 w.sims}

withReal :: World -> (a, TxGraph Word64) -> (a, World)
withReal w (a, g) = (a, w {real = g})

-- | Any handle of any level, or one that names nothing.
pick :: World -> Gen Int
pick w = elements (-1 : IS.toList (held w))

check :: String -> Bool -> Either String ()
check what ok = if ok then Right () else Left what

-- | One operation, picked at random among those that apply, with the
-- checks of the fuzz target.
step :: World -> Gen (Either String World)
step w = do
  cmd <- choose (0, 24 :: Int)
  alt <- arbitrary
  useMain <- arbitrary
  let lv = if useMain then Main else Top
      sel = if useMain then mainSim w else topSim w
      setSel = if useMain then setMain else setTop
      top = topSim w
      staging = length w.sims > 1
      (mainOver, mainS) = simOversized w (mainSim w)
      (selOver, selS) = simOversized w sel
  case cmd of
    0 | IM.size top.txs < 40 -> do
      f <-
        if alt
          then FeeFrac <$> choose (-0x8000000000000, 0x7ffffffffffff) <*> choose (1, 0x3fffff)
          else FeeFrac <$> choose (0, 255) <*> choose (1, 255)
      k <- arbitrary `suchThat` (\x -> x /= 0 && x `notElem` IM.elems w.keys)
      let (Ref i, g) = addTransaction k f w.real
      pure (Right (setTop (simAdd i f top) w {real = g, keys = IM.insert i k w.keys}))
    1 -> do
      par <- pick w
      chl <- pick w
      let cycleIt = IM.member par top.txs && IM.member chl top.txs && IS.member chl (simAnc top par)
      pure . Right $
        if cycleIt
          then w
          else setTop (simAddDep par chl top) {realOptimal = False} w {real = addDependency (Ref par) (Ref chl) w.real}
    2 | length top.gone < 30 -> do
      first <- pick w
      order <- shuffle (includeAncDesc alt top [first])
      pure . Right $
        setTop
          (foldl' (flip simRemove) top order)
          w {real = foldl' (\g i -> removeTransaction (Ref i) g) w.real order}
    3 | not (null sel.gone) -> do
      i <- elements sel.gone
      let w' = setSel sel {gone = sel.gone \\ [i]} w
      pure (Right (destroyUnheld [i] w'))
    4 -> do
      first <- pick w
      let closure set =
            let set' = foldl' (\acc s -> includeAncDesc alt s acc) set w.sims
             in if length set' == length set then set else closure set'
      order <- shuffle (closure [first])
      let n = length w.sims
          w' = w {sims = [foldl' (flip (simDestroy (level == n - 1))) s order | (level, s) <- zip [0 ..] w.sims]}
      pure (Right (destroyUnheld order w'))
    5 -> do
      fee <- if alt then choose (-0x8000000000000, 0x7ffffffffffff) else choose (0, 255)
      i <- pick w
      let upd s =
            if IM.member i s.txs
              then s {txs = IM.adjust (\(f, a) -> (f {fee = fee}, a)) i s.txs, realOptimal = False}
              else s
      pure (Right w {real = setTransactionFee (Ref i) fee w.real, sims = map upd w.sims})
    6 -> do
      let (n, w') = withReal w (getTransactionCount lv w.real)
      pure (check "transaction count" (n == IM.size sel.txs) >> Right w')
    7 -> do
      i <- pick w
      let (e, w') = withReal w (exists (Ref i) lv w.real)
      pure (check "exists" (e == IM.member i sel.txs) >> Right w')
    8 -> do
      let (o, w') = withReal w (isOversized lv w.real)
      pure (check "oversized" (o == selOver) >> Right (setSel selS w'))
    9 -> do
      i <- pick w
      let (f, w') = withReal w (getIndividualFeerate (Ref i) w.real)
          found = [simFee s i | s <- w.sims, IM.member i s.txs]
      pure (check "individual feerate" (if null found then isEmptyFeeFrac f else all (== f) found) >> Right w')
    10 | not mainOver -> do
      i <- pick w
      let (f, w') = withReal w (getMainChunkFeerate (Ref i) w.real)
          ok
            | IM.member i mainS.txs = f.size >= (simFee mainS i).size && f.size <= (simSum mainS).size
            | otherwise = isEmptyFeeFrac f
      pure (check "main chunk feerate" ok >> Right (setMain mainS w'))
    11 | not selOver -> do
      i <- pick w
      let (refs, w') = withReal w ((if alt then getDescendants else getAncestors) (Ref i) lv w.real)
          got = [j | Ref j <- refs]
          expected = if alt then simDesc selS i else simAnc selS i
      pure $ do
        check "relatives: limit" (length got <= w.maxCount)
        check "relatives: no duplicate" (IS.size (IS.fromList got) == length got)
        check "relatives" (IS.fromList got == expected)
        Right (setSel selS w')
    12 | not selOver -> do
      n <- choose (0, 15)
      is <- vectorOf n (pick w)
      let (refs, w') = withReal w ((if alt then getDescendantsUnion else getAncestorsUnion) (map Ref is) lv w.real)
          got = [j | Ref j <- refs]
          expected = IS.unions [if alt then simDesc selS i else simAnc selS i | i <- is]
      pure $ do
        check "union: no duplicate" (IS.size (IS.fromList got) == length got)
        check "union" (IS.fromList got == expected)
        Right (setSel selS w')
    13 | not selOver -> do
      i <- pick w
      let (refs, w') = withReal w (getCluster (Ref i) lv w.real)
      pure (checkCluster w selS i [j | Ref j <- refs] >> Right (setSel selS w'))
    14 -> pure (check "have staging" (haveStaging w.real == staging) >> Right w)
    15 | not staging -> pure (Right w {real = startStaging w.real, sims = [mainS, mainS {modified = IS.empty}]})
    16 | staging -> do
      let optimal = all (.realOptimal) w.sims
      pure (Right w {real = commitStaging w.real, sims = [top {realOptimal = optimal}]})
    17 | staging -> pure (Right w {real = abortStaging w.real, sims = [(mainSim w) {oversized = Nothing}]})
    18 | not mainOver -> do
      a <- pick w
      b <- pick w
      if not (IM.member a mainS.txs && IM.member b mainS.txs)
        then pure (Right (setMain mainS w))
        else do
          let (cmp, w') = withReal w (compareMainOrder (Ref a) (Ref b) w.real)
          pure $ do
            check "order: distinct" (a == b || cmp /= EQ)
            check "order: ancestor first" (not (IS.member b (simAnc mainS a)) || cmp /= LT)
            check "order: descendant last" (not (IS.member b (simDesc mainS a)) || cmp /= GT)
            Right (setMain mainS w')
    19 | not selOver -> do
      n <- choose (0, if alt then 60 else 15)
      is <- vectorOf n (pick w)
      let (count, w') = withReal w (countDistinctClusters (map Ref is) lv w.real)
          reps = IS.fromList [IS.findMin (simComponent selS i) | i <- is, IM.member i selS.txs]
      pure (check "distinct clusters" (count == IS.size reps) >> Right (setSel selS w'))
    20 -> do
      cost <- choose (0, if alt then 10000 else 255)
      let (done, w') = withReal w (doWork cost w.real)
          mark (o, s) = if done && not o then s {realOptimal = True} else s
          checked = map (simOversized w) w.sims
      pure (Right w' {sims = map mark checked})
    _ -> extra w alt

-- | The operations that are picked less often.
extra :: World -> Bool -> Gen (Either String World)
extra w alt = do
  cmd <- choose (0, 4 :: Int)
  let top = topSim w
      staging = length w.sims > 1
      (mainOver, mainS) = simOversized w (mainSim w)
      (topOver, topS) = simOversized w top
  case cmd of
    0 | staging && not mainOver && not topOver -> do
      let ((mainD, stageD), w') = withReal w (getMainStagingDiagrams w.real)
          sumOf = foldl' addFeeFrac emptyFeeFrac
          falling d = and (zipWith (\a b -> compareByRatio b a /= GT) d (drop 1 d))
      pure $ do
        check "diagrams: gain" (subFeeFrac (sumOf stageD) (sumOf mainD) == subFeeFrac (simSum topS) (simSum mainS))
        check "diagrams: order" (falling mainD && falling stageD)
        Right (setTop topS (setMain mainS w'))
    1 | not mainOver -> do
      skips <- infiniteListOf (frequency [(4, pure False), (1, pure True)])
      pure (checkBuilder w mainS skips >> Right (setMain mainS w))
    2 | not mainOver -> do
      let (worst, w') = withReal w (getWorstMainChunk w.real)
      pure $ do
        case worst of
          Nothing -> check "worst chunk of an empty graph" (IM.null mainS.txs)
          Just (refs, rate) -> do
            let is = [i | Ref i <- refs]
            check "worst chunk: members" (not (null is) && all (`IM.member` mainS.txs) is)
            check "worst chunk: feerate" (foldl' addFeeFrac emptyFeeFrac (map (simFee mainS) is) == rate)
            check "worst chunk: no duplicate" (IS.size (IS.fromList is) == length is)
            check "worst chunk: descendants first" $
              and [IS.isSubsetOf (simDesc mainS i) (IS.fromList done) | (i, done) <- zip is (upTo is)]
        Right (setMain mainS w')
    3 -> do
      let (refs, w') = withReal w (trim w.real)
          removedSet = IS.fromList [i | Ref i <- refs]
          topAfter = foldl' (flip simRemove) topS (IS.toList removedSet)
      pure $ do
        check "trim: removes iff oversized" (topOver == not (null refs))
        check "trim: members" (IS.isSubsetOf removedSet (IM.keysSet topS.txs))
        check "trim: descendants" (and [IS.isSubsetOf (simDesc topS i) removedSet | i <- IS.toList removedSet])
        check "trim: every oversized cluster and no other" $
          and [componentOver w topS c == not (IS.null (IS.intersection c removedSet)) | c <- simComponents topS]
        check "trim: within limits after" (not (fst (simOversized w topAfter {oversized = Nothing})))
        Right (setTop (if topOver then topAfter else topS) w')
    _ -> do
      let (usage, w') = withReal w (getMainMemoryUsage w.real)
          (usage2, _) = getMainMemoryUsage w'.real
      pure $ do
        check "memory: stable" (not alt || usage == usage2)
        check "memory: zero iff empty" ((usage == 0) == IM.null (mainSim w).txs)
        Right w'

-- | Ends the handles that no level holds any more.
destroyUnheld :: [Int] -> World -> World
destroyUnheld is w =
  w {real = foldl' (\g i -> unlinkRef (Ref i) g) w.real [i | i <- is, i >= 0, not (IS.member i still)]}
  where
    still = held w

-- | For each element of a list, the elements up to and with it.
upTo :: [a] -> [[a]]
upTo = drop 1 . scanl (flip (:)) []

-- | The checks of @GetCluster@.
checkCluster :: World -> Sim -> Int -> [Int] -> Either String ()
checkCluster w s i got = do
  let set = IS.fromList got
  check "cluster: count limit" (length got <= w.maxCount)
  check "cluster: members" (all (`IM.member` s.txs) got)
  check "cluster: no duplicate" (IS.size set == length got)
  check "cluster: topological" $
    and [IS.isSubsetOf (simAnc s j) (IS.fromList done) | (j, done) <- zip got (drop 1 (scanl (flip (:)) [] got))]
  check "cluster: size limit" (simSize s set <= w.maxSize)
  check "cluster: holds the transaction" (if IM.member i s.txs then IS.member i set else IS.null set)
  check "cluster: is a component" (IS.null set || simComponent s (IS.findMin set) == set)

-- | A walk of a block builder with skips, with the checks of the fuzz
-- target.
checkBuilder :: World -> Sim -> [Bool] -> Either String ()
checkBuilder w mainS = go (fst (getBlockBuilder w.real)) IS.empty IS.empty emptyFeeFrac
  where
    go b included done lastRate skips = case builderCurrentChunk b of
      Nothing -> check "builder: complete" (done /= included || IS.size done == IM.size mainS.txs)
      Just (refs, rate) -> do
        let is = [i | Ref i <- refs]
            included' = IS.union included (IS.fromList is)
            (skip, skips') = case skips of
              (x : xs) -> (x, xs)
              [] -> (False, [])
        check "builder: falling feerates" (isEmptyFeeFrac lastRate || compareByRatio rate lastRate /= GT)
        check "builder: members" (all (`IM.member` mainS.txs) is)
        check "builder: feerate" (foldl' addFeeFrac emptyFeeFrac (map (simFee mainS) is) == rate)
        check "builder: no duplicate" $
          IS.null (IS.intersection done (IS.fromList is)) && IS.size (IS.fromList is) == length is
        check "builder: topological" $
          and
            [ IS.isSubsetOf (simAnc mainS i) (IS.union included (IS.fromList seen))
            | (i, seen) <- zip is (drop 1 (scanl (flip (:)) [] is))
            ]
        check "builder: same chunk again" (builderCurrentChunk b == Just (refs, rate))
        if skip
          then go (builderSkip b) included (IS.union done (IS.fromList is)) rate skips'
          else go (builderInclude b) included' (IS.union done (IS.fromList is)) rate skips'

-- | The model as a dependency graph, with the handle of each position.
simDepGraph :: Sim -> (L.DepGraph, [Int])
simDepGraph s = (linked, order)
  where
    order = IM.keys s.txs
    pos = IM.fromList (zip order [0 ..])
    at i = fromMaybe 0 (IM.lookup i pos)
    added = foldl' (\g i -> snd (L.addTransaction (simFee s i) g)) L.emptyDepGraph order
    linked =
      foldl'
        (\g i -> L.addDependencies (BS.fromList (map at (IS.toList (IS.delete i (simAnc s i))))) (at i) g)
        added
        (sortBy (\a b -> compare (IS.size (simAnc s a)) (IS.size (simAnc s b))) order)

-- | The comparison in full at the end of the fuzz target.
finalChecks :: World -> Gen (Either String ())
finalChecks w0 = do
  seed <- arbitrary
  let w = w0
      (mainOver, mainS) = simOversized w (mainSim w)
      ids = IM.keys mainS.txs
      order g = sortBy (\a b -> fst (compareMainOrder (Ref a) (Ref b) g)) ids
  perm <- shuffle ids
  deps <- shuffle [(p, c) | (c, (_, a)) <- IM.toList mainS.txs, p <- IS.toList (IS.delete c a)]
  pure $ do
    either (Left . ("sanity: " ++)) Right (sanityCheck w.real)
    check "have staging" (haveStaging w.real == (length w.sims > 1))
    unless mainOver $ do
      let g = makeAllAcceptable w.real
          vec = order g
          chunks = allChunks g
          (dg, posOrder) = simDepGraph mainS
          posOf = IM.fromList (zip posOrder [0 ..])
          toPos i = fromMaybe 0 (IM.lookup i posOf)
          fromPos p = fromMaybe (-1) (lookup p (zip [0 ..] posOrder))
          vecPos = map toPos vec
      check "final: order holds every transaction" (sort vec == ids)
      check "final: order is topological" $
        and [IS.isSubsetOf (simAnc mainS i) (IS.fromList done) | (i, done) <- zip vec (upTo vec)]
      check "final: builder gives the order" (concat [[i | Ref i <- refs] | (refs, _) <- chunks] == vec)
      check "final: chunk feerates fall" $
        and (zipWith (\(_, a) (_, b) -> compareByRatio b a /= GT) chunks (drop 1 chunks))
      check "final: chunk feerate of each transaction" $
        and [fst (getMainChunkFeerate r g) == rate | (refs, rate) <- chunks, r <- refs]
      check "final: worst chunk" $
        fst (getWorstMainChunk g) == case reverse chunks of
          ((refs, rate) : _) -> Just (reverse refs, rate)
          [] -> Nothing
      when (IM.size mainS.txs <= 64) $ do
        check "final: diagram of the order" $
          compareChunks (L.chunkLinearization dg vecPos) (sortBy (flip compareByRatioNegSize) (map snd chunks))
            == Just EQ
        when mainS.realOptimal $ do
          let keyOf p = fromMaybe 0 (IM.lookup (fromPos p) w.keys)
              (lin, simOptimal, _) = L.linearize dg 300000 seed (\a b -> compare (keyOf a) (keyOf b)) vecPos True
              simLin = L.postLinearize dg lin
          check "final: optimal diagram" $
            compareChunks (L.chunkLinearization dg vecPos) (L.chunkLinearization dg simLin) == Just EQ
          check "final: equal chunks of clusters come by size, then key" $
            tiebreaks w mainS (L.chunkLinearizationInfo dg vecPos) fromPos
          when simOptimal $
            check "final: order inside each cluster" $
              and
                [ filter (`IS.member` c) (map fromPos simLin) == filter (`IS.member` c) vec
                | c <- simComponents mainS
                ]
          -- A fresh graph built in another order gives the same order.
          let fresh0 = newTxGraph w.maxCount w.maxSize w.acceptable (seed + 1)
              (refOf, fresh1) =
                foldl'
                  ( \(m, gr) i ->
                      let (Ref r, gr') = addTransaction (fromMaybe 0 (IM.lookup i w.keys)) (simFee mainS i) gr
                       in (IM.insert i r m, gr')
                  )
                  (IM.empty, fresh0)
                  perm
              to i = Ref (fromMaybe (-1) (IM.lookup i refOf))
              fresh2 = foldl' (\gr (p, c) -> addDependency (to p) (to c) gr) fresh1 deps
              (done, fresh3) = doWork 300000 fresh2
              redo = sortBy (\a b -> fst (compareMainOrder (to a) (to b) fresh3)) ids
          when done $ check "final: the same order from a fresh graph" (redo == vec)
    forM_ [(Top, topSim w), (Main, mainSim w)] $ \(lv, s0) -> do
      let (over, s) = simOversized w s0
          lname = show lv ++ ": "
      check (lname ++ "oversized") (fst (isOversized lv w.real) == over)
      check (lname ++ "count") (fst (getTransactionCount lv w.real) == IM.size s.txs)
      unless over $
        forM_ (IM.keys s.txs) $ \i -> do
          check (lname ++ "feerate") (fst (getIndividualFeerate (Ref i) w.real) == simFee s i)
          check (lname ++ "ancestors") (IS.fromList [j | Ref j <- fst (getAncestors (Ref i) lv w.real)] == simAnc s i)
          check (lname ++ "descendants") $
            IS.fromList [j | Ref j <- fst (getDescendants (Ref i) lv w.real)] == simDesc s i
          let cl = [j | Ref j <- fst (getCluster (Ref i) lv w.real)]
          checkCluster w s i cl
          check (lname ++ "cluster is the whole component") (IS.fromList cl == simComponent s i)

-- | Among chunks of one fee rate, the size of the chunks of that rate up
-- to each in its cluster, then the largest key of the chunk, increase.
tiebreaks :: World -> Sim -> [L.SetInfo] -> (Int -> Int) -> Bool
tiebreaks w s chunks fromPos = go emptyFeeFrac IM.empty (0, 0) chunks
  where
    go _ _ _ [] = True
    go lastRate prefixes best ((c :: L.SetInfo) : rest) =
      let fresh = ratioLT c.feerate lastRate
          prefixes0 = if fresh then IM.empty else prefixes
          best0 = if fresh then (0, 0) else best
          members = map fromPos (BS.toList c.transactions)
          comp = case members of
            (m : _) -> IS.findMin (simComponent s m)
            [] -> -1
          size = IM.findWithDefault 0 comp prefixes0 + fromIntegral c.feerate.size :: Int
          tie = (size, maximum (0 : [fromMaybe 0 (IM.lookup m w.keys) | m <- members]))
       in tie > best0 && go c.feerate (IM.insert comp size prefixes0) tie rest

-- | Runs a number of operations, then the comparison in full.
simulation :: Int -> Gen (Either String ())
simulation steps = do
  count <- frequency [(2, choose (1, 6)), (1, choose (1, 64))]
  size <- frequency [(1, choose (1, 2000)), (2, choose (1, 0x3fffff * 64))]
  cost <- choose (0, 10000)
  seed <- arbitrary
  let w0 = World (newTxGraph count size cost seed) [emptySim] IM.empty count size cost
      go 0 w = pure (Right w)
      go n w = do
        r <- step w
        case r of
          Left e -> pure (Left e)
          Right w' -> case sanityCheck w'.real of
            Left e -> pure (Left ("sanity after a step: " ++ e))
            Right () -> go (n - 1 :: Int) w'
  end <- go steps w0
  case end of
    Left e -> pure (Left e)
    Right w -> finalChecks w

spec :: Spec
spec = describe "TxGraph" $ do
  describe "txgraph_tests.cpp" $ do
    it "txgraph_trim_zigzag" $ do
      let numBottom = 49
          numTop = 50
          g0 = newTxGraph 50 (100000 * 100) highCost 1 :: Graph
          (refs, g1) =
            addAll
              ([FeeFrac (200 - i) 100 | i <- [0 .. numBottom - 1]] ++ [FeeFrac (100 - i) 100 | i <- [0 .. numTop - 1]])
              g0
          ref i = fromMaybe (Ref (-1)) (lookup i (zip [0 ..] refs))
          g2 =
            foldl'
              (\g i -> addDependency (ref (numBottom + i + 1)) (ref i) (addDependency (ref (numBottom + i)) (ref i) g))
              g1
              [0 .. numBottom - 1]
      sane g1
      sane g2
      countTop g2 `shouldBe` 99
      fst (isOversized Top g2) `shouldBe` True
      let (removed, g3) = trim g2
      sane g3
      fst (isOversized Top g3) `shouldBe` False
      length removed `shouldBe` 1
      countTop g3 `shouldBe` 98
      [i | (i, r) <- zip [0 :: Int ..] refs, not (existsTop r g3)] `shouldBe` [24]
    it "txgraph_trim_flower" $ do
      let g0 = newTxGraph 50 (100000 * 100) highCost 1 :: Graph
          (refs, g1) = addAll (FeeFrac 1 100 : [FeeFrac (500 + i) 100 | i <- [0 .. 99]]) g0
          bottom = case refs of
            (r : _) -> r
            [] -> Ref (-1)
          g2 = foldl' (\g r -> addDependency r bottom g) g1 (drop 1 refs)
      sane g2
      fst (isOversized Top g2) `shouldBe` True
      let (removed, g3) = trim g2
      sane g3
      fst (isOversized Top g3) `shouldBe` False
      removed `shouldBe` [bottom]
      countTop g3 `shouldBe` 100
      map (`existsTop` g3) refs `shouldBe` (False : replicate 100 True)
    it "txgraph_trim_huge" $ do
      -- A hundred chains of 64 where the node has a thousand, to keep the
      -- time down; the proportions are the same.
      let chains = 100
          perBottom = 10
          g0 = newTxGraph 64 (100000 * 100) highCost 1 :: Graph
          fee i = 100 + fromIntegral ((i * 7919 + 13) `mod` 134217728 :: Int)
          (tops, g1) = addAll [FeeFrac (fee i) 1 | i <- [0 .. chains * 64 - 1]] g0
          topRef i = fromMaybe (Ref (-1)) (IM.lookup i (IM.fromList (zip [0 ..] tops)))
          g2 =
            foldl'
              (\g i -> if i `mod` 64 == 0 then g else addDependency (topRef (i - 1)) (topRef i) g)
              g1
              [0 .. chains * 64 - 1]
          -- Each bottom transaction joins the component of the one
          -- before it to some more chains.
          groups = chunksOf (perBottom - 1) [1 .. chains - 1]
          (bottoms, g3) =
            foldl'
              ( \(acc, g) (n, grp) ->
                  let (b, g') = addTransaction (chains * 64 + n) (FeeFrac (fee (n * 31)) 1) g
                      g'' = foldl' (\gr c -> addDependency (topRef (c * 64 + 63)) b gr) g' (0 : grp)
                   in (b : acc, g'')
              )
              ([], g2)
              (zip [0 ..] groups)
          everything = chains * 64 + length bottoms
      sane g2
      fst (isOversized Top g2) `shouldBe` False
      fst (isOversized Top g3) `shouldBe` True
      countTop g3 `shouldBe` everything
      let (removed, g4) = trim g3
      fst (isOversized Top g4) `shouldBe` False
      length removed `shouldBe` everything - countTop g4
      sane g4
      countTop g4 `shouldSatisfy` (>= chains * 64 * 99 `div` 100)
    it "txgraph_trim_big_singletons" $ do
      let g0 = newTxGraph 64 100000 highCost 1 :: Graph
          big i = i == 88 || i `mod` 20 == 0
          sizeOf i = if big i then 100001 else 100
          (refs, g1) = addAll [FeeFrac (500 + fromIntegral i) (sizeOf i) | i <- [0 .. 99 :: Int]] g0
      sane g1
      fst (isOversized Top g1) `shouldBe` True
      let (_, g2) = trim g1
      sane g2
      countTop g2 `shouldBe` 94
      fst (isOversized Top g2) `shouldBe` False
      [i | (i, r) <- zip [0 :: Int ..] refs, not (existsTop r g2)] `shouldBe` filter big [0 .. 99]
    it "txgraph_chunk_chain" $ do
      let g0 = newTxGraph 50 1000 highCost 1 :: Graph
          (a, g1) = addTransaction 0 (FeeFrac 2 10) g0
      countTop g1 `shouldBe` 1
      checkChunks g1 [[a]]
      let (b, g2) = addTransaction 1 (FeeFrac 1 10) g1
          g3 = addDependency a b g2
      countTop g3 `shouldBe` 2
      checkChunks g3 [[a], [b]]
      let (c, g4) = addTransaction 2 (FeeFrac 2 10) g3
          g5 = addDependency b c g4
      countTop g5 `shouldBe` 3
      checkChunks g5 [[a], [b, c]]
      let (d, g6) = addTransaction 3 (FeeFrac 4 10) g5
          g7 = addDependency c d g6
      countTop g7 `shouldBe` 4
      checkChunks g7 [[a, b, c, d]]
      sane g7
      let g8 = removeTransaction b g7
      countTop g8 `shouldBe` 3
      let g9 = removeTransaction d (removeTransaction c g8)
      countTop g9 `shouldBe` 1
      checkChunks g9 [[a]]
    it "txgraph_staging" $ do
      let g0 = newTxGraph 10 1000 highCost 1 :: Graph
          (a, g1) = addTransaction 0 (FeeFrac 2 10) g0
          count lv g = fst (getTransactionCount lv g)
      haveStaging g1 `shouldBe` False
      countTop g1 `shouldBe` 1
      let g2 = startStaging g1
      haveStaging g2 `shouldBe` True
      countTop g2 `shouldBe` 1
      let (b, g3) = addTransaction 1 (FeeFrac 1 10) g2
      (count Main g3, count Top g3) `shouldBe` (1, 2)
      (existsTop a g3, existsTop b g3) `shouldBe` (True, True)
      let g4 = addDependency a b g3
      (count Main g4, count Top g4) `shouldBe` (1, 2)
      let g5 = commitStaging g4
      haveStaging g5 `shouldBe` False
      count Main g5 `shouldBe` 2
      let g6 = removeTransaction b (startStaging g5)
      (count Main g6, count Top g6) `shouldBe` (2, 1)
      let g7 = commitStaging g6
      count Main g7 `shouldBe` 1
      sane g7

  describe "edges that the tests of the node leave out" $ do
    it "an abort leaves the main graph as it was" $ do
      let g0 = newTxGraph 10 1000 highCost 1 :: Graph
          (a, b, g1) = add2 (FeeFrac 5 10) (FeeFrac 20 10) g0
          g2 = addDependency a b g1
          g3 = startStaging g2
          (c, g4) = addTransaction 2 (FeeFrac 100 10) g3
          g5 = removeTransaction b (addDependency a c g4)
          (diagrams, g6) = getMainStagingDiagrams g5
      diagrams `shouldBe` ([FeeFrac 25 20], [FeeFrac 105 20])
      compareChunks (snd diagrams) (fst diagrams) `shouldBe` Just GT
      let g7 = abortStaging g6
      sane g7
      map fst (allChunks g7) `shouldBe` [[a, b]]
      fst (exists c Main g7) `shouldBe` False
    it "counts the cluster limit at, below and above it" $ do
      let chain n =
            let g0 = newTxGraph 3 1000 highCost 1 :: Graph
                (refs, g1) = addAll (replicate n (FeeFrac 1 10)) g0
             in foldl' (\g (p, c) -> addDependency p c g) g1 (zip refs (drop 1 refs))
      map (fst . isOversized Top . chain) [2, 3, 4] `shouldBe` [False, False, True]
    it "counts the size limit at, below and above it" $ do
      let pair size =
            let g0 = newTxGraph 64 100 highCost 1 :: Graph
                (a, b, g1) = add2 (FeeFrac 1 50) (FeeFrac 1 size) g0
             in addDependency a b g1
      map (fst . isOversized Top . pair) [49, 50, 51] `shouldBe` [False, False, True]
    it "skipping a chunk leaves out the rest of its cluster" $ do
      let g0 = newTxGraph 10 1000 highCost 1 :: Graph
          (a, b, g1') = add2 (FeeFrac 10 10) (FeeFrac 5 10) g0
          (c, g1) = addTransaction 2 (FeeFrac 7 10) g1'
          g2 = addDependency a b g1
          builder = fst (getBlockBuilder g2)
      fmap fst (builderCurrentChunk builder) `shouldBe` Just [a]
      fmap fst (builderCurrentChunk (builderSkip builder)) `shouldBe` Just [c]
      fmap fst (builderCurrentChunk (builderInclude builder)) `shouldBe` Just [c]
      fmap fst (builderCurrentChunk (builderInclude (builderInclude builder))) `shouldBe` Just [b]
      isJust (builderCurrentChunk (builderInclude (builderSkip builder))) `shouldBe` False
    it "equal chunks of two clusters come by key" $ do
      let g0 = newTxGraph 10 1000 highCost 1 :: Graph
          (x, g1) = addTransaction 7 (FeeFrac 10 10) g0
          (y, g2) = addTransaction 3 (FeeFrac 10 10) g1
          (z, g3) = addTransaction 5 (FeeFrac 20 20) g2
      map fst (allChunks g3) `shouldBe` [[y], [x], [z]]
    it "counts the memory of a node on 64-bit Linux" $ do
      let g0 = newTxGraph 10 1000 highCost 1 :: Graph
          (a, b, g1) = add2 (FeeFrac 5 10) (FeeFrac 20 10) g0
      fst (getMainMemoryUsage g0) `shouldBe` 0
      -- Two singletons of 72, two entries of 80, two chunks of 64.
      fst (getMainMemoryUsage g1) `shouldBe` 2 * (72 + 80 + 64)
      -- One cluster of 136 + 32 + 32 + 80, two entries, and no chunk
      -- before the cluster is ordered; one chunk after.
      let g2 = addDependency a b g1
      fst (getMainMemoryUsage g2) `shouldBe` 280 + 160
      fst (getMainMemoryUsage (makeAllAcceptable g2)) `shouldBe` 280 + 160 + 64

  describe "the fuzz target txgraph" $
    modifyMaxSuccess (const 400) $
      prop "random operations match the model" $
        forAll (choose (1, 60) >>= simulation) (=== Right ())
  where
    chunksOf n xs = case splitAt n xs of
      ([], _) -> []
      (h, t) -> h : chunksOf n t
