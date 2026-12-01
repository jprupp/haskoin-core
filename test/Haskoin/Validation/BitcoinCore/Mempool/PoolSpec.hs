{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The pool, against the unit tests of Bitcoin Core 32.1 that are about
-- it, with their values: @mempool_tests.cpp@ whole, the tests of
-- @rbf_tests.cpp@ on diagrams (@improves_feerate@,
-- @calc_feerate_diagram_rbf@, @feerate_chunks_utilities@) and
-- @calculate_cluster@ of @miniminer_tests.cpp@; then every edge that they
-- leave out. The tests against a running node are in
-- "Haskoin.Validation.BitcoinCore.Mempool.PoolCoreSpec".
module Haskoin.Validation.BitcoinCore.Mempool.PoolSpec (spec) where

import Control.Monad (foldM, forM_)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Either (isRight)
import Data.Int (Int64)
import Data.List (sort)
import Data.Maybe (isJust, isNothing, mapMaybe)
import Data.Word (Word32, Word64, Word8)
import Haskoin.Crypto (doubleSHA256)
import Haskoin.Transaction.Common
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
import Haskoin.Validation.BitcoinCore.Mempool.Pool
import Haskoin.Validation.BitcoinCore.Policy (FeeRate (..))
import Haskoin.Validation.Common (Utxo (..))
import Test.Hspec

coin, cent :: Word64
coin = 100000000
cent = 1000000

-- | @OP_n OP_EQUAL@.
scriptOf :: Word8 -> ByteString
scriptOf n = B.pack [0x50 + n, 0x87]

-- | The outpoint of a default @CTxIn@.
nullPoint :: OutPoint
nullPoint = OutPoint (TxHash "0000000000000000000000000000000000000000000000000000000000000000") 0xffffffff

-- | A transaction of the tests of the node: inputs with a script of one
-- small number, outputs that compare with one.
txOf :: [(OutPoint, Word8)] -> [(Word64, Word8)] -> Tx
txOf ins outs =
  Tx 2 [TxIn o (B.singleton (0x50 + n)) 0xffffffff | (o, n) <- ins] [TxOut v (scriptOf n) | (v, n) <- outs] [] 0

-- | @make_tx@ of @mempool_tests.cpp@: outputs of @OP_11 OP_EQUAL@, and
-- inputs with no script that spend given outputs.
makeTx :: [Word64] -> [(Tx, Word32)] -> Tx
makeTx outs ins =
  Tx 2 [TxIn (OutPoint (txHash t) n) B.empty 0xffffffff | (t, n) <- ins] [TxOut v (scriptOf 11) | v <- outs] [] 0

-- | A confirmed transaction to spend, by number.
confirmed :: Word8 -> Tx
confirmed n = Tx 2 [TxIn (OutPoint source 0) B.empty 0xffffffff] [TxOut (50 * coin) (scriptOf 11)] [] 0
  where
    source = TxHash (doubleSHA256 (B.singleton n))

-- | @make_tx@ of @rbf_tests.cpp@: each input spends the first output of a
-- transaction, with a witness of ten bytes and more.
rbfTx :: [Tx] -> [Word64] -> Tx
rbfTx ins outs =
  Tx
    2
    [TxIn (OutPoint (txHash t) 0) B.empty 0xffffffff | t <- ins]
    [TxOut v (scriptOf 11) | v <- outs]
    [[B.replicate (i + 10) 0] | (i, _) <- zip [0 ..] ins]
    0

-- | @TestMemPoolEntryHelper@ with a fee: height 1 and four for the
-- signature operations.
helper :: Int64 -> Tx -> NewEntry
helper f t = NewEntry t f 0 1 0 False 4 (LockPoints 0 0 Nothing)

-- | @TryAddToMempool@.
add :: Int64 -> Tx -> Pool -> IO Pool
add f t p = either (fail . show) (pure . snd) (addUnchecked (helper f t) p)

addAt :: Int64 -> Int64 -> Tx -> Pool -> IO Pool
addAt time f t p =
  either (fail . show) (pure . snd) (addUnchecked (NewEntry t f time 1 0 False 4 (LockPoints 0 0 Nothing)) p)

has :: Tx -> Pool -> Bool
has t = existsTxid (txHash t)

fresh :: IO Pool
fresh = either (fail . show) pure (newPool defaultPoolOptions)

entryOf :: Tx -> Pool -> IO Entry
entryOf t p = maybe (fail "not in the pool") pure (lookupTxid (txHash t) p)

ancestry :: Tx -> Pool -> (Int, Int)
ancestry t p = let (a, c, _, _) = transactionAncestry (txHash t) p in (a, c)

sound :: Pool -> Expectation
sound p = check view 2 p `shouldBe` Right ()
  where
    -- Every output that the pool does not make is taken for a coin.
    view _ = Just (Utxo (TxOut (50 * coin) (scriptOf 11)) 1 False)

-- | Stages removals and additions with their fees, as the tests of the
-- node do.
changes :: Pool -> [Tx] -> [(Tx, Int64)] -> IO ChangeSet
changes p removals additions = do
  es <- mapM (`entryOf` p) removals
  let c0 = foldl (flip stageRemoval) (openChangeSet p) es
  foldM (\c (t, f) -> either (fail . show) (pure . snd) (stageAddition (helper f t) c)) c0 additions

improves :: ChangeSet -> Bool
improves c = case fst (chunksForRbf c) of
  Right (old, new) -> compareChunks new old == Just GT
  Left _ -> False

spec :: Spec
spec = describe "Pool" $ do
  describe "mempool_tests.cpp" $ do
    it "MempoolLookupTest" $ do
      p0 <- fresh
      let t = txOf [(nullPoint, 1)] [(10 * coin, 1)]
      (isNothing (lookupTxid (txHash t) p0), isNothing (lookupWtxid (txWitnessHash t) p0)) `shouldBe` (True, True)
      p1 <- add 1000 t p0
      (isJust (lookupTxid (txHash t) p1), isJust (lookupWtxid (txWitnessHash t) p1)) `shouldBe` (True, True)
    it "MempoolRemoveTest" $ do
      p0 <- fresh
      let parent = txOf [(nullPoint, 11)] (replicate 3 (33000, 11))
          child i = txOf [(OutPoint (txHash parent) i, 11)] [(11000, 11)]
          grandChild i = txOf [(OutPoint (txHash (child i)) 0, 11)] [(11000, 11)]
          remove t p = fst (removeRecursive t Expiry p)
          family p = foldM (\q i -> add 0 (child i) q >>= add 0 (grandChild i)) p [0, 1, 2]
      poolSize (remove parent p0) `shouldBe` 0
      p1 <- add 0 parent p0
      poolSize (remove parent p1) `shouldBe` 0
      p2 <- family p1
      let p3 = remove (child 0) p2
      poolSize p3 `shouldBe` poolSize p2 - 2
      let p4 = remove (grandChild 0) p3
      poolSize p4 `shouldBe` poolSize p3
      let p5 = remove (child 0) p4
      poolSize p5 `shouldBe` poolSize p4
      let p6 = remove parent p5
      (poolSize p5 - poolSize p6, poolSize p6) `shouldBe` (5, 0)
      -- The children without the parent, which is how a reorganisation
      -- leaves them.
      p7 <- family p6
      poolSize p7 `shouldBe` 6
      let (p8, removed) = removeRecursive parent Reorg p7
      (poolSize p8, length removed, all ((== Reorg) . (.reason)) removed) `shouldBe` (0, 6, True)
      sound p2
    it "MempoolSizeLimitTest" $ do
      p0 <- fresh
      let tx1 = txOf [(nullPoint, 1)] [(10 * coin, 1)]
          tx2 = txOf [(nullPoint, 2)] [(10 * coin, 2)]
          tx3 = txOf [(OutPoint (txHash tx2) 0, 2)] [(10 * coin, 3)]
          tx4 = txOf [(nullPoint, 4), (nullPoint, 4)] [(10 * coin, 4), (10 * coin, 4)]
          tx5 = txOf [(OutPoint (txHash tx4) 0, 4), (nullPoint, 5)] [(10 * coin, 5), (10 * coin, 5)]
          tx6 = txOf [(OutPoint (txHash tx4) 1, 4), (nullPoint, 6)] [(10 * coin, 6), (10 * coin, 6)]
          tx7 = txOf [(OutPoint (txHash tx5) 0, 5), (OutPoint (txHash tx6) 0, 6)] [(10 * coin, 7), (10 * coin, 7)]
          trimTo n p = let (q, _, _) = trimToSize (fromIntegral n) p in q
          usage = dynamicMemoryUsage
          vsize t = fromIntegral ((txWeight t + 3) `div` 4) :: Int64
          minFee limit now p = let (FeeRate r, q) = getMinFeeFor limit now p in (r, q)
          halflife = rollingFeeHalflife
      p1 <- add 1000 tx1 p0 >>= add 500 tx2
      let p2 = trimTo (usage p1) p1
      (has tx1 p2, has tx2 p2) `shouldBe` (True, True)
      let p3 = trimTo (usage p2 * 3 `div` 4) p2
      (has tx1 p3, has tx2 p3) `shouldBe` (True, False)
      p4 <- add 500 tx2 p3 >>= add 2000 tx3
      -- tx3 pays for tx2.
      let p5 = trimTo (usage p4 * 3 `div` 4) p4
      (has tx1 p5, has tx2 p5, has tx3 p5) `shouldBe` (False, True, True)
      let p6 = trimTo (vsize tx1) p5
      (has tx1 p6, has tx2 p6, has tx3 p6) `shouldBe` (False, False, False)
      let removedRate = 2500 * 1000 `div` (vsize tx3 + vsize tx2)
      fst (minFee 1 42 p6) `shouldBe` removedRate + 100
      p7 <- add 700 tx4 p6
      let usageWithTx4 = usage p7
      p8 <- add 100 tx5 p7 >>= add 110 tx6 >>= add 900 tx7
      let p9 = trimTo (usage p8 - 1) p8
      (has tx4 p9, has tx7 p9) `shouldBe` (True, False)
      let again f t p = if has t p then pure p else add f t p
      p10 <- again 100 tx5 p9 >>= again 110 tx6 >>= add 900 tx7
      let p11 = trimTo (usageWithTx4 + 1) p10
      (has tx4 p11, has tx5 p11, has tx6 p11, has tx7 p11) `shouldBe` (True, False, False, False)
      p12 <- add 100 tx5 p11 >>= add 110 tx6 >>= add 900 tx7
      -- The fee does not decay before a block.
      let t1 = 42 + halflife
          (r1, p13) = minFee 1 t1 p12
      r1 `shouldBe` removedRate + 100
      let (p14, _) = removeForBlock t1 [] p13
          t2 = t1 + halflife
          (r2, p15) = minFee 1 t2 p14
      r2 `shouldBe` round' (fromIntegral (removedRate + 100) / 2)
      -- Faster in a pool under half, then under a quarter, of its size.
      let t3 = t2 + halflife `div` 2
          (r3, p16) = minFee (usage p15 * 5 `div` 2) t3 p15
      r3 `shouldBe` round' (fromIntegral (removedRate + 100) / 4)
      let t4 = t3 + halflife `div` 4
          (r4, p17) = minFee (usage p16 * 9 `div` 2) t4 p16
      r4 `shouldBe` round' (fromIntegral (removedRate + 100) / 8)
      let t5 = t4 + 5 * halflife
          (r5, p18) = minFee 1 t5 p17
      r5 `shouldBe` 100
      fst (minFee 1 (t5 + halflife) p18) `shouldBe` 0
    it "MempoolAncestryTests" $ do
      p0 <- fresh
      let tx1 = makeTx [10 * coin] []
          tx2 = makeTx [495 * cent, 5 * coin] [(tx1, 0)]
          tx3 = makeTx [290 * cent, 200 * cent] [(tx2, 0)]
          tx4 = makeTx [290 * cent, 250 * cent] [(tx2, 1)]
          -- A longer branch.
          ty =
            scanl
              (\prev v -> makeTx [v] [(prev, 0)])
              (makeTx [5 * coin] [])
              [450 * cent, 400 * cent, 350 * cent, 300 * cent]
          ty6 = makeTx [5 * coin] [(tx3, 0), (last ty, 0)]
      p1 <- add 10000 tx1 p0
      ancestry tx1 p1 `shouldBe` (1, 1)
      p2 <- add 10000 tx2 p1
      map (`ancestry` p2) [tx1, tx2] `shouldBe` [(1, 2), (2, 2)]
      p3 <- add 10000 tx3 p2
      map (`ancestry` p3) [tx1, tx2, tx3] `shouldBe` [(1, 3), (2, 3), (3, 3)]
      p4 <- add 10000 tx4 p3
      map (`ancestry` p4) [tx1, tx2, tx3, tx4] `shouldBe` [(1, 4), (2, 4), (3, 4), (3, 4)]
      p5 <-
        foldM
          ( \p (i, t) -> do
              q <- add 10000 t p
              ancestry t q `shouldBe` (i, i)
              pure q
          )
          p4
          (zip [1 ..] ty)
      p6 <- add 10000 ty6 p5
      map (`ancestry` p6) ([tx1, tx2, tx3, tx4] ++ ty ++ [ty6])
        `shouldBe` [(1, 10), (2, 10), (3, 10), (3, 10), (1, 10), (2, 10), (3, 10), (4, 10), (5, 10), (9, 10)]
    it "MempoolAncestryTestsDiamond" $ do
      p0 <- fresh
      let ta = makeTx [10 * coin] []
          tb = makeTx [5 * coin, 3 * coin] [(ta, 0)]
          tc = makeTx [2 * coin] [(tb, 1)]
          td = makeTx [6 * coin] [(tb, 0), (tc, 0)]
      p1 <- foldM (flip (add 10000)) p0 [ta, tb, tc, td]
      map (`ancestry` p1) [ta, tb, tc, td] `shouldBe` [(1, 4), (2, 4), (3, 4), (4, 4)]

  describe "rbf_tests.cpp" $ do
    it "improves_feerate" $ do
      p0 <- fresh
      let lowFee = fromIntegral cent `div` 100
          normalFee = fromIntegral cent `div` 10
          tx1 = rbfTx [confirmed 0, confirmed 1] [10 * coin]
          tx2 = rbfTx [tx1] [995 * cent]
          tx1Conflict = rbfTx [confirmed 0, confirmed 2] [10 * coin]
          tx3 = rbfTx [tx1Conflict] [995 * cent]
          tx4 = tx3 {witness = []} :: Tx
          tx5 = rbfTx [tx2] [995 * cent]
      p1 <- add lowFee tx1 p0 >>= add normalFee tx2
      -- The same fees for the same sizes: no better.
      c1 <- changes p1 [tx1, tx2] [(tx1Conflict, lowFee), (tx3, normalFee)]
      improves c1 `shouldBe` False
      -- One more satoshi: better.
      c2 <- changes p1 [tx1, tx2] [(tx1Conflict, lowFee + 1), (tx3, normalFee)]
      improves c2 `shouldBe` True
      -- A priority on what is replaced counts.
      let p2 = prioritiseTransaction (txHash tx1) 1 p1
      c3 <- changes p2 [tx1, tx2] [(tx1Conflict, lowFee + 1), (tx3, normalFee)]
      improves c3 `shouldBe` False
      let p3 = prioritiseTransaction (txHash tx1) (-1) p2
      -- Fewer bytes: better.
      c4 <- changes p3 [tx1, tx2] [(tx1Conflict, lowFee), (tx4, normalFee)]
      improves c4 `shouldBe` True
      -- A cluster of three.
      p4 <- add normalFee tx5 p3
      c5 <- changes p4 [tx1, tx2, tx5] [(tx1Conflict, lowFee), (tx4, normalFee + normalFee + 1)]
      improves c5 `shouldBe` True
    it "calc_feerate_diagram_rbf" $ do
      p0 <- fresh
      let lowFee = fromIntegral cent `div` 100
          highFee = fromIntegral cent
          lowTx = rbfTx [confirmed 0] [10 * coin]
          replacement = rbfTx [confirmed 0] [9 * coin]
          highTx = rbfTx [lowTx] [995 * cent]
          highTx2 = rbfTx [confirmed 1] [10 * coin]
          lowTx2 = rbfTx [highTx2] [9 * coin]
          conflicts = [rbfTx [confirmed n] [10 * coin] | n <- [2, 3, 4]]
          conflict1Child = rbfTx (take 1 conflicts) [995 * cent]
          diagrams p removals additions = fst . chunksForRbf <$> changes p removals additions
          size t = fromIntegral (txWeight t)
      p1 <- add lowFee lowTx p0
      diagrams p1 [lowTx] [(replacement, 0)]
        `shouldReturn` Right ([FeeFrac lowFee (size lowTx)], [FeeFrac 0 (size replacement)])
      diagrams p1 [lowTx] [(replacement, highFee)]
        `shouldReturn` Right ([FeeFrac lowFee (size lowTx)], [FeeFrac highFee (size replacement)])
      p2 <- add highFee highTx p1
      diagrams p2 [lowTx, highTx] [(replacement, highFee)]
        `shouldReturn` Right
          ( [FeeFrac (lowFee + highFee) (size lowTx + size highTx)],
            [FeeFrac highFee (size replacement)]
          )
      diagrams p2 [highTx] [(replacement, highFee)]
        `shouldReturn` Right
          ( [FeeFrac (lowFee + highFee) (size lowTx + size highTx)],
            [FeeFrac highFee (size replacement), FeeFrac lowFee (size lowTx)]
          )
      p3 <- add highFee highTx2 p2 >>= add lowFee lowTx2
      diagrams p3 [highTx2, lowTx2] [(replacement, highFee)]
        `shouldReturn` Right
          ( [FeeFrac highFee (size highTx2), FeeFrac lowFee (size lowTx2)],
            [FeeFrac highFee (size replacement)]
          )
      p4 <- foldM (flip (add lowFee)) p3 conflicts
      Right (old1, new1) <- diagrams p4 conflicts [(replacement, highFee)]
      (length old1, length new1) `shouldBe` (3, 1)
      p5 <- add lowFee conflict1Child p4
      Right (old2, new2) <- diagrams p5 (conflict1Child : conflicts) [(replacement, highFee)]
      (length old2, length new2) `shouldBe` (4, 1)
    it "feerate_chunks_utilities" $ do
      let c = map (uncurry FeeFrac)
          old = c [(950, 300), (100, 100)]
          both a b = (compareChunks a b, compareChunks b a)
      both old (c [(1000, 300), (50, 100)]) `shouldBe` (Just LT, Just GT)
      both old (c [(1000, 300), (0, 100)]) `shouldBe` (Nothing, Nothing)
      both old (c [(1100, 300)]) `shouldBe` (Just LT, Just GT)
      both old (c [(1100, 100), (0, 100)]) `shouldBe` (Just LT, Just GT)
      both old (c [(750, 100), (249, 250), (151, 650)]) `shouldBe` (Nothing, Nothing)
      both old (c [(750, 100), (250, 250), (150, 150)]) `shouldBe` (Just LT, Just GT)
      both old old `shouldBe` (Just EQ, Just EQ)
      let shorter = c [(950, 300), (100, 99)]
      both shorter old `shouldBe` (Just GT, Just LT)
      both shorter (c [(950, 300), (100, 100), (0, 1), (0, 1)]) `shouldBe` (Just GT, Just LT)
      both shorter (c [(950, 300), (100, 100), (0, 1), (0, 1), (1, 1)]) `shouldBe` (Nothing, Nothing)

  describe "miniminer_tests.cpp" $
    it "calculate_cluster" $ do
      p0 <- fresh
      let chain n = drop 1 (take 51 (iterate (\t -> makeTx [coin] [(t, 0)]) (confirmed n)))
          chains = map chain [0 .. 9]
          lasts = map (txHash . last) chains
      p1 <- foldM (flip (add (fromIntegral cent))) p0 (concat chains)
      let gathered = gatherClusters lasts p1
      length gathered `shouldBe` 500
      sort (map (.txid) gathered) `shouldBe` sort (map txHash (concat chains))
      -- It gives up over 500 transactions.
      p2 <- add (fromIntegral cent) (makeTx [coin] [(last (last chains), 0)]) p1
      gatherClusters lasts p2 `shouldBe` []
      -- A zigzag: every child has two parents, every parent two children.
      let tops = [(makeTx [coin, coin] [(confirmed (100 + n), 0)]) | n <- [0 .. 31]]
          bottoms = [makeTx [coin] [(a, 1), (b, 0)] | (a, b) <- zip tops (drop 1 tops)]
          zigzag = tops ++ bottoms
      p3 <- foldM (flip (add (fromIntegral cent))) p0 zigzag
      forM_ [0, 22, 52, 62] $ \i -> do
        t <- maybe (fail "no such transaction") pure (lookup i (zip [0 :: Int ..] zigzag))
        sort (map (.txid) (gatherClusters [txHash t] p3)) `shouldBe` sort (map txHash zigzag)

  describe "what the tests of the node leave out" $ do
    it "refuses settings that the node refuses" $ do
      let with f = either Just (const Nothing) (newPool (f defaultPoolOptions))
      with id `shouldBe` Nothing
      with (\o -> o {maxSizeBytes = 4039999}) `shouldBe` Just (MaxSizeTooSmall 5)
      with (\o -> o {maxSizeBytes = 4040000}) `shouldBe` Nothing
      with (\o -> o {maxSizeBytes = 0}) `shouldBe` Nothing
      with (\o -> o {maxSizeBytes = -1}) `shouldBe` Just (MaxSizeTooSmall 5)
      with (\o -> o {limits = defaultLimits {clusterCount = 0}}) `shouldBe` Just (BadClusterCount 0)
      with (\o -> o {limits = defaultLimits {clusterCount = 64}}) `shouldBe` Nothing
      with (\o -> o {limits = defaultLimits {clusterCount = 65}}) `shouldBe` Just (BadClusterCount 65)
    it "refuses a transaction twice" $ do
      p0 <- fresh
      let t = makeTx [coin] [(confirmed 0, 0)]
      p1 <- add 1000 t p0
      either Just (const Nothing) (addUnchecked (helper 1000 t) p1) `shouldBe` Just (DuplicateTransaction (txHash t))
      (_, c) <- either (fail . show) pure (stageAddition (helper 1000 t) (openChangeSet p0))
      either Just (const Nothing) (stageAddition (helper 1000 t) c) `shouldBe` Just (DuplicateTransaction (txHash t))
    it "keeps the totals, the entry and the spent outputs" $ do
      p0 <- fresh
      let a = makeTx [coin, coin] [(confirmed 0, 0)]
          b = makeTx [coin] [(a, 1)]
      p1 <- add 1000 a p0 >>= add 3000 b
      ea <- entryOf a p1
      eb <- entryOf b p1
      (poolSize p1, totalFee p1, totalTxSize p1) `shouldBe` (2, 4000, fromIntegral (ea.vsize + eb.vsize))
      (ea.fee, ea.modifiedFee, ea.weight, ea.adjustedWeight, toInteger ea.vsize)
        `shouldBe` ( 1000,
                     1000,
                     fromIntegral (txWeight a),
                     fromIntegral (txWeight a),
                     toInteger ((txWeight a + 3) `div` 4)
                   )
      (.txid) <$> spender (OutPoint (txHash a) 1) p1 `shouldBe` Just (txHash b)
      (isSpent (OutPoint (txHash a) 0) p1, isSpent (OutPoint (txHash a) 1) p1) `shouldBe` (False, True)
      (hasNoInputsOf a p1, hasNoInputsOf b p1) `shouldBe` (True, False)
      (map (.txid) (parents eb p1), map (.txid) (children ea p1)) `shouldBe` ([txHash a], [txHash b])
      (map (.txid) (ancestors eb p1), sort (map (.txid) (descendants ea p1)))
        `shouldBe` ([txHash a], sort [txHash a, txHash b])
      (ancestorData eb p1, descendantData ea p1)
        `shouldBe` ((2, fromIntegral (ea.vsize + eb.vsize), 4000), (2, fromIntegral (ea.vsize + eb.vsize), 4000))
      (hasDescendants (txHash a) p1, hasDescendants (txHash b) p1) `shouldBe` (True, False)
      -- The child pays for the parent: one chunk, the parent first.
      map (.txid) (entryAll p1) `shouldBe` [txHash a, txHash b]
      chunkFeerate ea p1 `shouldBe` FeeFrac 4000 (ea.adjustedWeight + eb.adjustedWeight)
      compareMainOrder ea eb p1 `shouldBe` LT
      feerateDiagram p1 `shouldBe` [emptyFeeFrac, FeeFrac 4000 (ea.adjustedWeight + eb.adjustedWeight)]
      fmap (map (.txid) . fst) (worstChunk p1) `shouldBe` Just [txHash b, txHash a]
      uniqueClusterCount [ea, eb] p1 `shouldBe` 1
      sound p1
    it "counts signature operations in the size, at, below and above the weight" $ do
      p0 <- fresh
      let t = makeTx [coin] [(confirmed 0, 0)]
          w = fromIntegral (txWeight t) :: Int64
          sized cost = do
            let new = NewEntry t 0 0 1 0 False cost (LockPoints 0 0 Nothing)
            (e, _) <- either (fail . show) pure (addUnchecked new p0)
            pure (toInteger e.adjustedWeight, toInteger e.vsize)
      -- A weight of 248: twelve operations at 20 bytes weigh 240.
      w `shouldBe` 248
      sized 0 `shouldReturn` (248, 62)
      sized 12 `shouldReturn` (248, 62)
      sized 13 `shouldReturn` (260, 65)
    it "applies priorities to entries in the pool and to those that come" $ do
      p0 <- fresh
      let a = makeTx [coin] [(confirmed 0, 0)]
          b = makeTx [coin] [(confirmed 1, 0)]
          p1 = prioritiseTransaction (txHash a) 500 p0
      prioritisedTransactions p1 `shouldBe` [PrioritisedTransaction (txHash a) 500 Nothing]
      p2 <- add 1000 a p1 >>= add 1200 b
      ea <- entryOf a p2
      (ea.fee, ea.modifiedFee, totalFee p2) `shouldBe` (1000, 1500, 2200)
      map (.txid) (entryAll p2) `shouldBe` [txHash a, txHash b]
      let p3 = prioritiseTransaction (txHash a) (-400) p2
      map (.txid) (entryAll p3) `shouldBe` [txHash b, txHash a]
      applyDelta (txHash a) p3 `shouldBe` 100
      let p4 = prioritiseTransaction (txHash a) (-100) p3
      (prioritisedTransactions p4, applyDelta (txHash a) p4) `shouldBe` ([], 0)
      (.modifiedFee) <$> lookupTxid (txHash a) p4 `shouldBe` Just 1000
      let p5 = prioritiseTransaction (txHash b) maxBound (prioritiseTransaction (txHash b) maxBound p4)
      (.modifiedFee) <$> lookupTxid (txHash b) p5 `shouldBe` Just maxBound
      applyDelta (txHash b) (clearPrioritisation (txHash b) p5) `shouldBe` 0
    it "expires entries with their descendants, strictly before a time" $ do
      p0 <- fresh
      let a = makeTx [coin] [(confirmed 0, 0)]
          b = makeTx [coin] [(a, 0)]
          c = makeTx [coin] [(confirmed 1, 0)]
      p1 <- addAt 100 1000 a p0 >>= addAt 200 1000 b >>= addAt 150 1000 c
      let gone time = sort [r.entry.txid | r <- snd (expire time p1)]
      gone 100 `shouldBe` []
      gone 101 `shouldBe` sort [txHash a, txHash b]
      gone 151 `shouldBe` sort [txHash a, txHash b, txHash c]
      map (.reason) (snd (expire 101 p1)) `shouldBe` [Expiry, Expiry]
      sound (fst (expire 101 p1))
    it "removes for a block, with conflicts and their descendants" $ do
      p0 <- fresh
      let a = makeTx [coin] [(confirmed 0, 0)]
          b = makeTx [coin] [(a, 0)]
          c = makeTx [coin] [(confirmed 1, 0)]
          d = makeTx [coin] [(c, 0)]
          -- Spends what c spends, in a block.
          rival = makeTx [2 * coin] [(confirmed 1, 0)]
      p1 <- foldM (flip (add 1000)) p0 [a, b, c, d]
      let p2 = prioritiseTransaction (txHash c) 5 (prioritiseTransaction (txHash a) 7 p1)
          (p3, removed) = removeForBlock 1000 [a, rival] p2
      sort [(r.entry.txid, r.reason) | r <- removed]
        `shouldBe` sort [(txHash a, InBlock), (txHash c, Conflict), (txHash d, Conflict)]
      map (.txid) (entryAll p3) `shouldBe` [txHash b]
      prioritisedTransactions p3 `shouldBe` []
      map (.sequence) removed `shouldBe` [sequenceNumber p2 .. sequenceNumber p2 + 2]
      sequenceNumber p3 `shouldBe` sequenceNumber p2 + 3
      sound p3
    it "removes what a reorganisation makes invalid, and updates the others" $ do
      p0 <- fresh
      let a = makeTx [coin] [(confirmed 0, 0)]
          b = makeTx [coin] [(a, 0)]
          c = makeTx [coin] [(confirmed 1, 0)]
          lp = LockPoints 7 9 Nothing
          verdict :: Entry -> ReorgVerdict
          verdict e
            | e.txid == txHash a = ReorgRemove
            | e.txid == txHash c = ReorgUpdate lp
            | otherwise = ReorgKeep
      p1 <- foldM (flip (add 1000)) p0 [a, b, c]
      let (p2, removed) = removeForReorg verdict p1
      sort [(r.entry.txid, r.reason) | r <- removed] `shouldBe` sort [(txHash a, Reorg), (txHash b, Reorg)]
      (.lockPoints) <$> lookupTxid (txHash c) p2 `shouldBe` Just lp
    it "links the transactions of a disconnected block and trims the clusters" $ do
      p0 <- either (fail . show) pure (newPool defaultPoolOptions {limits = defaultLimits {clusterCount = 3}})
      let parent = makeTx [coin, coin, coin, coin] [(confirmed 0, 0)]
          kids = [makeTx [coin] [(parent, i)] | i <- [0 .. 3]]
      -- The children come first, as when their parent was in a block.
      p1 <- foldM (\p (f, t) -> add f t p) p0 (zip [4000, 3000, 2000, 1000] kids) >>= add 500 parent
      uniqueClusterCount (mapMaybe (\t -> lookupTxid (txHash t) p1) (parent : kids)) p1 `shouldBe` 5
      let (p2, removed) = updateTransactionsFromBlock [txHash parent] p1
      -- The parent and the two children that pay the most are kept.
      sort [(r.entry.txid, r.reason) | r <- removed] `shouldBe` sort [(txHash t, SizeLimit) | t <- drop 2 kids]
      map (.txid) (cluster (txHash parent) p2) `shouldBe` map txHash (parent : take 2 kids)
      sound p2
    it "counts the cluster limits of a change at, below and above them" $ do
      let chainOf n = take n (drop 1 (iterate (\t -> makeTx [coin] [(t, 0)]) (confirmed 0)))
          fitsCount limit n = do
            let options = defaultPoolOptions {limits = defaultLimits {clusterCount = limit}}
            p0 <- either (fail . show) pure (newPool options)
            p1 <- foldM (flip (add 1000)) p0 (chainOf (n - 1))
            pure (checkPolicyLimits (last (chainOf n)) p1)
      mapM (fitsCount 4) [3, 4, 5] `shouldReturn` [True, True, False]
      -- A cluster of 1000 virtual bytes: transactions of 62.
      let fitsSize n = do
            let options = defaultPoolOptions {maxSizeBytes = 40000, limits = defaultLimits {clusterSizeVBytes = 1000}}
            p0 <- either (fail . show) pure (newPool options)
            p1 <- foldM (flip (add 1000)) p0 (chainOf (n - 1))
            (_, c1) <- either (fail . show) pure (stageAddition (helper 1000 (last (chainOf n))) (openChangeSet p1))
            pure (fst (checkLimits c1), either Just (const Nothing) (fst (chunksForRbf c1)))
      mapM fitsSize [16, 17] `shouldReturn` [(True, Nothing), (False, Just ClusterLimitExceeded)]
    it "leaves the pool of a change set as it was, until the change is applied" $ do
      p0 <- fresh
      let a = makeTx [coin] [(confirmed 0, 0)]
          b = makeTx [coin] [(a, 0)]
          a' = makeTx [coin - 1] [(confirmed 0, 0)]
          b' = makeTx [coin - 2] [(a', 0)]
      p1 <- add 1000 a p0 >>= add 1000 b
      c <- changes p1 [a, b] [(a', 5000), (b', 5000)]
      map (.txid) (stagedRemovals c) `shouldBe` sort [txHash a, txHash b]
      map (.txid) (stagedAdditions c) `shouldBe` [txHash a', txHash b']
      (.txid) <$> lookupStaged (txHash b') c `shouldBe` Just (txHash b')
      eb' <- maybe (fail "not staged") pure (lookupStaged (txHash b') c)
      -- Its parent is in the change set, not in the pool.
      stagedAncestors eb' c `shouldBe` []
      map (.txid) (entryAll (basePool c)) `shouldBe` [txHash a, txHash b]
      map (.txid) (entryAll p1) `shouldBe` [txHash a, txHash b]
      let (p2, removed) = applyChangeSet c
      sort [(r.entry.txid, r.reason) | r <- removed] `shouldBe` sort [(txHash a, Replaced), (txHash b, Replaced)]
      map (.txid) (entryAll p2) `shouldBe` [txHash a', txHash b']
      map (.txid) (entryAll p1) `shouldBe` [txHash a, txHash b]
      sound p2
    it "builds a block from the best chunks, and skips what does not fit" $ do
      p0 <- fresh
      let a = makeTx [coin] [(confirmed 0, 0)]
          b = makeTx [coin] [(a, 0)]
          c = makeTx [coin] [(confirmed 1, 0)]
          d = makeTx [coin] [(confirmed 2, 0)]
      -- a and b are two chunks; c is between them; d is the worst.
      p1 <- add 5000 a p0 >>= add 1000 b >>= add 3000 c >>= add 200 d
      let ids = map (.txid)
          w = fromIntegral (txWeight a)
          built o final = ids (assembleBlock o final p1)
      built defaultBlockOptions (const True) `shouldBe` map txHash [a, c, b, d]
      -- A block with room for two transactions and no more.
      built defaultBlockOptions {maxWeight = 8000 + 2 * w + 1} (const True) `shouldBe` map txHash [a, c]
      built defaultBlockOptions {maxWeight = 8000 + 2 * w} (const True) `shouldBe` map txHash [a]
      -- What is not final is left out, with what depends on it.
      built defaultBlockOptions (\e -> e.txid /= txHash a) `shouldBe` map txHash [c, d]
      -- The minimum fee rate: 200 satoshi for 62 bytes is 3225.8 for 1000.
      built defaultBlockOptions {minFeerate = FeeRate 3225} (const True) `shouldBe` map txHash [a, c, b, d]
      built defaultBlockOptions {minFeerate = FeeRate 3226} (const True) `shouldBe` map txHash [a, c, b]
      -- The signature operations: four for each transaction here.
      built defaultBlockOptions {reservedSigOps = 80000 - 8} (const True) `shouldBe` map txHash [a]
      built defaultBlockOptions {reservedSigOps = 80000 - 9} (const True) `shouldBe` map txHash [a, c]
    it "keeps the unbroadcast set to the transactions of the pool" $ do
      p0 <- fresh
      let a = makeTx [coin] [(confirmed 0, 0)]
      unbroadcast (addUnbroadcast (txHash a) p0) `shouldBe` []
      p1 <- addUnbroadcast (txHash a) <$> add 1000 a p0
      (unbroadcast p1, isUnbroadcast (txHash a) p1) `shouldBe` ([txHash a], True)
      unbroadcast (removeUnbroadcast (txHash a) p1) `shouldBe` []
      unbroadcast (fst (removeRecursive a Expiry p1)) `shouldBe` []
    it "finds a pool inconsistent with the coins of the chain" $ do
      p0 <- fresh
      let a = makeTx [coin] [(confirmed 0, 0)]
      p1 <- add 1000 a p0
      check (const Nothing) 2 p1 `shouldSatisfy` (not . isRight)
      check (\_ -> Just (Utxo (TxOut coin (scriptOf 11)) 1 True)) 2 p1 `shouldSatisfy` (not . isRight)
      check (\_ -> Just (Utxo (TxOut coin (scriptOf 11)) 1 True)) 101 p1 `shouldBe` Right ()
    it "counts the memory of a transaction as the node does" $ do
      -- One input and one output with short scripts: 144 + 48 for the
      -- transaction, 128 for the input, 64 for the output.
      txMemoryUsage (makeTx [coin] [(confirmed 0, 0)]) `shouldBe` 384
      -- A script of 36 bytes is held in place; one of 37 is not.
      let withScript n = Tx 2 [TxIn nullPoint B.empty 0] [TxOut 0 (B.replicate n 0)] [] 0
      map (txMemoryUsage . withScript) [36, 37] `shouldBe` [384, 384 + 64]
      -- A witness of one item of one byte: 48 for the stack, 32 for it.
      txMemoryUsage (Tx 2 [TxIn nullPoint B.empty 0] [TxOut 0 B.empty] [[B.singleton 1]] 0) `shouldBe` 384 + 80
    it "names the reasons as the node does" $
      map removalReasonText [minBound .. maxBound]
        `shouldBe` ["expiry", "sizelimit", "reorg", "block", "conflict", "replaced"]
  where
    round' :: Double -> Int64
    round' x = let t = truncate x in if abs (x - fromIntegral t) >= 0.5 then t + 1 else t
