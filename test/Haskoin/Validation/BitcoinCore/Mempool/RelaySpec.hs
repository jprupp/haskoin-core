{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The relay rules and the download state without a node: the unit tests
-- of Bitcoin Core 32.1 that need no chain (@rbf_tests.cpp@
-- @feerate_chunks_utilities@, @txpackage_tests.cpp@ @package_hash_tests@,
-- @orphanage_tests.cpp@, the guarantees of @rolling_bloom@), ported with
-- their expectations, and tests of each limit.
module Haskoin.Validation.BitcoinCore.Mempool.RelaySpec (spec) where

import Control.Monad (forM_)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Maybe (fromMaybe)
import Haskoin.Crypto (doubleSHA256, sha256)
import Haskoin.Crypto.Hash (Hash256 (get))
import Haskoin.Transaction.Common
import Haskoin.Validation.BitcoinCore.Mempool.Feerate
import Haskoin.Validation.BitcoinCore.Mempool.Interface (FeeFrac (..))
import Haskoin.Validation.BitcoinCore.Mempool.Orphanage
import Haskoin.Validation.BitcoinCore.Mempool.Packages
import Haskoin.Validation.BitcoinCore.Mempool.Rbf (compareChunks)
import Haskoin.Validation.BitcoinCore.Mempool.RollingBloom
import Haskoin.Validation.BitcoinCore.Mempool.TxRequest qualified as R
import Haskoin.Validation.BitcoinCore.Policy (maxStandardTxWeight)
import Haskoin.Validation.BitcoinCore.Transaction (transactionWeight)
import Test.Hspec

-- | A transaction of the tests of the orphanage (@MakeTransactionSpending@):
-- these outpoints, or one of a hash of its own; a witness on the first
-- input; two outputs, made distinct by the number.
spending :: Int -> [OutPoint] -> Tx
spending n ops =
  Tx 2 [TxIn o B.empty 0 | o <- inputs] [TxOut 1000000 (script 0), TxOut 3000000 (script 1)] [[B.singleton 1]] 0
  where
    inputs = if null ops then [OutPoint (fakeHash n) 0] else ops
    script k = B.pack [0x00, 0x14] <> B.take 20 (fromShort (doubleSHA256 (B.pack [fromIntegral n, k])).get)

fakeHash :: Int -> TxHash
fakeHash n = TxHash (sha256 (B.pack [0xfe, fromIntegral n, fromIntegral (n `div` 256)]))

-- | @MakeMutation@: the same id, another witness.
mutation :: Tx -> Tx
mutation (Tx v i o w l) = Tx v i o (case w of (s : rest) -> (s <> [B.singleton 5]) : rest; [] -> [[B.singleton 5]]) l

-- | A transaction of exactly this weight (@BulkTransaction@ of the tests):
-- one input, and an output of OP_RETURN padded to the weight.
bulk :: Int -> Tx
bulk weight = case [t | d <- [guess - 8 .. guess + 8], d >= 0, let t = withData d, transactionWeight t == weight] of
  t : _ -> t
  [] -> withData guess
  where
    withData d =
      let script = B.pack [0x6a, 0x4e, b d 0, b d 1, b d 2, 0] <> B.replicate d 0
       in Tx 2 [TxIn (OutPoint (fakeHash 9999) 0) B.empty 0] [TxOut 0 script] [] 0
    b d k = fromIntegral (d `div` (256 ^ (k :: Int)))
    guess = (weight - transactionWeight (withData 0)) `div` 4

spec :: Spec
spec = describe "Mempool relay without a node" $ do
  describe "feerate diagrams (feerate_chunks_utilities)" $ do
    let f = uncurry FeeFrac
        old0 = map f [(950, 300), (100, 100)]
        cmp a b = compareChunks (map f a) (map f b)
    it "compares as the node does" $ do
      compareChunks old0 (map f [(1000, 300), (50, 100)]) `shouldBe` Just LT
      compareChunks (map f [(1000, 300), (50, 100)]) old0 `shouldBe` Just GT
      compareChunks old0 (map f [(1000, 300), (0, 100)]) `shouldBe` Nothing
      compareChunks (map f [(1000, 300), (0, 100)]) old0 `shouldBe` Nothing
      compareChunks old0 (map f [(1100, 300)]) `shouldBe` Just LT
      compareChunks (map f [(1100, 300)]) old0 `shouldBe` Just GT
      compareChunks old0 (map f [(1100, 100), (0, 100)]) `shouldBe` Just LT
      compareChunks (map f [(1100, 100), (0, 100)]) old0 `shouldBe` Just GT
      compareChunks old0 (map f [(750, 100), (249, 250), (151, 650)]) `shouldBe` Nothing
      compareChunks (map f [(750, 100), (249, 250), (151, 650)]) old0 `shouldBe` Nothing
      compareChunks old0 (map f [(750, 100), (250, 250), (150, 150)]) `shouldBe` Just LT
      compareChunks (map f [(750, 100), (250, 250), (150, 150)]) old0 `shouldBe` Just GT
      compareChunks old0 old0 `shouldBe` Just EQ
      cmp [(950, 300), (100, 99)] [(950, 300), (100, 100)] `shouldBe` Just GT
      cmp [(950, 300), (100, 100)] [(950, 300), (100, 99)] `shouldBe` Just LT
      cmp [(950, 300), (100, 99)] [(950, 300), (100, 100), (0, 1), (0, 1)] `shouldBe` Just GT
      cmp [(950, 300), (100, 100), (0, 1), (0, 1)] [(950, 300), (100, 99)] `shouldBe` Just LT
      cmp [(950, 300), (100, 99)] [(950, 300), (100, 100), (0, 1), (0, 1), (1, 1)] `shouldBe` Nothing
      cmp [(950, 300), (100, 100), (0, 1), (0, 1), (1, 1)] [(950, 300), (100, 99)] `shouldBe` Nothing
  describe "fee rates" $ do
    it "compare as fractions, the empty rate equal to any" $ do
      feerate 1001 1000 > feerate 1000 1000 `shouldBe` True
      feerate 2 4 == feerate 1 2 `shouldBe` True
      feerate 5 0 == feerate 1 3 `shouldBe` True
    it "round the fee up and the rate for a thousand bytes down" $ do
      feerateFee (feerate 1 3) 2 `shouldBe` 1
      feerateFee (feerateOfKvB 100) 85 `shouldBe` 9
      feerateFee (feerate (-1) 1000) 1 `shouldBe` -1
      feePerK (feerate 1105 170) `shouldBe` 6500
      feePerK (feerate 1 3) `shouldBe` 333
    it "print as the node prints them" $ do
      feerateString (feerate 1105 170) `shouldBe` "0.00006500 BTC/kvB"
      formatMoney 5000000000 `shouldBe` "50.00"
      formatMoney 10000 `shouldBe` "0.0001"
      formatMoney 123456789 `shouldBe` "1.23456789"
      formatMoney (-5) `shouldBe` "-0.00000005"
  describe "packages" $ do
    let p = spending 1 []
        c = spending 2 [OutPoint (txHash p) 0]
        other = spending 3 [OutPoint (txHash p) 0]
    it "the rules of form, in the order of the node" $ do
      isWellFormedPackage [p, c] `shouldBe` Right ()
      isWellFormedPackage [c, p] `shouldBe` Left PackageNotSorted
      isWellFormedPackage [p, p] `shouldBe` Left PackageContainsDuplicates
      isWellFormedPackage [p, mutation p] `shouldBe` Left PackageContainsDuplicates
      isWellFormedPackage [p, c, other] `shouldBe` Left ConflictInPackage
      isWellFormedPackage [spending n [] | n <- [1 .. 26]] `shouldBe` Left PackageTooManyTransactions
      isWellFormedPackage [spending n [] | n <- [1 .. 25]] `shouldBe` Right ()
    it "the weight of a package, at its limit and over it" $ do
      let a = bulk 202000
          b = bulk 202000
          b' = bulk 202004
      transactionWeight a `shouldBe` 202000
      isWellFormedPackage [a, mutationOut b] `shouldBe` Right ()
      isWellFormedPackage [a, mutationOut b'] `shouldBe` Left PackageTooLarge
      isWellFormedPackage [bulk (maxStandardTxWeight + 4)] `shouldBe` Right ()
    it "a child with its parents, and a tree" $ do
      let p2 = spending 4 []
          c2 = spending 5 [OutPoint (txHash p) 0, OutPoint (txHash p2) 0]
          deep = spending 6 [OutPoint (txHash c) 0, OutPoint (txHash p) 1]
      isChildWithParents [p, c] `shouldBe` True
      isChildWithParents [p, p2, c2] `shouldBe` True
      isChildWithParents [p2, c] `shouldBe` False
      isChildWithParents [c] `shouldBe` False
      isChildWithParentsTree [p, c, deep] `shouldBe` False
      isChildWithParents [p, c, deep] `shouldBe` True
    it "the hash of a package does not depend on the order" $ do
      let a = spending 7 []
          b = spending 8 []
          d = spending 9 []
      packageHash [a, b, d] `shouldBe` packageHash [d, a, b]
      packageHash [a, b, d] `shouldBe` packageHash [b, d, a]
      packageHash [a, b] `shouldNotBe` packageHash [a, d]
    it "the messages of package errors" $ do
      packageStateString PackageTransactionFailed `shouldBe` "transaction failed"
      packageStateString (PackageRbfInsufficientFees "x")
        `shouldBe` "package RBF failed: insufficient anti-DoS fees, x"
      packageResult PackageUnspentDust `shouldBe` PackageTx
      packageResult PackageNotSorted `shouldBe` PackagePolicy
  describe "SipHash-2-4" $
    it "the vector of its paper" $
      R.sipHash24 0x0706050403020100 0x0f0e0d0c0b0a0908 (B.pack [0 .. 14]) `shouldBe` 0xa129ca6149be45e5
  describe "the rolling filter (rolling_bloom)" $ do
    let item :: Int -> B.ByteString
        item n = fromShort (sha256 (B.pack [fromIntegral n, fromIntegral (n `div` 256), 7])).get
    it "the size and hash functions of the filters of the node" $ do
      rollingHashFuncs (rollingBloom 120000 0.000001 0) `shouldBe` 20
      length (rollingWords (rollingBloom 100 0.01 0)) `shouldBe` 46
    it "remembers the last 100 of 100" $ do
      let f = foldl (flip rollingInsert) (rollingBloom 100 0.01 1234) (map item [0 .. 398])
      all (\n -> rollingContains (item n) f) [299 .. 398] `shouldBe` True
      rollingContains (item 398) (rollingReset 99 f) `shouldBe` False
    it "while rolling, every one of the last 100" $ do
      let go f n
            | n > 398 = True
            | n >= 100 && not (rollingContains (item (n - 100)) f) = False
            | otherwise = let f' = rollingInsert (item n) f in rollingContains (item n) f' && go f' (n + 1)
      go (rollingBloom 100 0.01 77) 0 `shouldBe` True
    it "forgets the old generations" $ do
      let f = foldl (flip rollingInsert) (rollingBloom 100 0.01 5) (map item [0 .. 1398])
          hits = length (filter (\n -> rollingContains (item n) f) [0 .. 398])
      hits < 20 `shouldBe` True
  describe "the orphanage" $ do
    it "multiple announcers" $ do
      let ptx = spending 1 []
          w = txWitnessHash ptx
          mutated = mutation ptx
          (a1, o1) = addTx ptx 0 emptyOrphanage
          (a2, o2) = addTx ptx 0 o1
          (a3, o3) = addTx mutated 0 o2
          (a4, o4) = addTx ptx 0 o3
          (a5, o5) = addAnnouncer w 2 o4
          (a6, o6) = addAnnouncer w 2 o5
          (a7, o7) = addTx ptx 1 o6
          o8 = eraseForPeer 0 o7
          o9 = eraseForPeer 1 o8
          o10 = eraseForPeer 2 o9
      (a1, haveTx w o1, countUniqueOrphans o1) `shouldBe` (True, True, 1)
      (a2, countUniqueOrphans o2) `shouldBe` (False, 1)
      (a3, haveTx (txWitnessHash mutated) o3) `shouldBe` (True, True)
      (a4, a5, countUniqueOrphans o5, haveTxFromPeer w 2 o5, a6, a7) `shouldBe` (False, True, 2, True, False, False)
      countUniqueOrphans o7 `shouldBe` 2
      (haveTx w o8, haveTxFromPeer w 0 o8, haveTx (txWitnessHash mutated) o8, countUniqueOrphans o8)
        `shouldBe` (True, False, False, 1)
      (countUniqueOrphans o9, haveTx w o9) `shouldBe` (1, True)
      (countUniqueOrphans o10, haveTx w o10) `shouldBe` (0, False)
      let block = spending 2 []
          (b1, p1) = addTx block 0 emptyOrphanage
          (b2, p2) = addTx block 1 p1
      (b1, b2, countUniqueOrphans p2, countUniqueOrphans (eraseForBlock [block] p2)) `shouldBe` (True, False, 1, 0)
      mapM_ (\o -> sanityCheck o `shouldBe` Right ()) [o1, o3, o5, o7, o8, o9, o10, p2]
    it "peer work sets, whichever announcer is chosen" $
      forM_ [0, 1, 2] $ \choice -> do
        let parent = spending 1 []
            orphan = spending 2 [OutPoint (txHash parent) 0]
            w = txWitnessHash orphan
            (_, o1) = addTx orphan 0 emptyOrphanage
            (r2, o2) = addTx orphan 1 o1
            (r3, o3) = addAnnouncer w 2 o2
            (ready, o4) = addChildrenToWorkSet (const choice) parent o3
            reconsider = [p | p <- [0, 1, 2], haveTxToReconsider p o4]
        (r2, r3, all (\p -> haveTxFromPeer w p o3) [0, 1, 2]) `shouldBe` (False, True, True)
        (length ready, length reconsider) `shouldBe` (1, 1)
        let o5 = eraseForPeer (head' reconsider) o4
            (none, o6) = getTxToReconsider 0 o5
            (erased, o7) = eraseTx w o6
        (none, erased, countUniqueOrphans o7) `shouldBe` (Nothing, True, 0)
        [fst (getTxToReconsider p o7) | p <- [0, 1, 2]] `shouldBe` [Nothing, Nothing, Nothing]
    it "the same id with another witness" $ do
      let parent = spending 1 []
          normal = spending 2 [OutPoint (txHash parent) 0]
          mutated = mutation normal
          (a1, o1) = addTx normal 0 emptyOrphanage
          (e1, o2) = eraseTx (txWitnessHash mutated) o1
          (a2, o3) = addTx mutated 0 o2
          (e2, o4) = eraseTx (txWitnessHash mutated) o3
          (e3, o5) = eraseTx (txWitnessHash normal) o4
      (a1, e1, haveTx (txWitnessHash normal) o2, getTx (txWitnessHash normal) o2)
        `shouldBe` (True, False, True, Just normal)
      (haveTx (txWitnessHash mutated) o2, a2) `shouldBe` (False, True)
      length (getChildrenFromSamePeer parent 0 o3) `shouldBe` 2
      (e2, haveTx (txWitnessHash normal) o4, haveTx (txWitnessHash mutated) o4) `shouldBe` (True, True, False)
      (e3, countUniqueOrphans o5) `shouldBe` (True, 0)
    it "the children of a parent from one peer (get_children)" $ do
      let parent1 = spending 1 []
          parent2 = spending 2 []
          p1n0 = spending 3 [OutPoint (txHash parent1) 0]
          p2n1 = spending 4 [OutPoint (txHash parent2) 1]
          p1n0p1n1 = spending 5 [OutPoint (txHash parent1) 0, OutPoint (txHash parent1) 1]
          p1n0p2n0 = spending 6 [OutPoint (txHash parent1) 0, OutPoint (txHash parent2) 0]
          adds = foldl (\acc (t, p) -> snd (addTx t p acc)) emptyOrphanage
          o = adds [(p1n0, 1), (p2n1, 1), (p1n0p1n1, 1), (p1n0p2n0, 1), (p1n0p1n1, 0), (p2n1, 0), (p1n0, 3)]
      getChildrenFromSamePeer parent1 1 o `shouldBe` [p1n0p2n0, p1n0p1n1, p1n0]
      getChildrenFromSamePeer parent2 1 o `shouldBe` [p1n0p2n0, p2n1]
      getChildrenFromSamePeer parent1 2 o `shouldBe` []
      getChildrenFromSamePeer p1n0p2n0 1 o `shouldBe` []
      let o' = adds [(p1n0, 1), (p2n1, 1), (p1n0p1n1, 2), (p1n0p2n0, 2)]
      getChildrenFromSamePeer parent1 1 o' `shouldBe` [p1n0]
      getChildrenFromSamePeer parent2 1 o' `shouldBe` [p2n1]
      getChildrenFromSamePeer parent1 2 o' `shouldBe` [p1n0p2n0, p1n0p1n1]
      getChildrenFromSamePeer parent2 2 o' `shouldBe` [p1n0p2n0]
    it "an orphan over the standard weight (too_large_orphan_tx)" $ do
      transactionWeight (bulk (maxStandardTxWeight + 4)) `shouldBe` maxStandardTxWeight + 4
      fst (addTx (bulk (maxStandardTxWeight + 4)) 0 emptyOrphanage) `shouldBe` False
      transactionWeight (bulk maxStandardTxWeight) `shouldBe` maxStandardTxWeight
      fst (addTx (bulk maxStandardTxWeight) 0 emptyOrphanage) `shouldBe` True
    it "a block takes what it holds or conflicts with (process_block)" $ do
      let ops = [OutPoint (fakeHash (100 + n)) (fromIntegral n) | n <- [0 .. 5]]
          op k = ops !!! k
          control = spending 1 []
          boSame = spending 2 [op 0]
          bDiffWitness = spending 3 [op 1]
          oDiffWitness = mutation bDiffWitness
          bConflict = spending 4 [op 2]
          oConflict = spending 5 [op 2]
          bPartial = spending 6 [op 3, op 4]
          oPartial = spending 7 [op 4, op 5]
          o = foldl (\acc t -> snd (addTx t 0 acc)) emptyOrphanage [control, boSame, oDiffWitness, oConflict, oPartial]
          o' = eraseForBlock [boSame, bDiffWitness, bConflict, bPartial] o
      [haveTx (txWitnessHash t) o' | t <- [boSame, oDiffWitness, oConflict, oPartial]]
        `shouldBe` [False, False, False, False]
      (countUniqueOrphans o', haveTx (txWitnessHash control) o') `shouldBe` (1, True)
    it "trims the peer that uses the most of its share, its oldest first" $ do
      -- one peer has the whole weight of 404 000; the oldest orphans go
      let o = foldl (\acc n -> snd (addTx (spending n []) 0 acc)) emptyOrphanage [1 .. 3005]
          w = fromIntegral (transactionWeight (spending 1 []))
      countUniqueOrphans o `shouldBe` 404000 `div` w
      totalOrphanUsage o <= 404000 `shouldBe` True
      haveTx (txWitnessHash (spending 1 [])) o `shouldBe` False
      haveTx (txWitnessHash (spending 3005 [])) o `shouldBe` True
      sanityCheck o `shouldBe` Right ()
      -- a second peer halves the share of the first; its orphans stay
      let o2 = snd (addTx (spending 4000 []) 1 o)
      (announcementsFromPeer 1 o2, totalLatencyScore o2 <= 3000) `shouldBe` (1, True)
      sanityCheck o2 `shouldBe` Right ()
  describe "the tracker of announcements" $ do
    let h n = fakeHash (500 + n)
        tracker = R.newTxRequestTracker (0, 0)
    it "one announcement, requested, answered" $ do
      let t1 = R.receivedInv 1 (R.Wtxid (h 1)) True 100 tracker
          (none, _, t2) = R.getRequestable 1 99 t1
          (ready, _, t3) = R.getRequestable 1 100 t2
          t4 = R.requestedTx 1 (h 1) 200 t3
          (again, _, t5) = R.getRequestable 1 150 t4
      (none, ready, again) `shouldBe` ([], [R.Wtxid (h 1)], [])
      (R.countInFlight 1 t5, R.countCandidates 1 t5) `shouldBe` (1, 0)
      R.trackerSize (R.receivedResponse 1 (h 1) t5) `shouldBe` 0
      mapM_ (\t -> R.sanityCheck t `shouldBe` Right ()) [t1, t2, t3, t4, t5]
    it "a request times out, and the next peer is asked" $ do
      let t1 = R.receivedInv 2 (R.Txid (h 2)) True 0 (R.receivedInv 1 (R.Txid (h 2)) True 0 tracker)
          first = if R.computePriority t1 (h 2) 1 True > R.computePriority t1 (h 2) 2 True then 1 else 2
          second = 3 - first
          (r1, _, t2) = R.getRequestable first 10 t1
          (r2, _, t3) = R.getRequestable second 10 t2
          t4 = R.requestedTx first (h 2) 20 t3
          (r3, _, t5) = R.getRequestable second 15 t4
          (r4, expired, t6) = R.getRequestable second 20 t5
      (r1, r2, r3, r4) `shouldBe` ([R.Txid (h 2)], [], [], [R.Txid (h 2)])
      expired `shouldBe` [(first, R.Txid (h 2))]
      R.postGetRequestableSanityCheck 20 t6 `shouldBe` Right ()
      mapM_ (\t -> R.sanityCheck t `shouldBe` Right ()) [t2, t4, t6]
    it "preferred peers first" $ do
      let t1 = R.receivedInv 2 (R.Txid (h 3)) True 0 (R.receivedInv 1 (R.Txid (h 3)) False 0 tracker)
          (r1, _, _) = R.getRequestable 1 1 t1
          (r2, _, _) = R.getRequestable 2 1 t1
      (r1, r2) `shouldBe` ([], [R.Txid (h 3)])
    it "requests in the order of the announcements" $ do
      let t1 = foldl (\t k -> R.receivedInv 1 (R.Wtxid (h k)) True 0 t) tracker [10, 4, 7]
          (r, _, _) = R.getRequestable 1 1 t1
      r `shouldBe` map (R.Wtxid . h) [10, 4, 7]
    it "a clock that goes back makes a candidate wait again" $ do
      let t1 = R.receivedInv 1 (R.Wtxid (h 5)) True 100 tracker
          (r1, _, t2) = R.getRequestable 1 150 t1
          (r2, _, t3) = R.getRequestable 1 50 t2
      (r1, r2) `shouldBe` ([R.Wtxid (h 5)], [])
      R.postGetRequestableSanityCheck 50 t3 `shouldBe` Right ()
    it "a peer that disconnects, and announcements by id and witness id" $ do
      let t1 = R.receivedInv 1 (R.Txid (h 6)) True 0 (R.receivedInv 1 (R.Wtxid (h 6)) True 0 tracker)
      R.countAnnouncements 1 t1 `shouldBe` 1
      R.trackerSize (R.disconnectedPeer 1 t1) `shouldBe` 0
      R.getCandidatePeers (h 6) t1 `shouldBe` [1]
  where
    head' (x : _) = x
    head' [] = -1
    mutationOut (Tx v i o w l) = Tx v [TxIn (OutPoint (fakeHash 7777) 0) B.empty 0 | _ <- i] o w l
    xs !!! k = fromMaybe (OutPoint (fakeHash 0) 0) (lookup k (zip [0 :: Int ..] xs))

