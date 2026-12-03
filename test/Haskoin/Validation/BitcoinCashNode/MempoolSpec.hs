{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The mempool of Bitcoin Cash Node 29.2.0
-- ("Haskoin.Validation.BitcoinCashNode.Mempool.Pool" and "...Accept")
-- against the unit tests of the node: @src\/test\/mempool_tests.cpp@ and
-- @src\/test\/txvalidation_tests.cpp@, with the node's expectations, and
-- tests of the edges they miss.
--
-- Two tests of @mempool_tests.cpp@ are not run, by rule:
-- @SanityCheckGetterAndSetter@ tests the sampling frequency of the node's
-- @check@, which the library does not have ('check' runs when called);
-- @DisconnectPoolAddForBlock@ reads three real blocks from compressed files
-- of the node's sources (@bench\/data@), which the tree does not have: the
-- same properties are tested on a block made here ('topologicalOrder').
module Haskoin.Validation.BitcoinCashNode.MempoolSpec
  ( spec,

    -- * Helpers for the other specs of the mempool
    mkTx,
    p2shOp11,
    acceptEnv,
    chainOf,
  )
where

import Crypto.Secp256k1 (secKey)
import Data.Bits (xor)
import Data.ByteString qualified as B
import Data.Either (isRight)
import Data.Int (Int64)
import Data.IntSet qualified as IS
import Data.List (sortOn)
import Data.Map.Strict qualified as Map
import Data.Maybe (isJust)
import Data.String (fromString)
import Data.Word (Word64)
import Haskoin.Address (addressHash160, pubKeyAddr)
import Haskoin.Crypto.Keys.Common (derivePublicKey, wrapSecKey)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Script (ScriptOutput (PayPKHash), setForkIdFlag, sigHashAll)
import Haskoin.Transaction (SigInput (..), buildTx, signTx)
import Haskoin.Util.Marshal (encodeSerial)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..), TxOut (..), nullOutPoint)
import Haskoin.Validation.BitcoinCashNode.Mempool.Accept hiding (Accepted (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.Pool
import Haskoin.Validation.BitcoinCashNode.Policy (Policy (..), defaultPolicy)
import Haskoin.Validation.BitcoinCashNode.Transaction (RejectCode (..), TxError (..), txId, txSize)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)
import Test.Hspec

-- | A transaction of version 2 (the node's @CMutableTransaction@ has
-- version 2) with these inputs (outpoint and script) and outputs.
mkTx :: [(OutPoint, B.ByteString)] -> [(Word64, B.ByteString)] -> Tx
mkTx ins outs =
  Tx
    { version = 2,
      inputs = [TxIn {outpoint = o, script = s, sequence = 0xffffffff} | (o, s) <- ins],
      outputs = [TxOut {value = v, script = s} | (v, s) <- outs],
      witness = [],
      locktime = 0
    }

-- | @OP_11 OP_EQUAL@.
p2shOp11 :: B.ByteString
p2shOp11 = B.pack [0x5b, 0x87]

op :: Int -> B.ByteString
op n = B.singleton (fromIntegral (0x50 + n))

-- | @OP_n OP_EQUAL@.
op87 :: Int -> B.ByteString
op87 n = op n <> "\x87"

coin :: Word64
coin = 100000000

cent :: Word64
cent = 1000000

-- | The entry of the node's @TestMemPoolEntryHelper@: one signature
-- check, at time 0, unless told otherwise.
entry :: Int64 -> Tx -> Entry
entry fee tx = newEntry 50 tx fee 0 False 1 noLockPoints

-- | The same at this time.
entryAt :: Int64 -> Int64 -> Tx -> Entry
entryAt t fee tx = newEntry 50 tx fee t False 1 noLockPoints

t0 :: Int64
t0 = 1000

empty' :: Pool
empty' = emptyPool t0 0

add :: Entry -> Pool -> Pool
add e p = snd (addUnchecked e p)

-- | A view of chain coins from a list.
chainOf :: [(OutPoint, Utxo)] -> UtxoView
chainOf cs = (`Map.lookup` Map.fromList cs)

-- | An environment of acceptance for the regression test network at this
-- height and time, with these coins of the chain.
acceptEnv :: Int64 -> Int -> [(OutPoint, Utxo)] -> AcceptEnv
acceptEnv now height cs =
  AcceptEnv
    { policy = defaultPolicy,
      network = bchRegTest,
      context = ChainContext {height = fromIntegral height, medianTimePast = 1700000000, medianTimeAt = const Nothing},
      coins = chainOf cs,
      maxMempool = defaultMaxMempool,
      expiry = defaultMempoolExpiry,
      now,
      doubleSpendProofs = True
    }

spec :: Spec
spec = do
  describe "mempool_tests.cpp" $ do
    removeTest
    clearTest
    indexingTest
    sizeLimitTest
    importTest
    ancestryTest
    modifiedFeeRateTest
    compareTest
  describe "txvalidation_tests.cpp" txValidationTests
  describe "own tests" $ do
    usageTests
    topologicalTests
    expireTests
    templateTests
    acceptTests
    trustedTests

-- MempoolRemoveTest
removeTest :: Spec
removeTest = it "removes a transaction with its descendants (MempoolRemoveTest)" $ do
  let parent = mkTx [(nullOutPoint, op 11)] (replicate 3 (33000, p2shOp11))
      child i = mkTx [(OutPoint (txId parent) i, op 11)] [(11000, p2shOp11)]
      children = map child [0, 1, 2]
      grand c = mkTx [(OutPoint (txId c) 0, op 11)] [(11000, p2shOp11)]
      grands = map grand children
      rm tx p = snd (removeRecursive t0 RemovedUnknown tx p)
  poolSize (rm parent empty') `shouldBe` 0
  let p1 = add (entry 0 parent) empty'
  poolSize (rm parent p1) `shouldBe` 0
  let p2 = foldl' (\p (c, g) -> add (entry 0 g) (add (entry 0 c) p)) p1 (zip children grands)
  poolSize p2 `shouldBe` 7
  let p3 = rm (head' children) p2
  poolSize p3 `shouldBe` 5
  poolSize (rm (head' grands) p3) `shouldBe` 5
  poolSize (rm (head' children) p3) `shouldBe` 5
  poolSize (rm parent p3) `shouldBe` 0
  let p4 = foldl' (\p (c, g) -> add (entry 0 g) (add (entry 0 c) p)) empty' (zip children grands)
  poolSize p4 `shouldBe` 6
  poolSize (rm parent p4) `shouldBe` 0
  check (chainOf []) 1 (rm parent p4) `shouldBe` Right ()

-- MempoolClearTest
clearTest :: Spec
clearTest = it "clears (MempoolClearTest)" $ do
  let parent = mkTx [(nullOutPoint, op 11)] (replicate 3 (33000, p2shOp11))
      p1 = add (entry 0 parent) empty'
      p2 = clearPool t0 0 True p1
  (poolSize p1, spentCount p1, length (entriesInOrder p1)) `shouldBe` (1, 1, 1)
  (poolSize p2, spentCount p2, length (entriesInOrder p2)) `shouldBe` (0, 0, 0)
  dynamicMemoryUsage p2 `shouldBe` 0

-- MempoolIndexingTest
indexingTest :: Spec
indexingTest = it "orders by modified fee rate, ties to the earlier (MempoolIndexingTest)" $ do
  let tx v = mkTx [] [(v, p2shOp11)]
      e fee t = (entry fee t) {sigChecks = 0, virtualSize = txSize t}
      tx1 = tx (10 * coin)
      tx2 = tx (2 * coin)
      tx3 = tx (5 * coin)
      tx4 = tx (6 * coin)
      tx5 = tx (11 * coin)
      p =
        add ((entryAt 200 10000 tx5) {sigChecks = 0, virtualSize = txSize tx5}) $
          add ((entryAt 100 10000 tx1) {sigChecks = 0, virtualSize = txSize tx1}) $
            add (e 15000 tx4) $
              add (e 0 tx3) $
                add (e 20000 tx2) empty'
  map (.txid) (entriesByFeeRate p) `shouldBe` map txId [tx2, tx4, tx1, tx5, tx3]

-- MempoolSizeLimitTest
sizeLimitTest :: Spec
sizeLimitTest = it "trims by fee rate and keeps the rolling minimum fee (MempoolSizeLimitTest)" $ do
  let tx1 = mkTx [(nullOutPoint, op 1)] [(10 * coin, op87 1)]
      tx2 = mkTx [(nullOutPoint, op 2)] [(10 * coin, op87 2)]
      tx3 = mkTx [(OutPoint (txId tx2) 0, op 2)] [(10 * coin, op87 3)]
      trim f p = let (_, _, p') = trimToSize t0 (f (dynamicMemoryUsage p)) p in p'
      p1 = add (entry 5000 tx2) (add (entry 10000 tx1) empty')
      p2 = trim id p1
      p3 = trim (\u -> u * 3 `div` 4) p2
  (member (txId tx1) p2, member (txId tx2) p2) `shouldBe` (True, True)
  (member (txId tx1) p3, member (txId tx2) p3) `shouldBe` (True, False)
  let p4 = add (entry 20000 tx3) (add (entry 0 tx2) p3)
      p5 = trim (\u -> u * 3 `div` 4) p4
  map (`member` p5) (map txId [tx1, tx2, tx3]) `shouldBe` [True, False, False]
  let (_, noSpends, p6) = trimToSize t0 (txSize tx1) p5
  map (`member` p6) (map txId [tx1, tx2, tx3]) `shouldBe` [False, False, False]
  noSpends `shouldBe` [nullOutPoint]
  let maxRemoved = feeRateOf 10000 (txSize tx1)
  fst (getMinFee t0 1 p6) `shouldBe` maxRemoved + 1000
  let tx4 = mkTx [(nullOutPoint, op 4), (nullOutPoint, op 4)] [(10 * coin, op87 4), (10 * coin, op87 4)]
      tx5 = mkTx [(OutPoint (txId tx4) 0, op 4), (nullOutPoint, op 5)] [(10 * coin, op87 5), (10 * coin, op87 5)]
      tx6 = mkTx [(OutPoint (txId tx4) 1, op 4), (nullOutPoint, op 6)] [(10 * coin, op87 6), (10 * coin, op87 6)]
      tx7 =
        mkTx
          [(OutPoint (txId tx5) 0, op 5), (OutPoint (txId tx6) 0, op 6)]
          [(10 * coin, op87 7), (10 * coin, op87 7)]
      p7 = add (entry 9000 tx7) (add (entry 1100 tx6) (add (entry 1000 tx5) (add (entry 7000 tx4) p6)))
      p8 = trim (subtract 1) p7
  map (`member` p8) (map txId [tx4, tx6, tx7]) `shouldBe` [True, True, False]
  let p9 = add (entry 9000 tx7) (if member (txId tx5) p8 then p8 else add (entry 1000 tx5) p8)
      p10 = trim (`div` 2) p9
  map (`member` p10) (map txId [tx4, tx5, tx6, tx7]) `shouldBe` [True, False, True, False]
  let p11 = add (entry 9000 tx7) (add (entry 1000 tx5) p10)
      halflife = rollingFeeHalflife
      base = maxRemoved + 1000
      (f1, p12) = getMinFee (42 + halflife) 1 p11
      (_, p13) = removeForBlock (42 + halflife) [] p12
      (f2, p14) = getMinFee (42 + 2 * halflife) 1 p13
      t3 = 42 + 2 * halflife + halflife `div` 2
      (f3, p15) = getMinFee t3 (dynamicMemoryUsage p14 * 5 `div` 2) p14
      t4 = t3 + halflife `div` 4
      (f4, _) = getMinFee t4 (dynamicMemoryUsage p15 * 9 `div` 2) p15
  f1 `shouldBe` base
  f2 `shouldBe` base `div` 2
  f3 `shouldBe` ceiling (fromIntegral base / 4 :: Double)
  f4 `shouldBe` base `div` 8 + 1

-- TestImportMempool
importTest :: Spec
importTest = it "keeps the queue of a reorganisation in topological order (TestImportMempool)" $ do
  let chained = reverse (foldl' (\acc _ -> next acc : acc) [] [1 .. 5 :: Int])
      next acc = case acc of
        [] -> mkTx [(nullOutPoint, B.empty)] [(10, op 1)]
        prev : _ -> mkTx [(OutPoint (txId prev) 0, B.empty)] [(10, op 1)]
      ids = map txId chained
      at i = chained !! i
      disconnected = [[at 0, at 1, at 2], [at 1, at 2, at 0], [at 2, at 1, at 0]]
      unconfirmed = [[at 3, at 4], [at 4, at 3]]
  sequence_
    [ do
        let d1 = addNoLimit dis (emptyDisconnected (defaultMaxDisconnectedUsage defaultMaxMempool))
        map txId (disconnectedTxs d1) `shouldBe` take 3 ids
        let (d2, _, _) = importMempool t0 0 empty' d1
        map txId (disconnectedTxs d2) `shouldBe` take 3 ids
        let pool = foldl' (\p t -> add (entry 0 t) p) empty' unc
            (d3, removed, pool') = importMempool t0 0 pool d2
        map txId (disconnectedTxs d3) `shouldBe` ids
        length removed `shouldBe` 2
        poolSize pool' `shouldBe` 0
    | dis <- disconnected,
      unc <- unconfirmed
    ]

-- The descendants of the parent with the most, as the test's
-- @CalculateDescendantMaximum@.
descendantMaximum :: Entry -> Pool -> Int
descendantMaximum e p = go [e] IS.empty 0
  where
    go [] _ m = m
    go (c : rest) counted m
      | IS.member (fromIntegral c.entryId) counted = go rest counted m
      | otherwise =
          let counted' = IS.insert (fromIntegral c.entryId) counted
           in case parentsOf c p of
                [] -> go rest counted' (max m (IS.size (descendantsOf c p IS.empty)))
                ps -> go (ps <> rest) counted' m

ancestry :: Tx -> Pool -> (Int, Int)
ancestry tx p = case lookupEntry (txId tx) p of
  Nothing -> (0, 0)
  Just e -> (IS.size (ancestorsOf tx p) + 1, descendantMaximum e p)

-- MempoolAncestryTests
ancestryTest :: Spec
ancestryTest = it "counts ancestors and descendants (MempoolAncestryTests)" $ do
  let mk outs ins = mkTx [(OutPoint (txId t) i, B.empty) | (t, i) <- ins] [(v, p2shOp11) | v <- outs]
      tx1 = mk [10 * coin] []
      tx2 = mk [495 * cent, 5 * coin] [(tx1, 0)]
      tx3 = mk [290 * cent, 200 * cent] [(tx2, 0)]
      tx4 = mk [290 * cent, 250 * cent] [(tx2, 1)]
      e t = entry 10000 t
      p1 = add (e tx1) empty'
  ancestry tx1 p1 `shouldBe` (1, 1)
  let p2 = add (e tx2) p1
  map (`ancestry` p2) [tx1, tx2] `shouldBe` [(1, 2), (2, 2)]
  let p3 = add (e tx3) p2
  map (`ancestry` p3) [tx1, tx2, tx3] `shouldBe` [(1, 3), (2, 3), (3, 3)]
  let p4 = add (e tx4) p3
  map (`ancestry` p4) [tx1, tx2, tx3, tx4] `shouldBe` [(1, 4), (2, 4), (3, 4), (3, 4)]
  let nextTy acc i = mk [5 * coin - fromIntegral i * 50 * cent] [(t, 0) | t <- take 1 acc] : acc
      tys = reverse (foldl' nextTy [] [0 .. 4 :: Int])
      (p5, okTy) =
        foldl'
          (\(p, ok) (i, t) -> let p' = add (e t) p in (p', ok && ancestry t p' == (i + 1, i + 1)))
          (p4, True)
          (zip [0 ..] tys)
  okTy `shouldBe` True
  let ty6 = mk [5 * coin] [(tx3, 0), (last' tys, 0)]
      p6 = add (e ty6) p5
  map (`ancestry` p6) ([tx1, tx2, tx3, tx4] <> tys <> [ty6])
    `shouldBe` [(1, 5), (2, 5), (3, 5), (3, 5), (1, 6), (2, 6), (3, 6), (4, 6), (5, 6), (9, 6)]
  let ta = mk [10 * coin] []
      tb = mk [5 * coin, 3 * coin] [(ta, 0)]
      tc = mk [2 * coin] [(tb, 1)]
      td = mk [6 * coin] [(tb, 0), (tc, 0)]
      p7 = foldl' (\p t -> add (e t) p) (clearPool t0 0 True p6) [ta, tb, tc, td]
  map (`ancestry` p7) [ta, tb, tc, td] `shouldBe` [(1, 4), (2, 4), (3, 4), (4, 4)]

-- GetModifiedFeeRateTest
modifiedFeeRateTest :: Spec
modifiedFeeRateTest = it "rates by the fee delta and the virtual size (GetModifiedFeeRateTest)" $ do
  let base = mkTx [(nullOutPoint, B.empty)] []
      pad = 1000 - (txSize base + 5)
      tx = mkTx [(nullOutPoint, B.pack [0x4d, fromIntegral pad, fromIntegral (pad `div` 256)] <> B.replicate pad 0)] []
      normal = entry 1000 tx
      modified = normal {feeDelta = 1000}
      bigChecks = newEntry 50 tx 1000 0 False (2000 `div` 50) noLockPoints
  txSize tx `shouldBe` 1000
  feeOfRate (modifiedFeeRate normal) 1000 `shouldBe` 1000
  feeOfRate (modifiedFeeRate modified) 1000 `shouldBe` 2000
  feeOfRate (modifiedFeeRate bigChecks) 1000 `shouldBe` 500

-- CompareTxMemPoolEntryByModifiedFeeRateTest
compareTest :: Spec
compareTest = it "compares by modified fee rate then entry id (CompareTxMemPoolEntryByModifiedFeeRateTest)" $ do
  let a = mkTx [] [(coin, p2shOp11)]
      b = mkTx [] [(2 * coin, p2shOp11)]
      e fee eid t = (entry fee t) {entryId = eid}
  compareByFeeRate (e 100 0 a) (e 100 0 b) `shouldBe` EQ
  compareByFeeRate (e 100 1 a) (e 100 2 b) `shouldBe` LT
  compareByFeeRate (e 100 2 a) (e 101 1 b) `shouldBe` GT
  compareByFeeRate (e 101 2 a) (e 100 1 b) `shouldBe` LT
  let ea = (e 100 0 a) {feeDelta = 100}
      eb = e 200 0 b
  compareByFeeRate ea eb `shouldBe` EQ
  compareByFeeRate ea eb {feeDelta = 1} `shouldBe` GT

txValidationTests :: Spec
txValidationTests = do
  let env = acceptEnv t0 200 []
      opts = (defaultAcceptOptions t0) {bypassLimits = True}
  it "refuses a coinbase (tx_mempool_reject_coinbase)" $ do
    let p2pk = B.pack [0x21] <> B.replicate 33 2 <> "\xac"
        cb = (mkTx [(nullOutPoint, op 11 <> "\x87")] [(cent, p2pk)]) {version = 1}
        res = acceptToMemoryPool env opts cb empty'
    either (\r -> (r.reason, r.dos)) (const (TxInputsEmpty, 0)) res.outcome `shouldBe` (TxIsCoinbase, 100)
    poolSize res.pool `shouldBe` 0
  it "refuses duplicate inputs at every length (tx_mempool_reject_dup_txin)" $ do
    let sizes = takeWhile (< 2000) (iterate (\n -> if n < 20 then n + 1 else n * 2) (2 :: Int))
        hashOf n k = fromString (replicate 56 '0' <> pad8 (n * 10007 + k)) :: TxHash
        pad8 x = let s = show x in replicate (8 - length s) '0' <> s
        verdict n =
          let ins = [(OutPoint (hashOf n k) 0, B.empty) | k <- [0 .. n - 1]]
              dup = case ins of
                x : _ : rest -> x : x : rest
                other -> other
              tx = (mkTx dup [(400, B.pack [0x21] <> B.replicate 33 2 <> "\xac")]) {version = 1}
              res = acceptToMemoryPool env opts tx empty'
           in either (\r -> (r.reason, r.dos)) (const (TxInputsEmpty, 0)) res.outcome
    map verdict sizes `shouldBe` [(TxInputsDuplicate (OutPoint (hashOf n 0) 0), 100) | n <- sizes]

usageTests :: Spec
usageTests = it "counts memory in step with check" $ do
  let parent = mkTx [(nullOutPoint, op 11)] (replicate 3 (33000, p2shOp11))
      child i = mkTx [(OutPoint (txId parent) i, op 11)] [(11000, p2shOp11)]
      p = foldl' (\acc t -> add (entry 0 t) acc) empty' (parent : map child [0, 1, 2])
      p' = snd (removeRecursive t0 RemovedUnknown (child 1) p)
      inner pool = sum [e.usage + 64 * (IS.size e.parents + IS.size e.children) | e <- entriesInOrder pool]
  innerUsage p `shouldBe` inner p
  innerUsage p' `shouldBe` inner p'
  dynamicMemoryUsage p `shouldBe` (208 + 160) * 4 + 64 * 4 + inner p

topologicalTests :: Spec
topologicalTests = it "sorts a block of dependent transactions parents first, whatever the order given" $ do
  let rootIn i = OutPoint (fromString (replicate 63 '0' <> show i)) 0
      roots = [mkTx [(rootIn i, B.empty)] [(1, op 1), (1, op 1)] | i <- [1 .. 3 :: Int]]
      kids = [mkTx [(OutPoint (txId r) j, B.empty)] [(1, op 1)] | r <- roots, j <- [0, 1]]
      grandkids =
        [ mkTx [(OutPoint (txId a) 0, B.empty), (OutPoint (txId b) 0, B.empty)] [(1, op 1)]
        | (a, b) <- zip kids (drop 1 kids)
        ]
      all' = roots <> kids <> grandkids
      shuffles = [reverse all', sortOn txId all', grandkids <> kids <> roots]
      isTopo order =
        let pos = Map.fromList (zip (map txId order) [0 :: Int ..])
         in and
              [ Map.lookup i.outpoint.hash pos < Map.lookup (txId t) pos
              | t <- order,
                i <- t.inputs,
                isJust (Map.lookup i.outpoint.hash pos)
              ]
  map (isTopo . topologicalOrder) shuffles `shouldBe` [True, True, True]
  map (length . topologicalOrder) shuffles `shouldBe` replicate 3 (length all')
  let chunks = [take 4 (reverse all'), drop 4 (reverse all')]
      d = foldl' (\acc chunk -> addNoLimit chunk acc) (emptyDisconnected 100000) chunks
  isTopo (disconnectedTxs d) `shouldBe` True
  let small = emptyDisconnected 2000
      (d', _, _) = addForBlock t0 all' empty' small
  disconnectedUsage d' <= 2000 `shouldBe` True
  length (disconnectedTxs d') < length all' `shouldBe` True

expireTests :: Spec
expireTests = it "expires in the order of entry, with descendants, up to the first young one" $ do
  let a = mkTx [(nullOutPoint, op 1)] [(1, op 1)]
      b = mkTx [(OutPoint (txId a) 0, op 1)] [(1, op 1)]
      c = mkTx [(nullOutPoint, op 3)] [(1, op 1)]
      d = mkTx [(nullOutPoint, op 4)] [(1, op 1)]
      p = add (entryAt 10 0 d) (add (entryAt 500 0 c) (add (entryAt 900 0 b) (add (entryAt 10 0 a) empty')))
      (removed, p') = expire t0 100 p
  map (\(e, r) -> (e.txid, r)) removed `shouldBe` [(txId a, RemovedExpiry), (txId b, RemovedExpiry)]
  map (.txid) (entriesInOrder p') `shouldBe` [txId c, txId d]

templateTests :: Spec
templateTests = it "builds a template by fee rate, parents first, skipping what is not final or under the minimum" $ do
  let a = mkTx [(nullOutPoint, op 1)] [(1, op 1)]
      b = mkTx [(OutPoint (txId a) 0, op 1)] [(1, op 1)]
      c = mkTx [(nullOutPoint, op 3)] [(1, op 1)]
      d = mkTx [(nullOutPoint, op 4)] [(1, op 1)]
      e fee t = entry fee t
      p = add (e 0 d) (add (e 500 c) (add (e 5000 b) (add (e 50 a) empty')))
      picked = map (.txid) (blockTemplate defaultTemplateOptions (const True) p)
      notC = map (.txid) (blockTemplate defaultTemplateOptions ((/= txId c) . txId) p)
  -- a pays under the minimum of 1000 per kB: it ends the walk, and b waits
  -- for it
  picked `shouldBe` [txId c]
  notC `shouldBe` []
  let p2 = add (e 0 d) (add (e 500 c) (add (e 5000 b) (add (e 1000 a) empty')))
  map (.txid) (blockTemplate defaultTemplateOptions (const True) p2) `shouldBe` [txId a, txId b, txId c]

acceptTests :: Spec
acceptTests = do
  it "refuses a transaction already in the mempool, a conflict, and an orphan" $ do
    let funding = OutPoint (fromString (replicate 64 'a')) 0
        script = B.pack [0x51]
        chain = [(funding, Utxo (TxOut 100000 script) 1 False)]
        env = (acceptEnv t0 200 chain) {policy = defaultPolicy {requireStandard = False}}
        opts = defaultAcceptOptions t0
        spend v = mkTx [(funding, B.empty)] [(v, B.replicate 70 0x61 <> script)]
        r1 = acceptToMemoryPool env opts (spend 90000) empty'
        r2 = acceptToMemoryPool env opts (spend 90000) r1.pool
        r3 = acceptToMemoryPool env opts (spend 80000) r1.pool
        orphan = mkTx [(OutPoint (fromString (replicate 64 'b')) 0, B.empty)] [(1000, B.replicate 70 0x61 <> script)]
        r4 = acceptToMemoryPool env opts orphan r1.pool
    reason r1 `shouldBe` Nothing
    (reason r2, code r2) `shouldBe` (Just TxAlreadyInMempool, Just RejectDuplicate)
    (reason r3, code r3) `shouldBe` (Just TxMempoolConflict, Just RejectDuplicate)
    reason r4 `shouldBe` Just (TxMissingInputs (OutPoint (fromString (replicate 64 'b')) 0))
    isRight (check (chainOf chain) 200 r1.pool) `shouldBe` True
  it "says txn-already-known for a missing input when the chain has an output" $ do
    let tx = mkTx [(OutPoint (fromString (replicate 64 'c')) 0, B.empty)] [(1000, B.replicate 70 0x61)]
        env = acceptEnv t0 200 [(OutPoint (txId tx) 0, Utxo (TxOut 1000 (B.pack [0x51])) 100 False)]
        res = acceptToMemoryPool env (defaultAcceptOptions t0) tx empty'
    either (Just . (.reason)) (const Nothing) res.outcome `shouldBe` Just TxAlreadyKnown
  it "makes room by the fee rate, and refuses what would be evicted at once" $ do
    let fundings = [OutPoint (fromString (replicate 63 'd' <> show i)) 0 | i <- [0 .. 9 :: Int]]
        script = B.pack [0x51]
        chain = [(f, Utxo (TxOut 1000000 script) 1 False) | f <- fundings]
        env0 = (acceptEnv t0 200 chain) {policy = defaultPolicy {requireStandard = False}}
        spend f fee = mkTx [(f, B.empty)] [(1000000 - fee, B.replicate 100 0x61 <> script)]
        accept env p (f, fee) = acceptToMemoryPool env (defaultAcceptOptions t0) (spend f fee) p
        full = foldl' (\p x -> (accept env0 p x).pool) empty' (zip (take 4 fundings) [1000, 2000, 3000, 4000])
        limit = dynamicMemoryUsage full
        env1 = env0 {maxMempool = limit}
        low = accept env1 full (fundings !! 5, 500)
        high = accept env1 full (fundings !! 6, 9000)
    either (Just . (.reason)) (const Nothing) low.outcome `shouldBe` Just TxMempoolFull
    isRight high.outcome `shouldBe` True
    map fst high.removed `seq` length high.removed `shouldBe` 1
    let (minRate, _) = getMinFee t0 limit high.pool
        later = accept env1 high.pool (fundings !! 7, 1100)
    minRate > 1000 `shouldBe` True
    either (Just . (.reason)) (const Nothing) later.outcome
      `shouldSatisfy` maybe False isMinFee
  it "takes the transactions of a disconnected block back, without limits" $ do
    let funding = OutPoint (fromString (replicate 64 'e')) 0
        script = B.pack [0x51]
        chain = [(funding, Utxo (TxOut 100000 script) 1 False)]
        env = (acceptEnv t0 200 chain) {policy = defaultPolicy {requireStandard = False}}
        mined = mkTx [(funding, B.empty)] [(100000, B.replicate 70 0x61 <> script)]
        child = mkTx [(OutPoint (txId mined) 0, B.empty)] [(99000, B.replicate 70 0x61 <> script)]
        envAfter =
          env
            { coins =
                chainOf
                  [ ( OutPoint (txId mined) 0,
                      Utxo
                        ( TxOut
                            100000
                            (B.replicate 70 0x61 <> script)
                        )
                        199
                        False
                    )
                  ]
            }
        withChild = (acceptToMemoryPool envAfter (defaultAcceptOptions t0) child empty').pool
        d0 = emptyDisconnected (defaultMaxDisconnectedUsage defaultMaxMempool)
        (d1, _, cleared) = importMempool t0 0 withChild d0
        (d2, _, cleared') = addForBlock t0 [mined] cleared d1
        (_, _, back) = updateMempoolForReorg env True d2 cleared'
    poolSize withChild `shouldBe` 1
    map txId (disconnectedTxs d2) `shouldBe` [txId mined, txId child]
    map (.txid) (entriesInOrder back) `shouldBe` [txId mined, txId child]
    isRight (check (chainOf chain) 200 back) `shouldBe` True
  where
    isMinFee e = case e of
      TxMempoolMinFeeNotMet _ _ -> True
      _ -> False

-- | The trusted path ("Haskoin.Validation.BitcoinCashNode.Mempool.Accept#trusted"):
-- a transaction with a bad signature enters when its source is trusted, and
-- a missing coin is refused all the same.
trustedTests :: Spec
trustedTests = describe "trusted transactions" $ do
  it "takes a valid transaction either way" $ do
    reason (offer False signed) `shouldBe` Nothing
    reason (offer True signed) `shouldBe` Nothing
  it "takes a transaction with a bad signature when trusted, and refuses it when not" $ do
    reason (offer False forged) `shouldSatisfy` scriptFailure
    reason (offer True forged) `shouldBe` Nothing
    member (txId forged) (offer True forged).pool `shouldBe` True
  it "refuses a trusted transaction that spends a missing coin" $ do
    let orphan = forged {inputs = [TxIn missing i.script i.sequence | i <- forged.inputs]}
    reason (offer True orphan) `shouldBe` Just (TxMissingInputs missing)
  where
    scriptFailure e = case e of
      Just (TxScriptMandatory 0 _) -> True
      _ -> False
    funding = OutPoint (fromString (replicate 64 'f')) 0
    missing = OutPoint (fromString (replicate 64 '9')) 0
    key = maybe (error "trustedTests: no key") id (secKey (B.replicate 31 0 <> B.singleton 7))
    payTo =
      maybe (error "trustedTests: no hash") PayPKHash $
        addressHash160 (pubKeyAddr (derivePublicKey (wrapSecKey True key)))
    env = acceptEnv t0 200 [(funding, Utxo (TxOut 100000 (encodeSerial payTo)) 1 False)]
    offer trusted tx = acceptToMemoryPool env (defaultAcceptOptions t0) {trusted} tx empty'
    signed =
      either error id $
        signTx
          bchRegTest
          (buildTx [funding] [(payTo, 90000)])
          [SigInput payTo 100000 funding (setForkIdFlag sigHashAll) Nothing]
          [key]
    -- one bit of the signature flipped
    forged = signed {inputs = [TxIn i.outpoint (flipAt 8 i.script) i.sequence | i <- signed.inputs]}
    flipAt n bs = case B.splitAt n bs of
      (a, b) -> case B.uncons b of
        Just (x, rest) -> a <> B.cons (x `xor` 1) rest
        Nothing -> error "trustedTests: short script"

reason :: AcceptResult -> Maybe TxError
reason r = either (Just . (.reason)) (const Nothing) r.outcome

code :: AcceptResult -> Maybe RejectCode
code r = either (Just . (.code)) (const Nothing) r.outcome

head' :: [a] -> a
head' xs = case xs of
  x : _ -> x
  [] -> error "empty"

last' :: [a] -> a
last' = head' . reverse
