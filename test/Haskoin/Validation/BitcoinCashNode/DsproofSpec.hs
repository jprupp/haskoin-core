{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Double-spend proofs of Bitcoin Cash Node 29.2.0
-- ("Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof",
-- "...ProofStorage" and their use by the mempool) against the tests of the
-- node, @src\/test\/dsproof_tests.cpp@, all eight, with the node's
-- expectations. The chain of the node's fixture (coinbases of 50 BCH to a
-- key, matured) is a view of coins here; the transactions are signed for
-- real, with Schnorr and ECDSA signatures in turn where the node picks at
-- random. @dsproof_dspidptr_tests.cpp@ tests a pointer of C++ that has no
-- counterpart (the id is a 'Maybe').
module Haskoin.Validation.BitcoinCashNode.DsproofSpec (spec) where

import Data.Bits (xor)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (putWord64le, runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Either (isRight)
import Data.Int (Int64)
import Data.List (sortOn)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust)
import Data.String (fromString)
import Data.Word (Word64)
import Haskoin.Script.CashToken (NFToken (..), TokenCapability (..), TokenData (..), encodeTokenPrefix)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Util.Helpers (decodeHex)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags (noFlags)
import Haskoin.Validation.BitcoinCashNode.Mempool.Accept hiding (Accepted (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof
import Haskoin.Validation.BitcoinCashNode.Mempool.Pool
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage qualified as PS
import Haskoin.Validation.BitcoinCashNode.MempoolSpec (acceptEnv)
import Haskoin.Validation.BitcoinCashNode.Policy (defaultPolicy, mempoolScriptFlags)
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec (p2pkhOf, pubOf, signP2pkh)
import Haskoin.Validation.BitcoinCashNode.Transaction (TxError (..), txId)
import Haskoin.Validation.Common (Utxo (..))
import Test.Hspec

spec :: Spec
spec = describe "dsproof_tests.cpp" $ do
  storageTests
  mempoolTest
  recursiveTest
  tokenTest
  ownTests

-- | The transaction of @makeDupeProofs@.
dupeTx :: Tx
dupeTx = fromMaybe (error "tx") $ do
  bytes <-
    decodeHex $
      mconcat
        [ "0100000001f1b76b251770f5d26334c41327ef54d52cba86f77f67e5fce35611d4dad729270000000",
          "06441c70853c2bb31d8df457613cfcae7755bf1e1c558271804e2a82f86558c182cec731014ebdb70",
          "9da6e642ed89042dbbd6faed1853ee6299393e46bb656a4c8dae4121035303d906d781995ba837f73",
          "757e336446bbbc49e377cb95e98d86a64c6878898feffffff01bd4397964e0000001976a9140a373c",
          "af0ab3c2b46cd05625b8d545c295b93d7a88acb4781500"
        ]
  either (const Nothing) Just (runGetS deserialize bytes)

-- | @makeDupeProofs@: proofs of the transaction against copies paying one
-- satoshi less each time, with the outpoint fuzzed by a number.
makeDupeProofs :: Int -> Word64 -> [DoubleSpendProof]
makeDupeProofs n fuzz =
  [ either error id (createProofUnverified noFlags tx1 tx2 op)
  | i <- [1 .. n],
    let tx2 = tx1 {outputs = [o {value = o.value - fromIntegral i} | o <- tx1.outputs]}
  ]
  where
    tx1 = case dupeTx.inputs of
      i : rest | fuzz /= 0 -> dupeTx {inputs = i {outpoint = fuzzed i.outpoint} : rest}
      _ -> dupeTx
    op = case tx1.inputs of
      i : _ -> i.outpoint
      [] -> error "no input"
    fuzzed o =
      let bytes = runPutS (serialize o.hash)
          mask = runPutS (putWord64le fuzz)
          mixed = B.pack (B.zipWith xor (B.take 8 bytes) mask) <> B.drop 8 bytes
       in o {hash = either error id (runGetS deserialize mixed)}

makeUniqueProofs :: Int -> [DoubleSpendProof]
makeUniqueProofs n = concat [makeDupeProofs 1 (fromIntegral i) | i <- [1 .. n]]

storageTests :: Spec
storageTests = do
  let empty0 = PS.emptyStorage 0
  it "keeps many proofs of one outpoint (dsproof_indexed_set_multiple_proofs_same_outpoint)" $ do
    let proofs = makeDupeProofs 100 0
        store = foldl (\s (i, p) -> snd (PS.addOrphan 0 p i False s)) empty0 (zip [1 ..] proofs)
        ids = Map.fromList [(p.dspId, ()) | p <- proofs]
        found = PS.findOrphans (outPointOf proofs) store
    Map.size ids `shouldBe` 100
    length found `shouldBe` 100
    all (\(i, _) -> Map.member i ids) found `shouldBe` True
  it "claims orphans, adds them again and removes them (dsproof_claim_orphans_then_remove)" $ do
    let proofs = makeUniqueProofs 100
        s1 = foldl (\s (i, p) -> snd (PS.addOrphan 0 p i False s)) empty0 (zip [1 ..] proofs)
        claims = scanl (\s p -> PS.claimOrphan p.dspId s) s1 proofs
        s2 = last claims
        s3 = foldl (\s (i, p) -> snd (PS.addOrphan 0 p i False s)) s2 (zip [1 ..] proofs)
        s4 = foldl (\s p -> snd (PS.remove p.dspId s)) s3 proofs
        s5 = foldl (\s p -> snd (PS.remove p.dspId s)) s4 proofs
    (PS.numOrphans s1, PS.storageSize s1) `shouldBe` (100, 100)
    map PS.numOrphans (drop 1 claims) `shouldBe` [99, 98 .. 0]
    (PS.numOrphans s2, PS.storageSize s2) `shouldBe` (0, 100)
    (PS.numOrphans s3, PS.storageSize s3) `shouldBe` (100, 100)
    all (\p -> PS.exists p.dspId s3) proofs `shouldBe` True
    any (\p -> PS.exists p.dspId s4) proofs `shouldBe` False
    (PS.numOrphans s4, PS.storageSize s4) `shouldBe` (0, 0)
    (PS.numOrphans s5, PS.storageSize s5) `shouldBe` (0, 0)
  it "keeps the orphans within a quarter over the limit (dsproof_orphans_limit)" $ do
    let proofs = makeDupeProofs 200 77
        s0 = PS.setMaxOrphans 20 empty0
        s = foldl (\acc p -> snd (PS.addOrphan 0 p 1 False acc)) s0 proofs
        n = PS.numOrphans s
    (n <= 25, n >= 20) `shouldBe` (True, True)
    PS.storageSize s - n `shouldBe` 0
    length (PS.findOrphans (outPointOf proofs) s) `shouldBe` n
  it "clears with or without the orphans (dsproof_storage_clear)" $ do
    let proofs = makeUniqueProofs 200
        s1 = foldl (\acc p -> snd (PS.addOrphan 0 p 1 False acc)) empty0 proofs
        extra = makeDupeProofs 1 1000001
        extra2 = makeDupeProofs 1 1000002
        (added, s2) = PS.add (head' extra) s1
        s3 = PS.clear 0 False s2
        (added2, s4) = PS.add (head' extra2) s3
        s5 = PS.clear 0 True s4
    added `shouldBe` True
    (PS.numOrphans s2, PS.storageSize s2) `shouldBe` (200, 201)
    (PS.numOrphans s3, PS.storageSize s3) `shouldBe` (200, 200)
    added2 `shouldBe` True
    (PS.numOrphans s4, PS.storageSize s4) `shouldBe` (200, 201)
    (PS.numOrphans s5, PS.storageSize s5) `shouldBe` (0, 0)
  it "reaps orphans older than the time to keep (dsproof_orphan_autocleaner)" $ do
    let proofs = makeUniqueProofs 200
        start = 2000000 :: Int64
        s0 = PS.setMaxOrphans 1000 (PS.setSecondsToKeepOrphans 50 empty0)
        timed = zip [start + 2 * i | i <- [0 ..]] proofs
        s1 = foldl (\acc (k, (t, p)) -> snd (PS.addOrphan t p k False acc)) s0 (zip [1 ..] timed)
        now = start + 2 * 199
        (_, s2) = PS.periodicCleanup now s1
        cutoff = now - 50
    PS.numOrphans s1 `shouldBe` 200
    PS.numOrphans s2 `shouldBe` (50 + 1) `div` 2
    all (\(t, p) -> PS.exists p.dspId s2 == (t > cutoff)) timed `shouldBe` True

outPointOf :: [DoubleSpendProof] -> OutPoint
outPointOf ps = (head' ps).outPoint

head' :: [a] -> a
head' xs = case xs of
  x : _ -> x
  [] -> error "empty"

-- | The coinbases of the fixture: 50 BCH to key 0 at heights from 1, as a
-- view of coins at height 400, where all of them are mature.
coinbases :: Int -> [(OutPoint, Utxo)]
coinbases n =
  [ (OutPoint (fromString (replicate 56 '0' <> pad8 i)) 0, Utxo (TxOut 5000000000 (p2pkhOf 0)) i True)
  | i <- [1 .. fromIntegral n]
  ]
  where
    pad8 x = let s = show x in replicate (8 - length s) '0' <> s

height :: Int
height = 400

t0 :: Int64
t0 = 1000

-- | A transaction of version 1 spending these coins, with these outputs,
-- signed by key 0, Schnorr or ECDSA.
spendWith :: Bool -> [(OutPoint, Utxo)] -> [TxOut] -> Tx
spendWith schnorr ins outs =
  signP2pkh schnorr 0 (map snd ins) $
    Tx
      { version = 1,
        inputs = [TxIn {outpoint = o, script = B.empty, sequence = 0xffffffff} | (o, _) <- ins],
        outputs = outs,
        witness = [],
        locktime = 0
      }

toPool :: AcceptEnv -> Tx -> Pool -> AcceptResult
toPool env tx = acceptToMemoryPool env (defaultAcceptOptions t0) {bypassLimits = True} tx

reasonOf :: AcceptResult -> Maybe TxError
reasonOf r = either (Just . (.reason)) (const Nothing) r.outcome

dspOf :: AcceptResult -> Maybe DspId
dspOf r = either (.dspId) (const Nothing) r.outcome

mempoolTest :: Spec
mempoolTest = it "makes, finds, orphans and claims proofs of double spends (dsproof_doublespend_mempool)" $ do
  let cbs = coinbases 201
      env = acceptEnv t0 height cbs
      view = poolView (fromIntegral height) env.coins
      cent = 1000000
      p2pk = B.singleton 33 <> pubOf 0 <> B.singleton 0xac
      p2pkCoin = (OutPoint (fromString (replicate 64 '9')) 0, Utxo (TxOut 5000000000 p2pk) 1 True)
      p2pkSpend =
        (spendWith False [] [TxOut cent (p2pkhOf 0)])
          { inputs =
              [ TxIn
                  (fst p2pkCoin)
                  ( B.pack
                      [0x47]
                      <> B.replicate 71 1
                  )
                  0xffffffff
              ]
          }
  proofPossible (\o -> if o == fst p2pkCoin then Just (snd p2pkCoin) else Nothing) p2pkSpend `shouldBe` (False, False)
  let spends =
        [ spendWith (odd i) [cbs !! (i `div` 2)] [TxOut (fromIntegral (1 + i) * cent) (p2pkhOf 0)]
        | i <- [0 .. 199]
        ]
      pairs = [(spends !! i, spends !! (i + 1)) | i <- [0, 2 .. 198]]
      sflags = mempoolScriptFlags defaultPolicy
      step (pool, acc, ok) (s1, s2) =
        let r1 = toPool env s1 pool
            possible = proofPossible (view r1.pool) s1
            r2 = toPool env s2 r1.pool
            op = case s1.inputs of
              i : _ -> i.outpoint
              [] -> error "input"
            cb = maybe (error "coin") id (lookup op cbs)
            proof = createProof noFlags s2 s1 op cb.output
            good =
              isRight r1.outcome
                && possible == (True, True)
                && reasonOf r2 == Just TxMempoolConflict
                && fmap (.dspId) (either (const Nothing) Just proof) == dspOf r2
                && either
                  (const False)
                  ( \d ->
                      validateInPool
                        sflags
                        (fromIntegral height)
                        env.coins
                        Nothing
                        d
                        r2.pool
                        == Valid
                  )
                  proof
                && (lookupEntry (txId s1) r2.pool >>= (.dspId)) == dspOf r2
                && fmap fst (proofById (maybe nullDspId id (dspOf r2)) r2.pool) == either (const Nothing) Just proof
                && fmap snd (proofById (maybe nullDspId id (dspOf r2)) r2.pool) == Just (Just (txId s1))
                && proofOfTx (txId s1) r2.pool == either (const Nothing) Just proof
                && proofByOutPoint op r2.pool == ((\d -> (d, Just (txId s1))) <$> either (const Nothing) Just proof)
         in (r2.pool, acc <> either (const []) pure proof, ok && good && poolSize r2.pool == poolSize pool + 1)
      (full, proofs, allGood) = foldl step (emptyPool t0 0, [], True) pairs
  allGood `shouldBe` True
  poolSize full `shouldBe` 100
  length proofs `shouldBe` 100
  let listed = listDoubleSpendProofs True full
  all (isJust . snd) listed `shouldBe` True
  sortOn (.dspId) (map fst listed) `shouldBe` sortOn (.dspId) proofs
  let cleared = clearPool t0 0 True full
  (poolSize cleared, PS.storageSize (proofStorage cleared)) `shouldBe` (0, 0)
  -- the orphans, then the spends again: each first spend claims its orphan
  let store = foldl (\s (i, p) -> snd (PS.addOrphan t0 p i False s)) (proofStorage cleared) (zip [1 ..] proofs)
      withOrphans = setProofStorage store cleared
  all (not . isJust . snd) (listDoubleSpendProofs True withOrphans) `shouldBe` True
  map (\p -> (fmap fst (proofById p.dspId withOrphans), fmap snd (proofById p.dspId withOrphans))) proofs
    `shouldBe` [(Just p, Just Nothing) | p <- proofs]
  map (\p -> proofByOutPoint p.outPoint withOrphans) proofs `shouldBe` [Just (p, Nothing) | p <- proofs]
  PS.numOrphans store `shouldBe` 100
  let again (pool, oks, noks, good) s =
        let n0 = PS.numOrphans (proofStorage pool)
            r = toPool env s pool
            n1 = PS.numOrphans (proofStorage r.pool)
         in case r.outcome of
              Right _ -> (r.pool, oks + 1, noks, good && n1 == n0 - 1)
              Left rj -> (r.pool, oks, noks + 1 :: Int, good && rj.reason == TxMempoolConflict)
      (final, okCt, nokCt, againGood) = foldl again (withOrphans, 0 :: Int, 0, True) spends
  againGood `shouldBe` True
  (okCt, nokCt) `shouldBe` (100, 100)
  PS.numOrphans (proofStorage final) `shouldBe` 0
  all (isJust . snd) (listDoubleSpendProofs True final) `shouldBe` True
  PS.storageSize (proofStorage final) `shouldBe` nokCt

recursiveTest :: Spec
recursiveTest = it "finds the proof of an ancestor through chains of 500 (dsproof_recursive_search_mempool)" $ do
  let cbs = coinbases 10
      env = acceptEnv t0 height cbs
      cent = 1000000
      spends =
        [ spendWith
            (odd i)
            [cb]
            [ TxOut (5000000000 - fromIntegral (i + 1) * cent) (p2pkhOf 0),
              TxOut
                (fromIntegral (i + 1) * cent)
                (p2pkhOf 0)
            ]
        | i <- [0 .. 9],
          let cb = cbs !! (i `div` 2)
        ]
      add1 (pool, rs) s =
        let r = toPool env s pool
         in (r.pool, rs <> [s | isRight r.outcome])
      (pool1, roots) = foldl add1 (emptyPool t0 0, []) spends
  length roots `shouldBe` 5
  length (listDoubleSpendProofs False pool1) `shouldBe` 5
  let txIdDsp = Map.fromList [(h, d) | (d, Just h) <- listDoubleSpendProofs False pool1]
      chain parent n acc pool
        | n == (0 :: Int) = (reverse acc, pool)
        | otherwise =
            let coinsOf =
                  [ (OutPoint (txId parent) (fromIntegral k), Utxo o (fromIntegral height) False)
                  | (k, o) <- zip [0 :: Int ..] parent.outputs
                  ]
                total = sum (map (.value) parent.outputs)
                child =
                  spendWith
                    (odd n)
                    coinsOf
                    [ TxOut (total `div` 2) (p2pkhOf 0),
                      TxOut
                        (total `div` 2)
                        (p2pkhOf 0)
                    ]
                r = toPool env child pool
             in if isRight r.outcome then chain child (n - 1) (child : acc) r.pool else (reverse acc, pool)
      build (pool, cs0) root =
        let (cs, pool') = chain root 500 [] pool
         in (pool', cs0 <> [(root, cs)])
      (pool2, chains) = foldl build (pool1, []) roots
  map (length . snd) chains `shouldBe` replicate 5 500
  poolSize pool2 `shouldBe` 5 + 5 * 500
  let results =
        [ (expected, found)
        | (root, cs) <- chains,
          let ids = reverse (map txId cs) <> [txId root],
          suffix <- takeWhile (not . null) (iterate (drop 1) ids),
          let found = recursiveProofSearch Nothing (head' suffix) pool2,
          let expected = (suffix, Map.lookup (txId root) txIdDsp)
        ]
      matches (expected, found) = case found of
        Right (Just (d, path), _) -> (path, Just d) == expected
        _ -> False
  length results `shouldBe` 5 * 501
  all matches results `shouldBe` True

-- | The tokens of an output with a token prefix.
tokenOf :: TxOut -> TokenData
tokenOf o = case runGetS deserialize o.script of
  Right t -> t
  Left _ -> error "token"

tokenTest :: Spec
tokenTest = it "makes proofs for coins with tokens (dsproof_with_cashtokens)" $ do
  let cbs = coinbases 10
      env = acceptEnv t0 height cbs
      cent = 1000000
      sflags = mempoolScriptFlags defaultPolicy
      withTokens t script = fromMaybe (error "prefix") (encodeTokenPrefix t) <> script
      genesis i (op, u) =
        let cat = op.hash
            ft = TokenData {category = cat, amount = 0x1000000 * 2 ^ i, nft = Nothing}
            nftData =
              TokenData
                { category = cat,
                  amount = 0,
                  nft =
                    Just
                      ( NFToken
                          NoCapability
                          ( B.replicate
                              33
                              (fromIntegral i)
                              <> B.pack [fromIntegral i, 1]
                          )
                      )
                }
            v0 = u.output.value - fromIntegral (i + 1) * cent
         in spendWith
              (odd i)
              [(op, u)]
              [ TxOut v0 (withTokens ft (p2pkhOf 0)),
                TxOut
                  (u.output.value - v0)
                  (withTokens nftData (p2pkhOf 0))
              ]
      genesisTxs = [genesis i cb | (i, cb) <- zip [0 :: Int ..] (take 5 cbs)]
      (pool1, okGenesis) =
        foldl
          (\(p, ok) t -> let r = toPool env t p in (r.pool, ok && isRight r.outcome))
          (emptyPool t0 0, True)
          genesisTxs
  okGenesis `shouldBe` True
  poolSize pool1 `shouldBe` 5
  length (listDoubleSpendProofs False pool1) `shouldBe` 0
  let spendsOf parent =
        [ spendWith
            (odd (n + j))
            [(op, u)]
            [ TxOut (value `div` 2) (withTokens tok' (p2pkhOf 0)),
              TxOut
                (value `div` 2)
                (p2pkhOf 0)
            ]
        | (n, o) <- zip [0 :: Int ..] parent.outputs,
          j <- [0, 1 :: Int],
          let op = OutPoint (txId parent) (fromIntegral n),
          let u = Utxo o (fromIntegral height) False,
          let value = o.value - fromIntegral (n + j + 1),
          let tok = tokenOf o,
          let tok' = if isJust tok.nft then tok else tok {amount = tok.amount - fromIntegral (j + 1)}
        ]
      spends = concatMap spendsOf genesisTxs
      step (p, rs, rj0) t =
        let r = toPool env t p
         in case r.outcome of
              Right _ -> (r.pool, rs <> [t], rj0)
              Left rj
                | rj.reason == TxMempoolConflict -> (r.pool, rs, rj0 <> [t])
                | otherwise -> error (show rj)
      (pool2, roots, rejected) = foldl step (pool1, [], []) spends
      proofs = listDoubleSpendProofs False pool2
  length roots `shouldBe` 10
  length rejected `shouldBe` 10
  poolSize pool2 `shouldBe` 15
  length proofs `shouldBe` 10
  all (\(_, h) -> maybe False (`member` pool2) h) proofs `shouldBe` True
  all (\(_, h) -> h `notElem` map (Just . txId) rejected) proofs `shouldBe` True
  all
    ( \(d, _) ->
        validateInPool
          sflags
          (fromIntegral height)
          env.coins
          Nothing
          d
          pool2
          == Valid
    )
    proofs
    `shouldBe` True

ownTests :: Spec
ownTests = do
  let proofs = makeDupeProofs 2 0
      d = head' proofs
  it "writes and reads a proof, the id the hash of the bytes" $ do
    decodeProof (encodeProof d) `shouldBe` Right d
    decodeProof (encodeProof d <> "trailing") `shouldBe` Right d
    proofId d.outPoint d.spender1 d.spender2 `shouldBe` d.dspId
  it "refuses non-canonical and oversized sizes" $ do
    let bytes = encodeProof d
        cut = B.take 108 bytes
    isRight (decodeProof (cut <> B.pack [0xfd, 0x01, 0x00])) `shouldBe` False
    isRight (decodeProof (cut <> B.pack [0xfe, 0x01, 0x00, 0x00, 0x02])) `shouldBe` False
  it "sorts the spenders whatever the order of the transactions" $ do
    let tx2 = dupeTx {outputs = [o {value = o.value - 1} | o <- dupeTx.outputs]}
        op = (head' dupeTx.inputs).outpoint
    fmap (.dspId) (createProofUnverified noFlags dupeTx tx2 op)
      `shouldBe` fmap (.dspId) (createProofUnverified noFlags tx2 dupeTx op)
  it "refuses a proof of one transaction, or of a coin it does not spend" $ do
    let op = (head' dupeTx.inputs).outpoint
    isRight (createProofUnverified noFlags dupeTx dupeTx op) `shouldBe` False
    isRight (createProofUnverified noFlags dupeTx dupeTx {locktime = 1} op {index = 7}) `shouldBe` False
  it "gives each result of validate" $ do
    let sflags = mempoolScriptFlags defaultPolicy
        coin = Utxo (TxOut 5000000000 (p2pkhOf 0)) 1 True
        notP2pkh = Utxo (TxOut 5000000000 (B.pack [0x51])) 1 True
        swapped = d {spender1 = d.spender2, spender2 = d.spender1}
    validateProof sflags Nothing Nothing d `shouldBe` MissingUTXO
    validateProof sflags (Just notP2pkh) Nothing d `shouldBe` Invalid
    validateProof sflags (Just coin) Nothing d `shouldBe` MissingTransaction
    validateProof sflags (Just coin) Nothing swapped `shouldBe` Invalid
    validateProof sflags (Just coin) (Just dupeTx) d `shouldBe` Invalid
