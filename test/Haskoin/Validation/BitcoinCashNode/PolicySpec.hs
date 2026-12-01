{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

module Haskoin.Validation.BitcoinCashNode.PolicySpec (spec) where

import Control.Monad (forM, forM_, replicateM, unless)
import Data.Aeson (FromJSON, Value (..), eitherDecodeFileStrict')
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Either (isRight)
import Data.Foldable (toList)
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.List (isSuffixOf, sort)
import Data.Map.Strict qualified as Map
import Data.Maybe (mapMaybe)
import Data.Serialize (Get, runGet)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Network.Common (VarInt (..))
import Haskoin.Network.Constants (bch, bchRegTest)
import Haskoin.Network.Data (getNetworkTx)
import Haskoin.Script.CashToken (NFToken (..), TokenCapability (..), TokenData (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Util.Helpers (decodeHex)
import Haskoin.Validation.BitcoinCashNode.Policy
import Haskoin.Validation.BitcoinCashNode.Transaction
import Haskoin.Validation.BitcoinCashNode.TransactionSpec hiding (spec)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import Data.Bytes.Serial (deserialize)
import System.Directory (doesDirectoryExist, listDirectory)
import System.Environment (lookupEnv)
import System.FilePath ((</>))
import Test.HUnit (assertFailure)
import Test.Hspec

spec :: Spec
spec = describe "BCHN relay rules" $ do
  solverSpec
  standardSpec
  feeSpec
  mempoolSpec
  libauthSpec

key33, key65 :: ByteString
key33 = B.cons 0x02 (B.replicate 32 0x22)
key65 = B.cons 0x04 (B.replicate 64 0x44)

push :: ByteString -> ByteString
push d = B.cons (fromIntegral (B.length d)) d

multisig :: Int -> [ByteString] -> ByteString
multisig m keys =
  B.concat
    ( [B.singleton (0x50 + fromIntegral m)]
        <> map push keys
        <> [B.pack [0x50 + fromIntegral (length keys), 0xae]]
    )

solverSpec :: Spec
solverSpec = describe "solver" $ do
  it "knows the templates" $ do
    solver p2pkh `shouldBe` PubKeyHash
    solver (push key33 <> "\xac") `shouldBe` PubKey
    solver (push key65 <> "\xac") `shouldBe` PubKey
    solver (B.concat ["\xa9\x14", B.replicate 20 1, "\x87"]) `shouldBe` ScriptHash
    solver (B.concat ["\xaa\x20", B.replicate 32 1, "\x87"]) `shouldBe` ScriptHash
    solver "\x6a" `shouldBe` NullData
    solver (B.concat ["\x6a", push "abc", "\x51"]) `shouldBe` NullData
    solver (multisig 1 [key33, key65]) `shouldBe` Multisig 1 2
  it "takes any other script of 201 bytes as pay to script, and not 202" $ do
    solver (B.replicate 201 0x61) `shouldBe` PayToScript
    solver (B.replicate 202 0x61) `shouldBe` NonStandard
    solver (B.concat ["\x6a", "\x61", B.replicate 300 0x61]) `shouldBe` NonStandard
  it "refuses a key of the wrong size or prefix in a template" $ do
    solver (push (B.cons 0x05 (B.replicate 32 0)) <> "\xac") `shouldBe` PayToScript
    solver (multisig 2 [key33]) `shouldBe` PayToScript
  it "refuses a multisig key pushed in a long form" $
    solver (B.concat ["\x51\x4c\x21", key33, "\x51\xae"]) `shouldBe` PayToScript
  it "allows bare multisig of 3 keys as standard, not 4" $ do
    isStandard (multisig 3 [key33, key33, key33]) `shouldBe` Just (Multisig 3 3)
    isStandard (multisig 1 [key33, key33, key33, key33]) `shouldBe` Nothing
  it "reads push-only scripts as the node does" $ do
    isPushOnly (B.concat [push "abc", "\x00\x4f\x51\x60"]) `shouldBe` True
    isPushOnly "\x61" `shouldBe` False
    isPushOnly "\x4c" `shouldBe` False
    isPushOnly "\x02\x01" `shouldBe` False
    isPushOnly "\x4d\x01\x00\x07" `shouldBe` True

standardSpec :: Spec
standardSpec = describe "isStandardTx" $ do
  let p = defaultPolicy
      op n = OutPoint (hashN n) 0
      tx = mkTx [spend (op 1)] [pay 1000]
  it "passes a plain transaction" $ isStandardTx p tx `shouldBe` Right ()
  it "refuses versions other than 1 and 2" $ do
    isStandardTx p tx {version = 3} `shouldBe` Left (TxNonstandardVersion 3)
    isStandardTx p tx {version = 0xffffffff} `shouldBe` Left (TxNonstandardVersion 0xffffffff)
  it "takes 100,000 bytes and refuses one more" $ do
    let sized n = mkTx [withSig B.empty (spend (op 1))] [TxOut 1000 (B.cons 0x6a (B.replicate n 0x51))]
        p' = p {maxDatacarrierBytes = 200000}
        pad = txSize (sized 0)
        n0 = maxStandardTxSize - pad - 4
    txSize (sized n0) `shouldBe` maxStandardTxSize
    isStandardTx p' (sized n0) `shouldBe` Right ()
    isStandardTx p' (sized (n0 + 1)) `shouldBe` Left (TxNonstandardSize (maxStandardTxSize + 1))
  it "takes a scriptSig of 10,000 bytes and refuses one more" $ do
    let sig n = tx {inputs = [withSig (B.concat (replicate (n `div` 2) "\x01\x07")) (spend (op 1))]}
    isStandardTx p (sig 10000) `shouldBe` Right ()
    isStandardTx p (sig 10002) `shouldBe` Left (TxScriptSigSize 0)
    isStandardTx p tx {inputs = [withSig "\x61" (spend (op 1))]} `shouldBe` Left (TxScriptSigNotPushOnly 0)
  it "refuses a nonstandard output and dust" $ do
    isStandardTx p tx {outputs = [pay 1000, TxOut 1000 (B.replicate 202 0x61)]}
      `shouldBe` Left (TxScriptPubKeyNonstandard 1)
    isStandardTx p tx {outputs = [pay 545]} `shouldBe` Left (TxDust 0)
    isStandardTx p tx {outputs = [pay 546]} `shouldBe` Right ()
  it "refuses bare multisig when told to" $ do
    let ms = tx {outputs = [TxOut 10000 (multisig 1 [key33])]}
    isStandardTx p ms `shouldBe` Right ()
    isStandardTx p {permitBareMultisig = False} ms `shouldBe` Left (TxBareMultisig 0)
  it "takes 223 bytes of data in all outputs and refuses 224" $ do
    let carrier n = TxOut 0 (B.cons 0x6a (B.replicate (n - 1) 0x51))
    isStandardTx p tx {outputs = [pay 1000, carrier 100, carrier 123]} `shouldBe` Right ()
    isStandardTx p tx {outputs = [pay 1000, carrier 100, carrier 124]} `shouldBe` Left TxOversizeOpReturn
  it "counts the token prefix in the dust, not in the data" $ do
    let t = TokenData {category = hashN 1, amount = 0, nft = Just (NFToken NoCapability "x")}
        out v = tokenOut v t
    dustThreshold dustRelayTxFee (out 0) `shouldBe` 3 * getFee 1000 (B.length (out 0).script + 9 + 148)
    dustThreshold dustRelayTxFee (out 0) `shouldBe` 654
    isStandardTx p tx {outputs = [out 653]} `shouldBe` Left (TxDust 0)
    isStandardTx p tx {outputs = [out 654]} `shouldBe` Right ()
  it "refuses the spend of a long script of no template" $ do
    areInputsStandard [coin 1 1] `shouldBe` Right ()
    areInputsStandard [(coin 1 1) {output = TxOut 1 (B.replicate 202 0x61)}] `shouldBe` Left TxNonstandardInputs

feeSpec :: Spec
feeSpec = describe "fees" $ do
  it "rounds the fee down, to at least one satoshi" $ do
    getFee 1000 250 `shouldBe` 250
    getFee 1 999 `shouldBe` 1
    getFee 0 999 `shouldBe` 0
    getFee 1 0 `shouldBe` 0
    getFee 1500 3 `shouldBe` 4
  it "makes 546 satoshis the dust of a P2PKH output" $
    dustThreshold dustRelayTxFee (pay 0) `shouldBe` 546
  it "has no dust for an output no one can spend" $
    dustThreshold dustRelayTxFee (TxOut 0 "\x6a") `shouldBe` 0
  it "weighs signature checks in the virtual size" $ do
    virtualTransactionSize defaultPolicy 200 3 `shouldBe` 200
    virtualTransactionSize defaultPolicy 200 5 `shouldBe` 250

mempoolSpec :: Spec
mempoolSpec = describe "acceptToMemoryPool" $ do
  let op n = OutPoint (hashN n) 0
      ctx = ctxAt 1000
      view = viewOf [(op 1, coin 900 100000)]
      tx = mkTx [spend (op 1)] [pay 90000]
      accept p = acceptToMemoryPool p bch ctx view
  it "passes a good transaction and gives the fee" $ do
    let r = accept defaultPolicy tx
    fmap (.fee) r `shouldBe` Right 10000
    fmap (length . (.scripts)) r `shouldBe` Right 1
  it "says a missing coin is missing" $
    accept defaultPolicy tx {inputs = [spend (op 2)]} `shouldBe` Left (TxMissingInputs (op 2))
  it "refuses a fee under the minimum relay fee" $ do
    let size = txSize tx
        rich = tx {outputs = [pay (100000 - fromIntegral size + 1)]}
    accept defaultPolicy rich `shouldBe` Left (TxMinRelayFeeNotMet (fromIntegral size - 1) (fromIntegral size))
    accept defaultPolicy {minRelayTxFee = 0} rich `shouldSatisfy` isRight
  it "reports BIP 68 as non-BIP68-final" $ do
    let locked = tx {inputs = [(spend (op 1)) {sequence = 200}]}
    accept defaultPolicy locked `shouldBe` Left TxNotBip68Final
    rejectReason TxNotBip68Final `shouldBe` "non-BIP68-final"
  it "skips the standard rules when not required" $ do
    let odd' = tx {version = 3}
    accept defaultPolicy odd' `shouldBe` Left (TxNonstandardVersion 3)
    accept defaultPolicy {requireStandard = False} odd' `shouldBe` Left (TxVersion 3)
  it "counts the signature checks after the scripts" $ do
    relaySigChecks [3000] `shouldBe` Right ()
    relaySigChecks [2000, 1001] `shouldBe` Left TxSigChecksLimit

-- | The test vectors of libauth (VMB) of the May 2026 rules, run through
-- 'acceptToMemoryPool' as @libauth_testing_setup.cpp@ runs them through the
-- mempool of the node. Where the reason the node expects is one of the
-- rules of these modules, the reason must match; otherwise, the scripts
-- decide, and these rules must pass the transaction to them.
libauthSpec :: Spec
libauthSpec = describe "libauth VMB vectors of 2026" $ do
  source <- runIO (lookupEnv "HASKOIN_BCHN_SOURCE")
  case source of
    Nothing -> it "needs HASKOIN_BCHN_SOURCE, a checkout of Bitcoin Cash Node 29.2.0" $ pendingWith "no checkout"
    Just root -> it "matches the node on every reason of the transaction rules" $ runLibauth root

data Vector = Vector
  { ident :: !Text,
    tx :: !Tx,
    coins :: ![TxOut],
    scriptOnly :: !Bool
  }

runLibauth :: FilePath -> IO ()
runLibauth root = do
  let dataDir = root </> "src" </> "test" </> "data"
  reasonsJson <- either error id <$> eitherDecodeFileStrict' (dataDir </> "libauth_expected_test_fail_reasons.json")
  let reasons =
        Map.fromList
          [ ((ident, testStd, evalStd), reason)
          | Array a <- reasonsJson :: [Value],
            [String "2026", String ident, String testStd, String evalStd, String reason] <- [toList a]
          ]
  counts <- newIORef (Map.empty :: Map.Map Text Int)
  failures <- newIORef ([] :: [String])
  let assertFailure' msg = modifyIORef' failures (msg :)
  let count k = modifyIORef' counts (Map.insertWith (+) k 1)
  forM_ [("invalid", "I"), ("nonstandard", "N"), ("standard", "S")] $ \(std, letter) -> do
    let dir = dataDir </> "vmb_tests" </> ("bch_2026_" <> std)
    exists <- doesDirectoryExist dir
    unless exists $ assertFailure ("missing " <> dir)
    files <- sort <$> listDirectory dir
    scriptOnly <-
      Set.fromList . concat
        <$> forM [f | f <- files, ".scriptonly.json" `isSuffixOf` f] (\f -> readJson (dir </> f))
    forM_ [f | f <- files, ".vmb_tests.json" `isSuffixOf` f] $ \f -> do
      rows <- readJson (dir </> f) :: IO [[Value]]
      forM_ (mapMaybe (vector scriptOnly) rows) $ \v -> do
        let expectStd = letter == "S"
            runs = (True, "S") : [(False, "N") | not expectStd]
        forM_ runs $ \(standard, evalLetter) -> do
          let expected = Map.lookup (v.ident, T.pack letter, evalLetter) reasons
              mine = libauthRun standard v
          case expected of
            Just r | ours r -> do
              count r
              unless (mine == Just r) $
                assertFailure'
                  (T.unpack (T.unwords [v.ident, T.pack letter, evalLetter, "expected", r, "got", tshow mine]))
            _ -> do
              count "(scripts decide)"
              unless (mine == Nothing) $
                assertFailure'
                  ( T.unpack
                      (T.unwords [v.ident, T.pack letter, evalLetter, "expected", tshow expected, "got", tshow mine])
                  )
  final <- readIORef counts
  -- printed for the report of the run
  putStrLn ""
  forM_ (Map.toList final) $ \(k, n) -> putStrLn ("    " <> T.unpack k <> ": " <> show n)
  bad <- readIORef failures
  unless (null bad) $
    assertFailure (unlines (show (length bad) <> " failures:" : take 30 (reverse bad)))
  where
    tshow :: (Show a) => a -> Text
    tshow = T.pack . show
    -- the reasons of the script interpreter are the others
    ours r =
      not ("mandatory-script-verify-flag" `T.isPrefixOf` r)
        && not ("non-mandatory-script-verify-flag" `T.isPrefixOf` r)
        && r `elem` knownReasons
    knownReasons =
      [ "Missing inputs",
        "bad-txns-in-belowout",
        "bad-txns-inputvalues-outofrange",
        "bad-txns-token-amount-overflow",
        "bad-txns-token-commitment-oversized",
        "bad-txns-token-in-belowout",
        "bad-txns-token-invalid-category",
        "bad-txns-token-nft-ex-nihilo",
        "bad-txns-undersize",
        "bad-txns-version",
        "bad-txns-vin-tokenprefix",
        "bad-txns-vout-tokenprefix",
        "bad-txns-vout-toolarge",
        "bad-txns-nonstandard-inputs",
        "dust",
        "oversize-op-return",
        "scriptpubkey",
        "scriptsig-not-pushonly",
        "scriptsig-size",
        "version"
      ]

readJson :: (FromJSON a) => FilePath -> IO a
readJson path = either error id <$> eitherDecodeFileStrict' path

-- | A row of a file of vectors: ident, description, two scripts in text,
-- the transaction, the coins it spends, and the input of a script-only
-- test.
vector :: Set.Set Text -> [Value] -> Maybe Vector
vector scriptOnly row = case row of
  String ident : _ : _ : _ : String txHex : String coinsHex : _ -> do
    tx <- either (const Nothing) Just . runGet (getNetworkTx bch) =<< decodeHex txHex
    coins <- either (const Nothing) Just . runGet getOutputs =<< decodeHex coinsHex
    let ops = map (.outpoint) tx.inputs
    -- the node skips a test that spends one output twice
    unless (Set.size (Set.fromList ops) == length ops) Nothing
    return Vector {ident, tx, coins, scriptOnly = ident `Set.member` scriptOnly}
  _ -> Nothing
  where
    getOutputs :: Get [TxOut]
    getOutputs = do
      VarInt n <- deserialize
      replicateM (fromIntegral n) deserialize

-- | One run of a vector, standard or not: the reason of the first rule of
-- these modules that fails, if any.
libauthRun :: Bool -> Vector -> Maybe Text
libauthRun standard v
  | v.scriptOnly =
      if standard
        then either (Just . rejectReason) (const Nothing) $ do
          isStandardTx policy v.tx
          -- the node reads a coin it did not add as an empty output
          areInputsStandard
            [ Utxo {output = readable o, height = 100, coinbase = False}
            | o <- v.coins
            ]
        else Nothing
  | otherwise = case acceptToMemoryPool policy bchRegTest ctx view v.tx of
      Left (TxMissingInputs _) -> Just "Missing inputs"
      Left e -> Just (rejectReason e)
      Right _ -> Nothing
  where
    policy = defaultPolicy {requireStandard = standard, minRelayTxFee = 0}
    readable o
      | isUnspendable (lockingScript o) = TxOut 0 B.empty
      | otherwise = o
    ctx = (ctxAt 101) {medianTimePast = 1700000000}
    -- the node does not add a coin that no input can spend
    utxos =
      Map.fromList
        [ (i.outpoint, Utxo {output = o, height = 100, coinbase = False})
        | (i, o) <- zip v.tx.inputs v.coins,
          not (isUnspendable (lockingScript o))
        ]
    view op = Map.lookup op utxos
