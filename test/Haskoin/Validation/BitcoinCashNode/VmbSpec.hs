{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The VM test vectors of libauth (VMB), as Bitcoin Cash Node 29.2.0 runs
-- them in @libauth_tests.cpp@ and @libauth_testing_setup.cpp@.
--
-- Each vector is a whole transaction with the coins it spends. The node
-- puts it through @AcceptToMemoryPool@, once with the rules of relay and,
-- when it must fail them, once with those of a block, and compares the
-- result, the reason of a refusal (@libauth_expected_test_fail_reasons.json@)
-- and the metrics of each input (@libauth_expected_test_metrics.json@).
--
-- The pack of 2026 (the rules of today) runs through the functions a caller
-- uses: 'acceptToMemoryPool' of "Haskoin.Validation.BitcoinCashNode.Policy",
-- with every rule of the transaction and the scripts, and the script check
-- of one input of a block ('checkScriptInput' with 'blockFlags') where the
-- harness of the node runs each input alone. Every run must give the
-- node's verdict, and its reason or its metrics: nothing is out of scope.
--
-- The packs of 2025 and before need the flags of older upgrades, which
-- those functions do not have. They run at the level of the interpreter:
-- the run emulates the part of @AcceptToMemoryPool@ that runs scripts
-- (@CheckInputs@, with its second run without the flags of policy, and the
-- limit of SigChecks of a transaction), and a vector whose expected reason
-- is one of the rules of a transaction that come before the scripts (its
-- size, its tokens, its standardness, a missing coin) is counted as out of
-- scope, and not checked.
--
-- The full vectors (260 MB for the packs of 2025 and 2026) are read from a
-- checkout of the node named by @HASKOIN_BCHN_SOURCE@, one file at a time;
-- without it the test is pending. A sample of every file of the pack of
-- 2026, @data/bchn_vmb_sample.json@ (made by @scripts/bchn-vmb-sample.py@),
-- runs always.
module Haskoin.Validation.BitcoinCashNode.VmbSpec (spec) where

import Control.Monad (foldM, forM, forM_, when)
import Data.Aeson qualified as A
import Data.Aeson.Types qualified as A
import Data.Bits (complement, (.&.), (.|.))
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Serial (deserialize)
import Data.IORef
import Data.Int (Int64)
import Data.List (isPrefixOf, isSuffixOf, nub, sort)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Network.Common (VarInt (..))
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Transaction.Common
import Haskoin.Util.Helpers (decodeHex)
import Haskoin.Validation.BitcoinCashNode.Interpreter
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
import Haskoin.Validation.BitcoinCashNode.Policy
  ( Accepted (..),
    Policy (..),
    acceptToMemoryPool,
    areInputsStandard,
    defaultPolicy,
    isStandardTx,
    mempoolScriptFlags,
  )
import Haskoin.Validation.BitcoinCashNode.Transaction
  ( ScriptInput (..),
    TxError (..),
    checkScriptInput,
    lockingScript,
    rejectReason,
    scriptInputs,
  )
import Haskoin.Validation.BitcoinCashNode.TransactionSpec (ctxAt)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import System.Directory (doesDirectoryExist, listDirectory)
import System.Environment (lookupEnv)
import System.FilePath ((</>))
import Test.Hspec

spec :: Spec
spec = do
  describe "the sample of the VMB vectors" $
    it "runs the sample of the VMB vectors of 2026 shipped in data/" $ do
      sample <- either error id <$> A.eitherDecodeFileStrict' "data/bchn_vmb_sample.json"
      tally <- runSample sample
      report "sample" tally
      tally.mismatches `shouldBe` []
      (tally.checked, tally.passed, tally.outOfScope) `shouldBe` (887, 887, 0)
  -- a group of its own for each pack, so that the test processes of
  -- haskell-dev share them (slow-specs)
  forM_ ["2026", "2025", "2023", "2022"] $ \p ->
    describe ("the full VMB vectors of " <> T.unpack p <> " (HASKOIN_BCHN_SOURCE)") (fullPack p)

-- | The standardness of a vector, and of a run.
data Std = Invalid | NonStandard | Standard
  deriving (Eq, Ord, Show)

letterStd :: Text -> Maybe Std
letterStd = \case
  "I" -> Just Invalid
  "N" -> Just NonStandard
  "S" -> Just Standard
  _ -> Nothing

dirStd :: String -> Maybe Std
dirStd = \case
  "invalid" -> Just Invalid
  "nonstandard" -> Just NonStandard
  "standard" -> Just Standard
  _ -> Nothing

-- | (pack, ident, test standardness, evaluation standardness)
type Key = (Text, Text, Std, Std)

-- | One entry of the metrics of an input, as the node writes it.
type Metric = [Maybe Int64]

data Expectations = Expectations
  { reasons :: !(Map Key Text),
    metrics :: !(Map Key [Metric])
  }

parseExpectations :: [A.Value] -> [A.Value] -> Expectations
parseExpectations rs ms =
  Expectations
    { reasons = Map.fromList [r | Just r <- map (A.parseMaybe reason) rs],
      metrics = Map.fromList [m | Just m <- map (A.parseMaybe metric) ms]
    }
  where
    key p i t e = do
      t' <- maybe (fail "std") return (letterStd t)
      e' <- maybe (fail "std") return (letterStd e)
      return (p, i, t', e')
    reason v = do
      (p, i, t, e, r) <- A.parseJSON v
      k <- key p i t e
      return (k, r)
    metric v = do
      (p, i, t, e, m) <- A.parseJSON v
      k <- key p i t e
      return (k, m)

-- | What a vector is: its pack, standardness, whether it runs one input
-- only, and its fields.
data Case = Case
  { pack :: !Text,
    std :: !Std,
    scriptOnly :: !Bool,
    vector :: ![A.Value]
  }

data Tally = Tally
  { checked :: !Int,
    passed :: !Int,
    outOfScope :: !Int,
    skipped :: !Int,
    noExpectation :: !Int,
    mismatches :: ![String]
  }

emptyTally :: Tally
emptyTally = Tally 0 0 0 0 0 []

report :: String -> Tally -> IO ()
report name t =
  putStrLn $
    unwords
      [ name <> ":",
        show t.checked,
        "runs checked,",
        show t.passed,
        "as the node,",
        show t.outOfScope,
        "out of scope (a reason of the transaction),",
        show t.noExpectation,
        "with no expectation in the files of the node,",
        show t.skipped,
        "vectors skipped as the node skips them (an input twice),",
        show (length t.mismatches),
        "different"
      ]

-- | The flags of a block of each pack, as the node's tests set its
-- upgrades.
packBlockFlags :: Text -> ScriptFlags
packBlockFlags = \case
  "2026" -> blockFlags
  "2025" -> blockFlags .&. complement enableMay2026
  "2023" -> blockFlags .&. complement (enableMay2025 .|. enableMay2026)
  _ -> blockFlags .&. complement (enableMay2025 .|. enableMay2026 .|. enableTokens .|. enableP2SH32)

-- | @GetMemPoolScriptFlags@: the flags of a block, of policy, and the
-- costing of relay with @fRequireStandard@ and upgrade 11.
memPoolFlags :: Text -> Bool -> ScriptFlags
memPoolFlags p requireStandard =
  base .|. mandatoryFlags .|. standardNotMandatoryFlags .|. extra
  where
    base = packBlockFlags p
    extra
      | requireStandard && hasFlag base enableMay2025 = vmLimitsStandard
      | otherwise = noFlags

-- | The result of a run as the node's test sees it.
data Outcome = Pass [Metric] | Fail Text
  deriving (Eq, Show)

-- | The metrics of an input as @Metrics::fromScriptMetrics@ writes them.
toMetric :: ScriptFlags -> Int -> Int -> ScriptMetrics -> Metric
toMetric flags i sigSize m =
  [ Just (fromIntegral i),
    Just (compositeOpCost flags m),
    if hasFlag flags enableMay2025 then (.opCostLimit) <$> m.limits else Nothing,
    Just m.hashDigestIterations,
    if hasFlag flags enableMay2025 then (.hashItersLimit) <$> m.limits else Nothing,
    Just (fromIntegral m.sigChecks),
    if hasFlag flags verifyInputSigChecks
      then Just (fromIntegral ((sigSize + 60) `div` 43))
      else Nothing
  ]

errText :: ScriptError -> Text
errText = T.pack . scriptErrorString

-- | @RunScriptOnlyTest@ for one input.
scriptOnlyRun :: ScriptFlags -> TxContext -> Tx -> Int -> Outcome
scriptOnlyRun flags ctx tx i = case verifyScript flags ctx i of
  Left e -> Fail (errText e)
  Right m -> Pass [toMetric flags i (scriptSigSize tx i) m]

scriptSigSize :: Tx -> Int -> Int
scriptSigSize tx i = case drop i tx.inputs of
  txin : _ -> B.length txin.script
  [] -> 0

-- | @RunEachInputAndGrabMetrics@: every input with the flags, up to the
-- first that fails.
eachInput :: ScriptFlags -> TxContext -> Tx -> Outcome
eachInput flags ctx tx = go 0 []
  where
    n = length tx.inputs
    go i acc
      | i >= n = Pass (reverse acc)
      | otherwise = case verifyScript flags ctx i of
          Left e -> Fail (errText e)
          Right m -> go (i + 1) (toMetric flags i (scriptSigSize tx i) m : acc)

-- | The scripts of @AcceptToMemoryPool@ (@CheckInputs@), giving 'Nothing'
-- when they pass and the reject reason of the node when they fail.
checkInputs :: ScriptFlags -> TxContext -> Tx -> Maybe Text
checkInputs flags ctx tx = go 0 0
  where
    n = length tx.inputs
    mandatory = flags .&. complement standardNotMandatoryFlags
    go :: Int -> Int -> Maybe Text
    go i total
      | i >= n = Nothing
      | otherwise = case verifyScript flags ctx i of
          Left e -> failed i e
          Right m
            | total + m.sigChecks > 3000 -> failed i ErrSigChecksLimitExceeded
            | otherwise -> go (i + 1) (total + m.sigChecks)
    failed i e
      | mandatory /= flags = case verifyScript mandatory ctx i of
          Right _ -> Just ("non-mandatory-script-verify-flag (" <> errText e <> ")")
          Left e2 -> Just (mandatoryReason e2)
      | otherwise = Just (mandatoryReason e)
    mandatoryReason e = "mandatory-script-verify-flag-failed (" <> errText e <> ")"

-- | Is the reason one that the scripts give, which this test checks?
scriptReason :: Text -> Bool
scriptReason r =
  "mandatory-script-verify-flag-failed (" `T.isPrefixOf` r
    || "non-mandatory-script-verify-flag (" `T.isPrefixOf` r
    || r `elem` map errText [minBound .. maxBound]

-- | One evaluation of a vector of 2026, as @RunTestVector@ does it, with
-- the functions of the library. The coins are at height 100 and the
-- transaction is for block 101, as on the chain of @TestChain100Setup@;
-- the minimum relay fee is off (@bypass_limits@).
evaluateJoined :: Case -> Std -> Tx -> [TxOut] -> Int -> Outcome
evaluateJoined c evalStd tx outs inputNum
  | c.scriptOnly = scriptOnly
  | otherwise = case acceptToMemoryPool policy bchRegTest chain view tx of
      Right accepted
        | standard -> Pass (zipWith (metricOf (mempoolScriptFlags policy)) [0 ..] accepted.metrics)
        | otherwise -> eachInputJoined
      Left (TxMissingInputs _) -> Fail "Missing inputs"
      Left e
        | not standard
            && c.std /= Invalid
            && "non-mandatory-script-verify-flag" `T.isInfixOf` rejectReason e ->
            eachInputJoined
        | otherwise -> Fail (rejectReason e)
  where
    standard = evalStd == Standard
    policy = defaultPolicy {requireStandard = standard, minRelayTxFee = 0}
    chain = (ctxAt 101) {medianTimePast = 1700000000}
    coins = [Utxo {output = o, height = 100, coinbase = False} | o <- outs]
    -- the node does not add a coin that no input can spend
    view op =
      lookup
        op
        [ (i.outpoint, u)
        | (i, u) <- zip tx.inputs coins,
          not (isUnspendable (lockingScript u.output))
        ]
    scripts = scriptInputs tx coins
    metricOf flags i = toMetric flags i (scriptSigSize tx i)
    -- @RunEachInputAndGrabMetrics@ with the flags of a block
    eachInputJoined = go [] scripts
      where
        go acc [] = Pass (reverse acc)
        go acc (si : rest) = case checkScriptInput blockFlags si of
          Left e -> Fail (errText e)
          Right m -> go (metricOf blockFlags si.index m : acc) rest
    -- @RunScriptOnlyTest@: the rules of a standard transaction and its
    -- inputs first; a coin the node did not add reads as an empty output
    scriptOnly
      | standard, Left e <- isStandardTx policy tx = Fail (rejectReason e)
      | standard,
        Left e <- areInputsStandard [u {output = readable u.output} | u <- coins] =
          Fail (rejectReason e)
      | otherwise = case drop inputNum scripts of
          si : _ ->
            let flags = if standard then mempoolScriptFlags policy else blockFlags
             in case checkScriptInput flags si of
                  Left e -> Fail (errText e)
                  Right m -> Pass [metricOf flags inputNum m]
          [] -> Fail "no such input"
    readable o
      | isUnspendable (lockingScript o) = TxOut 0 B.empty
      | otherwise = o

-- | One evaluation of a vector of 2025 or before, as @RunTestVector@ does
-- it, at the level of the interpreter.
evaluate :: Case -> Std -> Tx -> TxContext -> Int -> Outcome
evaluate c evalStd tx ctx inputNum
  | c.scriptOnly = scriptOnlyRun (if standard then stdFlags else block) ctx tx inputNum
  | otherwise = case checkInputs (memPoolFlags c.pack standard) ctx tx of
      Nothing -> eachInput (if standard then stdFlags else block) ctx tx
      Just r
        | not standard && expectNonStd && "non-mandatory-script-verify-flag" `T.isInfixOf` r ->
            eachInput block ctx tx
        | otherwise -> Fail r
  where
    standard = evalStd == Standard
    block = packBlockFlags c.pack
    stdFlags = memPoolFlags c.pack True
    expectNonStd = c.std /= Invalid

-- | Read the transaction and the coins of a vector.
decodeVector :: [A.Value] -> Either String (Text, Tx, [TxOut], Int)
decodeVector v = case v of
  A.String ident : _ : _ : _ : A.String txHex : A.String utxosHex : rest -> do
    tx <- maybe (Left "hex") (runGetS deserialize) (decodeHex txHex)
    coins <- maybe (Left "hex") (runGetS getCoins) (decodeHex utxosHex)
    inputNum <- case rest of
      A.Number k : _ -> Right (round k)
      _ -> Right 0
    return (ident, tx, coins, inputNum)
  _ -> Left "bad vector"
  where
    getCoins = do
      VarInt n <- deserialize
      mapM (const deserialize) [1 .. n]

-- | Run one vector and add it to the tally.
runCase :: Expectations -> Tally -> Case -> Tally
runCase ex t0 c = case decodeVector c.vector of
  Left e -> t0 {mismatches = ("cannot read a vector: " <> e) : t0.mismatches}
  Right (ident, tx, coins, inputNum)
    | length (nub (map (.outpoint) tx.inputs)) /= length tx.inputs -> t0 {skipped = t0.skipped + 1}
    | otherwise -> case txContext tx coins of
        Nothing -> t0 {mismatches = ("no context for " <> T.unpack ident) : t0.mismatches}
        Just ctx ->
          let runs = Standard : [NonStandard | c.std /= Standard]
           in foldl' (one ident tx coins ctx inputNum) t0 runs
  where
    joined = c.pack == "2026"
    one ident tx coins ctx inputNum t evalStd =
      let key = (c.pack, ident, c.std, evalStd)
          expectPass
            | evalStd == Standard = c.std == Standard
            | otherwise = c.std /= Invalid
          outcome
            | joined = evaluateJoined c evalStd tx coins inputNum
            | otherwise = evaluate c evalStd tx ctx inputNum
          t' = t {checked = t.checked + 1}
          wrong msg = t' {mismatches = (show key <> ": " <> msg) : t'.mismatches}
          good = t' {passed = t'.passed + 1}
       in case (expectPass, outcome) of
            (True, Pass ms) -> case Map.lookup key ex.metrics of
              Nothing -> t' {noExpectation = t'.noExpectation + 1}
              Just expected
                | expected == ms -> good
                | otherwise -> wrong ("metrics " <> show ms <> " expected " <> show expected)
            (True, Fail r) -> wrong ("expected to pass, failed: " <> T.unpack r)
            (False, _) -> case Map.lookup key ex.reasons of
              Nothing -> t' {noExpectation = t'.noExpectation + 1}
              Just r
                | not joined && not (scriptReason r) -> t' {outOfScope = t'.outOfScope + 1}
                | outcome == Fail r -> good
                | otherwise -> wrong ("expected " <> T.unpack r <> ", got " <> show outcome)

-- | The sample in data/: its vectors with their expectations.
data Sample = Sample [Case] Expectations

instance A.FromJSON Sample where
  parseJSON = A.withObject "sample" $ \o -> do
    cs <- o A..: "cases"
    rs <- o A..: "reasons"
    ms <- o A..: "metrics"
    cases <- forM cs $ \v -> do
      (p, s, so, vec) <- A.parseJSON v
      std <- maybe (fail "std") return (letterStd s)
      return Case {pack = p, std = std, scriptOnly = so, vector = vec}
    return (Sample cases (parseExpectations rs ms))

runSample :: Sample -> IO Tally
runSample (Sample cases ex) = return $! foldl' (runCase ex) emptyTally cases

-- | Run a pack from the checkout of the node, one file at a time.
fullPack :: Text -> Spec
fullPack p = it ("runs the pack of " <> T.unpack p) $ do
  root <- lookupEnv "HASKOIN_BCHN_SOURCE"
  case root of
    Nothing -> pendingWith "set HASKOIN_BCHN_SOURCE to a checkout of Bitcoin Cash Node 29.2.0"
    Just dir -> do
      let dataDir = dir </> "src" </> "test" </> "data"
      rs <- either error id <$> A.eitherDecodeFileStrict' (dataDir </> "libauth_expected_test_fail_reasons.json")
      ms <- either error id <$> A.eitherDecodeFileStrict' (dataDir </> "libauth_expected_test_metrics.json")
      let mine v = case v of
            A.Array a | (A.String q : _) <- foldr (:) [] a -> q == p
            _ -> False
          ex = parseExpectations (filter mine rs) (filter mine ms)
      total <- newIORef emptyTally
      forM_' ["invalid", "nonstandard", "standard"] $ \stdName -> do
        let setDir = dataDir </> "vmb_tests" </> ("bch_" <> T.unpack p <> "_" <> stdName)
        exists <- doesDirectoryExist setDir
        when exists $ do
          files <- sort <$> listDirectory setDir
          let std = maybe Invalid id (dirStd stdName)
              onlyFiles = filter ("scriptonly.json" `isSuffixOf`) files
          onlyIds <- fmap (Set.fromList . concat) $ forM onlyFiles $ \f ->
            either error id <$> (A.eitherDecodeFileStrict' (setDir </> f) :: IO (Either String [Text]))
          let vectorFiles = filter (\f -> "vmb_tests.json" `isSuffixOf` f && not ("_results" `isPrefixOf` f)) files
          tally <- foldM (runFile ex p std onlyIds setDir) emptyTally vectorFiles
          report (T.unpack p <> " " <> stdName) tally
          modifyIORef' total (addTally tally)
      t <- readIORef total
      report (T.unpack p) t
      take 20 (reverse t.mismatches) `shouldBe` []
  where
    forM_' xs f = mapM_ f xs

addTally :: Tally -> Tally -> Tally
addTally a b =
  Tally
    { checked = a.checked + b.checked,
      passed = a.passed + b.passed,
      outOfScope = a.outOfScope + b.outOfScope,
      skipped = a.skipped + b.skipped,
      noExpectation = a.noExpectation + b.noExpectation,
      mismatches = b.mismatches <> a.mismatches
    }

runFile :: Expectations -> Text -> Std -> Set.Set Text -> FilePath -> Tally -> FilePath -> IO Tally
runFile ex p std onlyIds setDir t f = do
  vectors <- either error id <$> (A.eitherDecodeFileStrict' (setDir </> f) :: IO (Either String [[A.Value]]))
  let isOnly v = case v of
        A.String ident : _ -> Set.member ident onlyIds
        _ -> False
      cases = [Case {pack = p, std = std, scriptOnly = isOnly v, vector = v} | v <- vectors]
      t' = foldl' (runCase ex) t cases
  t'.checked `seq` return t'

