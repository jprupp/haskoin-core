{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The test vectors of Bitcoin Core 32.1 for its script interpreter, run
-- whole: @script_tests.json@ (as @script_tests.cpp@ runs it),
-- @tx_valid.json@ and @tx_invalid.json@ (end to end, as
-- @transaction_tests.cpp@ runs them: @CheckTransaction@, then the scripts
-- of every input, with 'checkInputScripts'), @sighash.json@, the key path spends of the BIP 341
-- wallet vectors, the script path spends of the mainnet sample, and
-- @script_assets_test.json@ of the qa-assets repository when the variable
-- @HASKOIN_CORE_SCRIPT_ASSETS@ names it.
module Haskoin.Validation.BitcoinCore.InterpreterSpec
  ( spec,
    parseCoreScript,
    orFail,
    singleLeafTaproot,
    spendContext,
    key0XOnly,
    taggedHash,
  )
where

import Control.Monad (forM, forM_, unless, when)
import Crypto.Secp256k1 (derivePubKey, exportXOnlyPubKey, secKey, tweak, tweakAddXOnlyPubKey)
import Data.Aeson (Value (..))
import Data.Aeson qualified as A
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Bits (testBit, (.&.))
import Data.Either (isLeft, isRight)
import Data.List (partition)
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.ByteString.Short (fromShort)
import Data.Bytes.Get (runGetS)
import Data.Bytes.Serial (deserialize)
import Data.Char (isDigit, isSpace)
import Data.Int (Int64)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, mapMaybe)
import Data.Scientific (Scientific, toBoundedInteger)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as T
import Data.Vector qualified as V
import Data.Word (Word64, Word8)
import Haskoin.Crypto.Hash (Hash256 (..), sha256)
import Haskoin.Transaction.Common
import Haskoin.Transaction.Taproot (keyParity)
import Haskoin.Util.Helpers (decodeHex, encodeHex, readTestFile)
import Haskoin.Validation.BitcoinCore.Interpreter
import Haskoin.Validation.BitcoinCore.Interpreter.Flags (complementFlags, flagsToWord, unionFlags)
import Haskoin.Validation.BitcoinCore.Interpreter.Number (encodeNum)
import Haskoin.Validation.BitcoinCore.Interpreter.Script (opcodeName, pushData)
import Haskoin.Validation.BitcoinCore.Interpreter.SigHash (legacySigHash, schnorrSigHash)
import Haskoin.Validation.BitcoinCore.Interpreter.Verify (tapleafHash)
import Haskoin.Validation.BitcoinCore.Transaction
  ( TxError (..),
    checkInputScripts,
    checkTransaction,
    isCoinBase,
    standardNotMandatoryFlags,
  )
import System.Environment (lookupEnv)
import Test.HUnit (assertBool, assertFailure, (@?=))
import Test.Hspec

spec :: Spec
spec = describe "Interpreter of Bitcoin Core" $ do
  scriptTestsSpec
  txTestsSpec
  sigHashSpec
  bip341Spec
  mainnetSpendsSpec
  scriptAssetsSpec

{- Reading the vectors -}

-- | The value of a 'Just', or a failure of the test that names what is
-- missing.
orFail :: String -> Maybe a -> a
orFail what = fromMaybe (error ("missing " <> what))

arrayOf :: Maybe Value -> V.Vector Value
arrayOf (Just (Array a)) = a
arrayOf _ = error "not an array"

numberOf :: Maybe Value -> Scientific
numberOf (Just (Number n)) = n
numberOf _ = error "not a number"

textOf :: Maybe Value -> Text
textOf (Just (String t)) = t
textOf _ = error "not a string"

{- ParseScript of core_io.cpp -}

-- | @ParseScript@ of @core_io.cpp@: decimal numbers are pushed as numbers,
-- @0x@ words are raw bytes, quoted words are pushed as data, and other
-- words are opcode names, with or without @OP_@.
parseCoreScript :: Text -> Either String ByteString
parseCoreScript str = B.concat <$> mapM word (T.split isSpace str)
  where
    word w
      | T.null w = Right B.empty
      | T.all isDigit w || ("-" `T.isPrefixOf` w && T.length w > 1 && T.all isDigit (T.drop 1 w)) =
          case reads (T.unpack w) :: [(Integer, String)] of
            [(n, "")]
              | n > 0xffffffff || n < -0xffffffff -> Left ("number out of range: " <> T.unpack w)
              | otherwise -> Right (pushInt (fromInteger n))
            _ -> Left ("bad number: " <> T.unpack w)
      | "0x" `T.isPrefixOf` w,
        T.length w > 2,
        Just raw <- decodeHex (T.drop 2 w) =
          Right raw
      | T.length w >= 2 && T.head w == '\'' && T.last w == '\'' =
          Right (pushData (T.encodeUtf8 (T.init (T.tail w))))
      | Just op <- Map.lookup w opNames = Right (B.singleton op)
      | otherwise = Left ("unknown opcode: " <> T.unpack w)
    pushInt :: Int64 -> ByteString
    pushInt n
      | n == -1 || (n >= 1 && n <= 16) = B.singleton (fromIntegral (n + 0x50))
      | n == 0 = B.singleton 0
      | otherwise = pushData (encodeNum n)
    -- OP_RESERVED and the opcodes from OP_NOP to OP_NOP10, by their names
    -- in GetOpName, with and without the prefix
    opNames =
      Map.fromList
        [ (name', op)
        | op <- 0x50 : [0x61 .. 0xb9],
          Just name <- [opcodeName op],
          name' <- [name, fromMaybe name (T.stripPrefix "OP_" name)]
        ]

{- script_tests.json -}

data ScriptTest = ScriptTest
  { witnessItems :: ![ByteString],
    amount :: !Word64,
    scriptSig :: !ByteString,
    scriptPubKey :: !ByteString,
    flags :: !ScriptFlags,
    expected :: !Text,
    desc :: !String
  }

-- | The flags of a test, as @ParseScriptFlags@ reads them.
parseFlags :: Text -> Either String ScriptFlags
parseFlags t
  | T.null t || t == "NONE" = Right noFlags
  | otherwise = flagSet <$> mapM one (T.splitOn "," t)
  where
    one w = maybe (Left ("unknown flag " <> T.unpack w)) Right (parseScriptFlag w)

-- | The key of the tests, secret key 1, as an x-only key.
key0XOnly :: ByteString
key0XOnly = maybe B.empty (exportXOnlyPubKey . derivePubKey) (secKey (B.replicate 31 0 <> B.singleton 1))

-- | The tagged hash of BIP 340.
taggedHash :: ByteString -> ByteString -> ByteString
taggedHash tag m = h (sha256 (t <> t <> m))
  where
    t = h (sha256 tag)
    h :: Hash256 -> ByteString
    h x = fromShort x.get

-- | The control block and the output key of a tree of one tapscript leaf
-- under key0, as @TaprootBuilder@ makes them in @script_tests.cpp@.
-- The first argument is the leaf version.
singleLeafTaproot :: Word8 -> ByteString -> Maybe (ByteString, ByteString)
singleLeafTaproot version script = do
  internal <- secKey (B.replicate 31 0 <> B.singleton 1)
  let leaf = BA.convert (tapleafHash version script) :: ByteString
  t <- tweak (taggedHash "TapTweak" (key0XOnly <> leaf))
  out <- tweakAddXOnlyPubKey (derivePubKey internal) t
  return (B.cons (version + keyParity out) key0XOnly, exportXOnlyPubKey out)

-- | Read one entry of @script_tests.json@. 'Nothing' for a comment.
parseScriptTest :: Value -> Either String (Maybe ScriptTest)
parseScriptTest v@(Array arr) = case V.toList arr of
  [_] -> Right Nothing
  Array wit : rest -> do
    (witnessItems, amountValue) <- case reverse (V.toList wit) of
      amt : items -> Right (reverse items, amt)
      [] -> Left "empty witness"
    items <- buildWitness [] witnessItems
    amt <- case amountValue of
      Number n -> maybe (Left "bad amount") (Right . fromIntegral) (toBoundedInteger (n * 100000000) :: Maybe Int64)
      _ -> Left "bad amount"
    Just <$> body items amt rest
  rest -> Just <$> body [] 0 rest
  where
    desc = C.unpack (B.toStrict (A.encode v))
    buildWitness acc [] = Right (reverse acc)
    buildWitness acc (String s : xs)
      | Just src <- T.stripPrefix "#SCRIPT#" s = do
          script <- parseCoreScript src
          buildWitness (script : acc) xs
      | s == "#CONTROLBLOCK#" = case acc of
          script : _ | Just (control, _) <- singleLeafTaproot 0xc0 script -> buildWitness (control : acc) xs
          _ -> Left "no script for the control block"
      | Just bytes <- decodeHex s = buildWitness (bytes : acc) xs
    buildWitness _ _ = Left "bad witness item"
    body items amt rest = case rest of
      String sigStr : String pkStr : String flagStr : String err : _ -> do
        scriptSig <- parseCoreScript sigStr
        scriptPubKey <-
          if pkStr == "0x51 0x20 #TAPROOTOUTPUT#"
            then case reverse items of
              _ : script : _ | Just (_, out) <- singleLeafTaproot 0xc0 script -> Right (B.pack [0x51, 0x20] <> out)
              _ -> Left "no tapscript for the output"
            else parseCoreScript pkStr
        fl <- parseFlags flagStr
        return (ScriptTest items amt scriptSig scriptPubKey fl err desc)
      _ -> Left ("bad test " <> desc)
parseScriptTest _ = Left "not an array"

-- | @BuildCreditingTransaction@ and @BuildSpendingTransaction@ of
-- @transaction_utils.cpp@, and the context of the spend.
spendContext :: ByteString -> Word64 -> ByteString -> [ByteString] -> Maybe TxContext
spendContext scriptPubKey amt scriptSig items =
  txContext spend [TxOut amt scriptPubKey]
  where
    credit =
      Tx 1 [TxIn nullOutPoint (B.pack [0, 0]) 0xffffffff] [TxOut amt scriptPubKey] [] 0
    spend =
      Tx 1 [TxIn (OutPoint (txHash credit) 0) scriptSig 0xffffffff] [TxOut amt B.empty] [items] 0

-- | The name of a result in the table of @script_tests.cpp@.
resultName :: Either ScriptError () -> Text
resultName (Right ()) = "OK"
resultName (Left ErrSigNullFail) = "NULLFAIL"
resultName (Left e) = scriptErrorCode e

-- | Whether a combination of flags is one the node accepts.
validCombination :: ScriptFlags -> Bool
validCombination f =
  not (hasFlag VerifyCleanStack f && not (hasFlag VerifyP2SH f && hasFlag VerifyWitness f))
    && not (hasFlag VerifyWitness f && not (hasFlag VerifyP2SH f))

runScriptTest :: ScriptTest -> ScriptFlags -> Either ScriptError ()
runScriptTest t fl = case spendContext t.scriptPubKey t.amount t.scriptSig t.witnessItems of
  Just ctx -> verifyScript fl ctx 0
  Nothing -> Left ErrUnknownError

scriptTestsSpec :: Spec
scriptTestsSpec = describe "script_tests.json" $ do
  it "runs the 1200 vectors with the error the node gives, and each flag added or removed" $ do
    values <- readTestFile "core_script_tests.json" :: IO [Value]
    tests <- either fail (return . mapMaybe id) (mapM parseScriptTest values)
    length tests `shouldSatisfy` (> 1200)
    forM_ tests $ \t -> do
      -- DoTest adds P2SH and WITNESS to CLEANSTACK
      let fl
            | hasFlag VerifyCleanStack t.flags = addFlag VerifyP2SH (addFlag VerifyWitness t.flags)
            | otherwise = t.flags
          result = runScriptTest t fl
          expectOk = t.expected == "OK"
      unless (resultName result == t.expected) $
        assertFailure (T.unpack (resultName result) <> " where " <> T.unpack t.expected <> " expected: " <> t.desc)
      -- Removing a flag from a passing test, or adding one to a failing
      -- test, does not change the verdict. The node tries 256 random
      -- combinations; this tries each flag alone.
      forM_ [minBound .. maxBound] $ \f -> do
        let fl' = if expectOk then removeFlag f fl else addFlag f fl
        when (validCombination fl') $
          assertBool (t.desc <> " with " <> show f) $
            either (const False) (const True) (runScriptTest t fl') == expectOk

{- tx_valid.json and tx_invalid.json -}

data TxTest = TxTest
  { prevouts :: !(Map.Map OutPoint TxOut),
    tx :: !Tx,
    flagText :: !Text,
    desc :: !String
  }

parseTxTest :: Value -> Either String (Maybe TxTest)
parseTxTest v@(Array arr) = case V.toList arr of
  [Array ins, String txHex, String fl] -> do
    outs <- forM (V.toList ins) $ \case
      Array input -> case V.toList input of
        String h : Number idx : String spk : rest -> do
          hash <- maybe (Left "bad txid") Right (hexToTxHash h)
          index <- maybe (Left "bad index") Right (toBoundedInteger idx :: Maybe Int64)
          script <- parseCoreScript spk
          value <- case rest of
            [] -> Right 0
            [Number n] -> maybe (Left "bad amount") (Right . fromIntegral) (toBoundedInteger n :: Maybe Int64)
            _ -> Left "bad input"
          return (OutPoint hash (fromIntegral index), TxOut value script)
        _ -> Left "bad input"
      _ -> Left "bad input"
    bytes <- maybe (Left "bad hex") Right (decodeHex txHex)
    t <- runGetS deserialize bytes
    return (Just (TxTest (Map.fromList outs) t fl desc))
  _ -> Right Nothing
  where
    desc = C.unpack (B.toStrict (A.encode v))
parseTxTest _ = Right Nothing

-- | @CheckTxScripts@: whether every input verifies, stopping at the first
-- that does not, with 'checkInputScripts' of the rules of a transaction. A
-- failure must have the reject string that the flags call for: relay
-- (@mempool-...@) when they hold a flag of relay alone, block otherwise.
checkTxScripts :: TxTest -> ScriptFlags -> IO Bool
checkTxScripts t fl = do
  spent <- forM t.tx.inputs $ \input ->
    maybe (assertFailure ("bad test: " <> t.desc) >> return (TxOut 0 B.empty)) return $
      Map.lookup input.outpoint t.prevouts
  let relay = flagsToWord fl .&. flagsToWord standardNotMandatoryFlags /= 0
  case checkInputScripts fl t.tx spent of
    -- CheckInputScripts passes a coinbase without a look; the test of the
    -- node runs VerifyScript on its input all the same, and one vector,
    -- which spends the null outpoint, needs that
    _ | isCoinBase t.tx -> case txContext t.tx spent of
      Just ctx -> return (all (isRight . verifyScript fl ctx) [0 .. length spent - 1])
      Nothing -> assertFailure ("no context: " <> t.desc) >> return False
    Right () -> return True
    Left (MempoolScriptVerifyFlagFailed _ _) | relay -> return False
    Left (BlockScriptVerifyFlagFailed _ _) | not relay -> return False
    Left e -> assertFailure ("wrong error " <> show e <> ": " <> t.desc) >> return False

-- | @TrimFlags@ and @FillFlags@ of @transaction_tests.cpp@.
trimFlags, fillFlags :: ScriptFlags -> ScriptFlags
trimFlags f0 = f2
  where
    f1 = if hasFlag VerifyP2SH f0 then f0 else removeFlag VerifyWitness f0
    f2 = if hasFlag VerifyWitness f1 then f1 else removeFlag VerifyCleanStack f1
fillFlags f0 = f2
  where
    f1 = if hasFlag VerifyCleanStack f0 then addFlag VerifyWitness f0 else f0
    f2 = if hasFlag VerifyWitness f1 then addFlag VerifyP2SH f1 else f1

-- | @ExcludeIndividualFlags@: the set less each of its flags, trimmed.
excludeIndividualFlags :: ScriptFlags -> [ScriptFlags]
excludeIndividualFlags fl =
  dedup [f' | f <- [minBound .. maxBound], let f' = trimFlags (removeFlag f fl), f' /= fl]
  where
    dedup = foldl' (\acc x -> if x `elem` acc then acc else acc <> [x]) []

txTestsSpec :: Spec
txTestsSpec = describe "tx_valid.json and tx_invalid.json" $ do
  it "verifies every input of the 121 valid transactions, and with each flag removed" $ do
    values <- readTestFile "core_tx_valid.json" :: IO [Value]
    tests <- either fail (return . mapMaybe id) (mapM parseTxTest values)
    length tests `shouldBe` 121
    forM_ tests $ \t -> do
      checkTransaction t.tx `shouldBe` Right ()
      excluded <- either fail return (parseFlags t.flagText)
      let fl = complementFlags excluded
      ok <- checkTxScripts t fl
      assertBool ("unexpectedly failed: " <> t.desc) ok
      forM_ [minBound .. maxBound] $ \f -> do
        ok' <- checkTxScripts t (trimFlags (complementFlags (addFlag f excluded)))
        assertBool ("failed with " <> show f <> " unset: " <> t.desc) ok'
      -- The flags are maximal: setting one that the test leaves out fails
      forM_ (excludeIndividualFlags excluded) $ \fewer -> do
        ok' <- checkTxScripts t (complementFlags fewer)
        assertBool ("too many flags unset: " <> t.desc) (not ok')
  it "refuses the 93 invalid transactions: 9 BADTX by CheckTransaction, 84 by a script, also with each flag added" $ do
    values <- readTestFile "core_tx_invalid.json" :: IO [Value]
    tests <- either fail (return . mapMaybe id) (mapM parseTxTest values)
    length tests `shouldBe` 93
    -- As transaction_tests.cpp: a transaction that CheckTransaction refuses
    -- must be BADTX, and the others must fail a script
    let (badTx, scriptTests) = partition (\t -> isLeft (checkTransaction t.tx)) tests
    map (.flagText) badTx `shouldBe` replicate 9 "BADTX"
    length scriptTests `shouldBe` 84
    forM_ scriptTests $ \t -> do
      fl <- either fail return (parseFlags t.flagText)
      ok <- checkTxScripts t fl
      assertBool ("unexpectedly passed: " <> t.desc) (not ok)
      forM_ [minBound .. maxBound] $ \f -> do
        ok' <- checkTxScripts t (fillFlags (addFlag f fl))
        assertBool ("passed with " <> show f <> " set: " <> t.desc) (not ok')
      -- The flags are minimal: removing any of them passes
      forM_ (excludeIndividualFlags fl) $ \fewer -> do
        ok' <- checkTxScripts t fewer
        assertBool ("too many flags set: " <> t.desc) ok'

{- sighash.json -}

sigHashSpec :: Spec
sigHashSpec = describe "sighash.json" $
  it "gives the 500 legacy digests of the node, over the bytes of the script" $ do
    values <- readTestFile "sighash.json" :: IO [Value]
    let vectors = [xs | Array arr <- values, let xs = V.toList arr, length xs == 5]
    length vectors `shouldBe` 500
    forM_ vectors $ \case
      [String txHex, String scriptHex, Number idx, Number ht, String expected] -> do
        let parsed = do
              bytes <- decodeHex txHex
              t <- either (const Nothing) Just (runGetS deserialize bytes)
              script <- decodeHex scriptHex
              i <- toBoundedInteger idx :: Maybe Int
              hashType <- toBoundedInteger ht :: Maybe Int64
              ctx <- txContext t (map (const (TxOut 0 B.empty)) t.inputs)
              return (legacySigHash ctx i script (fromIntegral hashType))
        case parsed of
          Nothing -> assertFailure ("bad vector " <> T.unpack txHex)
          Just h -> encodeHex (B.reverse (fromShort h.get)) @?= expected
      v -> assertFailure ("bad vector " <> show v)

{- BIP 341 -}

setWitness :: Tx -> WitnessData -> Tx
setWitness (Tx v ins outs _ lt) w = Tx v ins outs w lt

field :: Text -> Value -> Maybe Value
field k (Object o) = KeyMap.lookup (Key.fromText k) o
field _ _ = Nothing

hexField :: Text -> Value -> Maybe ByteString
hexField k v = case field k v of
  Just (String s) -> decodeHex s
  _ -> Nothing

bip341Spec :: Spec
bip341Spec = describe "BIP 341 wallet vectors" $
  it "verifies the key path spends, and gives their digests" $ do
    root <- readTestFile "bip341.json" :: IO Value
    let kps = orFail "kps" (field "keyPathSpending" root)
        vectors = arrayOf (Just kps)
    forM_ (V.toList vectors) $ \v -> do
      let given = orFail "given" (field "given" v)
          raw = orFail "raw" (hexField "rawUnsignedTx" given)
          unsigned = either error id (runGetS deserialize raw :: Either String Tx)
          utxos = arrayOf (field "utxosSpent" given)
          spent =
            [ TxOut (fromIntegral (fromMaybe 0 (toBoundedInteger n :: Maybe Int64))) spk
            | u <- V.toList utxos,
              Just spk <- [hexField "scriptPubKey" u],
              Just (Number n) <- [field "amountSats" u]
            ]
          spends = arrayOf (field "inputSpending" v)
          witnessOf s = do
            Array w <- field "witness" =<< field "expected" s
            mapM (\case String x -> decodeHex x; _ -> Nothing) (V.toList w)
          indexOf s = do
            Number n <- field "txinIndex" =<< field "given" s
            toBoundedInteger n :: Maybe Int
          witnesses =
            Map.fromList [(i, w) | s <- V.toList spends, Just i <- [indexOf s], Just w <- [witnessOf s]]
          signed =
            setWitness unsigned [Map.findWithDefault [] i witnesses | i <- [0 .. length unsigned.inputs - 1]]
      length spent @?= length unsigned.inputs
      let ctx = orFail "ctx" (txContext signed spent)
      forM_ (V.toList spends) $ \s -> do
        let i = orFail "i" (indexOf s)
            expectedHash = orFail "expectedHash" (hexField "sigHash" =<< field "intermediary" s)
            ht = numberOf (field "hashType" =<< field "given" s)
            hashType = orFail "hashType" (toBoundedInteger ht)
        fmap (\h -> fromShort h.get) (schnorrSigHash ctx i hashType Nothing Nothing) @?= Just expectedHash
        verifyScript consensusFlags ctx i `shouldBe` Right ()
        verifyScript standardFlags ctx i `shouldBe` Right ()

{- Mainnet script path spends -}

mainnetSpendsSpec :: Spec
mainnetSpendsSpec = describe "Taproot mainnet spends" $
  it "runs the script path spends to the end, with a checker that takes every signature" $ do
    root <- readTestFile "taproot_mainnet_spends.json" :: IO Value
    let spends = arrayOf (field "spends" root)
        accepting = nullChecker {checkSchnorr = \_ _ _ _ -> Right ()}
    V.length spends `shouldSatisfy` (> 0)
    forM_ (V.toList spends) $ \s -> do
      let spk = orFail "spk" (hexField "spentScript" s)
          w = arrayOf (field "witness" s)
          items = orFail "items" (mapM (\case String x -> decodeHex x; _ -> Nothing) (V.toList w))
      verifyScriptWith standardFlags accepting B.empty spk items `shouldBe` Right ()
      -- With a checker that refuses every signature, the commitment still
      -- holds and the refusal is that of a signature
      verifyScriptWith consensusFlags nullChecker B.empty spk items
        `shouldSatisfy` (`notElem` [Left ErrWitnessProgramMismatch, Left ErrTaprootWrongControlSize])

{- script_assets_test.json -}

-- | @AllConsensusFlags@ of @script_assets_tests.cpp@.
allConsensusFlags :: [ScriptFlags]
allConsensusFlags =
  [ fl
  | i <- [0 .. 127 :: Int],
    let fl =
          flagSet
            [ f
            | (b, f) <-
                zip
                  [0 ..]
                  [ VerifyP2SH,
                    VerifyDerSig,
                    VerifyNullDummy,
                    VerifyCheckLockTimeVerify,
                    VerifyCheckSequenceVerify,
                    VerifyWitness,
                    VerifyTaproot
                  ],
              testBit i b
            ],
    not (hasFlag VerifyWitness fl && not (hasFlag VerifyP2SH fl)),
    not (hasFlag VerifyTaproot fl && not (hasFlag VerifyWitness fl))
  ]

isSubsetOf :: ScriptFlags -> ScriptFlags -> Bool
isSubsetOf a b = unionFlags a b == b

scriptAssetsSpec :: Spec
scriptAssetsSpec = describe "script_assets_test.json" $
  it "passes every success and refuses every failure, with each set of consensus flags" $ do
    path <- lookupEnv "HASKOIN_CORE_SCRIPT_ASSETS"
    case path of
      Nothing -> pendingWith "set HASKOIN_CORE_SCRIPT_ASSETS to the file of qa-assets/unit_test_data"
      Just file -> do
        result <- A.eitherDecodeFileStrict file :: IO (Either String [Value])
        tests <- either fail return result
        length allConsensusFlags `shouldBe` 64
        forM_ tests $ \t -> do
          let raw = orFail "raw" (hexField "tx" t)
              base = either error id (runGetS deserialize raw :: Either String Tx)
              pv = arrayOf (field "prevouts" t)
              prevouts = orFail "prevouts" $ forM (V.toList pv) $ \case
                String x -> decodeHex x >>= either (const Nothing) Just . runGetS deserialize
                _ -> Nothing
              idxN = numberOf (field "index" t)
              idx = orFail "idx" (toBoundedInteger idxN :: Maybe Int)
              flagText = textOf (field "flags" t)
              testFlags = either error id (parseFlags flagText)
              final = field "final" t == Just (Bool True)
              withInput s = do
                sig <- hexField "scriptSig" s
                Array w <- field "witness" s
                items <- mapM (\case String x -> decodeHex x; _ -> Nothing) (V.toList w)
                let ins = [if j == idx then TxIn i.outpoint sig i.sequence else i | (j, i) <- zip [0 ..] base.inputs]
                    wit = [if j == idx then items else [] | j <- [0 .. length base.inputs - 1]]
                    Tx version _ outs _ lockTime = base
                txContext (Tx version ins outs wit lockTime) prevouts
          forM_ (field "success" t) $ \s -> do
            let ctx = orFail "ctx" (withInput s)
            forM_ allConsensusFlags $ \fl ->
              when (final || fl `isSubsetOf` testFlags) $
                assertBool ("success " <> show fl) (verifyScript fl ctx idx == Right ())
          forM_ (field "failure" t) $ \s -> do
            let ctx = orFail "ctx" (withInput s)
            forM_ allConsensusFlags $ \fl ->
              when (testFlags `isSubsetOf` fl) $
                assertBool ("failure " <> show fl) (verifyScript fl ctx idx /= Right ())
