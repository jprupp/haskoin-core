{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The test vectors of Bitcoin Cash Node 29.2.0 for its script
-- interpreter that are small enough to ship: @script_tests.json@ as
-- @script_tests.cpp@ runs it, and @sighash.json@ as @sighash_tests.cpp@
-- runs it.
module Haskoin.Validation.BitcoinCashNode.InterpreterSpec
  ( spec,
    parseScript,
    parseFlags,
    creditingTx,
    spendingTx,
  )
where

import Control.Monad (forM_, unless)
import Data.Aeson qualified as A
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Bits (complement, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Char (isDigit)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Scientific (Scientific)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Transaction.Common
import Haskoin.Util.Helpers (decodeHex, encodeHex, readTestFile)
import Haskoin.Validation.BitcoinCashNode.Interpreter
import Haskoin.Validation.BitcoinCashNode.Interpreter.Context (TxContext (..))
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
import Haskoin.Validation.BitcoinCashNode.Interpreter.Number (encodeNumber)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Opcode (opcodeName)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Script (pushDataScript)
import Test.Hspec

spec :: Spec
spec = do
  scriptTestsSpec
  sigHashSpec

-- | The names of the flags in the vectors (@mapFlagNames@ of
-- @scriptflags.cpp@).
flagNames :: Map.Map String ScriptFlags
flagNames =
  Map.fromList
    [ ("NONE", noFlags),
      ("P2SH", verifyP2SH),
      ("STRICTENC", verifyStrictEnc),
      ("DERSIG", verifyDerSig),
      ("LOW_S", verifyLowS),
      ("SIGPUSHONLY", verifySigPushOnly),
      ("MINIMALDATA", verifyMinimalData),
      ("DISCOURAGE_UPGRADABLE_NOPS", verifyDiscourageUpgradableNops),
      ("CLEANSTACK", verifyCleanStack),
      ("MINIMALIF", verifyMinimalIf),
      ("NULLFAIL", verifyNullFail),
      ("CHECKLOCKTIMEVERIFY", verifyCheckLockTimeVerify),
      ("CHECKSEQUENCEVERIFY", verifyCheckSequenceVerify),
      ("SIGHASH_FORKID", enableSigHashForkId),
      ("DISALLOW_SEGWIT_RECOVERY", disallowSegwitRecovery),
      ("SCHNORR_MULTISIG", enableSchnorrMultisig),
      ("INPUT_SIGCHECKS", verifyInputSigChecks),
      ("ENABLE_TOKENS", enableTokens),
      ("P2SH_32", enableP2SH32),
      ("ENABLE_MAY2025", enableMay2025),
      ("VM_LIMITS_STANDARD", vmLimitsStandard),
      ("ENABLE_MAY2026", enableMay2026)
    ]

parseFlags :: String -> ScriptFlags
parseFlags str =
  foldl' (.|.) noFlags [lookupFlag w | w <- splitOn ',' str, not (null w)]
  where
    lookupFlag w = fromMaybe (error ("unknown flag " <> w)) (Map.lookup w flagNames)

splitOn :: Char -> String -> [String]
splitOn c s = case break (== c) s of
  (a, []) -> [a]
  (a, _ : rest) -> a : splitOn c rest

-- | The names of the errors in the vectors (@script_errors@ of
-- @script_tests.cpp@); 'Nothing' for @OK@.
errorName :: Maybe ScriptError -> String
errorName = \case
  Nothing -> "OK"
  Just e -> case e of
    ErrUnknown -> "UNKNOWN_ERROR"
    ErrEvalFalse -> "EVAL_FALSE"
    ErrOpReturn -> "OP_RETURN"
    ErrScriptSize -> "SCRIPT_SIZE"
    ErrPushSize -> "PUSH_SIZE"
    ErrOpCount -> "OP_COUNT"
    ErrStackSize -> "STACK_SIZE"
    ErrSigCount -> "SIG_COUNT"
    ErrPubkeyCount -> "PUBKEY_COUNT"
    ErrInputSigChecks -> "INPUT_SIGCHECKS"
    ErrInvalidOperandSize -> "OPERAND_SIZE"
    ErrInvalidNumberRange32Bit -> "INVALID_NUMBER_RANGE_32_BIT"
    ErrInvalidNumberRange64Bit -> "INVALID_NUMBER_RANGE_64_BIT"
    ErrInvalidNumberRangeBigInt -> "INVALID_NUMBER_RANGE_BIG_INT"
    ErrImpossibleEncoding -> "IMPOSSIBLE_ENCODING"
    ErrInvalidSplitRange -> "SPLIT_RANGE"
    ErrInvalidBitCount -> "INVALID_BIT_COUNT"
    ErrVerify -> "VERIFY"
    ErrEqualVerify -> "EQUALVERIFY"
    ErrCheckMultiSigVerify -> "CHECKMULTISIGVERIFY"
    ErrCheckSigVerify -> "CHECKSIGVERIFY"
    ErrCheckDataSigVerify -> "CHECKDATASIGVERIFY"
    ErrNumEqualVerify -> "NUMEQUALVERIFY"
    ErrBadOpcode -> "BAD_OPCODE"
    ErrDisabledOpcode -> "DISABLED_OPCODE"
    ErrInvalidStackOperation -> "INVALID_STACK_OPERATION"
    ErrInvalidAltstackOperation -> "INVALID_ALTSTACK_OPERATION"
    ErrUnbalancedConditional -> "UNBALANCED_CONDITIONAL"
    ErrUnbalancedControlFlow -> "UNBALANCED_CONTROL_FLOW"
    ErrNegativeLocktime -> "NEGATIVE_LOCKTIME"
    ErrUnsatisfiedLocktime -> "UNSATISFIED_LOCKTIME"
    ErrSigHashtype -> "SIG_HASHTYPE"
    ErrSigDer -> "SIG_DER"
    ErrMinimalData -> "MINIMALDATA"
    ErrSigPushOnly -> "SIG_PUSHONLY"
    ErrSigHighS -> "SIG_HIGH_S"
    ErrPubkeyType -> "PUBKEYTYPE"
    ErrCleanStack -> "CLEANSTACK"
    ErrMinimalIf -> "MINIMALIF"
    ErrSigNullFail -> "NULLFAIL"
    ErrMinimalNum -> "MINIMALNUM"
    ErrSigBadLength -> "SIG_BADLENGTH"
    ErrSigNonSchnorr -> "SIG_NONSCHNORR"
    ErrDiscourageUpgradableNops -> "DISCOURAGE_UPGRADABLE_NOPS"
    ErrIllegalForkId -> "ILLEGAL_FORKID"
    ErrMustUseForkId -> "MISSING_FORKID"
    ErrDivByZero -> "DIV_BY_ZERO"
    ErrModByZero -> "MOD_BY_ZERO"
    ErrInvalidBitfieldSize -> "BITFIELD_SIZE"
    ErrInvalidBitRange -> "BIT_RANGE"
    ErrOpCost -> "OP_COST"
    ErrTooManyHashIters -> "HASH_ITERS"
    ErrConditionalStackDepth -> "CONDITIONAL_STACK_DEPTH"
    ErrControlStackDepth -> "CONTROL_STACK_DEPTH"
    other -> show other

-- | The opcodes by name, with and without @OP_@ (@ParseScript@ of
-- @core_read.cpp@).
opcodesByName :: Map.Map String ByteString
opcodesByName =
  Map.fromList $
    concat
      [ [(name, B.singleton op), (dropPrefix name, B.singleton op)]
      | op <- [0x4c .. 0xd5],
        let name = opcodeName op,
        name /= "OP_UNKNOWN"
      ]
  where
    dropPrefix n = if take 3 n == "OP_" then drop 3 n else n

-- | Read a script in the notation of the test vectors (@ParseScript@).
parseScript :: String -> ByteString
parseScript = B.concat . map word . words
  where
    word w
      | isNumber w = number (read w)
      | take 2 w == "0x" && length w > 2 =
          fromMaybe (error ("bad hex " <> w)) (decodeHex (T.pack (drop 2 w)))
      | length w >= 2 && take 1 w == "'" && last w == '\'' =
          pushDataScript (C.pack (init (drop 1 w)))
      | Just op <- Map.lookup w opcodesByName = op
      | otherwise = error ("cannot parse script word " <> w)
    isNumber w = case w of
      '-' : ds@(_ : _) -> all isDigit ds
      ds@(_ : _) -> all isDigit ds
      [] -> False
    number :: Integer -> ByteString
    number n
      | n == -1 || (n >= 1 && n <= 16) = B.singleton (fromIntegral (n + 0x50))
      | n == 0 = B.singleton 0
      | otherwise = pushDataScript (encodeNumber n)

-- | @BuildCreditingTransaction@ of the tests of the node.
creditingTx :: ByteString -> Word64 -> Tx
creditingTx spk value =
  Tx
    { version = 1,
      inputs = [TxIn {outpoint = nullOutPoint, script = B.pack [0, 0], sequence = maxBound}],
      outputs = [TxOut {value = value, script = spk}],
      witness = [],
      locktime = 0
    }

-- | @BuildSpendingTransaction@ of the tests of the node.
spendingTx :: ByteString -> Tx -> Tx
spendingTx scriptSig credit =
  Tx
    { version = 1,
      inputs = [TxIn {outpoint = OutPoint (txHash credit) 0, script = scriptSig, sequence = maxBound}],
      outputs = [TxOut {value = sum (map (.value) credit.outputs), script = B.empty}],
      witness = [],
      locktime = 0
    }

-- | One vector of @script_tests.json@.
data ScriptTest = ScriptTest
  { label :: String,
    value :: Word64,
    scriptSig :: ByteString,
    scriptPubKey :: ByteString,
    flags :: ScriptFlags,
    expected :: String
  }

readScriptTests :: IO [ScriptTest]
readScriptTests = do
  xs <- readTestFile "bchn_script_tests.json" :: IO [[A.Value]]
  return [t | Just t <- map toTest xs]
  where
    toTest x = case x of
      A.Array amount : rest | [A.Number btc] <- foldr (:) [] amount -> fields (satoshis btc) rest x
      rest -> fields 0 rest x
    fields v (A.String ss : A.String spk : A.String fs : A.String e : _) whole =
      Just
        ScriptTest
          { label = show (A.encode whole),
            value = v,
            scriptSig = parseScript (T.unpack ss),
            scriptPubKey = parseScript (T.unpack spk),
            flags = withP2SH (parseFlags (T.unpack fs)),
            expected = T.unpack e
          }
    fields _ _ _ = Nothing
    satoshis :: Scientific -> Word64
    satoshis btc = round (btc * 100000000)

-- | @DoTest@: CLEANSTACK goes with P2SH.
withP2SH :: ScriptFlags -> ScriptFlags
withP2SH f
  | hasFlag f verifyCleanStack = f .|. verifyP2SH
  | otherwise = f

runScriptTest :: ScriptTest -> ScriptFlags -> Either ScriptError ScriptMetrics
runScriptTest t flags =
  case txContext spend [TxOut {value = t.value, script = t.scriptPubKey}] of
    Nothing -> Left ErrUnknown
    Just ctx -> verifyScript flags ctx 0
  where
    spend = spendingTx t.scriptSig (creditingTx t.scriptPubKey t.value)

-- | The flags that a test of the node never flips (@DoTest@).
unflippable :: ScriptFlags
unflippable =
  enableSigHashForkId .|. enableSchnorrMultisig .|. enableTokens .|. enableP2SH32 .|. enableMay2025
    .|. enableMay2026

scriptTestsSpec :: Spec
scriptTestsSpec = describe "script_tests.json of Bitcoin Cash Node" $ do
  it "gives the error of the node for each of the 1718 vectors" $ do
    tests <- readScriptTests
    length tests `shouldBe` 1718
    let wrong =
          [ (t.label, errorName (either Just (const Nothing) r))
          | t <- tests,
            let r = runScriptTest t t.flags,
            errorName (either Just (const Nothing) r) /= t.expected
          ]
    take 10 wrong `shouldBe` []
  it "keeps the result when one flag is removed from a passing vector or added to a failing one" $ do
    tests <- readScriptTests
    let bits = [ScriptFlags (2 ^ i) | i <- [0 .. 31 :: Int]]
        flippable = [b | b <- bits, b .&. unflippable == noFlags]
        wrong =
          [ (t.label, b)
          | t <- tests,
            let pass = t.expected == "OK",
            b <- flippable,
            let fs = withP2SH (if pass then t.flags .&. complement b else t.flags .|. b),
            fs /= t.flags,
            either (const False) (const True) (runScriptTest t fs) /= pass
          ]
    take 10 wrong `shouldBe` []

sigHashSpec :: Spec
sigHashSpec = describe "sighash.json of Bitcoin Cash Node" $
  it "gives both digests of the node for each of the 1000 vectors" $ do
    xs <- readTestFile "bchn_sighash.json" :: IO [A.Value]
    let vectors =
          [ v
          | x <- xs,
            Just v <- [A.decode (A.encode x) :: Maybe (T.Text, T.Text, Int, Integer, T.Text, T.Text)]
          ]
    length vectors `shouldBe` 1000
    forM_ vectors $ \(txHex, scriptHex, nIn, hashType, regular, old) -> do
      let tx = either error id (readTx txHex)
          code = fromMaybe (error "bad script") (decodeHex scriptHex)
          -- A limited context of the node: only the coin of the input is
          -- known, with no value and the script code as its script.
          coins =
            [ if i == nIn then TxOut 0 code else TxOut 0 B.empty
            | i <- [0 .. length tx.inputs - 1]
            ]
          ctx = fromMaybe (error "no context") (txContext tx coins)
          sh = fromIntegral (hashType `mod` 2 ^ (32 :: Int)) :: Word32
          digest f = encodeHex (B.reverse (runHash (fst (signatureHash ctx nIn code sh f))))
      unless (length ctx.coins == length tx.inputs) $ expectationFailure "coins"
      digest enableSigHashForkId `shouldBe` regular
      digest noFlags `shouldBe` old

-- | A transaction from hex.
readTx :: T.Text -> Either String Tx
readTx hex = maybe (Left "bad hex") (runGetS deserialize) (decodeHex hex)

-- | The bytes of a hash, in the order of the node's memory.
runHash :: Hash256 -> ByteString
runHash = runPutS . serialize
