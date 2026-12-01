{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The edges of the interpreter of Bitcoin Cash that the vectors of the
-- node do not pin down one by one: each limit at the limit, one below and
-- one above, and every error the interpreter can return, reached at least
-- once.
module Haskoin.Validation.BitcoinCashNode.EdgeSpec (spec) where

import Control.Monad (forM_)
import Data.Bits (complement, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Maybe (fromMaybe)
import Data.Set qualified as Set
import Haskoin.Transaction.Common
import Haskoin.Validation.BitcoinCashNode.Interpreter
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
import Haskoin.Validation.BitcoinCashNode.Interpreter.Number (encodeNumber)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Script (pushDataScript)
import Haskoin.Validation.BitcoinCashNode.InterpreterSpec (creditingTx, parseScript, spendingTx)
import Test.Hspec

spec :: Spec
spec = do
  describe "each error of the interpreter" $ do
    forM_ errorCases $ \(name, flags, sig, spk, err) ->
      it name $ verify flags sig spk `shouldBe` Left err
    it "reaches every error but those that need no context or are not the interpreter's" $ do
      let reached = Set.fromList [e | (_, _, _, _, e) <- errorCases]
          unreachable =
            Set.fromList [ErrContextNotPresent, ErrLimitedContextNoSiblingInfo, ErrSigChecksLimitExceeded]
          everything = Set.fromList [minBound .. maxBound]
      Set.difference everything (Set.union reached unreachable) `shouldBe` Set.empty
  describe "each limit at the limit, one below and one above" $ do
    it "takes 1000 items on the stacks and the table of functions, and not 1001" $ do
      evalOnly blockFlags (pushes 1000) `shouldSatisfy` isRightWith 1000
      evalOnly blockFlags (pushes 1001) `shouldBe` Left ErrStackSize
      -- 999 items and one function is 1000: fine; 1000 items and one
      -- function is too many
      evalOnly blockFlags ("0x51 0x51 DEFINE " <> pushes 999) `shouldSatisfy` isRightWith 999
      evalOnly blockFlags ("0x51 0x51 DEFINE " <> pushes 1000) `shouldBe` Left ErrStackSize
    it "pushes 10,000 bytes and not 10,001" $ do
      evalOnly blockFlags (pushBytes 5000 <> " DUP CAT") `shouldSatisfy` isRightWith 1
      evalOnly blockFlags (pushBytes 5000 <> " DUP CAT 0x51 CAT") `shouldBe` Left ErrPushSize
    it "runs a script of 10,000 bytes and not 10,001" $ do
      -- a push of 9997 bytes takes 3 bytes more
      evalOnly blockFlags (pushBytes 9997) `shouldSatisfy` isRightWith 1
      evalOnly blockFlags (pushBytes 9998) `shouldBe` Left ErrScriptSize
    it "takes a function identifier of 7 bytes and not 8" $ do
      evalOnly blockFlags "0x51 0x07 0x01020304050607 DEFINE" `shouldSatisfy` isRightWith 0
      evalOnly blockFlags "0x51 0x08 0x0102030405060708 DEFINE" `shouldBe` Left ErrInvalidFunctionIdentifier
    it "nests 100 conditions and loops, with calls, and not 101" $ do
      evalOnly blockFlags (nested 100) `shouldSatisfy` isRightWith 0
      evalOnly blockFlags (nested 101) `shouldBe` Left ErrControlStackDepth
      evalOnly blockFlags (loops 100) `shouldSatisfy` isRightWith 0
      evalOnly blockFlags (loops 101) `shouldBe` Left ErrControlStackDepth
      -- a call counts as one level, and the conditions open in its caller
      evalOnly blockFlags (callIn 99) `shouldSatisfy` isRightWith 0
      evalOnly blockFlags (callIn 100) `shouldBe` Left ErrControlStackDepth
    it "nests 100 conditions in upgrade 11, and not 101" $ do
      evalOnly may2025 (nested 100) `shouldSatisfy` isRightWith 0
      evalOnly may2025 (nested 101) `shouldBe` Left ErrConditionalStackDepth
    it "runs 201 operations before upgrade 11, and not 202" $ do
      evalOnly legacy (nops 201) `shouldSatisfy` isRightWith 0
      evalOnly legacy (nops 202) `shouldBe` Left ErrOpCount
      -- the keys of a multisig count as operations
      evalOnly legacy (nops 200 <> "0x00 0x00 0x51 " <> generator <> " 0x51 CHECKMULTISIG") `shouldBe` Left ErrOpCount
      evalOnly legacy (nops 199 <> "0x00 0x00 0x51 " <> generator <> " 0x51 CHECKMULTISIG")
        `shouldSatisfy` isRightWith 1
    it "takes 20 keys in a multisig and not 21" $ do
      evalOnly blockFlags ("0x00 0x00 " <> keys 20 <> " 0x01 0x14 CHECKMULTISIG") `shouldSatisfy` isRightWith 1
      evalOnly blockFlags ("0x00 0x00 " <> keys 21 <> " 0x01 0x15 CHECKMULTISIG") `shouldBe` Left ErrPubkeyCount
    it "spends the operation cost of an input up to its budget and not over it" $ do
      -- An empty input script gives 41 * 800 = 32800; 326 opcodes and a
      -- push of 100 bytes cost 32600 + 100 + 100.
      verify blockFlags "" (nops 326 <> pushBytes 100) `shouldSatisfy` isRight
      verify blockFlags "" (nops 326 <> pushBytes 101) `shouldBe` Left ErrOpCost
    it "hashes up to the budget of an input in relay and not over it" $ do
      -- 41 / 2 = 20 iterations in relay for an empty input script
      let hashes n = pushBytes 32 <> B.concat (replicate n " SHA256")
      verify standardFlags "" (hashes 20) `shouldSatisfy` isRight
      verify standardFlags "" (hashes 21) `shouldBe` Left ErrTooManyHashIters
      verify blockFlags "" (hashes 21) `shouldSatisfy` isRight
    it "limits the SigChecks of an input by the size of its input script" $ do
      let sigs n = B.concat (replicate n (" " <> schnorrZeros <> " 0x00 " <> generator <> " CHECKDATASIG DROP"))
          flags = (blockFlags .|. verifyInputSigChecks) .&. complement verifyNullFail
      -- three checks need 3 * 43 - 60 = 69 bytes of input script, and
      -- 78,000 of the budget, which 68 bytes already give
      verify flags (pushBytes 68) (sigs 3 <> " DROP 0x51") `shouldSatisfy` isRight
      verify flags (pushBytes 67) (sigs 3 <> " DROP 0x51") `shouldBe` Left ErrInputSigChecks
    it "takes an S of half the order as low, and one more as high" $ do
      verify blockFlags "" (derSig halfOrder <> " " <> generator <> " CHECKSIG") `shouldBe` Left ErrSigNullFail
      verify blockFlags "" (derSig (halfOrder + 1) <> " " <> generator <> " CHECKSIG") `shouldBe` Left ErrSigHighS
    it "takes a lock time up to that of the transaction, and not one more" $ do
      let locked n = verifyScript blockFlags (lockedContext n) 0
      locked 100 `shouldSatisfy` isRight
      locked 101 `shouldBe` Left ErrUnsatisfiedLocktime
    it "signs the token prefix of a coin only with tokens on" $ do
      let spk = B.pack [0x51]
          prefix = B.pack ([0xef] <> replicate 32 7 <> [0x10, 0x05])
          tx = spendingTx B.empty (creditingTx spk 0)
          ctxWith coin = fromMaybe (error "context") (txContext tx [TxOut 0 coin])
          digest ctx f = fst (signatureHash ctx 0 spk 0x41 f)
          forkId = enableSigHashForkId
      digest (ctxWith (prefix <> spk)) forkId `shouldBe` digest (ctxWith spk) forkId
      digest (ctxWith (prefix <> spk)) (forkId .|. enableTokens) `shouldNotBe` digest (ctxWith spk) forkId
  where
    isRightWith n r = either (const False) ((== n) . length) r
    isRight = either (const False) (const True)

-- | The flags of upgrade 11 only, of a block.
may2025 :: ScriptFlags
may2025 = blockFlags .&. complement enableMay2026

-- | The flags of a block before upgrade 11.
legacy :: ScriptFlags
legacy = blockFlags .&. complement (enableMay2025 .|. enableMay2026)

-- | Verify a spend of a coin with a locking script, in a transaction of one
-- input and lock time 0, both scripts in the notation of the vectors.
verify :: ScriptFlags -> ByteString -> ByteString -> Either ScriptError ScriptMetrics
verify flags sig spk = verifyScript flags (spendContext (script sig) (script spk)) 0

-- | Run a locking script alone on an empty stack, with the budget of an
-- empty input script times 100, and give the stack.
evalOnly :: ScriptFlags -> ByteString -> Either ScriptError [ByteString]
evalOnly flags spk =
  fst <$> evalScript flags (spendContext B.empty code) 0 metrics [] code
  where
    code = script spk
    metrics = ScriptMetrics 0 0 0 (Just (ScriptLimits 3280000 2000))

spendContext :: ByteString -> ByteString -> TxContext
spendContext sig spk =
  fromMaybe (error "context") (txContext (spendingTx sig (creditingTx spk 0)) [TxOut 0 spk])

-- | A script in the notation of the vectors, or raw bytes as they are
-- when they do not read as text.
script :: ByteString -> ByteString
script s
  | B.all (\c -> c >= 0x20 && c < 0x7f) s = parseScript (map (toEnum . fromIntegral) (B.unpack s))
  | otherwise = s

nops :: Int -> ByteString
nops n = B.concat (replicate n "NOP ")

pushes :: Int -> ByteString
pushes n = B.concat (replicate n "0x51 ")

-- | A push of so many bytes of 0x01, in the notation of the vectors.
pushBytes :: Int -> ByteString
pushBytes n = hexWord (pushDataScript (B.replicate n 1))

hexWord :: ByteString -> ByteString
hexWord b = "0x" <> B.concatMap (\w -> hexByte w) b
  where
    hexByte w = B.pack [digit (w `div` 16), digit (w `mod` 16)]
    digit d = if d < 10 then 0x30 + d else 0x61 + d - 10

nested :: Int -> ByteString
nested n = B.concat (replicate n "0x51 IF ") <> B.concat (replicate n "ENDIF ")

loops :: Int -> ByteString
loops n = B.concat (replicate n "BEGIN ") <> B.concat (replicate n "0x51 UNTIL ")

-- | A call of an empty function from inside so many conditions.
callIn :: Int -> ByteString
callIn n =
  "0x00 0x00 DEFINE "
    <> B.concat (replicate n "0x51 IF ")
    <> "0x00 INVOKE "
    <> B.concat (replicate n "ENDIF ")

-- | So many compressed keys of the generator.
keys :: Int -> ByteString
keys n = B.intercalate " " (replicate n generator)

generator :: ByteString
generator = "0x21 0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

-- | A Schnorr signature of zeros: well formed, and false.
schnorrZeros :: ByteString
schnorrZeros = hexWord (pushDataScript (B.replicate 64 0))

-- | A signature in strict DER, with r = 1 and s = n - 1, which is high.
highS :: ByteString
highS =
  hexWord . pushDataScript $
    B.pack [0x30, 0x26, 0x02, 0x01, 0x01, 0x02, 0x21, 0x00]
      <> B.pack
        [ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
          0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
          0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
          0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x40
        ]
      <> B.singleton 0x41

-- | A signature in strict DER with r = s = 1 and a hash type.
lowSig :: Word -> ByteString
lowSig hashType =
  hexWord (pushDataScript (B.pack [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, fromIntegral hashType]))

-- | Half the order of the curve.
halfOrder :: Integer
halfOrder = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0

-- | A strict DER signature with r = 1 and the given s of 32 bytes, with
-- the hash type 0x41.
derSig :: Integer -> ByteString
derSig s =
  hexWord . pushDataScript $
    B.pack [0x30, 0x25, 0x02, 0x01, 0x01, 0x02, 0x20] <> bytes32 s <> B.singleton 0x41
  where
    bytes32 n = B.pack [fromIntegral (n `div` (256 ^ i)) | i <- [31, 30 .. 0 :: Int]]

-- | A spend of a coin locked with @<n> CHECKLOCKTIMEVERIFY@ by a
-- transaction with lock time 100 and an input that is not final.
lockedContext :: Integer -> TxContext
lockedContext n =
  fromMaybe (error "context") (txContext tx [TxOut 0 spk])
  where
    spk = parseScript (show n) <> parseScript "CHECKLOCKTIMEVERIFY"
    credit = creditingTx spk 0
    spend = spendingTx B.empty credit
    tx = spend {locktime = 100, inputs = [i {sequence = 0} | i <- spend.inputs]}

errorCases :: [(String, ScriptFlags, ByteString, ByteString, ScriptError)]
errorCases =
  [ ("shifts without big integers", blockFlags .&. complement enableMay2025, "", "0x51 0x51 LSHIFTNUM", ErrUnknown),
    ("ends on false", blockFlags, "", "0x00", ErrEvalFalse),
    ("returns", blockFlags, "", "RETURN", ErrOpReturn),
    ("runs too big a script", blockFlags, "", pushBytes 9998, ErrScriptSize),
    ("pushes too much", blockFlags, "", pushBytes 5001 <> " DUP CAT", ErrPushSize),
    ("runs too many operations", legacy, "", nops 202, ErrOpCount),
    ("fills the stack", blockFlags, pushBytes 100, pushes 1000, ErrStackSize),
    ("counts too many signatures", blockFlags, "", "0x00 0x52 " <> generator <> " 0x51 CHECKMULTISIG", ErrSigCount),
    ("counts too many keys", blockFlags, "", "0x01 0x15 CHECKMULTISIG", ErrPubkeyCount),
    ( "checks too many signatures for its size",
      (blockFlags .|. verifyInputSigChecks) .&. complement verifyNullFail,
      pushBytes 67,
      B.concat (replicate 3 (" " <> schnorrZeros <> " 0x00 " <> generator <> " CHECKDATASIG DROP")) <> " DROP 0x51",
      ErrInputSigChecks
    ),
    ("ands strings of two sizes", blockFlags, "", "0x51 0x02 0x0000 AND", ErrInvalidOperandSize),
    ( "reads a lock time of 6 bytes",
      blockFlags,
      "",
      "0x06 0x010000000000 CHECKLOCKTIMEVERIFY",
      ErrInvalidNumberRange32Bit
    ),
    ("cannot encode a number in one byte", blockFlags, "", "0x02 0xff00 0x51 NUM2BIN", ErrImpossibleEncoding),
    ("splits past the end", blockFlags, "", "0x00 0x51 SPLIT", ErrInvalidSplitRange),
    ( "sets a bit for no signature",
      blockFlags,
      "",
      "0x51 0x00 " <> generator <> " 0x51 CHECKMULTISIG",
      ErrInvalidBitCount
    ),
    ("fails a verify", blockFlags, "", "0x00 VERIFY", ErrVerify),
    ("fails an equal verify", blockFlags, "", "0x51 0x52 EQUALVERIFY", ErrEqualVerify),
    ( "fails a multisig verify",
      blockFlags,
      "",
      "0x00 0x00 0x51 " <> generator <> " 0x51 CHECKMULTISIGVERIFY",
      ErrCheckMultiSigVerify
    ),
    ("fails a checksig verify", blockFlags, "", "0x00 " <> generator <> " CHECKSIGVERIFY", ErrCheckSigVerify),
    ( "fails a datasig verify",
      blockFlags,
      "",
      "0x00 0x00 " <> generator <> " CHECKDATASIGVERIFY",
      ErrCheckDataSigVerify
    ),
    ("fails a numequal verify", blockFlags, "", "0x51 0x52 NUMEQUALVERIFY", ErrNumEqualVerify),
    ("runs OP_VER", blockFlags, "", "0x51 VER", ErrBadOpcode),
    ("inverts before upgrade 12", may2025, "", "0x51 INVERT", ErrDisabledOpcode),
    ("drops from nothing", blockFlags, "", "DROP", ErrInvalidStackOperation),
    ("takes from no alternate stack", blockFlags, "", "FROMALTSTACK", ErrInvalidAltstackOperation),
    ("ends an IF never opened", blockFlags, "", "ENDIF", ErrUnbalancedConditional),
    ("ends a loop never begun", blockFlags, "", "0x51 UNTIL", ErrUnbalancedControlFlow),
    ("divides by zero", blockFlags, "", "0x51 0x00 DIV", ErrDivByZero),
    ("takes a remainder by zero", blockFlags, "", "0x51 0x00 MOD", ErrModByZero),
    ( "has a field of bits of 2 bytes",
      blockFlags,
      "",
      "0x02 0x0100 0x00 " <> generator <> " 0x51 CHECKMULTISIG",
      ErrInvalidBitfieldSize
    ),
    ( "sets a bit past the keys",
      blockFlags,
      "",
      "0x52 0x00 " <> generator <> " 0x51 CHECKMULTISIG",
      ErrInvalidBitRange
    ),
    ("locks to a negative time", blockFlags, "", "0x4f CHECKLOCKTIMEVERIFY", ErrNegativeLocktime),
    ("locks to a later block", blockFlags, "", "0x51 CHECKLOCKTIMEVERIFY", ErrUnsatisfiedLocktime),
    ("signs with hash type 0", blockFlags, "", lowSig 0x00 <> " " <> generator <> " CHECKSIG", ErrSigHashtype),
    ("signs in loose DER", blockFlags, "", "0x02 0x3000 " <> generator <> " CHECKSIG", ErrSigDer),
    ("pushes 1 with a push of data", blockFlags, "", "0x01 0x01", ErrMinimalData),
    ("runs a NOP in its input script", blockFlags, "NOP", "0x51", ErrSigPushOnly),
    ("signs with a high S", blockFlags, "", highS <> " " <> generator <> " CHECKSIG", ErrSigHighS),
    ("gives a key of 5 bytes", blockFlags, "", "0x00 0x05 0x0102030405 CHECKSIG", ErrPubkeyType),
    ("leaves two items", blockFlags, "", "0x51 0x51", ErrCleanStack),
    ("branches on 2", blockFlags .|. verifyMinimalIf, "", "0x52 IF 0x51 ENDIF", ErrMinimalIf),
    ( "fails a signature that is not empty",
      blockFlags,
      "",
      hexWord (pushDataScript (B.replicate 64 0 <> "\x41")) <> " " <> generator <> " CHECKSIG",
      ErrSigNullFail
    ),
    ("reads 1 in two bytes", blockFlags, "", "0x02 0x0100 1ADD", ErrMinimalNum),
    ( "gives a Schnorr signature to a legacy multisig",
      blockFlags,
      "",
      "0x00 "
        <> hexWord (pushDataScript (B.replicate 64 0 <> "\x41"))
        <> " 0x51 "
        <> generator
        <> " 0x51 CHECKMULTISIG",
      ErrSigBadLength
    ),
    ( "gives ECDSA to a Schnorr multisig",
      blockFlags,
      "",
      "0x51 " <> lowSig 0x41 <> " 0x51 " <> generator <> " 0x51 CHECKMULTISIG",
      ErrSigNonSchnorr
    ),
    ("runs OP_NOP1 in relay", standardFlags, "", "NOP1 0x51", ErrDiscourageUpgradableNops),
    ( "signs with FORKID where it is not on",
      verifyStrictEnc,
      "",
      lowSig 0x41 <> " " <> generator <> " CHECKSIG",
      ErrIllegalForkId
    ),
    ("signs without FORKID", blockFlags, "", lowSig 0x01 <> " " <> generator <> " CHECKSIG", ErrMustUseForkId),
    ("adds 1 to 2^63 - 1 before upgrade 11", legacy, "", "0x08 0xffffffffffffff7f 1ADD", ErrInvalidNumberRange64Bit),
    ("reads the coin of input 1", blockFlags, "", "0x51 UTXOVALUE", ErrInvalidTxInputIndex),
    ("reads output 5", blockFlags, "", "0x55 OUTPUTVALUE", ErrInvalidTxOutputIndex),
    ("loops for ever", blockFlags, "", "BEGIN 0x00 UNTIL", ErrOpCost),
    ( "hashes too much in relay",
      standardFlags,
      "",
      pushBytes 32 <> B.concat (replicate 21 " SHA256"),
      ErrTooManyHashIters
    ),
    ("nests 101 conditions in upgrade 11", may2025, "", nested 101, ErrConditionalStackDepth),
    ("shifts 1 out of range", blockFlags, "", "0x51 0x03 0x7f3801 LSHIFTNUM", ErrInvalidNumberRangeBigInt),
    ("nests 101 conditions in upgrade 12", blockFlags, "", nested 101, ErrControlStackDepth),
    ( "names a function with 8 bytes",
      blockFlags,
      "",
      "0x51 0x08 0x0102030405060708 DEFINE",
      ErrInvalidFunctionIdentifier
    ),
    ("defines a function twice", blockFlags, "", "0x51 0x51 DEFINE 0x51 0x51 DEFINE", ErrFunctionOverwriteDisallowed),
    ("calls no function", blockFlags, "", "0x51 INVOKE", ErrInvokedUndefinedFunction),
    ("shifts by -1", blockFlags, "", "0x51 0x4f LSHIFTBIN", ErrInvalidBitShift)
  ]
  where
    _unused = encodeNumber
