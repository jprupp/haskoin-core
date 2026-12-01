{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The edges of the interpreter of Bitcoin Core that its test vectors do
-- not reach with an exact error: each limit at, below and above it, the
-- errors of Taproot and of the constant script code, the integer bounds of
-- script numbers, and @FindAndDelete@ (the cases of @script_tests.cpp@).
module Haskoin.Validation.BitcoinCore.InterpreterEdgeSpec (spec) where

import Control.Monad (forM_)
import Crypto.Secp256k1 (derivePubKey, exportXOnlyPubKey, msg, secKey, signSchnorr)
import Crypto.Secp256k1 qualified as Secp
import Data.Bits (xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Int (Int64)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word8)
import Haskoin.Crypto.Hash (Hash256 (..))
import Haskoin.Transaction.Common
import Haskoin.Transaction.Taproot (taprootOutputSecKey)
import Haskoin.Util.Helpers (decodeHex)
import Haskoin.Validation.BitcoinCore.Interpreter
import Haskoin.Validation.BitcoinCore.Interpreter.Number
import Haskoin.Validation.BitcoinCore.Interpreter.Script (findAndDelete, pushData)
import Haskoin.Validation.BitcoinCore.Interpreter.SigHash (schnorrSigHash)
import Haskoin.Validation.BitcoinCore.Interpreter.Signature (checkLowS, isValidSignatureEncoding, parseDerLax)
import Haskoin.Validation.BitcoinCore.Interpreter.Verify (tapleafHash, witnessSerializedSize)
import Haskoin.Validation.BitcoinCore.InterpreterSpec
  ( key0XOnly,
    orFail,
    parseCoreScript,
    singleLeafTaproot,
    spendContext,
  )
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck (choose, forAll)

spec :: Spec
spec = describe "Interpreter of Bitcoin Core, edges" $ do
  numberSpec
  signatureSpec
  findAndDeleteSpec
  limitSpec
  constScriptCodeSpec
  taprootSpec
  unknownErrorSpec

{- Helpers -}

script :: Text -> ByteString
script = either error id . parseCoreScript

hex :: Text -> ByteString
hex = fromMaybe (error "bad hex") . decodeHex

-- | Verify input 0 of a spend of an output with this script, worth 1000
-- satoshi, as the vectors of script_tests.json do.
spendWith :: ScriptFlags -> ByteString -> ByteString -> [ByteString] -> Either ScriptError ()
spendWith flags scriptSig scriptPubKey witness =
  case spendContext scriptPubKey 1000 scriptSig witness of
    Just ctx -> verifyScript flags ctx 0
    Nothing -> Left ErrUnknownError

-- | A legacy spend with no flags but P2SH.
bare :: ByteString -> ByteString -> Either ScriptError ()
bare = \sig pk -> spendWith (flagSet [VerifyP2SH]) sig pk []

{- Numbers -}

numberSpec :: Spec
numberSpec = describe "script numbers" $ do
  prop "reads back what it writes, up to five bytes" $
    forAll (choose (-(2 ^ (39 :: Int)) + 1, 2 ^ (39 :: Int) - 1)) $ \n ->
      decodeNum True NumSize5 (encodeNum n) `shouldBe` Right (n :: Int64)
  it "writes the bounds of four bytes in four bytes, and one more in five" $ do
    encodeNum 0x7fffffff `shouldBe` hex "ffffff7f"
    encodeNum (-0x7fffffff) `shouldBe` hex "ffffffff"
    encodeNum 0x80000000 `shouldBe` hex "0000008000"
    encodeNum (-0x80000000) `shouldBe` hex "0000008080"
    encodeNum 0 `shouldBe` B.empty
    encodeNum (-1) `shouldBe` hex "81"
    encodeNum 255 `shouldBe` hex "ff00"
  it "refuses a number longer than the limit, and one not minimal under MINIMALDATA" $ do
    decodeNum False NumSize4 (hex "0000008000") `shouldBe` Left ErrScriptNum
    decodeNum False NumSize5 (hex "0000008000") `shouldBe` Right 0x80000000
    decodeNum True NumSize4 (hex "00") `shouldBe` Left ErrScriptNum
    decodeNum True NumSize4 (hex "80") `shouldBe` Left ErrScriptNum
    decodeNum False NumSize4 (hex "80") `shouldBe` Right 0
    decodeNum True NumSize4 (hex "ff00") `shouldBe` Right 255
    decodeNum True NumSize4 (hex "0100") `shouldBe` Left ErrScriptNum
  it "clamps to 32 bits as getint does" $ do
    numToInt 0x80000000 `shouldBe` 0x7fffffff
    numToInt (-0x90000000) `shouldBe` (-0x80000000)
  it "takes a negative zero as false" $ do
    castToBool (hex "0080") `shouldBe` False
    castToBool (hex "8000") `shouldBe` True
    castToBool (hex "000000") `shouldBe` False
  it "adds past four bytes, and refuses the result as an operand" $ do
    bare B.empty (script "0x04 0xffffff7f 1ADD DROP 1") `shouldBe` Right ()
    bare B.empty (script "0x04 0xffffff7f 1ADD 1SUB DROP 1") `shouldBe` Left ErrScriptNum
  it "reads five bytes for CHECKLOCKTIMEVERIFY, and not six" $ do
    let cltv = flagSet [VerifyP2SH, VerifyCheckLockTimeVerify]
    spendWith cltv B.empty (script "0x05 0xffffffff7f CHECKLOCKTIMEVERIFY") []
      `shouldBe` Left ErrUnsatisfiedLockTime
    spendWith cltv B.empty (script "0x06 0xffffffffff00 CHECKLOCKTIMEVERIFY") []
      `shouldBe` Left ErrScriptNum
    spendWith cltv B.empty (script "0x05 0xffffffff80 CHECKLOCKTIMEVERIFY") []
      `shouldBe` Left ErrNegativeLockTime

{- Signatures -}

-- | A DER signature, without its hash type, of R 1 and an S of 32 bytes.
derWithS :: ByteString -> ByteString
derWithS sValue = B.pack [0x30, 0x25, 0x02, 0x01, 0x01, 0x02, 0x20] <> sValue

signatureSpec :: Spec
signatureSpec = describe "signatures" $ do
  it "takes an S of half the order as low, and one more as high" $ do
    let half =
          mconcat
            [ hex "7fffffffffffffffffffffffffffffff",
              hex "5d576e7357a4501ddfe92f46681b20a0"
            ]
        halfPlusOne =
          mconcat
            [ hex "7fffffffffffffffffffffffffffffff",
              hex "5d576e7357a4501ddfe92f46681b20a1"
            ]
    checkLowS (derWithS half) `shouldBe` True
    checkLowS (derWithS halfPlusOne) `shouldBe` False
  it "reads a value not below the order as zero, which is low" $ do
    let order =
          mconcat
            [ hex "00ffffffffffffffffffffffffffffff",
              hex "febaaedce6af48a03bbfd25e8cd0364141"
            ]
        sig = B.pack [0x30, 0x26, 0x02, 0x01, 0x01, 0x02, 0x21] <> order
    parseDerLax sig `shouldBe` Just (B.replicate 32 0, B.replicate 32 0)
    checkLowS sig `shouldBe` True
  it "reads lengths of several bytes, as the lax parser of the node does" $ do
    let sig = B.pack [0x30, 0x84, 0, 0, 0, 0, 0x02, 0x81, 0x01, 0x01, 0x02, 0x01, 0x02]
    parseDerLax sig `shouldBe` Just (B.replicate 31 0 <> B.singleton 1, B.replicate 31 0 <> B.singleton 2)
    isValidSignatureEncoding (sig <> B.singleton 1) `shouldBe` False

{- FindAndDelete -}

findAndDeleteSpec :: Spec
findAndDeleteSpec = describe "FindAndDelete" $
  it "gives the results of script_FindAndDelete of script_tests.cpp" $
    forM_ cases $ \(s, d, n, expected) ->
      findAndDelete (hex s) (hex d) `shouldBe` (n, hex expected)
  where
    cases :: [(Text, Text, Int, Text)]
    cases =
      [ ("5152", "", 0, "5152"),
        ("515253", "52", 1, "5153"),
        ("535153535453", "53", 4, "5154"),
        ("0302ff03", "0302ff03", 1, ""),
        ("0302ff030302ff03", "0302ff03", 2, ""),
        ("0302ff030302ff03", "02", 0, "0302ff030302ff03"),
        ("0302ff030302ff03", "ff", 0, "0302ff030302ff03"),
        ("0302ff030302ff03", "03", 2, "02ff0302ff03"),
        ("02feed5169", "feed51", 0, "02feed5169"),
        ("02feed5169", "02feed51", 1, "69"),
        ("516902feed5169", "feed51", 0, "516902feed5169"),
        ("516902feed5169", "02feed51", 1, "516969"),
        ("00005151", "0051", 1, "0051"),
        ("000051005151", "0051", 2, "0051"),
        ("0003feed", "03feed", 1, "00"),
        ("0003feed", "00", 1, "03feed")
      ]

{- Limits -}

limitSpec :: Spec
limitSpec = describe "limits" $ do
  it "pushes 520 bytes, and not 521" $ do
    bare (pushData (B.replicate 520 1)) (script "DROP 1") `shouldBe` Right ()
    bare (pushData (B.replicate 521 1)) (script "DROP 1") `shouldBe` Left ErrPushSize
  it "runs 201 opcodes, and not 202" $ do
    bare B.empty (B.replicate 201 0x61 <> script "1") `shouldBe` Right ()
    bare B.empty (B.replicate 202 0x61 <> script "1") `shouldBe` Left ErrOpCount
  it "counts the keys of a multisig in the opcodes" $ do
    let multisig = script "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 20 CHECKMULTISIG DROP"
    -- 9 multisigs of 20 keys and 18 opcodes: 198 opcodes, then 3 more
    bare B.empty (mconcat (replicate 9 multisig) <> B.replicate 3 0x61 <> script "1") `shouldBe` Right ()
    bare B.empty (mconcat (replicate 9 multisig) <> B.replicate 4 0x61 <> script "1")
      `shouldBe` Left ErrOpCount
  it "takes 20 keys in a multisig, and not 21" $ do
    bare B.empty (script "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 20 CHECKMULTISIG") `shouldBe` Right ()
    bare B.empty (script "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 21 CHECKMULTISIG")
      `shouldBe` Left ErrPubKeyCount
    bare B.empty (script "0 2 0 1 CHECKMULTISIG") `shouldBe` Left ErrSigCount
  it "runs a script of 10000 bytes, and not 10001" $ do
    let chunk = pushData (B.replicate 520 0) <> script "DROP"
        body = mconcat (replicate 19 chunk)
        filler n = B.replicate n 0x51
    B.length (body <> filler 44) `shouldBe` 10000
    bare B.empty (body <> filler 44) `shouldBe` Right ()
    bare B.empty (body <> filler 45) `shouldBe` Left ErrScriptSize
  it "holds 1000 items on both stacks, and not 1001" $ do
    bare B.empty (B.replicate 1000 0x51) `shouldBe` Right ()
    bare B.empty (B.replicate 1001 0x51) `shouldBe` Left ErrStackSize
    bare B.empty (script "1 TOALTSTACK" <> B.replicate 999 0x51) `shouldBe` Right ()
    bare B.empty (script "1 TOALTSTACK" <> B.replicate 1000 0x51) `shouldBe` Left ErrStackSize
  it "fails a cut push only when it is reached" $ do
    bare B.empty (script "1 RETURN 0x4c") `shouldBe` Left ErrOpReturn
    bare B.empty (script "1 0x4c") `shouldBe` Left ErrBadOpcode
    bare B.empty (script "1 0 IF 0x4d 0x01 ENDIF") `shouldBe` Left ErrBadOpcode

{- The constant script code -}

constScriptCodeSpec :: Spec
constScriptCodeSpec = describe "CONST_SCRIPTCODE" $ do
  let constFlags = flagSet [VerifyP2SH, VerifyConstScriptCode]
  it "refuses OP_CODESEPARATOR in a legacy script, run or not" $ do
    spendWith constFlags B.empty (script "CODESEPARATOR 1") [] `shouldBe` Left ErrOpCodeSeparator
    spendWith constFlags B.empty (script "0 IF CODESEPARATOR ENDIF 1") [] `shouldBe` Left ErrOpCodeSeparator
    bare B.empty (script "0 IF CODESEPARATOR ENDIF 1") `shouldBe` Right ()
  it "refuses a signature found in the script code" $ do
    let key = B.cons 0x02 key0XOnly
        pk = script "0x01 0x01 DROP" <> pushData key <> script "CHECKSIG"
    spendWith constFlags (pushData (B.singleton 1)) pk [] `shouldBe` Left ErrSigFindAndDelete
    bare (pushData (B.singleton 1)) pk `shouldBe` Left ErrEvalFalse

{- Taproot -}

-- | A script path spend of a tree of one leaf under key0, with the stack
-- items before the script and the control block.
tapscriptSpend :: ScriptFlags -> ByteString -> [ByteString] -> Either ScriptError ()
tapscriptSpend flags leafScript stack = tapSpendVersion flags 0xc0 leafScript stack

tapSpendVersion :: ScriptFlags -> Word8 -> ByteString -> [ByteString] -> Either ScriptError ()
tapSpendVersion flags version leafScript stack = case singleLeafTaproot version leafScript of
  Just (control, out) -> spendWith flags B.empty (B.pack [0x51, 0x20] <> out) (stack <> [leafScript, control])
  Nothing -> Left ErrUnknownError

-- | A checker that takes every Schnorr signature of the right size.
accepting :: Checker
accepting = nullChecker {checkSchnorr = \_ _ _ _ -> Right ()}

-- | The secret key 1, and the key path output key it gives.
keyPathKeys :: Maybe (Secp.SecKey, ByteString)
keyPathKeys = do
  internal <- secKey (B.replicate 31 0 <> B.singleton 1)
  tweaked <- taprootOutputSecKey internal Nothing
  return (tweaked, exportXOnlyPubKey (derivePubKey tweaked))

hashBytes :: Hash256 -> ByteString
hashBytes h = fromShort h.get

taprootSpec :: Spec
taprootSpec = describe "Taproot" $ do
  it "refuses OP_CHECKMULTISIG in a tapscript" $
    tapscriptSpend consensusFlags (script "0 0 0 CHECKMULTISIG") [] `shouldBe` Left ErrTapscriptCheckMultiSig
  it "refuses an argument of OP_IF that is not minimal in a tapscript, without a flag" $ do
    tapscriptSpend consensusFlags (script "IF 1 ENDIF") [hex "02"] `shouldBe` Left ErrTapscriptMinimalIf
    tapscriptSpend consensusFlags (script "IF 1 ENDIF") [hex "01"] `shouldBe` Right ()
  it "refuses an empty public key, and discourages one of unknown type" $ do
    let unknownKey = pushData (B.replicate 33 1) <> script "CHECKSIG"
    tapscriptSpend consensusFlags (script "0 CHECKSIG") [B.empty] `shouldBe` Left ErrTapscriptEmptyPubKey
    tapscriptSpend consensusFlags unknownKey [hex "01"] `shouldBe` Right ()
    tapscriptSpend standardFlags unknownKey [hex "01"] `shouldBe` Left ErrDiscourageUpgradablePubKeyType
  it "succeeds at an OP_SUCCESSx before a cut push, and discourages it" $ do
    tapscriptSpend consensusFlags (hex "504c") [] `shouldBe` Right ()
    tapscriptSpend standardFlags (hex "504c") [] `shouldBe` Left ErrDiscourageOpSuccess
    tapscriptSpend consensusFlags (hex "4c0550") [] `shouldBe` Left ErrBadOpcode
  it "discourages an unknown leaf version" $ do
    tapSpendVersion consensusFlags 0xc2 (script "RETURN") [] `shouldBe` Right ()
    tapSpendVersion standardFlags 0xc2 (script "RETURN") [] `shouldBe` Left ErrDiscourageUpgradableTaprootVersion
  it "refuses a control block of a wrong size or a wrong parity" $ do
    let leafScript = script "1"
        (control, out) = orFail "(control, out)" (singleLeafTaproot 0xc0 leafScript)
        spk = B.pack [0x51, 0x20] <> out
        flipped = B.cons (fromMaybe 0 (B.indexMaybe control 0) `xor` 1) (B.drop 1 control)
    spendWith consensusFlags B.empty spk [leafScript, control <> B.singleton 0]
      `shouldBe` Left ErrTaprootWrongControlSize
    spendWith consensusFlags B.empty spk [leafScript, flipped] `shouldBe` Left ErrWitnessProgramMismatch
    spendWith consensusFlags B.empty spk [] `shouldBe` Left ErrWitnessProgramWitnessEmpty
    spendWith (flagSet [VerifyP2SH, VerifyWitness]) B.empty spk [leafScript, flipped] `shouldBe` Right ()
  it "checks the size and the hash type of a Schnorr signature before the signature" $ do
    let (_, out) = orFail "(_, out)" (keyPathKeys)
        spk = B.pack [0x51, 0x20] <> out
    spendWith consensusFlags B.empty spk [B.replicate 63 1] `shouldBe` Left ErrSchnorrSigSize
    spendWith consensusFlags B.empty spk [B.replicate 66 1] `shouldBe` Left ErrSchnorrSigSize
    spendWith consensusFlags B.empty spk [B.replicate 64 1 <> hex "00"] `shouldBe` Left ErrSchnorrSigHashType
    spendWith consensusFlags B.empty spk [B.replicate 64 1 <> hex "04"] `shouldBe` Left ErrSchnorrSigHashType
    spendWith consensusFlags B.empty spk [B.replicate 64 1] `shouldBe` Left ErrSchnorrSig
  it "verifies a key path signature that commits to the annex, and not without it" $ do
    let (tweaked, out) = orFail "(tweaked, out)" (keyPathKeys)
        spk = B.pack [0x51, 0x20] <> out
        annex = hex "50aa"
        ctx0 = orFail "ctx0" (spendContext spk 1000 B.empty [])
        digest = orFail "digest" (schnorrSigHash ctx0 0 0 (Just annex) Nothing)
        m = orFail "m" (msg (hashBytes digest))
        sig = (signSchnorr tweaked m).get
    spendWith consensusFlags B.empty spk [sig, annex] `shouldBe` Right ()
    spendWith consensusFlags B.empty spk [sig] `shouldBe` Left ErrSchnorrSig
  it "commits to the position of the last OP_CODESEPARATOR in a tapscript" $ do
    let internal = orFail "internal" (secKey (B.replicate 31 0 <> B.singleton 1))
        leafScript = script "CODESEPARATOR" <> pushData key0XOnly <> script "CHECKSIG"
        (_, out) = orFail "(_, out)" (singleLeafTaproot 0xc0 leafScript)
        spk = B.pack [0x51, 0x20] <> out
        ctx0 = orFail "ctx0" (spendContext spk 1000 B.empty [])
        leaf = tapleafHash 0xc0 leafScript
        sign pos =
          let digest = orFail "digest" (schnorrSigHash ctx0 0 0 Nothing (Just (leaf, pos)))
              m = orFail "m" (msg (hashBytes digest))
           in (signSchnorr internal m).get
    tapscriptSpend consensusFlags leafScript [sign 0] `shouldBe` Right ()
    tapscriptSpend consensusFlags leafScript [sign 0xffffffff] `shouldBe` Left ErrSchnorrSig
  it "spends the budget of signature checks at the limit, and not past it" $
    -- n checks of a signature of 64 bytes cost 50 each; the budget is the
    -- size of the witness and 50
    forM_ [1 .. 60 :: Int] $ \n -> do
      let check = script "DUP" <> pushData key0XOnly <> script "CHECKSIGVERIFY"
          leafScript = mconcat (replicate n check) <> script "DROP 1"
          sig = B.replicate 64 7
          (control, out) = orFail "(control, out)" (singleLeafTaproot 0xc0 leafScript)
          witness = [sig, leafScript, control]
          budget = witnessSerializedSize witness + 50
          expected
            | fromIntegral n * 50 > budget = Left ErrTapscriptValidationWeight
            | otherwise = Right ()
      verifyScriptWith consensusFlags accepting B.empty (B.pack [0x51, 0x20] <> out) witness
        `shouldBe` expected

{- The errors of the node's assertions -}

unknownErrorSpec :: Spec
unknownErrorSpec = describe "where the node would abort" $ do
  it "refuses an index that is not that of an input" $ do
    let ctx = orFail "ctx" (spendContext (script "1") 1000 B.empty [])
    verifyScript consensusFlags ctx 1 `shouldBe` Left ErrUnknownError
    verifyScript consensusFlags ctx (-1) `shouldBe` Left ErrUnknownError
  it "refuses WITNESS without P2SH, and CLEANSTACK without both" $ do
    spendWith (flagSet [VerifyWitness]) B.empty (script "1") [] `shouldBe` Left ErrUnknownError
    spendWith (flagSet [VerifyP2SH, VerifyCleanStack]) B.empty (script "1") [] `shouldBe` Left ErrUnknownError
  it "runs no script for the key path version" $
    evalScript noFlags nullChecker SigTaproot emptyExecData [] (script "1")
      `shouldBe` Left ErrUnknownError
  it "gives the message of the node for each error" $ do
    scriptErrorString ErrEvalFalse
      `shouldBe` "Script evaluated without error but finished with a false/empty top stack element"
    scriptErrorString ErrUnknownError `shouldBe` "unknown error"
  it "builds no context without one spent output per input" $ do
    let t = Tx 1 [TxIn nullOutPoint B.empty 0] [] [] 0
    fmap (const ()) (txContext t []) `shouldBe` Nothing
    fmap (const ()) (txContext t [TxOut 0 B.empty]) `shouldBe` Just ()
  it "gives the size of a witness as the node writes it" $
    witnessSerializedSize [B.replicate 300 0, B.empty] `shouldBe` (1 + 3 + 300 + 1)
