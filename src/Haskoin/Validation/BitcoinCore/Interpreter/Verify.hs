{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter.Verify
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The verification of one input: @VerifyScript@, @VerifyWitnessProgram@
-- and @ExecuteWitnessScript@ of @script\/interpreter.cpp@ in Bitcoin Core,
-- and the signature checker of a transaction
-- (@GenericTransactionSignatureChecker@).
--
-- 'verifyScript' is the entry point: an input of a transaction, with the
-- output it spends, is valid under a set of flags when it returns
-- 'Right'. It runs the input script, then the output script on the stack
-- it left, then, as the output asks, the redeem script of P2SH, the
-- witness program of version 0 (P2WPKH, P2WSH) or the Taproot output (key
-- path, or script path with a tapscript), nested in P2SH where allowed.
-- 'verifyScriptWith' is the same with a t'Checker' of your own, for tests.
module Haskoin.Validation.BitcoinCore.Interpreter.Verify
  ( verifyScript,
    verifyScriptWith,
    txChecker,
    tapleafHash,
    tapbranchHash,
    witnessSerializedSize,
  )
where

import Control.Monad (when)
import Crypto.Hash (Digest, SHA256)
import Crypto.Secp256k1
  ( exportXOnlyPubKey,
    importXOnlyPubKey,
    msg,
    schnorrSig,
    tweak,
    tweakAddXOnlyPubKey,
    verifySchnorr,
  )
import Data.Bits ((.&.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Bytes.Put (runPutS)
import Data.Int (Int64)
import Data.Maybe (fromMaybe)
import Data.Word (Word8)
import Data.Sequence (pattern Empty, pattern (:|>))
import Data.Sequence qualified as Seq
import Haskoin.Crypto.Hash (Hash256, sha256)
import Haskoin.Network.Common (putVarInt)
import Haskoin.Transaction.Common (Tx (..), TxIn (..), TxOut (..), WitnessStack)
import Haskoin.Transaction.Taproot (keyParity, leafHashBytes)
import Haskoin.Validation.BitcoinCore.Interpreter.Error (ScriptError (..))
import Haskoin.Validation.BitcoinCore.Interpreter.Eval
import Haskoin.Validation.BitcoinCore.Interpreter.Flags
import Haskoin.Validation.BitcoinCore.Interpreter.Number (castToBool)
import Haskoin.Validation.BitcoinCore.Interpreter.Script
import Haskoin.Validation.BitcoinCore.Interpreter.SigHash
import Haskoin.Validation.BitcoinCore.Interpreter.Signature

-- | Verify input @i@ of the transaction of a context: its input script
-- and its witness against the output script it spends, under a set of
-- flags. This is @VerifyScript@ with the checker of the transaction, as
-- @CheckInputScripts@ of the node calls it.
--
-- Use 'consensusFlags' to know whether a block may hold the input, and
-- 'standardFlags' to know whether a node relays it. An index that is not
-- that of an input gives 'ErrUnknownError'.
verifyScript :: ScriptFlags -> TxContext -> Int -> Either ScriptError ()
verifyScript flags ctx i = case (contextInput ctx i, contextSpent ctx i, contextWitness ctx i) of
  (Just input, Just coin, Just witness) ->
    verifyScriptWith flags (checkerFor ctx i input coin) input.script coin.script witness
  _ -> Left ErrUnknownError

-- | @VerifyScript@ with a checker of your own: the input script, the
-- output script and the witness of an input.
--
-- The node aborts on two combinations of flags: CLEANSTACK without both
-- P2SH and WITNESS, and WITNESS without P2SH, when its checks reach them.
-- This function refuses them at once with 'ErrUnknownError'.
verifyScriptWith ::
  ScriptFlags ->
  Checker ->
  -- | input script
  ByteString ->
  -- | output script
  ByteString ->
  WitnessStack ->
  Either ScriptError ()
verifyScriptWith flags checker scriptSig scriptPubKey witness = do
  when badFlags $ Left ErrUnknownError
  when (hasFlag VerifySigPushOnly flags && not (isPushOnly scriptSig)) $ Left ErrSigPushOnly
  -- The input script and the output script run one after the other on
  -- the same stack, not joined into one script (CVE-2010-5141)
  stack <- runBase Seq.empty scriptSig
  let stackCopy = stack
  stack1 <- runBase stack scriptPubKey
  checkTop stack1
  -- A witness program in the output itself
  (stack2, hadWitness1) <-
    case isWitnessProgram scriptPubKey of
      Just (version, program) | hasFlag VerifyWitness flags -> do
        when (not (B.null scriptSig)) $ Left ErrWitnessMalleated
        verifyWitnessProgram flags checker witness version program False
        -- The stack is cut to one item, which passes CLEANSTACK
        return (Seq.take 1 stack1, True)
      _ -> return (stack1, False)
  -- P2SH
  (stack3, hadWitness) <-
    if hasFlag VerifyP2SH flags && isPayToScriptHash scriptPubKey
      then do
        when (not (isPushOnly scriptSig)) $ Left ErrSigPushOnly
        case stackCopy of
          -- Cannot be empty: the output script needed an item to pass
          Empty -> Left ErrUnknownError
          rest :|> redeemScript -> do
            stack' <- runBase rest redeemScript
            checkTop stack'
            case isWitnessProgram redeemScript of
              Just (version, program) | hasFlag VerifyWitness flags -> do
                when (scriptSig /= pushData redeemScript) $ Left ErrWitnessMalleatedP2SH
                verifyWitnessProgram flags checker witness version program True
                return (Seq.take 1 stack', True)
              _ -> return (stack', hadWitness1)
      else return (stack2, hadWitness1)
  when (hasFlag VerifyCleanStack flags && Seq.length stack3 /= 1) $ Left ErrCleanStack
  when (hasFlag VerifyWitness flags && not hadWitness && not (null witness)) $
    Left ErrWitnessUnexpected
  return ()
  where
    badFlags =
      (hasFlag VerifyCleanStack flags && not (hasFlag VerifyP2SH flags && hasFlag VerifyWitness flags))
        || (hasFlag VerifyWitness flags && not (hasFlag VerifyP2SH flags))
    runBase stack script =
      fst <$> evalScriptSeq flags checker SigBase emptyExecData stack script
    checkTop stack = case stack of
      _ :|> top | castToBool top -> Right ()
      _ -> Left ErrEvalFalse

-- | @VerifyWitnessProgram@: a witness program of a version, from an output
-- script or nested in P2SH (the last argument).
verifyWitnessProgram ::
  ScriptFlags ->
  Checker ->
  WitnessStack ->
  Int ->
  ByteString ->
  Bool ->
  Either ScriptError ()
verifyWitnessProgram flags checker witness version program isP2SH
  | version == 0 && B.length program == 32 =
      -- P2WSH: the last item is the script, whose SHA-256 is the program
      case unsnocList witness of
        Nothing -> Left ErrWitnessProgramWitnessEmpty
        Just (stack, script)
          | hashBytes (sha256 script) /= program -> Left ErrWitnessProgramMismatch
          | otherwise -> executeWitnessScript flags checker SigWitnessV0 emptyExecData stack script
  | version == 0 && B.length program == 20 =
      -- P2WPKH: two items, run with the script of a P2PKH output
      if length witness /= 2
        then Left ErrWitnessProgramMismatch
        else
          executeWitnessScript flags checker SigWitnessV0 emptyExecData witness $
            B.pack [OP_DUP, OP_HASH160] <> pushData program <> B.pack [OP_EQUALVERIFY, OP_CHECKSIG]
  | version == 0 = Left ErrWitnessProgramWrongLength
  | version == 1 && B.length program == 32 && not isP2SH = verifyTaproot flags checker witness program
  | not isP2SH && isPayToAnchor version program = Right ()
  | hasFlag VerifyDiscourageUpgradableWitnessProgram flags = Left ErrDiscourageUpgradableWitnessProgram
  | otherwise = Right ()

-- | The Taproot branch of @VerifyWitnessProgram@: the annex, then the key
-- path or the script path.
verifyTaproot :: ScriptFlags -> Checker -> WitnessStack -> ByteString -> Either ScriptError ()
verifyTaproot flags checker witness program
  | not (hasFlag VerifyTaproot flags) = Right ()
  | null witness = Left ErrWitnessProgramWitnessEmpty
  | otherwise = case stack of
      [sig] -> checker.checkSchnorr sig program SigTaproot execData
      _ -> case unsnocList stack of
        Nothing -> Left ErrWitnessProgramWitnessEmpty
        Just (stack1, control) -> case unsnocList stack1 of
          Nothing -> Left ErrWitnessProgramWitnessEmpty
          Just (rest, script) -> case B.uncons control of
            -- the first byte is there whenever the size is right
            Just (controlByte, _)
              | controlSize >= 33
                  && controlSize <= 33 + 32 * 128
                  && (controlSize - 33) `mod` 32 == 0 -> do
                  let leafVersion = controlByte .&. 0xfe
                      leaf = tapleafHash leafVersion script
                  when (not (verifyTaprootCommitment control program leaf)) $
                    Left ErrWitnessProgramMismatch
                  let execData' = execData {tapleafHash = Just leaf}
                  if
                    | leafVersion == 0xc0 ->
                        executeWitnessScript flags checker SigTapscript execData' rest script
                    | hasFlag VerifyDiscourageUpgradableTaprootVersion flags ->
                        Left ErrDiscourageUpgradableTaprootVersion
                    | otherwise -> Right ()
            _ -> Left ErrTaprootWrongControlSize
            where
              controlSize = B.length control
  where
    -- The annex: a last item that starts with 0x50, when there are two
    -- items or more
    (stack, annex) = case unsnocList witness of
      Just (rest, lastItem)
        | not (null rest),
          Just (b, _) <- B.uncons lastItem,
          b == annexTag ->
            (rest, Just lastItem)
      _ -> (witness, Nothing)
    execData =
      emptyExecData
        { annex = annex,
          validationWeightLeft = witnessSerializedSize witness + validationWeightOffset
        }

-- | @::GetSerializeSize(witness.stack)@: the size of a witness as it is
-- written, its count and each item with its length. The budget of a
-- tapscript starts from it.
witnessSerializedSize :: WitnessStack -> Int64
witnessSerializedSize witness =
  fromIntegral (B.length lengths) + fromIntegral (sum (map B.length witness))
  where
    lengths = runPutS $ do
      putVarInt (length witness)
      mapM_ (putVarInt . B.length) witness

-- | @ExecuteWitnessScript@: run a witness script on the rest of its
-- witness, which must leave exactly one true item.
executeWitnessScript ::
  ScriptFlags ->
  Checker ->
  SigVersion ->
  ExecData ->
  WitnessStack ->
  ByteString ->
  Either ScriptError ()
executeWitnessScript flags checker sigVersion execData stack script = do
  successEarly <-
    if sigVersion == SigTapscript then scanOpSuccess 0 else Right False
  if successEarly
    then Right ()
    else do
      when (sigVersion == SigTapscript && length stack > maxStackSize) $ Left ErrStackSize
      when (any ((> maxScriptElementSize) . B.length) stack) $ Left ErrPushSize
      (stack', _) <- evalScriptSeq flags checker sigVersion execData (Seq.fromList stack) script
      case stack' of
        Empty :|> top
          | castToBool top -> Right ()
          | otherwise -> Left ErrEvalFalse
        _ -> Left ErrCleanStack
  where
    -- An OP_SUCCESSx anywhere in a tapscript that reads makes it succeed,
    -- before any other rule. The position grows on each opcode read.
    scanOpSuccess :: Int -> Either ScriptError Bool
    scanOpSuccess pc = case readOp (B.drop pc script) of
      OpEnd -> Right False
      OpBad _ -> Left ErrBadOpcode
      OpNext op _ used
        | isOpSuccess op ->
            if hasFlag VerifyDiscourageOpSuccess flags
              then Left ErrDiscourageOpSuccess
              else Right True
        | otherwise -> scanOpSuccess (pc + used)

-- | @ComputeTapleafHash@: the tagged hash of a leaf version and a script.
tapleafHash :: Word8 -> ByteString -> Digest SHA256
tapleafHash = leafHashBytes

-- | @ComputeTapbranchHash@: the tagged hash of two nodes, the smaller
-- first in the order of their bytes.
tapbranchHash :: ByteString -> ByteString -> ByteString
tapbranchHash a b
  | a < b = taggedHash "TapBranch" (a <> b)
  | otherwise = taggedHash "TapBranch" (b <> a)

-- | The tagged hash of BIP 340, as bytes.
taggedHash :: ByteString -> ByteString -> ByteString
taggedHash tag message = hashBytes (sha256 (tagHash <> tagHash <> message))
  where
    tagHash = hashBytes (sha256 tag)

hashBytes :: Hash256 -> ByteString
hashBytes h = fromShort h.get

-- | @VerifyTaprootCommitment@: the output key of the program is the
-- internal key of the control block tweaked with the root of the path from
-- the leaf, with the parity the control block states.
verifyTaprootCommitment :: ByteString -> ByteString -> Digest SHA256 -> Bool
verifyTaprootCommitment control program leaf = fromMaybe False $ do
  let internal = B.take 32 (B.drop 1 control)
      nodes = chunks32 (B.drop 33 control)
      root = foldl tapbranchHash (BA.convert leaf) nodes
  (controlByte, _) <- B.uncons control
  let parity = controlByte .&. 1
  internalKey <- importXOnlyPubKey internal
  t <- tweak (taggedHash "TapTweak" (internal <> root))
  outputKey <- tweakAddXOnlyPubKey internalKey t
  return (exportXOnlyPubKey outputKey == program && keyParity outputKey == parity)
  where
    chunks32 bytes
      | B.null bytes = []
      | otherwise = B.take 32 bytes : chunks32 (B.drop 32 bytes)

-- | The last item of a list and the rest.
unsnocList :: [a] -> Maybe ([a], a)
unsnocList xs = case reverse xs of
  [] -> Nothing
  y : ys -> Just (reverse ys, y)

-- | The checker of input @i@ of a transaction:
-- @GenericTransactionSignatureChecker@ with the precomputed data of the
-- context. 'Nothing' for an index that has no input, or no output spent, in
-- the context: the node asserts that the index is that of an input, and a
-- checker of no input would sign an amount and a sequence made up.
txChecker :: TxContext -> Int -> Maybe Checker
txChecker ctx nIn = checkerFor ctx nIn <$> contextInput ctx nIn <*> contextSpent ctx nIn

-- | 'txChecker' for the input at the index and the output it spends.
checkerFor :: TxContext -> Int -> TxIn -> TxOut -> Checker
checkerFor ctx nIn input coin =
  Checker
    { checkEcdsa = ecdsa,
      checkSchnorr = schnorr,
      checkLockTime = lockTime,
      checkSequence = sequenceCheck
    }
  where
    tx = contextTx ctx
    amount = coin.value
    inputSequence = input.sequence
    -- CheckECDSASignature
    ecdsa :: ByteString -> ByteString -> ByteString -> SigVersion -> Bool
    ecdsa sig key code sigVersion
      | not (isValidPubKeySize key) = False
      | otherwise = case B.unsnoc sig of
          Nothing -> False
          Just (body, hashType) ->
            let digest = case sigVersion of
                  SigWitnessV0 -> witnessV0SigHashOf ctx nIn input code amount (fromIntegral hashType)
                  _ -> legacySigHashOf ctx nIn input code (fromIntegral hashType)
             in verifyEcdsa body key (hashBytes digest)
    -- CheckSchnorrSignature
    schnorr :: ByteString -> ByteString -> SigVersion -> ExecData -> Either ScriptError ()
    schnorr sig key sigVersion execData = do
      when (B.length sig /= 64 && B.length sig /= 65) $ Left ErrSchnorrSigSize
      let (body, hashType) = case B.unsnoc sig of
            Just (b, h) | B.length sig == 65 -> (b, h)
            _ -> (sig, 0)
      when (B.length sig == 65 && hashType == 0) $ Left ErrSchnorrSigHashType
      let leaf = case (sigVersion, execData.tapleafHash) of
            (SigTapscript, Just l) -> Just (l, execData.codeSeparatorPos)
            _ -> Nothing
      digest <-
        maybe (Left ErrSchnorrSigHashType) Right $
          schnorrSigHash ctx nIn hashType execData.annex leaf
      let valid = fromMaybe False $ do
            pub <- importXOnlyPubKey key
            s <- schnorrSig body
            m <- msg (hashBytes digest)
            return (verifySchnorr pub s m)
      if valid then Right () else Left ErrSchnorrSig
    -- CheckLockTime: the same kind of lock (height or time) as the
    -- transaction, not later than it, and the input not final
    lockTime :: Int64 -> Bool
    lockTime n =
      let txLock = fromIntegral tx.locktime :: Int64
       in ((txLock < lockTimeThreshold) == (n < lockTimeThreshold))
            && n <= txLock
            && inputSequence /= 0xffffffff
    -- CheckSequence (BIP 112)
    sequenceCheck :: Int64 -> Bool
    sequenceCheck n =
      let txSeq = fromIntegral inputSequence :: Int64
          mask = 0x00400000 + 0x0000ffff
          txMasked = txSeq .&. mask
          nMasked = n .&. mask
          typeFlag = 0x00400000
       in tx.version >= 2
            && txSeq .&. 0x80000000 == 0
            && ((txMasked < typeFlag) == (nMasked < typeFlag))
            && nMasked <= txMasked
