{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE PatternSynonyms #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter.Eval
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The machine that runs one script: @EvalScript@ of
-- @script\/interpreter.cpp@ in Bitcoin Core, with @EvalChecksig@ and the
-- condition stack (@ConditionStack@).
--
-- = How it follows the node
--
-- The script is run from its bytes, one opcode at a time, in the order of
-- the node, and each check is made where the node makes it, so that the
-- error returned is the one the node sets. A push that the script cuts
-- short fails only when it is reached. The loop over the opcodes is
-- 'Haskoin.Validation.BitcoinCore.Interpreter.Script.walkOps', which ends
-- on every script. The limits are checked as the node
-- does: the size of a push as it is read, the count of opcodes before the
-- opcode runs, the size of both stacks after each opcode, executed or
-- not.
--
-- The node throws an exception when a number on the stack is too long or
-- not minimal, and catches it at the end of @EvalScript@ as
-- @SCRIPT_ERR_SCRIPTNUM@. Here the reading of a number returns
-- 'ErrScriptNum' at once, which is the same error at the same point, since
-- nothing runs after the throw.
--
-- = The signature checker
--
-- What the machine knows of the transaction is in a t'Checker', as the node
-- has a @BaseSignatureChecker@: verify a signature, compare a lock time.
-- "Haskoin.Validation.BitcoinCore.Interpreter.Verify" gives the checker of
-- an input of a transaction; 'nullChecker' is the one of the node's tests
-- that run a script outside of any transaction, where every signature
-- fails.
--
-- = The stack
--
-- The stack is a 'Seq', its top at the right end, as the top of the
-- vector of the node is at its end. @OP_PICK@ and @OP_ROLL@ reach into a
-- stack of up to 1000 items, and a tapscript has no limit on the number
-- of opcodes, so the reach costs the logarithm of the depth, not the
-- depth.
module Haskoin.Validation.BitcoinCore.Interpreter.Eval
  ( -- * Running a script
    evalScript,
    evalScriptSeq,
    Stack,

    -- * What the script knows of its transaction
    Checker (..),
    nullChecker,
    ExecData (..),
    emptyExecData,
  )
where

import Crypto.Hash (Digest, SHA256)
import Data.Bits ((.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Foldable (toList)
import Data.Int (Int64)
import Data.Sequence (Seq, pattern Empty, pattern (:|>))
import Data.Sequence qualified as Seq
import Data.Word (Word32, Word8)
import Haskoin.Crypto.Hash (addressHash, doubleSHA256, ripemd160, sha1, sha256)
import Haskoin.Crypto.Hash qualified as Hash
import Haskoin.Validation.BitcoinCore.Interpreter.Error (ScriptError (..))
import Haskoin.Validation.BitcoinCore.Interpreter.Flags
import Haskoin.Validation.BitcoinCore.Interpreter.Number
import Haskoin.Validation.BitcoinCore.Interpreter.Script
import Haskoin.Validation.BitcoinCore.Interpreter.Signature

-- | The stack of the machine, its top at the right end.
type Stack = Seq ByteString

-- | What a script may ask of the transaction it runs in: the virtual
-- functions of @BaseSignatureChecker@ in the node.
data Checker = Checker
  { -- | @CheckECDSASignature@: a signature with its hash type byte, a
    -- public key, the script code and the version of the rules. The
    -- encodings have been checked already, as far as the flags ask.
    checkEcdsa :: !(ByteString -> ByteString -> ByteString -> SigVersion -> Bool),
    -- | @CheckSchnorrSignature@: a signature of any length, a public key
    -- of 32 bytes, the version (key path or tapscript) and the data of the
    -- execution. The error the node sets when it fails.
    checkSchnorr :: !(ByteString -> ByteString -> SigVersion -> ExecData -> Either ScriptError ()),
    -- | @CheckLockTime@, with a lock time that is not negative
    checkLockTime :: !(Int64 -> Bool),
    -- | @CheckSequence@, with a sequence that is not negative
    checkSequence :: !(Int64 -> Bool)
  }

-- | The checker that knows no transaction: @BaseSignatureChecker@. Every
-- signature fails and every lock is unsatisfied. A Schnorr signature fails
-- with 'ErrUnknownError', the error that the node leaves set when its base
-- checker refuses without saying why.
nullChecker :: Checker
nullChecker =
  Checker
    { checkEcdsa = \_ _ _ _ -> False,
      checkSchnorr = \_ _ _ _ -> Left ErrUnknownError,
      checkLockTime = const False,
      checkSequence = const False
    }

-- | The data of one execution that a Taproot digest commits to:
-- @ScriptExecutionData@.
data ExecData = ExecData
  { -- | the leaf hash of the tapscript (@m_tapleaf_hash@)
    tapleafHash :: !(Maybe (Digest SHA256)),
    -- | the position, in opcodes, of the last @OP_CODESEPARATOR@
    -- executed, @0xffffffff@ for none (@m_codeseparator_pos@). Each run of
    -- 'evalScript' starts it again.
    codeSeparatorPos :: !Word32,
    -- | the annex of the witness, with its first byte (@m_annex_hash@ is
    -- its hash)
    annex :: !(Maybe ByteString),
    -- | the budget of signature checks of a tapscript
    -- (@m_validation_weight_left@)
    validationWeightLeft :: !Int64
  }
  deriving (Eq, Show)

-- | The data of an execution that is no Taproot spend.
emptyExecData :: ExecData
emptyExecData =
  ExecData
    { tapleafHash = Nothing,
      codeSeparatorPos = 0xffffffff,
      annex = Nothing,
      validationWeightLeft = 0
    }

-- | @ConditionStack@: the nesting of @OP_IF@ as its depth and the position
-- of its first false branch, which is all the machine needs to know.
data CondStack = CondStack
  { size :: !Int,
    firstFalse :: !Int
  }

noFalse :: Int
noFalse = maxBound

condEmpty :: CondStack
condEmpty = CondStack 0 noFalse

allTrue :: CondStack -> Bool
allTrue c = c.firstFalse == noFalse

condPush :: Bool -> CondStack -> CondStack
condPush f c
  | c.firstFalse == noFalse && not f = CondStack (c.size + 1) c.size
  | otherwise = CondStack (c.size + 1) c.firstFalse

-- | Pop and toggle, on a stack known not to be empty
condPop :: CondStack -> CondStack
condPop c
  | c.firstFalse == size' = CondStack size' noFalse
  | otherwise = CondStack size' c.firstFalse
  where
    size' = c.size - 1

condToggle :: CondStack -> CondStack
condToggle c
  | c.firstFalse == noFalse = CondStack c.size (c.size - 1)
  | c.firstFalse == c.size - 1 = CondStack c.size noFalse
  | otherwise = c

-- | The state of the machine between two opcodes.
data St = St
  { stack :: !Stack,
    alt :: ![ByteString],
    -- | the number of items of the alternate stack, kept beside it: the
    -- sizes of both stacks are checked after every opcode, and a tapscript
    -- may hold millions of opcodes
    altSize :: !Int,
    cond :: !CondStack,
    opCount :: !Int,
    -- | where the script code starts: after the last @OP_CODESEPARATOR@
    -- executed (@pbegincodehash@)
    codeStart :: !Int,
    exec :: !ExecData
  }

-- | Run a script on a stack: @EvalScript@. The stack is given and returned
-- bottom first, as a list. The data of the execution comes back with the
-- position of the last @OP_CODESEPARATOR@ and the budget that is left.
--
-- For 'SigTaproot', which runs no script, the node aborts; this function
-- returns 'ErrUnknownError'.
evalScript ::
  ScriptFlags ->
  Checker ->
  SigVersion ->
  ExecData ->
  [ByteString] ->
  ByteString ->
  Either ScriptError ([ByteString], ExecData)
evalScript flags checker sigVersion execData stack script = do
  (stack', execData') <- evalScriptSeq flags checker sigVersion execData (Seq.fromList stack) script
  return (toList stack', execData')

-- | 'evalScript' on a 'Stack'.
evalScriptSeq ::
  ScriptFlags ->
  Checker ->
  SigVersion ->
  ExecData ->
  Stack ->
  ByteString ->
  Either ScriptError (Stack, ExecData)
evalScriptSeq flags checker sigVersion execData initial script
  | sigVersion == SigTaproot = Left ErrUnknownError
  | preTapscript && B.length script > maxScriptSize = Left ErrScriptSize
  | otherwise = walkOps finish (const (Left ErrBadOpcode)) next script start
  where
    preTapscript = sigVersion == SigBase || sigVersion == SigWitnessV0
    requireMinimal = hasFlag VerifyMinimalData flags
    start =
      St
        { stack = initial,
          alt = [],
          altSize = 0,
          cond = condEmpty,
          opCount = 0,
          codeStart = 0,
          exec = execData {codeSeparatorPos = 0xffffffff}
        }
    -- The loop over the opcodes is 'walkOps', which ends on every script.
    -- At the end of the script:
    finish :: St -> Either ScriptError (Stack, ExecData)
    finish st
      | st.cond.size /= 0 = Left ErrUnbalancedConditional
      | otherwise = Right (st.stack, st.exec)
    -- One opcode, with pc' the position after it and opPos the number of
    -- opcodes read before it, then the size of the stacks. A script is
    -- shorter than 2^32 bytes, and so is the count of its opcodes.
    next :: Word8 -> ByteString -> Int -> Int -> St -> Either ScriptError St
    next op pushed pc' opPos st = do
      st' <- stepOp st op pushed pc' (fromIntegral opPos)
      if Seq.length st'.stack + st'.altSize > maxStackSize
        then Left ErrStackSize
        else Right st'

    -- One opcode, up to the check of the size of the stacks
    stepOp :: St -> Word8 -> ByteString -> Int -> Word32 -> Either ScriptError St
    stepOp st op pushed pc' opPos
      | B.length pushed > maxScriptElementSize = Left ErrPushSize
      | preTapscript && op > OP_16 && st.opCount + 1 > maxOpsPerScript = Left ErrOpCount
      | isDisabled op = Left ErrDisabledOpcode
      | op == OP_CODESEPARATOR && sigVersion == SigBase && hasFlag VerifyConstScriptCode flags =
          Left ErrOpCodeSeparator
      | fExec && op <= OP_PUSHDATA4 =
          if requireMinimal && not (checkMinimalPush pushed op)
            then Left ErrMinimalData
            else Right st' {stack = st'.stack :|> pushed}
      | fExec || (OP_IF <= op && op <= OP_ENDIF) = execOp st' fExec op pc' opPos
      | otherwise = Right st'
      where
        fExec = allTrue st.cond
        st'
          | preTapscript && op > OP_16 = st {opCount = st.opCount + 1}
          | otherwise = st

    -- An opcode that runs: the switch of EvalScript
    execOp :: St -> Bool -> Word8 -> Int -> Word32 -> Either ScriptError St
    execOp st fExec op pc' opPos
      | op == OP_1NEGATE || (op >= OP_1 && op <= OP_16) =
          push (encodeNum (fromIntegral op - fromIntegral OP_1 + 1))
      | op == OP_NOP = Right st
      | op == OP_CHECKLOCKTIMEVERIFY =
          if not (hasFlag VerifyCheckLockTimeVerify flags)
            then Right st
            else case s of
              _ :|> x -> do
                n <- decodeNum requireMinimal NumSize5 x
                if
                  | n < 0 -> Left ErrNegativeLockTime
                  | not (checker.checkLockTime n) -> Left ErrUnsatisfiedLockTime
                  | otherwise -> Right st
              Empty -> invalid
      | op == OP_CHECKSEQUENCEVERIFY =
          if not (hasFlag VerifyCheckSequenceVerify flags)
            then Right st
            else case s of
              _ :|> x -> do
                n <- decodeNum requireMinimal NumSize5 x
                if
                  | n < 0 -> Left ErrNegativeLockTime
                  | n .&. 0x80000000 /= 0 -> Right st
                  | not (checker.checkSequence n) -> Left ErrUnsatisfiedLockTime
                  | otherwise -> Right st
              Empty -> invalid
      | op == OP_NOP1 || (op >= OP_NOP4 && op <= OP_NOP10) =
          if hasFlag VerifyDiscourageUpgradableNops flags
            then Left ErrDiscourageUpgradableNops
            else Right st
      | op == OP_IF || op == OP_NOTIF =
          if not fExec
            then Right st {cond = condPush False st.cond}
            else case s of
              rest :|> x
                | sigVersion == SigTapscript && not (minimalIf x) -> Left ErrTapscriptMinimalIf
                | sigVersion == SigWitnessV0
                    && hasFlag VerifyMinimalIf flags
                    && not (minimalIf x) ->
                    Left ErrMinimalIf
                | otherwise ->
                    let value = castToBool x /= (op == OP_NOTIF)
                     in Right st {stack = rest, cond = condPush value st.cond}
              Empty -> invalid
      | op == OP_ELSE =
          if st.cond.size == 0
            then Left ErrUnbalancedConditional
            else Right st {cond = condToggle st.cond}
      | op == OP_ENDIF =
          if st.cond.size == 0
            then Left ErrUnbalancedConditional
            else Right st {cond = condPop st.cond}
      | op == OP_VERIFY = case s of
          rest :|> x
            | castToBool x -> setStack rest
            | otherwise -> Left ErrVerify
          Empty -> invalid
      | op == OP_RETURN = Left ErrOpReturn
      | op == OP_TOALTSTACK = case s of
          rest :|> x -> Right st {stack = rest, alt = x : st.alt, altSize = st.altSize + 1}
          Empty -> invalid
      | op == OP_FROMALTSTACK = case st.alt of
          x : rest -> Right st {stack = s :|> x, alt = rest, altSize = st.altSize - 1}
          [] -> Left ErrInvalidAltstackOperation
      | op == OP_2DROP = case s of
          rest :|> _ :|> _ -> setStack rest
          _ -> invalid
      | op == OP_2DUP = case s of
          _ :|> x1 :|> x2 -> setStack (s :|> x1 :|> x2)
          _ -> invalid
      | op == OP_3DUP = case s of
          _ :|> x1 :|> x2 :|> x3 -> setStack (s :|> x1 :|> x2 :|> x3)
          _ -> invalid
      | op == OP_2OVER = case s of
          _ :|> x1 :|> x2 :|> _ :|> _ -> setStack (s :|> x1 :|> x2)
          _ -> invalid
      | op == OP_2ROT = case s of
          rest :|> x1 :|> x2 :|> x3 :|> x4 :|> x5 :|> x6 ->
            setStack (rest :|> x3 :|> x4 :|> x5 :|> x6 :|> x1 :|> x2)
          _ -> invalid
      | op == OP_2SWAP = case s of
          rest :|> x1 :|> x2 :|> x3 :|> x4 -> setStack (rest :|> x3 :|> x4 :|> x1 :|> x2)
          _ -> invalid
      | op == OP_IFDUP = case s of
          _ :|> x
            | castToBool x -> setStack (s :|> x)
            | otherwise -> Right st
          Empty -> invalid
      | op == OP_DEPTH = push (encodeNum (fromIntegral (Seq.length s)))
      | op == OP_DROP = case s of
          rest :|> _ -> setStack rest
          Empty -> invalid
      | op == OP_DUP = case s of
          _ :|> x -> setStack (s :|> x)
          Empty -> invalid
      | op == OP_NIP = case s of
          rest :|> _ :|> x2 -> setStack (rest :|> x2)
          _ -> invalid
      | op == OP_OVER = case s of
          _ :|> x1 :|> _ -> setStack (s :|> x1)
          _ -> invalid
      | op == OP_PICK || op == OP_ROLL = case s of
          rest :|> x
            | Seq.length s < 2 -> invalid
            | otherwise -> do
                n <- fromIntegral . numToInt <$> decodeNum requireMinimal defaultMaxNumSize x
                let depth = Seq.length rest
                if n < 0 || n >= depth
                  then invalid
                  else case Seq.lookup (depth - n - 1) rest of
                    Just item
                      | op == OP_ROLL -> setStack (Seq.deleteAt (depth - n - 1) rest :|> item)
                      | otherwise -> setStack (rest :|> item)
                    Nothing -> invalid
          Empty -> invalid
      | op == OP_ROT = case s of
          rest :|> x1 :|> x2 :|> x3 -> setStack (rest :|> x2 :|> x3 :|> x1)
          _ -> invalid
      | op == OP_SWAP = case s of
          rest :|> x1 :|> x2 -> setStack (rest :|> x2 :|> x1)
          _ -> invalid
      | op == OP_TUCK = case s of
          rest :|> x1 :|> x2 -> setStack (rest :|> x2 :|> x1 :|> x2)
          _ -> invalid
      | op == OP_SIZE = case s of
          _ :|> x -> push (encodeNum (fromIntegral (B.length x)))
          Empty -> invalid
      | op == OP_EQUAL || op == OP_EQUALVERIFY = case s of
          rest :|> x1 :|> x2
            | op == OP_EQUAL -> setStack (rest :|> boolItem (x1 == x2))
            | x1 == x2 -> setStack rest
            | otherwise -> Left ErrEqualVerify
          _ -> invalid
      | op >= OP_1ADD && op <= OP_0NOTEQUAL = case s of
          rest :|> x -> do
            n <- decodeNum requireMinimal defaultMaxNumSize x
            let result
                  | op == OP_1ADD = n + 1
                  | op == OP_1SUB = n - 1
                  | op == OP_NEGATE = negate n
                  | op == OP_ABS = abs n
                  | op == OP_NOT = boolNum (n == 0)
                  | otherwise = boolNum (n /= 0)
            setStack (rest :|> encodeNum result)
          Empty -> invalid
      | op >= OP_ADD && op <= OP_MAX = case s of
          rest :|> x1 :|> x2 -> do
            a <- decodeNum requireMinimal defaultMaxNumSize x1
            b <- decodeNum requireMinimal defaultMaxNumSize x2
            let result
                  | op == OP_ADD = a + b
                  | op == OP_SUB = a - b
                  | op == OP_BOOLAND = boolNum (a /= 0 && b /= 0)
                  | op == OP_BOOLOR = boolNum (a /= 0 || b /= 0)
                  | op == OP_NUMEQUAL || op == OP_NUMEQUALVERIFY = boolNum (a == b)
                  | op == OP_NUMNOTEQUAL = boolNum (a /= b)
                  | op == OP_LESSTHAN = boolNum (a < b)
                  | op == OP_GREATERTHAN = boolNum (a > b)
                  | op == OP_LESSTHANOREQUAL = boolNum (a <= b)
                  | op == OP_GREATERTHANOREQUAL = boolNum (a >= b)
                  | op == OP_MIN = min a b
                  | otherwise = max a b
            if op == OP_NUMEQUALVERIFY
              then if result /= 0 then setStack rest else Left ErrNumEqualVerify
              else setStack (rest :|> encodeNum result)
          _ -> invalid
      | op == OP_WITHIN = case s of
          rest :|> x1 :|> x2 :|> x3 -> do
            a <- decodeNum requireMinimal defaultMaxNumSize x1
            lo <- decodeNum requireMinimal defaultMaxNumSize x2
            hi <- decodeNum requireMinimal defaultMaxNumSize x3
            setStack (rest :|> boolItem (lo <= a && a < hi))
          _ -> invalid
      | op >= OP_RIPEMD160 && op <= OP_HASH256 = case s of
          rest :|> x -> setStack (rest :|> hashOp op x)
          Empty -> invalid
      | op == OP_CODESEPARATOR =
          Right st {codeStart = pc', exec = st.exec {codeSeparatorPos = opPos}}
      | op == OP_CHECKSIG || op == OP_CHECKSIGVERIFY = case s of
          rest :|> sig :|> key -> do
            (success, execData') <- evalChecksig st sig key
            let st' = st {exec = execData'}
            if
              | op == OP_CHECKSIG -> Right st' {stack = rest :|> boolItem success}
              | success -> Right st' {stack = rest}
              | otherwise -> Left ErrCheckSigVerify
          _ -> invalid
      | op == OP_CHECKSIGADD =
          if preTapscript
            then Left ErrBadOpcode
            else case s of
              rest :|> sig :|> numItem :|> key -> do
                num <- decodeNum requireMinimal defaultMaxNumSize numItem
                (success, execData') <- evalChecksig st sig key
                Right st {stack = rest :|> encodeNum (num + boolNum success), exec = execData'}
              _ -> invalid
      | op == OP_CHECKMULTISIG || op == OP_CHECKMULTISIGVERIFY =
          if sigVersion == SigTapscript
            then Left ErrTapscriptCheckMultiSig
            else checkMultiSig st op
      | otherwise = Left ErrBadOpcode
      where
        s = st.stack
        push x = Right st {stack = s :|> x}
        setStack x = Right st {stack = x}

    invalid :: Either ScriptError a
    invalid = Left ErrInvalidStackOperation

    -- The script code: from the last OP_CODESEPARATOR executed to the end
    scriptCode :: St -> ByteString
    scriptCode st = B.drop st.codeStart script

    -- EvalChecksig: whether the signature is good, and the data of the
    -- execution with the budget of a tapscript spent
    evalChecksig :: St -> ByteString -> ByteString -> Either ScriptError (Bool, ExecData)
    evalChecksig st sig key
      | sigVersion == SigTapscript = evalChecksigTapscript st.exec sig key
      | otherwise = do
          code <- dropSignature (scriptCode st) sig
          checkSignatureEncoding flags sig
          checkPubKeyEncoding flags sigVersion key
          let success = checker.checkEcdsa sig key code sigVersion
          if not success && hasFlag VerifyNullFail flags && not (B.null sig)
            then Left ErrSigNullFail
            else Right (success, st.exec)

    -- FindAndDelete of a signature, in a script that is no witness script
    dropSignature :: ByteString -> ByteString -> Either ScriptError ByteString
    dropSignature code sig
      | sigVersion /= SigBase = Right code
      | otherwise = case findAndDelete code (pushData sig) of
          (found, code')
            | found > 0 && hasFlag VerifyConstScriptCode flags -> Left ErrSigFindAndDelete
            | otherwise -> Right code'

    -- EvalChecksigTapscript, in the order of the node: the budget, then
    -- the public key, then the signature
    evalChecksigTapscript :: ExecData -> ByteString -> ByteString -> Either ScriptError (Bool, ExecData)
    evalChecksigTapscript ed sig key = do
      let success = not (B.null sig)
          execData'
            | success =
                ed
                  { validationWeightLeft =
                      ed.validationWeightLeft - validationWeightPerSigopPassed
                  }
            | otherwise = ed
      if success && execData'.validationWeightLeft < 0
        then Left ErrTapscriptValidationWeight
        else Right ()
      if
        | B.null key -> Left ErrTapscriptEmptyPubKey
        | B.length key == 32 ->
            if success
              then checker.checkSchnorr sig key SigTapscript execData'
              else Right ()
        | hasFlag VerifyDiscourageUpgradablePubKeyType flags -> Left ErrDiscourageUpgradablePubKeyType
        | otherwise -> Right ()
      return (success, execData')

    -- OP_CHECKMULTISIG and OP_CHECKMULTISIGVERIFY. The positions count from
    -- the top of the stack, which is 1, as in the node.
    checkMultiSig :: St -> Word8 -> Either ScriptError St
    checkMultiSig st op = do
      let s = st.stack
          depth = Seq.length s
          fromTop k = Seq.lookup (depth - k) s
          item k = maybe (Left ErrInvalidStackOperation) Right (fromTop k)
      if depth < 1 then invalid else Right ()
      keysCount <- fromIntegral . numToInt <$> (decodeNum requireMinimal defaultMaxNumSize =<< item 1)
      if keysCount < 0 || keysCount > maxPubKeysPerMultisig then Left ErrPubKeyCount else Right ()
      let opCount' = st.opCount + keysCount
      if opCount' > maxOpsPerScript then Left ErrOpCount else Right ()
      let ikey0 = 2
          iSigsCount = 2 + keysCount
      if depth < iSigsCount then invalid else Right ()
      sigsCount <- fromIntegral . numToInt <$> (decodeNum requireMinimal defaultMaxNumSize =<< item iSigsCount)
      if sigsCount < 0 || sigsCount > keysCount then Left ErrSigCount else Right ()
      let isig0 = iSigsCount + 1
          iLast = isig0 + sigsCount
      if depth < iLast then invalid else Right ()
      sigs <- mapM item [isig0 .. isig0 + sigsCount - 1]
      code <- foldlM' dropSignature (scriptCode st) sigs
      -- The signatures are tried against the keys in order; a key that
      -- fails is passed over. keys decreases on each round, so the loop
      -- ends.
      let loop isig ikey sigsLeft keysLeft
            | sigsLeft <= 0 = Right True
            | otherwise = do
                sig <- item isig
                key <- item ikey
                checkSignatureEncoding flags sig
                checkPubKeyEncoding flags sigVersion key
                let ok = checker.checkEcdsa sig key code sigVersion
                    (isig', sigsLeft')
                      | ok = (isig + 1, sigsLeft - 1)
                      | otherwise = (isig, sigsLeft)
                    keysLeft' = keysLeft - 1
                if sigsLeft' > keysLeft'
                  then Right False
                  else loop isig' (ikey + 1) sigsLeft' keysLeft'
      success <- loop isig0 ikey0 sigsCount keysCount
      -- The arguments are taken off the stack. When the check failed, with
      -- NULLFAIL, every signature must be empty.
      if not success
        && hasFlag VerifyNullFail flags
        && any (not . B.null) sigs
        then Left ErrSigNullFail
        else Right ()
      let rest = Seq.take (depth - (iLast - 1)) s
      case rest of
        rest' :|> dummy
          | hasFlag VerifyNullDummy flags && not (B.null dummy) -> Left ErrSigNullDummy
          | op == OP_CHECKMULTISIG ->
              Right st {stack = rest' :|> boolItem success, opCount = opCount'}
          | success -> Right st {stack = rest', opCount = opCount'}
          | otherwise -> Left ErrCheckMultiSigVerify
        Empty -> invalid

-- | A strict left fold in 'Either'.
foldlM' :: (b -> a -> Either e b) -> b -> [a] -> Either e b
foldlM' _ acc [] = Right acc
foldlM' f acc (x : xs) = case f acc x of
  Left e -> Left e
  Right acc' -> acc' `seq` foldlM' f acc' xs

-- | The opcodes disabled since 2010 (CVE-2010-5137), which fail a script
-- even where they do not run.
isDisabled :: Word8 -> Bool
isDisabled op =
  op `elem` [OP_CAT, OP_SUBSTR, OP_LEFT, OP_RIGHT, OP_INVERT, OP_AND, OP_OR, OP_XOR]
    || op `elem` [OP_2MUL, OP_2DIV, OP_MUL, OP_DIV, OP_MOD, OP_LSHIFT, OP_RSHIFT]

-- | The argument of @OP_IF@ that MINIMALIF allows: empty, or the byte 1.
minimalIf :: ByteString -> Bool
minimalIf x = B.null x || x == B.singleton 1

-- | @vchTrue@ and @vchFalse@.
boolItem :: Bool -> ByteString
boolItem b = if b then B.singleton 1 else B.empty

boolNum :: Bool -> Int64
boolNum b = if b then 1 else 0

-- | The hash opcodes.
hashOp :: Word8 -> ByteString -> ByteString
hashOp op x
  | op == OP_RIPEMD160 = h160 (ripemd160 x)
  | op == OP_SHA1 = h160 (sha1 x)
  | op == OP_SHA256 = h256 (sha256 x)
  | op == OP_HASH160 = h160 (addressHash x)
  | otherwise = h256 (doubleSHA256 x)
  where
    h160 :: Hash.Hash160 -> ByteString
    h160 h = fromShort h.get
    h256 :: Hash.Hash256 -> ByteString
    h256 h = fromShort h.get
