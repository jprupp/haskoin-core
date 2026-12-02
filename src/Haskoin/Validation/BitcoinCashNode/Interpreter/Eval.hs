{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE TupleSections #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Eval
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The script machine of Bitcoin Cash Node 29.2.0: a port of @EvalScript@
-- and @VerifyScript@ of @interpreter.cpp@, with the signature checker of
-- the same file.
--
-- = How it is built
--
-- The code follows the node opcode by opcode and check by check, so that
-- the first error found is the one the node returns, and so that it can be
-- read beside the C++. The state is the node's: the stack and the
-- alternate stack (each a t'Stack' of
-- "Haskoin.Validation.BitcoinCashNode.Interpreter.Stack", a list, top first,
-- with its depth, always equal to its length), the table of
-- functions of upgrade 12, the metrics, and a stack of frames, one for the
-- script under way and one for each @OP_INVOKE@ not yet returned from.
-- Each frame has its script, its position, the start of the code that a
-- signature signs (moved by @OP_CODESEPARATOR@), the condition stack of
-- @OP_IF@ (kept as a size and the position of the first false value, as
-- the node keeps it, which makes each step take constant time), and the
-- control stack that tells an open @OP_IF@ from an open @OP_BEGIN@ and
-- remembers where each loop starts.
--
-- After every opcode, executed or not, come the checks of the node: the
-- size of the stacks with the table of functions, the operation cost and
-- the hash iterations against the budget of the input, and the depth of
-- the conditions (upgrade 11) or of the whole control stack with the
-- calls (upgrade 12).
--
-- = Why it ends
--
-- A loop can run again and again, but every opcode costs at least 100
-- against a budget that is fixed when the input starts, so the run is
-- bounded by the budget: the loop of @run@ counts down a fuel computed from
-- it. Before upgrade 11 there is no budget, but every opcode above
-- @OP_16@, including each @OP_UNTIL@ that loops and each @OP_INVOKE@,
-- counts toward the limit of 201 operations, and between two of them the
-- machine can only walk forward through at most 101 frames of at most
-- 10,000 bytes; the fuel covers that too. It never runs out for a script
-- that the node would finish; if it did, the result would be
-- 'ErrUnknown'.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Eval
  ( -- * Running scripts
    evalScript,
    verifyScript,
    castToBool,
  )
where

import Control.Monad (unless, when)
import Data.Bits (complement, popCount, shiftL, shiftR, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Int (Int32, Int64)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (isJust)
import Data.Vector qualified as V
import Data.Word (Word32, Word8)
import GHC.Num.Integer (integerLog2)
import Haskoin.Crypto.Hash (addressHash, doubleSHA256, ripemd160, sha1, sha256)
import Haskoin.Script.CashToken (NFToken (..), TokenCapability (..), TokenData (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Util.Helpers (bsToInteger, integerToBS)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Context
import Haskoin.Validation.BitcoinCashNode.Interpreter.Error
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
import Haskoin.Validation.BitcoinCashNode.Interpreter.Metrics
import Haskoin.Validation.BitcoinCashNode.Interpreter.Number
import Haskoin.Validation.BitcoinCashNode.Interpreter.Opcode
import Haskoin.Validation.BitcoinCashNode.Interpreter.Script
import Haskoin.Validation.BitcoinCashNode.Interpreter.Signature
import Haskoin.Validation.BitcoinCashNode.Interpreter.Stack (Stack)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Stack qualified as Stack

-- | Is a stack item true (@CastToBool@)? False is the empty string and any
-- string of zero bytes, with or without a sign bit on the last one.
castToBool :: ByteString -> Bool
castToBool bytes = case B.unsnoc bytes of
  Nothing -> False
  Just (body, lastByte)
    | lastByte /= 0x00 && lastByte /= 0x80 -> True
    | otherwise -> B.any (/= 0) body

-- | What does not change during a run.
data Env = Env
  { flags :: !ScriptFlags,
    ctx :: !TxContext,
    nIn :: !Int,
    requireMinimal :: !Bool,
    tokens :: !Bool,
    -- | upgrade 11: the budgets and the big integers
    vmLimits :: !Bool,
    -- | upgrade 12
    may2026 :: !Bool,
    maxElem :: !Int,
    maxInt :: !NumberSize,
    rangeError :: !ScriptError
  }

-- | The condition stack (@ConditionStack@): its size and the position of
-- its first false value, or -1 when all are true.
data CondStack = CondStack !Int !Int

condEmpty :: CondStack
condEmpty = CondStack 0 (-1)

condSize :: CondStack -> Int
condSize (CondStack n _) = n

condAllTrue :: CondStack -> Bool
condAllTrue (CondStack _ f) = f < 0

condPush :: Bool -> CondStack -> CondStack
condPush v (CondStack n f)
  | f < 0 && not v = CondStack (n + 1) n
  | otherwise = CondStack (n + 1) f

-- | Only called on a stack that is not empty.
condPop :: CondStack -> CondStack
condPop (CondStack n f)
  | f == n - 1 = CondStack (n - 1) (-1)
  | otherwise = CondStack (n - 1) f

-- | Only called on a stack that is not empty.
condToggle :: CondStack -> CondStack
condToggle (CondStack n f)
  | f < 0 = CondStack n (n - 1)
  | f == n - 1 = CondStack n (-1)
  | otherwise = CondStack n f

-- | A frame of evaluation (@EvalFrame@).
data Frame = Frame
  { -- | the open conditions and loops of the frames below
    cumulative :: !Int,
    code :: !ByteString,
    pc :: !Int,
    codeStart :: !Int,
    cond :: !CondStack,
    -- | top first: 'Nothing' for an @OP_IF@, the position after the
    -- @OP_BEGIN@ for a loop
    control :: ![Maybe Int],
    loopDepth :: !Int
  }

newFrame :: Int -> ByteString -> Frame
newFrame cumulative code = Frame cumulative code 0 0 condEmpty [] 0

-- | The innermost loop, if the innermost control block is one
-- (@controlStackTop@).
loopTop :: Frame -> Maybe Int
loopTop frame = case frame.control of
  Just p : _ -> Just p
  _ -> Nothing

-- | The state that changes.
data VM = VM
  { -- | the stacks, which know their depth ("Haskoin.Validation.BitcoinCashNode.Interpreter.Stack")
    stack :: {-# UNPACK #-} !Stack,
    alt :: {-# UNPACK #-} !Stack,
    functions :: !(Map ByteString ByteString),
    metrics :: !ScriptMetrics,
    opCount :: !Int
  }

-- | Run one script (@EvalScript@) in the context of an input, on a stack
-- given top first, with the metrics so far. It gives the stack, top first,
-- and the metrics.
--
-- With 'enableMay2025' and metrics that have no budget yet, the budget is
-- set from the input script of the input, as the node does when it has a
-- context. 'verifyScript' sets it before the first script.
evalScript ::
  ScriptFlags ->
  TxContext ->
  Int ->
  ScriptMetrics ->
  [ByteString] ->
  ByteString ->
  Either ScriptError ([ByteString], ScriptMetrics)
evalScript flags ctx nIn metrics0 stack0 script
  | B.length script > maxScriptSize = Left ErrScriptSize
  | otherwise = do
      metrics1 <- limited
      let vm0 = VM (Stack.fromList stack0) Stack.empty Map.empty metrics1 0
      vm <- run env (fuelOf metrics1) 0 (newFrame 0 script) [] vm0
      return (Stack.toList vm.stack, vm.metrics)
  where
    vmLimitsOn = hasFlag flags enableMay2025
    -- The limits come from the size of the input script (@SetScriptLimits@
    -- with @context->scriptSig().size()@); an index with no input in the
    -- context fails with 'ErrUnknown', as in 'verifyScript', where a size
    -- of 0 would have set made-up limits.
    limited
      | vmLimitsOn, Nothing <- metrics0.limits = case ctx.inputs V.!? nIn of
          Just input ->
            Right metrics0 {limits = Just (scriptLimits (hasFlag flags vmLimitsStandard) (B.length input.script))}
          Nothing -> Left ErrUnknown
      | otherwise = Right metrics0
    env =
      Env
        { flags = flags,
          ctx = ctx,
          nIn = nIn,
          requireMinimal = hasFlag flags verifyMinimalData,
          tokens = hasFlag flags enableTokens,
          vmLimits = vmLimitsOn,
          may2026 = hasFlag flags enableMay2026,
          maxElem = if vmLimitsOn then maxScriptElementSize else maxScriptElementSizeLegacy,
          maxInt = if vmLimitsOn then NumberSizeBigInt else NumberSizeLegacy,
          rangeError = if vmLimitsOn then ErrInvalidNumberRangeBigInt else ErrInvalidNumberRange64Bit
        }
    -- See "Why it ends" in the header.
    fuelOf :: ScriptMetrics -> Int
    fuelOf m = case m.limits of
      Just l | vmLimitsOn -> 2 * (fromIntegral (l.opCostLimit `quot` opcodeCost) + 2)
      _ -> 2 * (maxOpsPerScriptLegacy + 1) * (maxControlStackDepth + 1) * (maxScriptSize + 1)

-- | The loop of @EvalScriptImpl@: one opcode of the frame on top, or the
-- end of that frame.
run :: Env -> Int -> Int -> Frame -> [Frame] -> VM -> Either ScriptError VM
run env fuel nParents frame parents vm
  | fuel <= 0 = Left ErrUnknown
  | frame.pc >= B.length frame.code = do
      when (condSize frame.cond /= 0) $ Left ErrUnbalancedConditional
      unless (null frame.control) $ Left ErrUnbalancedControlFlow
      case parents of
        [] -> Right vm
        parent : rest -> run env (fuel - 1) (nParents - 1) parent rest vm
  | otherwise = case getScriptOp frame.code frame.pc of
      ScriptOp op bytes next -> do
        (frame', pushed, vm') <- step env op bytes frame {pc = next} vm
        -- Size limits
        when (Stack.depth vm'.stack + Stack.depth vm'.alt + Map.size vm'.functions > maxStackSize) $
          Left ErrStackSize
        when env.vmLimits $ do
          when (isOverOpCostLimit env.flags vm'.metrics) $ Left ErrOpCost
          when (isOverHashItersLimit vm'.metrics) $ Left ErrTooManyHashIters
          when (not env.may2026 && condSize frame'.cond > maxConditionalStackDepth) $
            Left ErrConditionalStackDepth
        case pushed of
          Nothing -> do
            when (env.may2026 && frameDepth frame' + nParents > maxControlStackDepth) $
              Left ErrControlStackDepth
            run env (fuel - 1) nParents frame' parents vm'
          Just child -> do
            when (env.may2026 && frameDepth child + nParents + 1 > maxControlStackDepth) $
              Left ErrControlStackDepth
            run env (fuel - 1) (nParents + 1) child (frame' : parents) vm'
      _ -> Left ErrBadOpcode

-- | The open conditions and loops of a frame and those below it.
frameDepth :: Frame -> Int
frameDepth frame = frame.cumulative + condSize frame.cond + frame.loopDepth

-- | The result of one opcode: the frame, a new frame to run first, the
-- state.
type Step = Either ScriptError (Frame, Maybe Frame, VM)

-- | Read and run one opcode, whose position has already moved past it.
step :: Env -> Word8 -> ByteString -> Frame -> VM -> Step
step env op bytes frame vm0 = do
  when (B.length bytes > env.maxElem) $ Left ErrPushSize
  let vm1 = tally (tallyOp opcodeCost) vm0
  opCount' <-
    if not env.vmLimits && op > OP_16
      then do
        let n = vm1.opCount + 1
        when (n > maxOpsPerScriptLegacy) $ Left ErrOpCount
        return n
      else return vm1.opCount
  let vm = vm1 {opCount = opCount'}
      fExec = condAllTrue frame.cond
  when (isOpcodeDisabled op) $ Left ErrDisabledOpcode
  if
    | fExec && op <= OP_PUSHDATA4 -> do
        when (env.requireMinimal && not (checkMinimalPush bytes op)) $ Left ErrMinimalData
        done (pushTally bytes vm)
    | fExec || (op >= OP_IF && op <= OP_ENDIF) -> exec env op fExec frame vm
    | otherwise -> done vm
  where
    done vm = Right (frame, Nothing, vm)
    isOpcodeDisabled o =
      (o == OP_INVERT || o == OP_LSHIFTNUM || o == OP_RSHIFTNUM || o == OP_LSHIFTBIN || o == OP_RSHIFTBIN)
        && not env.may2026

-- Helpers on the state

tally :: (ScriptMetrics -> ScriptMetrics) -> VM -> VM
tally f vm = vm {metrics = f vm.metrics}

push :: ByteString -> VM -> VM
push x vm = vm {stack = Stack.push x vm.stack}

-- | Push and count its size.
pushTally :: ByteString -> VM -> VM
pushTally x = tally (tallyPushOp (B.length x)) . push x

-- | Drop items from the top; the caller has checked there are enough.
dropN :: Int -> VM -> VM
dropN n vm = vm {stack = Stack.dropN n vm.stack}

-- | The top items, top first, or the error when there are fewer.
peekN :: Int -> VM -> Either ScriptError [ByteString]
peekN n vm = maybe (Left ErrInvalidStackOperation) Right (Stack.peekN n vm.stack)

-- | The item at a depth, 1 being the top, when it exists.
itemAt :: Int -> VM -> Either ScriptError ByteString
itemAt i vm = maybe (Left ErrInvalidStackOperation) Right (Stack.itemAt i vm.stack)

boolItem :: Bool -> ByteString
boolItem b = if b then B.singleton 1 else B.empty

-- | Read a number with the size of the numbers of this run.
number :: Env -> ByteString -> Either ScriptError Integer
number env = decodeNumber env.requireMinimal env.maxInt

-- | Read a number of at most 8 bytes, as an @int64_t@ (@CScriptNum@ with
-- @maxIntegerSizeLegacy@ and @getint64@).
smallNumber :: Env -> ByteString -> Either ScriptError Int64
smallNumber env bytes = toInt64Clamped <$> decodeNumber env.requireMinimal NumberSizeLegacy bytes

checkRange :: Env -> Integer -> Either ScriptError Integer
checkRange env n
  | inNumberRange env.vmLimits n = Right n
  | otherwise = Left env.rangeError

-- | Push the encoding of a number, with the check of the node on its size,
-- and count its size times a factor.
pushNumber :: Env -> Int -> Integer -> VM -> Either ScriptError VM
pushNumber env factor n vm = do
  let bytes = encodeNumber n
  when (env.vmLimits && B.length bytes > env.maxElem) $ Left env.rangeError
  return (tally (tallyPushOp (B.length bytes * factor)) (push bytes vm))

-- | The bit length of the absolute value, 1 for zero (@absValNumBits@).
absValNumBits :: Integer -> Int
absValNumBits n
  | n == 0 = 1
  | otherwise = fromIntegral (integerLog2 (abs n)) + 1

-- | Run an opcode that is executed, or a control opcode that is not.
exec :: Env -> Word8 -> Bool -> Frame -> VM -> Step
exec env op fExec frame vm = case op of
  _
    | op == OP_1NEGATE || (op >= OP_1 && op <= OP_16) ->
        done (pushTally (encodeNumber (toInteger op - toInteger OP_1 + 1)) vm)
  OP_NOP -> done vm
  OP_CHECKLOCKTIMEVERIFY
    | not (hasFlag env.flags verifyCheckLockTimeVerify) -> done vm
    | otherwise -> do
        x <- topItem
        n <- decodeNumber env.requireMinimal NumberSize5 x
        when (n < 0) $ Left ErrNegativeLocktime
        unless (checkLockTime n) $ Left ErrUnsatisfiedLocktime
        done vm
  OP_CHECKSEQUENCEVERIFY
    | not (hasFlag env.flags verifyCheckSequenceVerify) -> done vm
    | otherwise -> do
        x <- topItem
        n <- decodeNumber env.requireMinimal NumberSize5 x
        when (n < 0) $ Left ErrNegativeLocktime
        if n .&. sequenceDisableFlag /= 0
          then done vm
          else do
            unless (checkSequence n) $ Left ErrUnsatisfiedLocktime
            done vm
  _
    | op == OP_NOP1 || (op >= OP_NOP4 && op <= OP_NOP10) -> do
        when (hasFlag env.flags verifyDiscourageUpgradableNops) $ Left ErrDiscourageUpgradableNops
        done vm
  -- Functions
  OP_DEFINE -> do
    unless env.may2026 $ Left ErrBadOpcode
    items <- peekN 2 vm
    case items of
      [funcId, funcCode] -> do
        when (B.length funcId > maxFunctionIdentifierSize) $ Left ErrInvalidFunctionIdentifier
        when (B.length funcCode > maxScriptSize) $ Left ErrScriptSize
        when (Map.member funcId vm.functions) $ Left ErrFunctionOverwriteDisallowed
        let vm' = dropN 2 vm {functions = Map.insert funcId funcCode vm.functions}
        done (tally (tallyPushOp (B.length funcCode)) vm')
      _ -> Left ErrInvalidStackOperation
  OP_INVOKE -> do
    unless env.may2026 $ Left ErrBadOpcode
    funcId <- topItem
    when (B.length funcId > maxFunctionIdentifierSize) $ Left ErrInvalidFunctionIdentifier
    case Map.lookup funcId vm.functions of
      Nothing -> Left ErrInvokedUndefinedFunction
      Just body -> do
        when (B.length body > maxScriptSize) $ Left ErrScriptSize
        let child = newFrame (frameDepth frame) body
        Right (frame, Just child, dropN 1 vm)
  -- Control
  _
    | op == OP_IF || op == OP_NOTIF -> do
        (value, vm') <-
          if fExec
            then case Stack.top vm.stack of
              Nothing -> Left ErrUnbalancedConditional
              Just item -> do
                when (hasFlag env.flags verifyMinimalIf) $ do
                  when (B.length item > 1) $ Left ErrMinimalIf
                  when (B.length item == 1 && item /= B.singleton 1) $ Left ErrMinimalIf
                let v = castToBool item
                return (if op == OP_NOTIF then not v else v, dropN 1 vm)
            else return (False, vm)
        Right (frame {cond = condPush value frame.cond, control = Nothing : frame.control}, Nothing, vm')
  OP_BEGIN -> do
    unless env.may2026 $ Left ErrBadOpcode
    Right
      ( frame {control = Just frame.pc : frame.control, loopDepth = frame.loopDepth + 1},
        Nothing,
        vm
      )
  OP_UNTIL -> do
    unless env.may2026 $ Left ErrBadOpcode
    start <- maybe (Left ErrUnbalancedControlFlow) Right (loopTop frame)
    (value, vm') <-
      if fExec
        then case Stack.top vm.stack of
          Nothing -> Left ErrInvalidStackOperation
          Just item -> return (castToBool item, dropN 1 vm)
        else return (True, vm)
    if not value
      then Right (frame {pc = start}, Nothing, vm')
      else
        Right
          ( frame {control = drop 1 frame.control, loopDepth = frame.loopDepth - 1},
            Nothing,
            vm'
          )
  OP_ELSE -> do
    when (condSize frame.cond == 0) $ Left ErrUnbalancedConditional
    when (isJust (loopTop frame)) $ Left ErrUnbalancedControlFlow
    Right (frame {cond = condToggle frame.cond}, Nothing, vm)
  OP_ENDIF -> do
    when (condSize frame.cond == 0) $ Left ErrUnbalancedConditional
    when (isJust (loopTop frame)) $ Left ErrUnbalancedControlFlow
    Right (frame {cond = condPop frame.cond, control = drop 1 frame.control}, Nothing, vm)
  OP_VERIFY -> do
    x <- topItem
    if castToBool x then done (dropN 1 vm) else Left ErrVerify
  OP_RETURN -> Left ErrOpReturn
  -- Stack operations
  OP_TOALTSTACK -> do
    x <- topItem
    done (dropN 1 vm) {alt = Stack.push x vm.alt}
  OP_FROMALTSTACK -> case Stack.pop vm.alt of
    Nothing -> Left ErrInvalidAltstackOperation
    Just (x, rest) -> done (pushTally x vm {alt = rest})
  OP_2DROP -> peekN 2 vm >> done (dropN 2 vm)
  OP_2DUP -> do
    items <- peekN 2 vm
    case items of
      [x2, x1] -> done (pushTally x2 (pushTally x1 vm))
      _ -> Left ErrInvalidStackOperation
  OP_3DUP -> do
    items <- peekN 3 vm
    case items of
      [x3, x2, x1] -> done (pushTally x3 (pushTally x2 (pushTally x1 vm)))
      _ -> Left ErrInvalidStackOperation
  OP_2OVER -> do
    items <- peekN 4 vm
    case items of
      [_, _, x2, x1] -> done (pushTally x2 (pushTally x1 vm))
      _ -> Left ErrInvalidStackOperation
  OP_2ROT -> do
    items <- peekN 6 vm
    case items of
      [x6, x5, x4, x3, x2, x1] ->
        done (pushTally x2 (pushTally x1 (push x6 (push x5 (push x4 (push x3 (dropN 6 vm)))))))
      _ -> Left ErrInvalidStackOperation
  OP_2SWAP -> do
    items <- peekN 4 vm
    case items of
      [x4, x3, x2, x1] -> done (push x2 (push x1 (push x4 (push x3 (dropN 4 vm)))))
      _ -> Left ErrInvalidStackOperation
  OP_IFDUP -> do
    x <- topItem
    done (if castToBool x then pushTally x vm else vm)
  OP_DEPTH -> done (pushTally (encodeNumber (toInteger (Stack.depth vm.stack))) vm)
  OP_DROP -> topItem >> done (dropN 1 vm)
  OP_DUP -> topItem >>= \x -> done (pushTally x vm)
  OP_NIP -> do
    items <- peekN 2 vm
    case items of
      [x2, _] -> done (push x2 (dropN 2 vm))
      _ -> Left ErrInvalidStackOperation
  OP_OVER -> do
    items <- peekN 2 vm
    case items of
      [_, x1] -> done (pushTally x1 vm)
      _ -> Left ErrInvalidStackOperation
  _
    | op == OP_PICK || op == OP_ROLL -> do
        _ <- peekN 2 vm
        x <- topItem
        n <- smallNumber env x
        let vm1 = dropN 1 vm
        when (n < 0 || toInteger n >= toInteger (Stack.depth vm1.stack)) $ Left ErrInvalidStackOperation
        let i = fromIntegral n
        if op == OP_ROLL
          then case Stack.removeAt i vm1.stack of
            Just (item, rest) -> done (pushTally item (tally (tallyOp n) vm1 {stack = rest}))
            Nothing -> Left ErrInvalidStackOperation
          else case Stack.itemAt (i + 1) vm1.stack of
            Just item -> done (pushTally item vm1)
            Nothing -> Left ErrInvalidStackOperation
  OP_ROT -> do
    items <- peekN 3 vm
    case items of
      [x3, x2, x1] -> done (push x1 (push x3 (push x2 (dropN 3 vm))))
      _ -> Left ErrInvalidStackOperation
  OP_SWAP -> do
    items <- peekN 2 vm
    case items of
      [x2, x1] -> done (push x1 (push x2 (dropN 2 vm)))
      _ -> Left ErrInvalidStackOperation
  OP_TUCK -> do
    items <- peekN 2 vm
    case items of
      [x2, x1] -> done (tally (tallyPushOp (B.length x2)) (push x2 (push x1 (push x2 (dropN 2 vm)))))
      _ -> Left ErrInvalidStackOperation
  OP_SIZE -> topItem >>= \x -> done (pushTally (encodeNumber (toInteger (B.length x))) vm)
  -- Bitwise logic
  _
    | op == OP_AND || op == OP_OR || op == OP_XOR -> do
        items <- peekN 2 vm
        case items of
          [x2, x1] -> do
            when (B.length x1 /= B.length x2) $ Left ErrInvalidOperandSize
            let f
                  | op == OP_AND = (.&.)
                  | op == OP_OR = (.|.)
                  | otherwise = xor
                result = B.pack (B.zipWith f x1 x2)
            done (tally (tallyOp (fromIntegral (B.length result))) (push result (dropN 2 vm)))
          _ -> Left ErrInvalidStackOperation
  OP_INVERT -> do
    x <- topItem
    when (B.length x > env.maxElem) $ Left ErrPushSize
    done (pushTally (B.map complement x) (dropN 1 vm))
  _
    | op == OP_EQUAL || op == OP_EQUALVERIFY -> do
        items <- peekN 2 vm
        case items of
          [x2, x1] -> do
            let equal = x1 == x2
                vm' = pushTally (boolItem equal) (dropN 2 vm)
            if op == OP_EQUALVERIFY
              then if equal then done (dropN 1 vm') else Left ErrEqualVerify
              else done vm'
          _ -> Left ErrInvalidStackOperation
  -- Numeric
  _
    | op `elem` [OP_1ADD, OP_1SUB, OP_NEGATE, OP_ABS, OP_NOT, OP_0NOTEQUAL] -> do
        x <- topItem
        bn <- number env x
        (result, factor) <- case op of
          OP_1ADD -> (,2) <$> checkRange env (bn + 1)
          OP_1SUB -> (,2) <$> checkRange env (bn - 1)
          OP_NEGATE -> return (negate bn, 2)
          OP_ABS -> return (abs bn, 2)
          OP_NOT -> return (if bn == 0 then 1 else 0, 1)
          _ -> return (if bn /= 0 then 1 else 0, 1)
        vm' <- pushNumber env factor result (dropN 1 vm)
        done vm'
  _
    | op `elem` binaryNumeric -> do
        items <- peekN 2 vm
        case items of
          [x2, x1] -> do
            bn1 <- number env x1
            bn2 <- number env x2
            let quadratic = fromIntegral (B.length x1 * B.length x2) :: Int64
                cmp b = (if b then 1 else 0, 1, 0)
            (result, factor, cost) <- case op of
              OP_ADD -> (,2,0) <$> checkRange env (bn1 + bn2)
              OP_SUB -> (,2,0) <$> checkRange env (bn1 - bn2)
              OP_MUL -> (,2,quadratic) <$> checkRange env (bn1 * bn2)
              OP_DIV
                | bn2 == 0 -> Left ErrDivByZero
                | otherwise -> return (bn1 `quot` bn2, 2, quadratic)
              OP_MOD
                | bn2 == 0 -> Left ErrModByZero
                | otherwise -> return (bn1 `rem` bn2, 2, quadratic)
              OP_BOOLAND -> return (cmp (bn1 /= 0 && bn2 /= 0))
              OP_BOOLOR -> return (cmp (bn1 /= 0 || bn2 /= 0))
              OP_NUMEQUAL -> return (cmp (bn1 == bn2))
              OP_NUMEQUALVERIFY -> return (cmp (bn1 == bn2))
              OP_NUMNOTEQUAL -> return (cmp (bn1 /= bn2))
              OP_LESSTHAN -> return (cmp (bn1 < bn2))
              OP_GREATERTHAN -> return (cmp (bn1 > bn2))
              OP_LESSTHANOREQUAL -> return (cmp (bn1 <= bn2))
              OP_GREATERTHANOREQUAL -> return (cmp (bn1 >= bn2))
              OP_MIN -> return (min bn1 bn2, 2, 0)
              _ -> return (max bn1 bn2, 2, 0)
            vm' <- pushNumber env factor result (dropN 2 (tally (tallyOp cost) vm))
            if op == OP_NUMEQUALVERIFY
              then if result /= 0 then done (dropN 1 vm') else Left ErrNumEqualVerify
              else done vm'
          _ -> Left ErrInvalidStackOperation
  _
    | op == OP_LSHIFTNUM || op == OP_RSHIFTNUM -> do
        _ <- peekN 2 vm
        unless env.vmLimits $ Left ErrUnknown
        x <- topItem
        i32 <- clampInt32 <$> number env x
        when (i32 < 0) $ Left ErrInvalidBitShift
        let nbits = fromIntegral i32 :: Int
            vm1 = dropN 1 vm
        num <- itemAt 1 vm1
        if nbits == 0
          then do
            checkNumberEncoding env.requireMinimal env.maxInt num
            done (tally (tallyPushOp (B.length num)) vm1)
          else do
            n <- number env num
            result <-
              if op == OP_LSHIFTNUM
                then
                  if n == 0
                    then return 0
                    else
                      if nbits + absValNumBits n > maxIntegerSizeBigInt * 8 - 1
                        then Left env.rangeError
                        else checkRange env (n `shiftL` nbits)
                else
                  if nbits >= absValNumBits n
                    then return (if n < 0 then -1 else 0)
                    else return (n `shiftR` nbits)
            let bytes = encodeNumber result
            when (B.length bytes > env.maxElem) $ Left ErrPushSize
            done (pushTally bytes (dropN 1 vm1))
  OP_WITHIN -> do
    items <- peekN 3 vm
    case items of
      [x3, x2, x1] -> do
        bn1 <- number env x1
        bn2 <- number env x2
        bn3 <- number env x3
        done (pushTally (boolItem (bn2 <= bn1 && bn1 < bn3)) (dropN 3 vm))
      _ -> Left ErrInvalidStackOperation
  -- Crypto
  _
    | op >= OP_RIPEMD160 && op <= OP_HASH256 -> do
        x <- topItem
        let (digest, twoRounds) = case op of
              OP_RIPEMD160 -> (runPutS (serialize (ripemd160 x)), False)
              OP_SHA1 -> (runPutS (serialize (sha1 x)), False)
              OP_SHA256 -> (runPutS (serialize (sha256 x)), False)
              OP_HASH160 -> (runPutS (serialize (addressHash x)), True)
              _ -> (runPutS (serialize (doubleSHA256 x)), True)
        done (pushTally digest (dropN 1 (tally (tallyHashOp (B.length x) twoRounds) vm)))
  OP_CODESEPARATOR -> Right (frame {codeStart = frame.pc}, Nothing, vm)
  _
    | op == OP_CHECKSIG || op == OP_CHECKSIGVERIFY -> do
        items <- peekN 2 vm
        case items of
          [pub, sig] -> do
            checkTransactionSignatureEncoding env.flags sig
            checkPubKeyEncoding env.flags pub
            (ok, vm1) <-
              if B.null sig
                then return (False, vm)
                else do
                  let code = cleanupScriptCode env.flags sig scriptCode
                      (good, hashed) = checkSig env sig pub code
                      vm' = tally (tallyHashed hashed . tallySigChecks 1) vm
                  when (not good && hasFlag env.flags verifyNullFail) $ Left ErrSigNullFail
                  return (good, vm')
            let vm2 = pushTally (boolItem ok) (dropN 2 vm1)
            if op == OP_CHECKSIGVERIFY
              then if ok then done (dropN 1 vm2) else Left ErrCheckSigVerify
              else done vm2
          _ -> Left ErrInvalidStackOperation
  _
    | op == OP_CHECKDATASIG || op == OP_CHECKDATASIGVERIFY -> do
        items <- peekN 3 vm
        case items of
          [pub, message, sig] -> do
            checkDataSignatureEncoding env.flags sig
            checkPubKeyEncoding env.flags pub
            (ok, vm1) <-
              if B.null sig
                then return (False, vm)
                else do
                  let good = verifySignature sig pub (sha256 message)
                      vm' = tally (tallyHashOp (B.length message) False . tallySigChecks 1) vm
                  when (not good && hasFlag env.flags verifyNullFail) $ Left ErrSigNullFail
                  return (good, vm')
            let vm2 = pushTally (boolItem ok) (dropN 3 vm1)
            if op == OP_CHECKDATASIGVERIFY
              then if ok then done (dropN 1 vm2) else Left ErrCheckDataSigVerify
              else done vm2
          _ -> Left ErrInvalidStackOperation
  _
    | op == OP_CHECKMULTISIG || op == OP_CHECKMULTISIGVERIFY -> do
        (ok, vm1) <- checkMultisig env scriptCode vm
        let vm2 = pushTally (boolItem ok) vm1
        if op == OP_CHECKMULTISIGVERIFY
          then if ok then done (dropN 1 vm2) else Left ErrCheckMultiSigVerify
          else done vm2
  -- Byte string operations
  OP_CAT -> do
    items <- peekN 2 vm
    case items of
      [x2, x1] -> do
        when (B.length x1 + B.length x2 > env.maxElem) $ Left ErrPushSize
        done (pushTally (x1 <> x2) (dropN 2 vm))
      _ -> Left ErrInvalidStackOperation
  OP_SPLIT -> do
    items <- peekN 2 vm
    case items of
      [x2, x1] -> do
        position <- smallNumber env x2
        when (position < 0 || toInteger position > toInteger (B.length x1)) $ Left ErrInvalidSplitRange
        let (n1, n2) = B.splitAt (fromIntegral position) x1
        done (tally (tallyPushOp (B.length x1)) (push n2 (push n1 (dropN 2 vm))))
      _ -> Left ErrInvalidStackOperation
  OP_REVERSEBYTES -> topItem >>= \x -> done (pushTally (B.reverse x) (dropN 1 vm))
  -- Conversion operations
  OP_NUM2BIN -> do
    items <- peekN 2 vm
    case items of
      [x2, x1] -> do
        sizeArg <- smallNumber env x2
        -- the size is read as an unsigned number: a negative one is huge
        when (sizeArg < 0 || sizeArg > fromIntegral env.maxElem) $ Left ErrPushSize
        let size = fromIntegral sizeArg :: Int
            rawnum = minimallyEncode x1
        when (B.length rawnum > size) $ Left ErrImpossibleEncoding
        let result
              | B.length rawnum == size = rawnum
              | otherwise = case B.unsnoc rawnum of
                  Nothing -> B.replicate (size - 1) 0 <> B.singleton 0
                  Just (body, lastByte) ->
                    let unsigned = B.snoc body (lastByte .&. 0x7f)
                     in unsigned
                          <> B.replicate (size - 1 - B.length unsigned) 0
                          <> B.singleton (lastByte .&. 0x80)
        done (pushTally result (dropN 2 vm))
      _ -> Left ErrInvalidStackOperation
  OP_BIN2NUM -> do
    x <- topItem
    let n = minimallyEncode x
        vm' = pushTally n (dropN 1 vm)
    unless (isMinimallyEncoded env.maxInt n) $ Left env.rangeError
    done vm'
  _
    | op == OP_LSHIFTBIN || op == OP_RSHIFTBIN -> do
        items <- peekN 2 vm
        case items of
          [x2, x1] -> do
            nbits <- clampInt32 <$> number env x2
            when (nbits < 0) $ Left ErrInvalidBitShift
            let result = bitShiftBlob x1 (fromIntegral nbits) (op == OP_RSHIFTBIN)
            when (B.length result > env.maxElem) $ Left ErrPushSize
            done (pushTally result (dropN 2 vm))
          _ -> Left ErrInvalidStackOperation
  -- Native introspection (nullary)
  OP_INPUTINDEX -> done (pushTally (encodeNumber (toInteger env.nIn)) vm)
  OP_ACTIVEBYTECODE -> do
    let active = B.drop frame.codeStart frame.code
    when (B.length active > env.maxElem) $ Left ErrPushSize
    done (pushTally active vm)
  OP_TXVERSION ->
    done (pushTally (encodeNumber (toInteger (fromIntegral env.ctx.tx.version :: Int32))) vm)
  OP_TXINPUTCOUNT -> done (pushTally (encodeNumber (toInteger (V.length env.ctx.inputs))) vm)
  OP_TXOUTPUTCOUNT -> done (pushTally (encodeNumber (toInteger (V.length env.ctx.outputs))) vm)
  OP_TXLOCKTIME -> done (pushTally (encodeNumber (toInteger env.ctx.tx.locktime)) vm)
  -- Native introspection (unary)
  _
    | op >= OP_UTXOVALUE && op <= OP_OUTPUTTOKENAMOUNT -> do
        when (op >= OP_UTXOTOKENCATEGORY && not env.tokens) $ Left ErrBadOpcode
        x <- topItem
        index <- smallNumber env x
        let vm1 = dropN 1 vm
        item <- introspect env op index
        when (B.length item > env.maxElem) $ Left ErrPushSize
        done (pushTally item vm1)
  _ -> Left ErrBadOpcode
  where
    done vm' = Right (frame, Nothing, vm')
    topItem = maybe (Left ErrInvalidStackOperation) Right (Stack.top vm.stack)
    scriptCode = B.drop frame.codeStart frame.code
    tallyHashed hashed
      | hashed > 0 = tallyHashOp hashed True
      | otherwise = id
    binaryNumeric =
      [ OP_ADD,
        OP_SUB,
        OP_MUL,
        OP_DIV,
        OP_MOD,
        OP_BOOLAND,
        OP_BOOLOR,
        OP_NUMEQUAL,
        OP_NUMEQUALVERIFY,
        OP_NUMNOTEQUAL,
        OP_LESSTHAN,
        OP_GREATERTHAN,
        OP_LESSTHANOREQUAL,
        OP_GREATERTHANOREQUAL,
        OP_MIN,
        OP_MAX
      ]
    txIn = env.ctx.inputs V.!? env.nIn
    -- @TransactionSignatureChecker::CheckLockTime@
    checkLockTime :: Integer -> Bool
    checkLockTime n =
      let txLock = toInteger env.ctx.tx.locktime
          threshold = 500000000
       in ((txLock < threshold && n < threshold) || (txLock >= threshold && n >= threshold))
            && n <= txLock
            && maybe False ((/= 0xffffffff) . (.sequence)) txIn
    -- @TransactionSignatureChecker::CheckSequence@
    checkSequence :: Integer -> Bool
    checkSequence n = case txIn of
      Nothing -> False
      Just i ->
        let txSeq = toInteger i.sequence
            mask = sequenceTypeFlag .|. 0xffff
            txMasked = txSeq .&. mask
            nMasked = n .&. mask
         in env.ctx.tx.version >= 2
              && txSeq .&. sequenceDisableFlag == 0
              && ( (txMasked < sequenceTypeFlag && nMasked < sequenceTypeFlag)
                     || (txMasked >= sequenceTypeFlag && nMasked >= sequenceTypeFlag)
                 )
              && nMasked <= txMasked

sequenceDisableFlag :: Integer
sequenceDisableFlag = 1 `shiftL` 31

sequenceTypeFlag :: Integer
sequenceTypeFlag = 1 `shiftL` 22

-- | Remove the pushes of a signature from the script code when it does not
-- use @SIGHASH_FORKID@ (@CleanupScriptCode@).
cleanupScriptCode :: ScriptFlags -> ByteString -> ByteString -> ByteString
cleanupScriptCode flags sig code
  | not (hasFlag flags enableSigHashForkId) || sigHashTypeOf sig .&. 0x40 == 0 =
      snd (findAndDelete code (pushDataScript sig))
  | otherwise = code

-- | Check a transaction signature against a key and the script code
-- (@TransactionSignatureChecker::CheckSig@), and say how many bytes the
-- digest hashed. A key whose length does not match its first byte, or an
-- empty signature, fails before anything is hashed.
checkSig :: Env -> ByteString -> ByteString -> ByteString -> (Bool, Int)
checkSig env sig pub code
  | not validKey = (False, 0)
  | otherwise = case B.unsnoc sig of
      Nothing -> (False, 0)
      Just (body, hashType) ->
        let (digest, hashed) = signatureHash env.ctx env.nIn code (fromIntegral hashType) env.flags
         in (verifySignature body pub digest, hashed)
  where
    validKey = case B.uncons pub of
      Just (h, _)
        | h == 2 || h == 3 -> B.length pub == 33
        | h == 4 || h == 6 || h == 7 -> B.length pub == 65
      _ -> False

-- | @OP_CHECKMULTISIG@ up to its result: whether it succeeded, and the
-- state with its arguments popped.
checkMultisig :: Env -> ByteString -> VM -> Either ScriptError (Bool, VM)
checkMultisig env scriptCode vm0 = do
  keysItem <- itemAt' 1
  nKeys64 <- smallNumber env keysItem
  when (nKeys64 < 0 || nKeys64 > fromIntegral maxPubkeysPerMultisig) $ Left ErrPubkeyCount
  let nKeys = fromIntegral nKeys64 :: Int
  opCount' <-
    if not env.vmLimits
      then do
        let n = vm0.opCount + nKeys
        when (n > maxOpsPerScriptLegacy) $ Left ErrOpCount
        return n
      else return vm0.opCount
  let vm = vm0 {opCount = opCount'}
      idxTopKey = 2
      idxSigCount = idxTopKey + nKeys
  sigsItem <- itemAt' idxSigCount
  nSigs64 <- smallNumber env sigsItem
  when (nSigs64 < 0 || nSigs64 > nKeys64) $ Left ErrSigCount
  let nSigs = fromIntegral nSigs64 :: Int
      idxTopSig = idxSigCount + 1
      idxDummy = idxTopSig + nSigs
  dummy <- itemAt' idxDummy
  let at i = itemAt i vm
  if hasFlag env.flags enableSchnorrMultisig && not (B.null dummy)
    then do
      -- Schnorr multisig
      checkBits <- decodeBitfield dummy nKeys
      when (popCount checkBits /= nSigs) $ Left ErrInvalidBitCount
      let idxBottomKey = idxTopKey + nKeys - 1
          idxBottomSig = idxTopSig + nSigs - 1
          loop :: Int -> Int -> VM -> Either ScriptError (Int, VM)
          loop iSig iKey m
            | iSig >= nSigs = Right (iKey, m)
            | otherwise = do
                when (checkBits `shiftR` iKey == 0) $ Left ErrInvalidBitRange
                let iKey' = iKey + countTrailingZeros32 (checkBits `shiftR` iKey)
                when (iKey' >= nKeys) $ Left ErrPubkeyCount
                sig <- at (idxBottomSig - iSig)
                pub <- at (idxBottomKey - iKey')
                checkTransactionSchnorrSignatureEncoding env.flags sig
                checkPubKeyEncoding env.flags pub
                let (good, hashed) = checkSig env sig pub scriptCode
                unless good $ Left ErrSigNullFail
                let m' = tally (hashTally hashed . tallySigChecks 1) m
                loop (iSig + 1) (iKey' + 1) m'
      (iKey, vm') <- loop 0 0 vm
      when (checkBits `shiftR` iKey /= 0) $ Left ErrInvalidBitCount
      return (True, dropN idxDummy vm')
    else do
      -- Legacy multisig (ECDSA or null)
      sigs <- mapM (\k -> at (idxTopSig + k)) [0 .. nSigs - 1]
      let code = foldl (flip (cleanupScriptCode env.flags)) scriptCode sigs
          loop :: Int -> Int -> VM -> Either ScriptError (Bool, VM)
          loop sigsLeft keysLeft m
            | sigsLeft <= 0 = Right (True, m)
            | otherwise = do
                sig <- at (idxTopSig + (nSigs - sigsLeft))
                pub <- at (idxTopKey + (nKeys - keysLeft))
                checkTransactionECDSASignatureEncoding env.flags sig
                checkPubKeyEncoding env.flags pub
                let (good, hashed) = checkSig env sig pub code
                    m' = tally (hashTally hashed) m
                    sigsLeft' = if good then sigsLeft - 1 else sigsLeft
                    keysLeft' = keysLeft - 1
                if sigsLeft' > keysLeft'
                  then Right (False, m')
                  else loop sigsLeft' keysLeft' m'
      (success, vm') <- loop nSigs nKeys vm
      let allNull = all B.null sigs
      when (not success && hasFlag env.flags verifyNullFail && not allNull) $ Left ErrSigNullFail
      let vm'' = if allNull then vm' else tally (tallySigChecks nKeys) vm'
      return (success, dropN idxDummy vm'')
  where
    itemAt' i
      | Stack.depth vm0.stack < i = Left ErrInvalidStackOperation
      | otherwise = itemAt i vm0
    hashTally hashed
      | hashed > 0 = tallyHashOp hashed True
      | otherwise = id

-- | The number of zero bits below the lowest bit set; the argument is not
-- zero, and the count is at most 31.
countTrailingZeros32 :: Word32 -> Int
countTrailingZeros32 w = popCount ((w .&. negate w) - 1)

-- | Read an input, an output or a coin for the opcodes of introspection.
introspect :: Env -> Word8 -> Int64 -> Either ScriptError ByteString
introspect env op index
  | op `elem` outputOps =
      case outputAt of
        Nothing -> Left ErrInvalidTxOutputIndex
        Just o -> case op of
          OP_OUTPUTVALUE -> value o
          OP_OUTPUTBYTECODE -> Right (bytecode o)
          OP_OUTPUTTOKENCATEGORY -> Right (category o)
          OP_OUTPUTTOKENCOMMITMENT -> Right (commitment o)
          _ -> Right (amount o)
  | otherwise = case inputAt of
      Nothing -> Left ErrInvalidTxInputIndex
      Just (txin, coin) -> case op of
        OP_UTXOVALUE -> value coin
        OP_UTXOBYTECODE -> Right (bytecode coin)
        OP_OUTPOINTTXHASH -> Right (runPutS (serialize txin.outpoint.hash))
        OP_OUTPOINTINDEX -> Right (encodeNumber (toInteger txin.outpoint.index))
        OP_INPUTBYTECODE -> Right txin.script
        OP_INPUTSEQUENCENUMBER -> Right (encodeNumber (toInteger txin.sequence))
        OP_UTXOTOKENCATEGORY -> Right (category coin)
        OP_UTXOTOKENCOMMITMENT -> Right (commitment coin)
        _ -> Right (amount coin)
  where
    outputOps =
      [ OP_OUTPUTVALUE,
        OP_OUTPUTBYTECODE,
        OP_OUTPUTTOKENCATEGORY,
        OP_OUTPUTTOKENCOMMITMENT,
        OP_OUTPUTTOKENAMOUNT
      ]
    i = fromIntegral index :: Int
    valid n = index >= 0 && toInteger index < toInteger n
    outputAt
      | valid (V.length env.ctx.outputs) = env.ctx.outputs V.!? i
      | otherwise = Nothing
    inputAt
      | valid (V.length env.ctx.inputs) = (,) <$> env.ctx.inputs V.!? i <*> env.ctx.coins V.!? i
      | otherwise = Nothing
    -- An amount is an @int64_t@ in the node; the one value that is no
    -- number, its smallest, makes the node fail with an unknown error.
    value :: Output -> Either ScriptError ByteString
    value o =
      let v = fromIntegral o.txOut.value :: Int64
       in if v == minBound then Left ErrUnknown else Right (encodeNumber (toInteger v))
    -- Before tokens, the bytecode of an output with a token prefix is the
    -- whole field, prefix included.
    bytecode :: Output -> ByteString
    bytecode o
      | not env.tokens && isJust o.token = o.txOut.script
      | otherwise = o.script
    category :: Output -> ByteString
    category o = case o.token of
      Nothing -> B.empty
      Just t ->
        runPutS (serialize t.category) <> case t.nft of
          Just n | n.capability == MintingCapability -> B.singleton 0x02
          Just n | n.capability == MutableCapability -> B.singleton 0x01
          _ -> B.empty
    commitment :: Output -> ByteString
    commitment o = case o.token of
      Just t | Just n <- t.nft -> n.commitment
      _ -> B.empty
    amount :: Output -> ByteString
    amount o = case o.token of
      Nothing -> B.empty
      Just t -> encodeNumber (toInteger t.amount)

-- | Shift a string of bytes as one big-endian number of as many bits, with
-- zeros shifted in, keeping its size (@bitShiftBlob@).
bitShiftBlob :: ByteString -> Int -> Bool -> ByteString
bitShiftBlob bytes nbits right
  | B.null bytes || nbits == 0 = bytes
  | nbits >= width = B.replicate size 0
  | otherwise =
      let n = bsToInteger bytes
          shifted
            | right = n `shiftR` nbits
            | otherwise = (n `shiftL` nbits) .&. (1 `shiftL` width - 1)
          out = if shifted == 0 then B.empty else integerToBS (fromInteger (abs shifted))
       in B.replicate (size - B.length out) 0 <> out
  where
    size = B.length bytes
    width = size * 8

-- | Verify an input (@VerifyScript@): run its input script, then the
-- locking script of its coin, then, for a P2SH coin, the redeem script,
-- and apply the rules on what is left. On success it gives the metrics of
-- the input, whose SigChecks the limits of a transaction and of a block
-- count. The index must be one of an input of the context.
verifyScript :: ScriptFlags -> TxContext -> Int -> Either ScriptError ScriptMetrics
verifyScript flags0 ctx nIn = do
  (scriptSig, scriptPubKey) <- case (ctx.inputs V.!? nIn, ctx.coins V.!? nIn) of
    (Just i, Just c) -> Right (i.script, c.script)
    _ -> Left ErrUnknown
  let flags
        | hasFlag flags0 enableSigHashForkId = flags0 .|. verifyStrictEnc
        | otherwise = flags0
      pushOnly = isPushOnly scriptSig
  when (hasFlag flags verifySigPushOnly && not pushOnly) $ Left ErrSigPushOnly
  let metrics0
        | hasFlag flags enableMay2025 =
            emptyMetrics {limits = Just (scriptLimits (hasFlag flags vmLimitsStandard) (B.length scriptSig))}
        | otherwise = emptyMetrics
  (stack1, metrics1) <- evalScript flags ctx nIn metrics0 [] scriptSig
  let (isP2SH, isP2SH32) =
        if hasFlag flags verifyP2SH then isPayToScriptHash flags scriptPubKey else (False, False)
  (stack2, metrics2) <- evalScript flags ctx nIn metrics1 stack1 scriptPubKey
  checkTrue stack2
  (stack3, metrics3, recovered) <-
    if not isP2SH
      then return (stack2, metrics2, False)
      else do
        unless pushOnly $ Left ErrSigPushOnly
        case stack1 of
          [] -> Left ErrUnknown
          redeemScript : rest
            | not (hasFlag flags disallowSegwitRecovery)
                && not isP2SH32
                && null rest
                && isWitnessProgram redeemScript ->
                return (rest, metrics2, True)
            | otherwise -> do
                (stack', metrics') <- evalScript flags ctx nIn metrics2 rest redeemScript
                checkTrue stack'
                return (stack', metrics', False)
  if recovered
    then return metrics3
    else do
      when (hasFlag flags verifyCleanStack && length stack3 /= 1) $ Left ErrCleanStack
      when (hasFlag flags verifyInputSigChecks && B.length scriptSig < metrics3.sigChecks * 43 - 60) $
        Left ErrInputSigChecks
      return metrics3
  where
    checkTrue stack = case stack of
      x : _ | castToBool x -> Right ()
      _ -> Left ErrEvalFalse
