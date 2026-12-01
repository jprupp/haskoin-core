{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE LambdaCase #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Error
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Why a script failed, as Bitcoin Cash Node 29.2.0 says it: a port of
-- @script_error.h@ and @script_error.cpp@.
--
-- Each value of the @ScriptError@ enumeration of the node is a constructor
-- here, in the same order, and 'scriptErrorString' gives the string of
-- @ScriptErrorString@, which the node puts in its reject messages
-- (@mandatory-script-verify-flag-failed (...)@). The strings are part of
-- what is tested against the node: a refusal is only right if it is the
-- refusal the node gives.
--
-- @OK@ and @ERROR_COUNT@ of the node are not errors and have no
-- constructor: success is a 'Right'.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Error
  ( ScriptError (..),
    scriptErrorString,
  )
where

import Control.DeepSeq (NFData)
import GHC.Generics (Generic)

-- | A reason for a script to fail. The names follow the enumeration
-- @ScriptError@ of @script_error.h@, with the prefix @Err@.
data ScriptError
  = ErrUnknown
  | ErrEvalFalse
  | ErrOpReturn
  | -- Max sizes
    ErrScriptSize
  | ErrPushSize
  | ErrOpCount
  | ErrStackSize
  | ErrSigCount
  | ErrPubkeyCount
  | ErrInputSigChecks
  | -- Operands checks
    ErrInvalidOperandSize
  | ErrInvalidNumberRange32Bit
  | ErrImpossibleEncoding
  | ErrInvalidSplitRange
  | ErrInvalidBitCount
  | -- Failed verify operations
    ErrVerify
  | ErrEqualVerify
  | ErrCheckMultiSigVerify
  | ErrCheckSigVerify
  | ErrCheckDataSigVerify
  | ErrNumEqualVerify
  | -- Logical/Format/Canonical errors
    ErrBadOpcode
  | ErrDisabledOpcode
  | ErrInvalidStackOperation
  | ErrInvalidAltstackOperation
  | ErrUnbalancedConditional
  | ErrUnbalancedControlFlow
  | -- Divisor errors
    ErrDivByZero
  | ErrModByZero
  | -- Bitfield errors
    ErrInvalidBitfieldSize
  | ErrInvalidBitRange
  | -- CHECKLOCKTIMEVERIFY and CHECKSEQUENCEVERIFY
    ErrNegativeLocktime
  | ErrUnsatisfiedLocktime
  | -- Malleability
    ErrSigHashtype
  | ErrSigDer
  | ErrMinimalData
  | ErrSigPushOnly
  | ErrSigHighS
  | ErrPubkeyType
  | ErrCleanStack
  | ErrMinimalIf
  | ErrSigNullFail
  | ErrMinimalNum
  | -- Schnorr
    ErrSigBadLength
  | ErrSigNonSchnorr
  | -- softfork safeness
    ErrDiscourageUpgradableNops
  | -- anti replay
    ErrIllegalForkId
  | ErrMustUseForkId
  | -- | Not returned by the interpreter: the limit of SigChecks of a
    -- transaction or a block, which their validation checks.
    ErrSigChecksLimitExceeded
  | -- Operands checks Bigger Integers (64-bit)
    ErrInvalidNumberRange64Bit
  | -- | Native introspection without a transaction. The interpreter of this
    -- library always has the transaction, so it never returns this.
    ErrContextNotPresent
  | -- | Introspection of another coin when only the coin of the input is
    -- known. Every coin is known to this interpreter, so it never returns
    -- this.
    ErrLimitedContextNoSiblingInfo
  | ErrInvalidTxInputIndex
  | ErrInvalidTxOutputIndex
  | -- Targeted VM Limits Chip
    ErrOpCost
  | ErrTooManyHashIters
  | ErrConditionalStackDepth
  | -- Big Integers
    ErrInvalidNumberRangeBigInt
  | -- Control stack depth
    ErrControlStackDepth
  | -- Function definition/invocation errors
    ErrInvalidFunctionIdentifier
  | ErrFunctionOverwriteDisallowed
  | ErrInvokedUndefinedFunction
  | -- Bit Shift
    ErrInvalidBitShift
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | The string of the node for an error (@ScriptErrorString@).
scriptErrorString :: ScriptError -> String
scriptErrorString = \case
  ErrEvalFalse -> "Script evaluated without error but finished with a false/empty top stack element"
  ErrVerify -> "Script failed an OP_VERIFY operation"
  ErrEqualVerify -> "Script failed an OP_EQUALVERIFY operation"
  ErrCheckMultiSigVerify -> "Script failed an OP_CHECKMULTISIGVERIFY operation"
  ErrCheckSigVerify -> "Script failed an OP_CHECKSIGVERIFY operation"
  ErrCheckDataSigVerify -> "Script failed an OP_CHECKDATASIGVERIFY operation"
  ErrNumEqualVerify -> "Script failed an OP_NUMEQUALVERIFY operation"
  ErrScriptSize -> "Script is too big"
  ErrPushSize -> "Push value size limit exceeded"
  ErrOpCount -> "Operation limit exceeded"
  ErrStackSize -> "Stack size limit exceeded"
  ErrSigCount -> "Signature count negative or greater than pubkey count"
  ErrPubkeyCount -> "Pubkey count negative or limit exceeded"
  ErrInputSigChecks -> "Input SigChecks limit exceeded"
  ErrInvalidOperandSize -> "Invalid operand size"
  ErrInvalidNumberRange32Bit -> "Given operand is not a number within the valid range [-2^31 + 1, 2^31 - 1]"
  ErrInvalidNumberRange64Bit -> "Given operand is not a number within the valid range [-2^63 + 1, 2^63 - 1]"
  ErrImpossibleEncoding -> "The requested encoding is impossible to satisfy"
  ErrInvalidSplitRange -> "Invalid OP_SPLIT range"
  ErrInvalidBitCount -> "Invalid number of bit set in OP_CHECKMULTISIG"
  ErrBadOpcode -> "Opcode missing or not understood"
  ErrDisabledOpcode -> "Attempted to use a disabled opcode"
  ErrInvalidStackOperation -> "Operation not valid with the current stack size"
  ErrInvalidAltstackOperation -> "Operation not valid with the current altstack size"
  ErrOpReturn -> "OP_RETURN was encountered"
  ErrUnbalancedConditional -> "Invalid OP_IF construction"
  ErrUnbalancedControlFlow -> "Invalid control flow construction"
  ErrDivByZero -> "Division by zero error"
  ErrModByZero -> "Modulo by zero error"
  ErrInvalidBitfieldSize -> "Bitfield of unexpected size error"
  ErrInvalidBitRange -> "Bitfield's bit out of the expected range"
  ErrNegativeLocktime -> "Negative locktime"
  ErrUnsatisfiedLocktime -> "Locktime requirement not satisfied"
  ErrSigHashtype -> "Signature hash type missing or not understood"
  ErrSigDer -> "Non-canonical DER signature"
  ErrMinimalData -> "Data push larger than necessary"
  ErrSigPushOnly -> "Only push operators allowed in signatures"
  ErrSigHighS -> "Non-canonical signature: S value is unnecessarily high"
  ErrMinimalIf -> "OP_IF/NOTIF argument must be minimal"
  ErrMinimalNum -> "Number encoding must be minimal"
  ErrSigNullFail -> "Signature must be zero for failed CHECK(MULTI)SIG operation"
  ErrSigBadLength -> "Signature cannot be 65 bytes in CHECKMULTISIG"
  ErrSigNonSchnorr -> "Only Schnorr signatures allowed in this operation"
  ErrDiscourageUpgradableNops -> "NOPx reserved for soft-fork upgrades"
  ErrPubkeyType -> "Public key is neither compressed or uncompressed"
  ErrCleanStack -> "Extra items left on stack after execution"
  ErrIllegalForkId -> "Illegal use of SIGHASH_FORKID"
  ErrMustUseForkId -> "Signature must use SIGHASH_FORKID"
  ErrSigChecksLimitExceeded -> "Validation resources exceeded (SigChecks)"
  ErrContextNotPresent -> "Script execution context lacks introspection data"
  ErrLimitedContextNoSiblingInfo -> "Script execution context is limited and lacks sibling utxo data"
  ErrInvalidTxInputIndex -> "The specified transaction input index is out of range"
  ErrInvalidTxOutputIndex -> "The specified transaction output index is out of range"
  ErrOpCost -> "VM cost limit exceeded"
  ErrTooManyHashIters -> "Hash iteration limit exceeded"
  ErrConditionalStackDepth -> "Conditional depth limit exceeded"
  ErrInvalidNumberRangeBigInt ->
    "Given operand is not a number within the valid range [-2^79,999 + 1, 2^79,999 - 1]"
  ErrControlStackDepth -> "Control stack depth limit exceeded"
  ErrInvalidFunctionIdentifier -> "Function identifier is not within the valid range [0, 999]"
  ErrFunctionOverwriteDisallowed ->
    "Redefinition of an existing function with the same identifier is disallowed"
  ErrInvokedUndefinedFunction -> "Attempted to invoke an undefined function"
  ErrInvalidBitShift -> "Given bit shift amount is negative"
  ErrUnknown -> "unknown error"
