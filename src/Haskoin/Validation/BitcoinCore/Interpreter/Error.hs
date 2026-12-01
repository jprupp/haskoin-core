{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter.Error
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Why the interpreter refuses a spend: one constructor for each
-- @SCRIPT_ERR_*@ of @script\/script_error.h@ of Bitcoin Core, but
-- @SCRIPT_ERR_OK@, which is 'Right' here, and @SCRIPT_ERR_ERROR_COUNT@,
-- which is no error.
--
-- The interpreter returns the first error the node would set, so that a
-- caller can log what a node logs: 'scriptErrorString' is the message of
-- the node (@ScriptErrorString@), and 'scriptErrorCode' the name of its
-- enumeration, which the test vectors of the node use.
module Haskoin.Validation.BitcoinCore.Interpreter.Error
  ( ScriptError (..),
    scriptErrorString,
    scriptErrorCode,
  )
where

import Data.Text (Text)

-- | A refusal of the interpreter. The constructors are in the order of
-- @ScriptError_t@, and each names its @SCRIPT_ERR_@ value.
data ScriptError
  = -- | @SCRIPT_ERR_UNKNOWN_ERROR@
    ErrUnknownError
  | -- | @SCRIPT_ERR_EVAL_FALSE@
    ErrEvalFalse
  | -- | @SCRIPT_ERR_OP_RETURN@
    ErrOpReturn
  | -- | @SCRIPT_ERR_SCRIPTNUM@
    ErrScriptNum
  | -- | @SCRIPT_ERR_SCRIPT_SIZE@
    ErrScriptSize
  | -- | @SCRIPT_ERR_PUSH_SIZE@
    ErrPushSize
  | -- | @SCRIPT_ERR_OP_COUNT@
    ErrOpCount
  | -- | @SCRIPT_ERR_STACK_SIZE@
    ErrStackSize
  | -- | @SCRIPT_ERR_SIG_COUNT@
    ErrSigCount
  | -- | @SCRIPT_ERR_PUBKEY_COUNT@
    ErrPubKeyCount
  | -- | @SCRIPT_ERR_VERIFY@
    ErrVerify
  | -- | @SCRIPT_ERR_EQUALVERIFY@
    ErrEqualVerify
  | -- | @SCRIPT_ERR_CHECKMULTISIGVERIFY@
    ErrCheckMultiSigVerify
  | -- | @SCRIPT_ERR_CHECKSIGVERIFY@
    ErrCheckSigVerify
  | -- | @SCRIPT_ERR_NUMEQUALVERIFY@
    ErrNumEqualVerify
  | -- | @SCRIPT_ERR_BAD_OPCODE@
    ErrBadOpcode
  | -- | @SCRIPT_ERR_DISABLED_OPCODE@
    ErrDisabledOpcode
  | -- | @SCRIPT_ERR_INVALID_STACK_OPERATION@
    ErrInvalidStackOperation
  | -- | @SCRIPT_ERR_INVALID_ALTSTACK_OPERATION@
    ErrInvalidAltstackOperation
  | -- | @SCRIPT_ERR_UNBALANCED_CONDITIONAL@
    ErrUnbalancedConditional
  | -- | @SCRIPT_ERR_NEGATIVE_LOCKTIME@
    ErrNegativeLockTime
  | -- | @SCRIPT_ERR_UNSATISFIED_LOCKTIME@
    ErrUnsatisfiedLockTime
  | -- | @SCRIPT_ERR_SIG_HASHTYPE@
    ErrSigHashType
  | -- | @SCRIPT_ERR_SIG_DER@
    ErrSigDer
  | -- | @SCRIPT_ERR_MINIMALDATA@
    ErrMinimalData
  | -- | @SCRIPT_ERR_SIG_PUSHONLY@
    ErrSigPushOnly
  | -- | @SCRIPT_ERR_SIG_HIGH_S@
    ErrSigHighS
  | -- | @SCRIPT_ERR_SIG_NULLDUMMY@
    ErrSigNullDummy
  | -- | @SCRIPT_ERR_PUBKEYTYPE@
    ErrPubKeyType
  | -- | @SCRIPT_ERR_CLEANSTACK@
    ErrCleanStack
  | -- | @SCRIPT_ERR_MINIMALIF@
    ErrMinimalIf
  | -- | @SCRIPT_ERR_SIG_NULLFAIL@
    ErrSigNullFail
  | -- | @SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS@
    ErrDiscourageUpgradableNops
  | -- | @SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM@
    ErrDiscourageUpgradableWitnessProgram
  | -- | @SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION@
    ErrDiscourageUpgradableTaprootVersion
  | -- | @SCRIPT_ERR_DISCOURAGE_OP_SUCCESS@
    ErrDiscourageOpSuccess
  | -- | @SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE@
    ErrDiscourageUpgradablePubKeyType
  | -- | @SCRIPT_ERR_WITNESS_PROGRAM_WRONG_LENGTH@
    ErrWitnessProgramWrongLength
  | -- | @SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY@
    ErrWitnessProgramWitnessEmpty
  | -- | @SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH@
    ErrWitnessProgramMismatch
  | -- | @SCRIPT_ERR_WITNESS_MALLEATED@
    ErrWitnessMalleated
  | -- | @SCRIPT_ERR_WITNESS_MALLEATED_P2SH@
    ErrWitnessMalleatedP2SH
  | -- | @SCRIPT_ERR_WITNESS_UNEXPECTED@
    ErrWitnessUnexpected
  | -- | @SCRIPT_ERR_WITNESS_PUBKEYTYPE@
    ErrWitnessPubKeyType
  | -- | @SCRIPT_ERR_SCHNORR_SIG_SIZE@
    ErrSchnorrSigSize
  | -- | @SCRIPT_ERR_SCHNORR_SIG_HASHTYPE@
    ErrSchnorrSigHashType
  | -- | @SCRIPT_ERR_SCHNORR_SIG@
    ErrSchnorrSig
  | -- | @SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE@
    ErrTaprootWrongControlSize
  | -- | @SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT@
    ErrTapscriptValidationWeight
  | -- | @SCRIPT_ERR_TAPSCRIPT_CHECKMULTISIG@
    ErrTapscriptCheckMultiSig
  | -- | @SCRIPT_ERR_TAPSCRIPT_MINIMALIF@
    ErrTapscriptMinimalIf
  | -- | @SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY@
    ErrTapscriptEmptyPubKey
  | -- | @SCRIPT_ERR_OP_CODESEPARATOR@
    ErrOpCodeSeparator
  | -- | @SCRIPT_ERR_SIG_FINDANDDELETE@
    ErrSigFindAndDelete
  deriving (Eq, Ord, Show, Read, Enum, Bounded)

-- | The message of the node for an error: @ScriptErrorString@ of
-- @script\/script_error.cpp@, word for word.
scriptErrorString :: ScriptError -> Text
scriptErrorString e = case e of
  ErrUnknownError -> "unknown error"
  ErrEvalFalse -> "Script evaluated without error but finished with a false/empty top stack element"
  ErrVerify -> "Script failed an OP_VERIFY operation"
  ErrEqualVerify -> "Script failed an OP_EQUALVERIFY operation"
  ErrCheckMultiSigVerify -> "Script failed an OP_CHECKMULTISIGVERIFY operation"
  ErrCheckSigVerify -> "Script failed an OP_CHECKSIGVERIFY operation"
  ErrNumEqualVerify -> "Script failed an OP_NUMEQUALVERIFY operation"
  ErrScriptSize -> "Script is too big"
  ErrPushSize -> "Push value size limit exceeded"
  ErrOpCount -> "Operation limit exceeded"
  ErrStackSize -> "Stack size limit exceeded"
  ErrSigCount -> "Signature count negative or greater than pubkey count"
  ErrPubKeyCount -> "Pubkey count negative or limit exceeded"
  ErrBadOpcode -> "Opcode missing or not understood"
  ErrDisabledOpcode -> "Attempted to use a disabled opcode"
  ErrInvalidStackOperation -> "Operation not valid with the current stack size"
  ErrInvalidAltstackOperation -> "Operation not valid with the current altstack size"
  ErrOpReturn -> "OP_RETURN was encountered"
  ErrUnbalancedConditional -> "Invalid OP_IF construction"
  ErrNegativeLockTime -> "Negative locktime"
  ErrUnsatisfiedLockTime -> "Locktime requirement not satisfied"
  ErrSigHashType -> "Signature hash type missing or not understood"
  ErrSigDer -> "Non-canonical DER signature"
  ErrMinimalData -> "Data push larger than necessary"
  ErrSigPushOnly -> "Only push operators allowed in signatures"
  ErrSigHighS -> "Non-canonical signature: S value is unnecessarily high"
  ErrSigNullDummy -> "Dummy CHECKMULTISIG argument must be zero"
  ErrMinimalIf -> "OP_IF/NOTIF argument must be minimal"
  ErrSigNullFail -> "Signature must be zero for failed CHECK(MULTI)SIG operation"
  ErrDiscourageUpgradableNops -> "NOPx reserved for soft-fork upgrades"
  ErrDiscourageUpgradableWitnessProgram -> "Witness version reserved for soft-fork upgrades"
  ErrDiscourageUpgradableTaprootVersion -> "Taproot version reserved for soft-fork upgrades"
  ErrDiscourageOpSuccess -> "OP_SUCCESSx reserved for soft-fork upgrades"
  ErrDiscourageUpgradablePubKeyType -> "Public key version reserved for soft-fork upgrades"
  ErrPubKeyType -> "Public key is neither compressed or uncompressed"
  ErrCleanStack -> "Stack size must be exactly one after execution"
  ErrWitnessProgramWrongLength -> "Witness program has incorrect length"
  ErrWitnessProgramWitnessEmpty -> "Witness program was passed an empty witness"
  ErrWitnessProgramMismatch -> "Witness program hash mismatch"
  ErrWitnessMalleated -> "Witness requires empty scriptSig"
  ErrWitnessMalleatedP2SH -> "Witness requires only-redeemscript scriptSig"
  ErrWitnessUnexpected -> "Witness provided for non-witness script"
  ErrWitnessPubKeyType -> "Using non-compressed keys in segwit"
  ErrSchnorrSigSize -> "Invalid Schnorr signature size"
  ErrSchnorrSigHashType -> "Invalid Schnorr signature hash type"
  ErrSchnorrSig -> "Invalid Schnorr signature"
  ErrTaprootWrongControlSize -> "Invalid Taproot control block size"
  ErrTapscriptValidationWeight -> "Too much signature validation relative to witness weight"
  ErrTapscriptCheckMultiSig -> "OP_CHECKMULTISIG(VERIFY) is not available in tapscript"
  ErrTapscriptMinimalIf -> "OP_IF/NOTIF argument must be minimal in tapscript"
  ErrTapscriptEmptyPubKey -> "Empty public key in tapscript"
  ErrOpCodeSeparator -> "Using OP_CODESEPARATOR in non-witness script"
  ErrSigFindAndDelete -> "Signature is found in scriptCode"
  ErrScriptNum -> "Script number overflowed or is non-minimally encoded"

-- | The name of the error in the enumeration of the node, without the
-- prefix @SCRIPT_ERR_@: @EVAL_FALSE@ for 'ErrEvalFalse'.
--
-- The test vectors of @script_tests.json@ use these names, with one
-- exception that their reader makes: they write @NULLFAIL@ for
-- @SIG_NULLFAIL@.
scriptErrorCode :: ScriptError -> Text
scriptErrorCode e = case e of
  ErrUnknownError -> "UNKNOWN_ERROR"
  ErrEvalFalse -> "EVAL_FALSE"
  ErrOpReturn -> "OP_RETURN"
  ErrScriptNum -> "SCRIPTNUM"
  ErrScriptSize -> "SCRIPT_SIZE"
  ErrPushSize -> "PUSH_SIZE"
  ErrOpCount -> "OP_COUNT"
  ErrStackSize -> "STACK_SIZE"
  ErrSigCount -> "SIG_COUNT"
  ErrPubKeyCount -> "PUBKEY_COUNT"
  ErrVerify -> "VERIFY"
  ErrEqualVerify -> "EQUALVERIFY"
  ErrCheckMultiSigVerify -> "CHECKMULTISIGVERIFY"
  ErrCheckSigVerify -> "CHECKSIGVERIFY"
  ErrNumEqualVerify -> "NUMEQUALVERIFY"
  ErrBadOpcode -> "BAD_OPCODE"
  ErrDisabledOpcode -> "DISABLED_OPCODE"
  ErrInvalidStackOperation -> "INVALID_STACK_OPERATION"
  ErrInvalidAltstackOperation -> "INVALID_ALTSTACK_OPERATION"
  ErrUnbalancedConditional -> "UNBALANCED_CONDITIONAL"
  ErrNegativeLockTime -> "NEGATIVE_LOCKTIME"
  ErrUnsatisfiedLockTime -> "UNSATISFIED_LOCKTIME"
  ErrSigHashType -> "SIG_HASHTYPE"
  ErrSigDer -> "SIG_DER"
  ErrMinimalData -> "MINIMALDATA"
  ErrSigPushOnly -> "SIG_PUSHONLY"
  ErrSigHighS -> "SIG_HIGH_S"
  ErrSigNullDummy -> "SIG_NULLDUMMY"
  ErrPubKeyType -> "PUBKEYTYPE"
  ErrCleanStack -> "CLEANSTACK"
  ErrMinimalIf -> "MINIMALIF"
  ErrSigNullFail -> "SIG_NULLFAIL"
  ErrDiscourageUpgradableNops -> "DISCOURAGE_UPGRADABLE_NOPS"
  ErrDiscourageUpgradableWitnessProgram -> "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"
  ErrDiscourageUpgradableTaprootVersion -> "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"
  ErrDiscourageOpSuccess -> "DISCOURAGE_OP_SUCCESS"
  ErrDiscourageUpgradablePubKeyType -> "DISCOURAGE_UPGRADABLE_PUBKEYTYPE"
  ErrWitnessProgramWrongLength -> "WITNESS_PROGRAM_WRONG_LENGTH"
  ErrWitnessProgramWitnessEmpty -> "WITNESS_PROGRAM_WITNESS_EMPTY"
  ErrWitnessProgramMismatch -> "WITNESS_PROGRAM_MISMATCH"
  ErrWitnessMalleated -> "WITNESS_MALLEATED"
  ErrWitnessMalleatedP2SH -> "WITNESS_MALLEATED_P2SH"
  ErrWitnessUnexpected -> "WITNESS_UNEXPECTED"
  ErrWitnessPubKeyType -> "WITNESS_PUBKEYTYPE"
  ErrSchnorrSigSize -> "SCHNORR_SIG_SIZE"
  ErrSchnorrSigHashType -> "SCHNORR_SIG_HASHTYPE"
  ErrSchnorrSig -> "SCHNORR_SIG"
  ErrTaprootWrongControlSize -> "TAPROOT_WRONG_CONTROL_SIZE"
  ErrTapscriptValidationWeight -> "TAPSCRIPT_VALIDATION_WEIGHT"
  ErrTapscriptCheckMultiSig -> "TAPSCRIPT_CHECKMULTISIG"
  ErrTapscriptMinimalIf -> "TAPSCRIPT_MINIMALIF"
  ErrTapscriptEmptyPubKey -> "TAPSCRIPT_EMPTY_PUBKEY"
  ErrOpCodeSeparator -> "OP_CODESEPARATOR"
  ErrSigFindAndDelete -> "SIG_FINDANDDELETE"
