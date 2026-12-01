{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The switches of the script interpreter of Bitcoin Cash Node 29.2.0
-- (@script_flags.h@), and the two sets of them that are meant for use.
--
-- The node turns each rule of its interpreter on or off with one bit of a
-- 32-bit word, and keeps every bit even when the rule has been in force for
-- years: its test vectors test one rule at a time by turning others off. The
-- bits are kept here with the same values, so that the vectors run as they
-- run in the node, and so that a set of flags can be compared with the
-- node's number for it.
--
-- Only two sets are meant for use: 'blockFlags', what a block is checked
-- with today, and 'standardFlags', what a node checks a transaction with
-- before it takes it into its mempool. Any other set exists for tests.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
  ( -- * Flags
    ScriptFlags (..),
    hasFlag,
    noFlags,

    -- * Each flag
    verifyP2SH,
    verifyStrictEnc,
    verifyDerSig,
    verifyLowS,
    verifySigPushOnly,
    verifyMinimalData,
    verifyDiscourageUpgradableNops,
    verifyCleanStack,
    verifyCheckLockTimeVerify,
    verifyCheckSequenceVerify,
    verifyMinimalIf,
    verifyNullFail,
    enableSigHashForkId,
    disallowSegwitRecovery,
    enableSchnorrMultisig,
    verifyInputSigChecks,
    enforceSigChecks,
    enableP2SH32,
    enableTokens,
    enableMay2025,
    vmLimitsStandard,
    enableMay2026,

    -- * The sets meant for use
    blockFlags,
    standardFlags,
    mandatoryFlags,
    standardNotMandatoryFlags,
  )
where

import Control.DeepSeq (NFData)
import Data.Bits (Bits, complement, (.&.), (.|.))
import Data.Word (Word32)
import GHC.Generics (Generic)

-- | A set of flags: the word of bits of the node. Combine flags with
-- 'Data.Bits..|.'.
newtype ScriptFlags = ScriptFlags Word32
  deriving stock (Eq, Ord, Show, Read, Generic)
  deriving newtype (Bits, NFData)

-- | Is every bit of the second argument set in the first?
hasFlag :: ScriptFlags -> ScriptFlags -> Bool
hasFlag flags f = flags .&. f == f

-- | No flag (@SCRIPT_VERIFY_NONE@).
noFlags :: ScriptFlags
noFlags = ScriptFlags 0

-- | Evaluate the redeem script of a P2SH output (BIP 16).
verifyP2SH :: ScriptFlags
verifyP2SH = ScriptFlags 0x1

-- | Strict encoding of signatures and public keys, and a defined hash type.
verifyStrictEnc :: ScriptFlags
verifyStrictEnc = ScriptFlags 0x2

-- | Strict DER signatures (BIP 66).
verifyDerSig :: ScriptFlags
verifyDerSig = ScriptFlags 0x4

-- | A signature must have an S of at most half the order.
verifyLowS :: ScriptFlags
verifyLowS = ScriptFlags 0x8

-- | Only pushes in an input script.
verifySigPushOnly :: ScriptFlags
verifySigPushOnly = ScriptFlags 0x20

-- | Minimal pushes, and minimal numbers.
verifyMinimalData :: ScriptFlags
verifyMinimalData = ScriptFlags 0x40

-- | An executed @OP_NOP1@, @OP_NOP4@ to @OP_NOP10@ fails.
verifyDiscourageUpgradableNops :: ScriptFlags
verifyDiscourageUpgradableNops = ScriptFlags 0x80

-- | Exactly one item is left on the stack. Needs 'verifyP2SH'.
verifyCleanStack :: ScriptFlags
verifyCleanStack = ScriptFlags 0x100

-- | @OP_CHECKLOCKTIMEVERIFY@ (BIP 65).
verifyCheckLockTimeVerify :: ScriptFlags
verifyCheckLockTimeVerify = ScriptFlags 0x200

-- | @OP_CHECKSEQUENCEVERIFY@ (BIP 112).
verifyCheckSequenceVerify :: ScriptFlags
verifyCheckSequenceVerify = ScriptFlags 0x400

-- | The argument of @OP_IF@ and @OP_NOTIF@ is empty or the byte 1.
verifyMinimalIf :: ScriptFlags
verifyMinimalIf = ScriptFlags 0x2000

-- | A failed signature check must have empty signatures.
verifyNullFail :: ScriptFlags
verifyNullFail = ScriptFlags 0x4000

-- | Signatures with @SIGHASH_FORKID@, and the digest of BIP 143.
enableSigHashForkId :: ScriptFlags
enableSigHashForkId = ScriptFlags 0x10000

-- | No exception to P2SH and clean stack for segwit recovery.
disallowSegwitRecovery :: ScriptFlags
disallowSegwitRecovery = ScriptFlags 0x100000

-- | The Schnorr mode of @OP_CHECKMULTISIG@, with a field of bits.
enableSchnorrMultisig :: ScriptFlags
enableSchnorrMultisig = ScriptFlags 0x200000

-- | The density of SigChecks of an input is limited by its size.
verifyInputSigChecks :: ScriptFlags
verifyInputSigChecks = ScriptFlags 0x400000

-- | The limit of SigChecks of a transaction is enforced. The interpreter
-- does not read this flag: the validation of a transaction does.
enforceSigChecks :: ScriptFlags
enforceSigChecks = ScriptFlags 0x800000

-- | P2SH with a 32-byte hash (@OP_HASH256@).
enableP2SH32 :: ScriptFlags
enableP2SH32 = ScriptFlags 0x1000000

-- | CashTokens: their introspection opcodes and @SIGHASH_UTXOS@.
enableTokens :: ScriptFlags
enableTokens = ScriptFlags 0x2000000

-- | Upgrade 11 (May 2025): the limits of operation cost and big integers.
enableMay2025 :: ScriptFlags
enableMay2025 = ScriptFlags 0x4000000

-- | The costing of relay: hashing counts three times.
vmLimitsStandard :: ScriptFlags
vmLimitsStandard = ScriptFlags 0x8000000

-- | Upgrade 12 (May 2026): loops, functions, shifts and @OP_INVERT@.
enableMay2026 :: ScriptFlags
enableMay2026 = ScriptFlags 0x10000000

-- | The flags of a block mined today: @GetNextBlockScriptFlags@ of
-- @validation.cpp@ with every upgrade up to upgrade 12 active.
blockFlags :: ScriptFlags
blockFlags =
  foldr
    (.|.)
    noFlags
    [ verifyP2SH,
      verifyDerSig,
      verifyCheckLockTimeVerify,
      verifyCheckSequenceVerify,
      verifyStrictEnc,
      enableSigHashForkId,
      verifyLowS,
      verifyNullFail,
      verifySigPushOnly,
      verifyCleanStack,
      enableSchnorrMultisig,
      verifyMinimalData,
      enforceSigChecks,
      enableTokens,
      enableP2SH32,
      enableMay2025,
      enableMay2026
    ]

-- | @MANDATORY_SCRIPT_VERIFY_FLAGS@ of @policy.h@.
mandatoryFlags :: ScriptFlags
mandatoryFlags =
  foldr
    (.|.)
    noFlags
    [ verifyP2SH,
      verifyStrictEnc,
      enableSigHashForkId,
      verifyLowS,
      verifyNullFail,
      verifyMinimalData,
      enableSchnorrMultisig,
      enforceSigChecks
    ]

-- | @STANDARD_SCRIPT_VERIFY_FLAGS@ of @policy.h@, without the upgrade
-- flags.
standardPolicyFlags :: ScriptFlags
standardPolicyFlags =
  foldr
    (.|.)
    mandatoryFlags
    [ verifyDerSig,
      verifySigPushOnly,
      verifyMinimalData,
      verifyDiscourageUpgradableNops,
      verifyCleanStack,
      verifyCheckLockTimeVerify,
      verifyCheckSequenceVerify,
      disallowSegwitRecovery,
      verifyInputSigChecks
    ]

-- | @STANDARD_NOT_MANDATORY_VERIFY_FLAGS@ of @policy.h@: the flags of relay
-- that a block does not have. A node that refuses a transaction runs it
-- again without them, to tell a refusal of policy from an invalid
-- transaction.
standardNotMandatoryFlags :: ScriptFlags
standardNotMandatoryFlags = standardPolicyFlags .&. complement mandatoryFlags

-- | The flags of the mempool of a node with default settings
-- (@GetMemPoolScriptFlags@ with @-acceptnonstdtxn=0@): 'blockFlags', the
-- flags of policy, and 'vmLimitsStandard'.
standardFlags :: ScriptFlags
standardFlags = blockFlags .|. standardPolicyFlags .|. vmLimitsStandard
