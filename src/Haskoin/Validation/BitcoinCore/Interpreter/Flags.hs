{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter.Flags
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The switches of the script interpreter of Bitcoin Core: its script
-- verification flags (@script_verify_flag_name@ in @script\/interpreter.h@).
--
-- = Two sets for callers, the rest for tests
--
-- A node does not pick flags one by one. It verifies the inputs of a block
-- with one set ('consensusFlags') and the inputs of a transaction it is
-- asked to relay with a stricter one ('standardFlags'). __Those two sets
-- are the only ones meant for callers.__ A spend that passes with fewer
-- flags than 'consensusFlags' may still be invalid in every block.
--
-- Every flag is still here, one by one, because the test vectors of the
-- node turn the rules on and off one at a time, and because the order in
-- which the interpreter checks them decides which error comes first.
--
-- = Why a bit set
--
-- The node keeps the flags in the bits of a 64-bit word, and its tests
-- name and combine them freely. A newtype over 'Word64' keeps that: a set
-- costs one word, a test of a flag is one instruction, and the bit of each
-- flag is its position in the enumeration of the node, so that a set
-- printed by the node in hexadecimal reads the same here. A 'Data.Set.Set'
-- of constructors would allocate on every check of the interpreter.
module Haskoin.Validation.BitcoinCore.Interpreter.Flags
  ( -- * The sets meant for callers
    consensusFlags,
    standardFlags,

    -- * Flags one by one
    ScriptFlag (..),
    ScriptFlags,
    noFlags,
    flag,
    flagSet,
    hasFlag,
    addFlag,
    removeFlag,
    unionFlags,
    complementFlags,
    flagsToList,
    flagsFromWord,
    flagsToWord,
    allFlags,

    -- * Names
    scriptFlagName,
    parseScriptFlag,
  )
where

import Data.Bits (complement, setBit, testBit, (.&.), (.|.))
import Data.Text (Text)
import Data.Word (Word64)

-- | One script verification flag of Bitcoin Core, in the order of
-- @script_verify_flag_name@: the position of a constructor is the number of
-- its bit. The comment of each says what turning it on refuses.
data ScriptFlag
  = -- | @SCRIPT_VERIFY_P2SH@: run the redeem script of a pay-to-script-hash
    -- output (BIP 16).
    VerifyP2SH
  | -- | @SCRIPT_VERIFY_STRICTENC@: a signature in strict DER with a
    -- defined hash type, and a public key that is compressed or
    -- uncompressed. Relay only.
    VerifyStrictEnc
  | -- | @SCRIPT_VERIFY_DERSIG@: a signature in strict DER (BIP 66).
    VerifyDerSig
  | -- | @SCRIPT_VERIFY_LOW_S@: strict DER and an S at most half the order
    -- of the curve. Relay only.
    VerifyLowS
  | -- | @SCRIPT_VERIFY_NULLDUMMY@: the extra item that @OP_CHECKMULTISIG@
    -- takes is empty (BIP 147).
    VerifyNullDummy
  | -- | @SCRIPT_VERIFY_SIGPUSHONLY@: an input script holds only pushes.
    -- Relay only.
    VerifySigPushOnly
  | -- | @SCRIPT_VERIFY_MINIMALDATA@: every push and every number in its
    -- shortest form. Relay only.
    VerifyMinimalData
  | -- | @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS@: no executed
    -- @OP_NOP1@ or @OP_NOP4@ to @OP_NOP10@. Relay only.
    VerifyDiscourageUpgradableNops
  | -- | @SCRIPT_VERIFY_CLEANSTACK@: one item left on the stack. Relay only.
    -- Needs 'VerifyP2SH' and 'VerifyWitness'.
    VerifyCleanStack
  | -- | @SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY@: @OP_CHECKLOCKTIMEVERIFY@
    -- (BIP 65), an @OP_NOP2@ without it.
    VerifyCheckLockTimeVerify
  | -- | @SCRIPT_VERIFY_CHECKSEQUENCEVERIFY@: @OP_CHECKSEQUENCEVERIFY@
    -- (BIP 112), an @OP_NOP3@ without it.
    VerifyCheckSequenceVerify
  | -- | @SCRIPT_VERIFY_WITNESS@: the witness programs (BIP 141). Needs
    -- 'VerifyP2SH'.
    VerifyWitness
  | -- | @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM@: no spend of
    -- a witness version that has no meaning yet. Relay only.
    VerifyDiscourageUpgradableWitnessProgram
  | -- | @SCRIPT_VERIFY_MINIMALIF@: the argument of @OP_IF@ and @OP_NOTIF@
    -- in a witness script of version 0 is empty or the byte 1. Relay
    -- only. Tapscript has the rule always.
    VerifyMinimalIf
  | -- | @SCRIPT_VERIFY_NULLFAIL@: a signature that fails is empty. Relay
    -- only.
    VerifyNullFail
  | -- | @SCRIPT_VERIFY_WITNESS_PUBKEYTYPE@: compressed keys in witness
    -- scripts of version 0. Relay only.
    VerifyWitnessPubKeyType
  | -- | @SCRIPT_VERIFY_CONST_SCRIPTCODE@: no @OP_CODESEPARATOR@ and no
    -- signature found in the script code, in scripts that are not witness
    -- scripts. Relay only.
    VerifyConstScriptCode
  | -- | @SCRIPT_VERIFY_TAPROOT@: Taproot and Tapscript (BIP 341 and 342).
    VerifyTaproot
  | -- | @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION@: no unknown
    -- leaf version. Relay only.
    VerifyDiscourageUpgradableTaprootVersion
  | -- | @SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS@: no @OP_SUCCESSx@ in a
    -- tapscript. Relay only.
    VerifyDiscourageOpSuccess
  | -- | @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE@: no public key of
    -- an unknown type in a tapscript. Relay only.
    VerifyDiscourageUpgradablePubKeyType
  deriving (Eq, Ord, Show, Read, Enum, Bounded)

-- | A set of 'ScriptFlag'. Bit @n@ is the flag of position @n@, as in
-- @script_verify_flags@ of Bitcoin Core.
newtype ScriptFlags = ScriptFlags Word64
  deriving stock (Eq, Ord)
  deriving newtype (Show)

-- | No flag: @SCRIPT_VERIFY_NONE@.
noFlags :: ScriptFlags
noFlags = ScriptFlags 0

-- | The set of one flag.
flag :: ScriptFlag -> ScriptFlags
flag f = ScriptFlags (setBit 0 (fromEnum f))

-- | The set of the flags of a list.
flagSet :: [ScriptFlag] -> ScriptFlags
flagSet = foldl' (flip addFlag) noFlags

-- | Whether a set has a flag.
hasFlag :: ScriptFlag -> ScriptFlags -> Bool
hasFlag f (ScriptFlags w) = testBit w (fromEnum f)
{-# INLINE hasFlag #-}

-- | Add a flag to a set.
addFlag :: ScriptFlag -> ScriptFlags -> ScriptFlags
addFlag f (ScriptFlags w) = ScriptFlags (setBit w (fromEnum f))

-- | Take a flag out of a set.
removeFlag :: ScriptFlag -> ScriptFlags -> ScriptFlags
removeFlag f (ScriptFlags w) = ScriptFlags (w .&. complement b)
  where
    ScriptFlags b = flag f

-- | The flags of either set.
unionFlags :: ScriptFlags -> ScriptFlags -> ScriptFlags
unionFlags (ScriptFlags a) (ScriptFlags b) = ScriptFlags (a .|. b)

-- | The flags that a set does not have: @~flags@ of the node, without the
-- bits that name no flag.
complementFlags :: ScriptFlags -> ScriptFlags
complementFlags (ScriptFlags w) = ScriptFlags (complement w .&. b)
  where
    ScriptFlags b = allFlags

-- | The flags of a set, in the order of their bits.
flagsToList :: ScriptFlags -> [ScriptFlag]
flagsToList s = filter (`hasFlag` s) [minBound .. maxBound]

-- | The set of the bits of a word that name a flag. Bits above the last
-- flag are dropped: the node has no meaning for them either.
flagsFromWord :: Word64 -> ScriptFlags
flagsFromWord w = ScriptFlags (w .&. b)
  where
    ScriptFlags b = allFlags

-- | The bits of a set, as the node prints them.
flagsToWord :: ScriptFlags -> Word64
flagsToWord (ScriptFlags w) = w

-- | Every flag.
allFlags :: ScriptFlags
allFlags = flagSet [minBound .. maxBound]

-- | The flags a node applies to the inputs of a block of today:
-- @GetBlockScriptFlags@ of @validation.cpp@ with every deployment active,
-- which is also @MANDATORY_SCRIPT_VERIFY_FLAGS@ of @policy\/policy.h@: P2SH,
-- DERSIG, NULLDUMMY, CHECKLOCKTIMEVERIFY, CHECKSEQUENCEVERIFY, WITNESS and
-- TAPROOT.
--
-- A spend that fails with these flags is invalid in every block. The two
-- old blocks that the node exempts from some of them
-- (@script_flag_exceptions@) are below the anchor of this library and
-- never run a script here.
consensusFlags :: ScriptFlags
consensusFlags =
  flagSet
    [ VerifyP2SH,
      VerifyDerSig,
      VerifyNullDummy,
      VerifyCheckLockTimeVerify,
      VerifyCheckSequenceVerify,
      VerifyWitness,
      VerifyTaproot
    ]

-- | The flags a node applies to a transaction it is asked to relay:
-- @STANDARD_SCRIPT_VERIFY_FLAGS@ of @policy\/policy.h@. They are
-- 'consensusFlags' and every relay rule of the interpreter. A transaction
-- to publish should pass with these: a node with default settings refuses
-- one that does not, although a block may hold it.
standardFlags :: ScriptFlags
standardFlags =
  unionFlags consensusFlags $
    flagSet
      [ VerifyStrictEnc,
        VerifyMinimalData,
        VerifyDiscourageUpgradableNops,
        VerifyCleanStack,
        VerifyMinimalIf,
        VerifyNullFail,
        VerifyLowS,
        VerifyDiscourageUpgradableWitnessProgram,
        VerifyWitnessPubKeyType,
        VerifyConstScriptCode,
        VerifyDiscourageUpgradableTaprootVersion,
        VerifyDiscourageOpSuccess,
        VerifyDiscourageUpgradablePubKeyType
      ]

-- | The name of a flag as the node and its test vectors write it, without
-- the prefix @SCRIPT_VERIFY_@ (@ScriptFlagNamesToEnum@).
scriptFlagName :: ScriptFlag -> Text
scriptFlagName f = case f of
  VerifyP2SH -> "P2SH"
  VerifyStrictEnc -> "STRICTENC"
  VerifyDerSig -> "DERSIG"
  VerifyLowS -> "LOW_S"
  VerifyNullDummy -> "NULLDUMMY"
  VerifySigPushOnly -> "SIGPUSHONLY"
  VerifyMinimalData -> "MINIMALDATA"
  VerifyDiscourageUpgradableNops -> "DISCOURAGE_UPGRADABLE_NOPS"
  VerifyCleanStack -> "CLEANSTACK"
  VerifyCheckLockTimeVerify -> "CHECKLOCKTIMEVERIFY"
  VerifyCheckSequenceVerify -> "CHECKSEQUENCEVERIFY"
  VerifyWitness -> "WITNESS"
  VerifyDiscourageUpgradableWitnessProgram -> "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"
  VerifyMinimalIf -> "MINIMALIF"
  VerifyNullFail -> "NULLFAIL"
  VerifyWitnessPubKeyType -> "WITNESS_PUBKEYTYPE"
  VerifyConstScriptCode -> "CONST_SCRIPTCODE"
  VerifyTaproot -> "TAPROOT"
  VerifyDiscourageUpgradableTaprootVersion -> "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"
  VerifyDiscourageOpSuccess -> "DISCOURAGE_OP_SUCCESS"
  VerifyDiscourageUpgradablePubKeyType -> "DISCOURAGE_UPGRADABLE_PUBKEYTYPE"

-- | The flag of a name of 'scriptFlagName'.
parseScriptFlag :: Text -> Maybe ScriptFlag
parseScriptFlag t = lookup t [(scriptFlagName f, f) | f <- [minBound .. maxBound]]
