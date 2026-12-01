{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter.Script
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Scripts as the interpreter of Bitcoin Core sees them: a string of bytes,
-- read one opcode at a time (@CScript::GetOp@ of @script/script.h@ and
-- @GetScriptOp@ of @script/script.cpp@), and the tests on whole scripts that
-- the interpreter makes (@IsPushOnly@, @IsWitnessProgram@,
-- @IsPayToScriptHash@, @FindAndDelete@, @CheckMinimalPush@, @IsOpSuccess@).
--
-- = Why bytes and not 'Haskoin.Script.Common.Script'
--
-- The node never parses a script whole. It runs it from its bytes and reads
-- the next opcode only when it gets there, so a script whose last push is
-- cut short runs, and fails only if that push is reached. The digest of a
-- signature covers the bytes of the script code as they are, including
-- such a broken tail, and @FindAndDelete@ and the removal of
-- @OP_CODESEPARATOR@ stop where the reading stops. A
-- 'Haskoin.Script.Common.Script' is a list of parsed opcodes, which cannot
-- hold a script that does not parse, nor tell where a broken one stopped.
-- So the interpreter keeps the bytes and reads them with 'readOp', which
-- says how many bytes it took, also when it fails, as @GetScriptOp@ moves
-- its iterator before it fails.
--
-- For the same reason the opcodes are bytes here: each @OP_@ name below is
-- a pattern of type 'Word8'. They have the names of the node, so that the
-- interpreter reads like @interpreter.cpp@, and clash with the
-- constructors of 'Haskoin.Script.Common.ScriptOp': import this module
-- qualified, or only the names you need.
--
-- The counter of signature operations of the transaction rules reads
-- scripts with 'readOp' as well.
module Haskoin.Validation.BitcoinCore.Interpreter.Script
  ( -- * Reading opcodes
    OpResult (..),
    readOp,
    opcodeName,

    -- * Tests on whole scripts
    isPushOnly,
    isWitnessProgram,
    isPayToScriptHash,
    isPayToAnchor,
    isOpSuccess,
    checkMinimalPush,
    findAndDelete,
    pushData,

    -- * Limits
    maxScriptElementSize,
    maxOpsPerScript,
    maxPubKeysPerMultisig,
    maxScriptSize,
    maxStackSize,
    lockTimeThreshold,
    annexTag,
    validationWeightPerSigopPassed,
    validationWeightOffset,

    -- * Opcodes
    pattern OP_0,
    pattern OP_PUSHDATA1,
    pattern OP_PUSHDATA2,
    pattern OP_PUSHDATA4,
    pattern OP_1NEGATE,
    pattern OP_RESERVED,
    pattern OP_1,
    pattern OP_2,
    pattern OP_3,
    pattern OP_4,
    pattern OP_5,
    pattern OP_6,
    pattern OP_7,
    pattern OP_8,
    pattern OP_9,
    pattern OP_10,
    pattern OP_11,
    pattern OP_12,
    pattern OP_13,
    pattern OP_14,
    pattern OP_15,
    pattern OP_16,
    pattern OP_NOP,
    pattern OP_VER,
    pattern OP_IF,
    pattern OP_NOTIF,
    pattern OP_VERIF,
    pattern OP_VERNOTIF,
    pattern OP_ELSE,
    pattern OP_ENDIF,
    pattern OP_VERIFY,
    pattern OP_RETURN,
    pattern OP_TOALTSTACK,
    pattern OP_FROMALTSTACK,
    pattern OP_2DROP,
    pattern OP_2DUP,
    pattern OP_3DUP,
    pattern OP_2OVER,
    pattern OP_2ROT,
    pattern OP_2SWAP,
    pattern OP_IFDUP,
    pattern OP_DEPTH,
    pattern OP_DROP,
    pattern OP_DUP,
    pattern OP_NIP,
    pattern OP_OVER,
    pattern OP_PICK,
    pattern OP_ROLL,
    pattern OP_ROT,
    pattern OP_SWAP,
    pattern OP_TUCK,
    pattern OP_CAT,
    pattern OP_SUBSTR,
    pattern OP_LEFT,
    pattern OP_RIGHT,
    pattern OP_SIZE,
    pattern OP_INVERT,
    pattern OP_AND,
    pattern OP_OR,
    pattern OP_XOR,
    pattern OP_EQUAL,
    pattern OP_EQUALVERIFY,
    pattern OP_RESERVED1,
    pattern OP_RESERVED2,
    pattern OP_1ADD,
    pattern OP_1SUB,
    pattern OP_2MUL,
    pattern OP_2DIV,
    pattern OP_NEGATE,
    pattern OP_ABS,
    pattern OP_NOT,
    pattern OP_0NOTEQUAL,
    pattern OP_ADD,
    pattern OP_SUB,
    pattern OP_MUL,
    pattern OP_DIV,
    pattern OP_MOD,
    pattern OP_LSHIFT,
    pattern OP_RSHIFT,
    pattern OP_BOOLAND,
    pattern OP_BOOLOR,
    pattern OP_NUMEQUAL,
    pattern OP_NUMEQUALVERIFY,
    pattern OP_NUMNOTEQUAL,
    pattern OP_LESSTHAN,
    pattern OP_GREATERTHAN,
    pattern OP_LESSTHANOREQUAL,
    pattern OP_GREATERTHANOREQUAL,
    pattern OP_MIN,
    pattern OP_MAX,
    pattern OP_WITHIN,
    pattern OP_RIPEMD160,
    pattern OP_SHA1,
    pattern OP_SHA256,
    pattern OP_HASH160,
    pattern OP_HASH256,
    pattern OP_CODESEPARATOR,
    pattern OP_CHECKSIG,
    pattern OP_CHECKSIGVERIFY,
    pattern OP_CHECKMULTISIG,
    pattern OP_CHECKMULTISIGVERIFY,
    pattern OP_NOP1,
    pattern OP_CHECKLOCKTIMEVERIFY,
    pattern OP_CHECKSEQUENCEVERIFY,
    pattern OP_NOP4,
    pattern OP_NOP5,
    pattern OP_NOP6,
    pattern OP_NOP7,
    pattern OP_NOP8,
    pattern OP_NOP9,
    pattern OP_NOP10,
    pattern OP_CHECKSIGADD,
    pattern OP_INVALIDOPCODE,
  )
where

import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Text (Text)
import Data.Int (Int64)
import Data.Word (Word32, Word8)

-- | @MAX_SCRIPT_ELEMENT_SIZE@: the longest item a push or a witness may
-- put on the stack, in bytes.
maxScriptElementSize :: Int
maxScriptElementSize = 520

-- | @MAX_OPS_PER_SCRIPT@: the most opcodes above @OP_16@ that a script
-- that is not a tapscript may run, counting the keys of each multisig.
maxOpsPerScript :: Int
maxOpsPerScript = 201

-- | @MAX_PUBKEYS_PER_MULTISIG@
maxPubKeysPerMultisig :: Int
maxPubKeysPerMultisig = 20

-- | @MAX_SCRIPT_SIZE@: the longest script, in bytes, that is not a
-- tapscript.
maxScriptSize :: Int
maxScriptSize = 10000

-- | @MAX_STACK_SIZE@: the most items on the stack and the alternate stack
-- together.
maxStackSize :: Int
maxStackSize = 1000

-- | @LOCKTIME_THRESHOLD@: a lock time below is a height, above a time.
lockTimeThreshold :: Int64
lockTimeThreshold = 500000000

-- | @ANNEX_TAG@: the first byte of the annex of a Taproot witness.
annexTag :: Word8
annexTag = 0x50

-- | @VALIDATION_WEIGHT_PER_SIGOP_PASSED@ (BIP 342)
validationWeightPerSigopPassed :: Int64
validationWeightPerSigopPassed = 50

-- | @VALIDATION_WEIGHT_OFFSET@ (BIP 342)
validationWeightOffset :: Int64
validationWeightOffset = 50

-- | What 'readOp' found at the start of a string of bytes.
data OpResult
  = -- | nothing: the string is empty
    OpEnd
  | -- | a push that the string cuts short. The number is how many bytes
    -- @GetScriptOp@ moved over before it failed: the opcode, and the bytes
    -- of the length when they are all there.
    OpBad !Int
  | -- | an opcode, the data it pushes (empty for an opcode that pushes
    -- nothing), and how many bytes it takes in the script
    OpNext !Word8 !ByteString !Int
  deriving (Eq, Show)

-- | Read the opcode at the start of a string: @GetScriptOp@. An opcode up
-- to @OP_PUSHDATA4@ is followed by its data; any other byte is an opcode
-- alone, whether it has a meaning or not.
readOp :: ByteString -> OpResult
readOp bytes = case B.uncons bytes of
  Nothing -> OpEnd
  Just (op, rest)
    | op < OP_PUSHDATA1 -> withData op 1 (fromIntegral op) rest
    | op == OP_PUSHDATA1 -> sized 1
    | op == OP_PUSHDATA2 -> sized 2
    | op == OP_PUSHDATA4 -> sized 4
    | otherwise -> OpNext op B.empty 1
    where
      sized n
        | B.length rest < n = OpBad 1
        | otherwise =
            let (lenBytes, rest') = B.splitAt n rest
             in withData op (1 + n) (littleEndian lenBytes) rest'
  where
    -- The size is a 'Word32', as in the node, and an 'Int' of 64 bits
    -- holds it without loss.
    withData :: Word8 -> Int -> Word32 -> ByteString -> OpResult
    withData op used size rest
      | B.length rest < fromIntegral size = OpBad used
      | otherwise = OpNext op (B.take (fromIntegral size) rest) (used + fromIntegral size)

-- | A length of one, two or four bytes, little-endian.
littleEndian :: ByteString -> Word32
littleEndian = B.foldr' (\b acc -> (acc `shiftL` 8) .|. fromIntegral b) 0

-- | @CScript::IsPushOnly@: whether every opcode of a script reads and is a
-- push, @OP_RESERVED@ included as in the node.
isPushOnly :: ByteString -> Bool
isPushOnly bytes = case readOp bytes of
  OpEnd -> True
  OpBad _ -> False
  OpNext op _ used
    | op > OP_16 -> False
    | otherwise -> isPushOnly (B.drop used bytes)

-- | @CScript::IsWitnessProgram@: a version opcode and one direct push of 2
-- to 40 bytes, and nothing else. The version and the program.
isWitnessProgram :: ByteString -> Maybe (Int, ByteString)
isWitnessProgram bytes = case B.unpack (B.take 2 bytes) of
  [v, len]
    | size < 4 || size > 42 -> Nothing
    | v /= OP_0 && (v < OP_1 || v > OP_16) -> Nothing
    | fromIntegral len + 2 == size -> Just (decodeSmall v, B.drop 2 bytes)
    | otherwise -> Nothing
  _ -> Nothing
  where
    size = B.length bytes
    decodeSmall v
      | v == OP_0 = 0
      | otherwise = fromIntegral v - fromIntegral OP_1 + 1

-- | @CScript::IsPayToScriptHash@: @OP_HASH160@, a push of 20 bytes,
-- @OP_EQUAL@, in exactly these 23 bytes.
isPayToScriptHash :: ByteString -> Bool
isPayToScriptHash bytes =
  B.length bytes == 23
    && B.take 2 bytes == B.pack [OP_HASH160, 0x14]
    && B.drop 22 bytes == B.singleton OP_EQUAL

-- | @CScript::IsPayToAnchor(version, program)@: the witness program of an
-- anchor output, version 1 and the two bytes @4e73@.
isPayToAnchor :: Int -> ByteString -> Bool
isPayToAnchor version program = version == 1 && program == B.pack [0x4e, 0x73]

-- | @IsOpSuccess@: the opcodes that make a tapscript succeed at once
-- (BIP 342).
isOpSuccess :: Word8 -> Bool
isOpSuccess op =
  op == 80
    || op == 98
    || (op >= 126 && op <= 129)
    || (op >= 131 && op <= 134)
    || (op >= 137 && op <= 138)
    || (op >= 141 && op <= 142)
    || (op >= 149 && op <= 153)
    || (op >= 187 && op <= 254)

-- | @CheckMinimalPush@: whether a push opcode, up to @OP_PUSHDATA4@, is the
-- shortest way to push its data. Data that @OP_0@, @OP_1@ to @OP_16@ or
-- @OP_1NEGATE@ pushes must use them.
checkMinimalPush :: ByteString -> Word8 -> Bool
checkMinimalPush bytes op
  | size == 0 = op == OP_0
  | size == 1, Just (b, _) <- B.uncons bytes, b >= 1 && b <= 16 = False
  | bytes == B.singleton 0x81 = False
  | size <= 75 = fromIntegral op == size
  | size <= 255 = op == OP_PUSHDATA1
  | size <= 65535 = op == OP_PUSHDATA2
  | otherwise = True
  where
    size = B.length bytes

-- | The script that pushes a string, as @CScript() << data@ writes it: a
-- direct push up to 75 bytes, then @OP_PUSHDATA1@, @OP_PUSHDATA2@ and
-- @OP_PUSHDATA4@. The empty string is @OP_0@. Unlike 'checkMinimalPush',
-- one byte from 1 to 16 is a direct push, not @OP_1@ to @OP_16@.
pushData :: ByteString -> ByteString
pushData bytes = header <> bytes
  where
    size = B.length bytes
    header
      | size < fromIntegral OP_PUSHDATA1 = B.singleton (fromIntegral size)
      | size <= 0xff = B.pack [OP_PUSHDATA1, fromIntegral size]
      | size <= 0xffff = B.pack [OP_PUSHDATA2, fromIntegral size, fromIntegral (size `div` 0x100)]
      | otherwise = B.cons OP_PUSHDATA4 (B.pack [fromIntegral (size `div` (0x100 ^ k)) | k <- [0 .. 3 :: Int]])

-- | @FindAndDelete@ of @interpreter.cpp@: take every copy of a string out
-- of a script, where it starts at the boundary of an opcode, and give how
-- many were taken and the script that is left. Copies that follow each
-- other are all taken, and the reading of opcodes goes on after them. The
-- reading stops at a push that the script cuts short, and what follows is
-- kept as it is. An empty string takes nothing out.
--
-- The script is the same value when nothing was taken, as in the node.
findAndDelete :: ByteString -> ByteString -> (Int, ByteString)
findAndDelete script needle
  | B.null needle = (0, script)
  | otherwise = go 0 0 0 []
  where
    needleSize = B.length needle
    -- pc2 is where the bytes not yet kept start, pc where reading is
    go :: Int -> Int -> Int -> [ByteString] -> (Int, ByteString)
    go found pc2 pc kept =
      let kept' = slice pc2 pc : kept
          (pc', found') = skip pc found
       in case readOp (B.drop pc' script) of
            OpNext _ _ used -> go found' pc' (pc' + used) kept'
            _
              | found' > 0 -> (found', B.concat (reverse (B.drop pc' script : kept')))
              | otherwise -> (0, script)
    -- Every copy that starts here, one after the other; each is at least
    -- one byte, so pc grows
    skip pc found
      | needle `B.isPrefixOf` B.drop pc script = skip (pc + needleSize) (found + 1)
      | otherwise = (pc, found)
    slice from to = B.take (to - from) (B.drop from script)

-- | The name of an opcode in Bitcoin Core (@GetOpName@), for the opcodes
-- that have one and are not data pushes.
opcodeName :: Word8 -> Maybe Text
opcodeName op = case op of
  0x00 -> Just "OP_0"
  0x4c -> Just "OP_PUSHDATA1"
  0x4d -> Just "OP_PUSHDATA2"
  0x4e -> Just "OP_PUSHDATA4"
  0x4f -> Just "OP_1NEGATE"
  0x50 -> Just "OP_RESERVED"
  0x51 -> Just "OP_1"
  0x52 -> Just "OP_2"
  0x53 -> Just "OP_3"
  0x54 -> Just "OP_4"
  0x55 -> Just "OP_5"
  0x56 -> Just "OP_6"
  0x57 -> Just "OP_7"
  0x58 -> Just "OP_8"
  0x59 -> Just "OP_9"
  0x5a -> Just "OP_10"
  0x5b -> Just "OP_11"
  0x5c -> Just "OP_12"
  0x5d -> Just "OP_13"
  0x5e -> Just "OP_14"
  0x5f -> Just "OP_15"
  0x60 -> Just "OP_16"
  0x61 -> Just "OP_NOP"
  0x62 -> Just "OP_VER"
  0x63 -> Just "OP_IF"
  0x64 -> Just "OP_NOTIF"
  0x65 -> Just "OP_VERIF"
  0x66 -> Just "OP_VERNOTIF"
  0x67 -> Just "OP_ELSE"
  0x68 -> Just "OP_ENDIF"
  0x69 -> Just "OP_VERIFY"
  0x6a -> Just "OP_RETURN"
  0x6b -> Just "OP_TOALTSTACK"
  0x6c -> Just "OP_FROMALTSTACK"
  0x6d -> Just "OP_2DROP"
  0x6e -> Just "OP_2DUP"
  0x6f -> Just "OP_3DUP"
  0x70 -> Just "OP_2OVER"
  0x71 -> Just "OP_2ROT"
  0x72 -> Just "OP_2SWAP"
  0x73 -> Just "OP_IFDUP"
  0x74 -> Just "OP_DEPTH"
  0x75 -> Just "OP_DROP"
  0x76 -> Just "OP_DUP"
  0x77 -> Just "OP_NIP"
  0x78 -> Just "OP_OVER"
  0x79 -> Just "OP_PICK"
  0x7a -> Just "OP_ROLL"
  0x7b -> Just "OP_ROT"
  0x7c -> Just "OP_SWAP"
  0x7d -> Just "OP_TUCK"
  0x7e -> Just "OP_CAT"
  0x7f -> Just "OP_SUBSTR"
  0x80 -> Just "OP_LEFT"
  0x81 -> Just "OP_RIGHT"
  0x82 -> Just "OP_SIZE"
  0x83 -> Just "OP_INVERT"
  0x84 -> Just "OP_AND"
  0x85 -> Just "OP_OR"
  0x86 -> Just "OP_XOR"
  0x87 -> Just "OP_EQUAL"
  0x88 -> Just "OP_EQUALVERIFY"
  0x89 -> Just "OP_RESERVED1"
  0x8a -> Just "OP_RESERVED2"
  0x8b -> Just "OP_1ADD"
  0x8c -> Just "OP_1SUB"
  0x8d -> Just "OP_2MUL"
  0x8e -> Just "OP_2DIV"
  0x8f -> Just "OP_NEGATE"
  0x90 -> Just "OP_ABS"
  0x91 -> Just "OP_NOT"
  0x92 -> Just "OP_0NOTEQUAL"
  0x93 -> Just "OP_ADD"
  0x94 -> Just "OP_SUB"
  0x95 -> Just "OP_MUL"
  0x96 -> Just "OP_DIV"
  0x97 -> Just "OP_MOD"
  0x98 -> Just "OP_LSHIFT"
  0x99 -> Just "OP_RSHIFT"
  0x9a -> Just "OP_BOOLAND"
  0x9b -> Just "OP_BOOLOR"
  0x9c -> Just "OP_NUMEQUAL"
  0x9d -> Just "OP_NUMEQUALVERIFY"
  0x9e -> Just "OP_NUMNOTEQUAL"
  0x9f -> Just "OP_LESSTHAN"
  0xa0 -> Just "OP_GREATERTHAN"
  0xa1 -> Just "OP_LESSTHANOREQUAL"
  0xa2 -> Just "OP_GREATERTHANOREQUAL"
  0xa3 -> Just "OP_MIN"
  0xa4 -> Just "OP_MAX"
  0xa5 -> Just "OP_WITHIN"
  0xa6 -> Just "OP_RIPEMD160"
  0xa7 -> Just "OP_SHA1"
  0xa8 -> Just "OP_SHA256"
  0xa9 -> Just "OP_HASH160"
  0xaa -> Just "OP_HASH256"
  0xab -> Just "OP_CODESEPARATOR"
  0xac -> Just "OP_CHECKSIG"
  0xad -> Just "OP_CHECKSIGVERIFY"
  0xae -> Just "OP_CHECKMULTISIG"
  0xaf -> Just "OP_CHECKMULTISIGVERIFY"
  0xb0 -> Just "OP_NOP1"
  0xb1 -> Just "OP_CHECKLOCKTIMEVERIFY"
  0xb2 -> Just "OP_CHECKSEQUENCEVERIFY"
  0xb3 -> Just "OP_NOP4"
  0xb4 -> Just "OP_NOP5"
  0xb5 -> Just "OP_NOP6"
  0xb6 -> Just "OP_NOP7"
  0xb7 -> Just "OP_NOP8"
  0xb8 -> Just "OP_NOP9"
  0xb9 -> Just "OP_NOP10"
  0xba -> Just "OP_CHECKSIGADD"
  0xff -> Just "OP_INVALIDOPCODE"
  _ -> Nothing

pattern OP_0 :: Word8
pattern OP_0 = 0x00

pattern OP_PUSHDATA1 :: Word8
pattern OP_PUSHDATA1 = 0x4c

pattern OP_PUSHDATA2 :: Word8
pattern OP_PUSHDATA2 = 0x4d

pattern OP_PUSHDATA4 :: Word8
pattern OP_PUSHDATA4 = 0x4e

pattern OP_1NEGATE :: Word8
pattern OP_1NEGATE = 0x4f

pattern OP_RESERVED :: Word8
pattern OP_RESERVED = 0x50

pattern OP_1 :: Word8
pattern OP_1 = 0x51

pattern OP_2 :: Word8
pattern OP_2 = 0x52

pattern OP_3 :: Word8
pattern OP_3 = 0x53

pattern OP_4 :: Word8
pattern OP_4 = 0x54

pattern OP_5 :: Word8
pattern OP_5 = 0x55

pattern OP_6 :: Word8
pattern OP_6 = 0x56

pattern OP_7 :: Word8
pattern OP_7 = 0x57

pattern OP_8 :: Word8
pattern OP_8 = 0x58

pattern OP_9 :: Word8
pattern OP_9 = 0x59

pattern OP_10 :: Word8
pattern OP_10 = 0x5a

pattern OP_11 :: Word8
pattern OP_11 = 0x5b

pattern OP_12 :: Word8
pattern OP_12 = 0x5c

pattern OP_13 :: Word8
pattern OP_13 = 0x5d

pattern OP_14 :: Word8
pattern OP_14 = 0x5e

pattern OP_15 :: Word8
pattern OP_15 = 0x5f

pattern OP_16 :: Word8
pattern OP_16 = 0x60

pattern OP_NOP :: Word8
pattern OP_NOP = 0x61

pattern OP_VER :: Word8
pattern OP_VER = 0x62

pattern OP_IF :: Word8
pattern OP_IF = 0x63

pattern OP_NOTIF :: Word8
pattern OP_NOTIF = 0x64

pattern OP_VERIF :: Word8
pattern OP_VERIF = 0x65

pattern OP_VERNOTIF :: Word8
pattern OP_VERNOTIF = 0x66

pattern OP_ELSE :: Word8
pattern OP_ELSE = 0x67

pattern OP_ENDIF :: Word8
pattern OP_ENDIF = 0x68

pattern OP_VERIFY :: Word8
pattern OP_VERIFY = 0x69

pattern OP_RETURN :: Word8
pattern OP_RETURN = 0x6a

pattern OP_TOALTSTACK :: Word8
pattern OP_TOALTSTACK = 0x6b

pattern OP_FROMALTSTACK :: Word8
pattern OP_FROMALTSTACK = 0x6c

pattern OP_2DROP :: Word8
pattern OP_2DROP = 0x6d

pattern OP_2DUP :: Word8
pattern OP_2DUP = 0x6e

pattern OP_3DUP :: Word8
pattern OP_3DUP = 0x6f

pattern OP_2OVER :: Word8
pattern OP_2OVER = 0x70

pattern OP_2ROT :: Word8
pattern OP_2ROT = 0x71

pattern OP_2SWAP :: Word8
pattern OP_2SWAP = 0x72

pattern OP_IFDUP :: Word8
pattern OP_IFDUP = 0x73

pattern OP_DEPTH :: Word8
pattern OP_DEPTH = 0x74

pattern OP_DROP :: Word8
pattern OP_DROP = 0x75

pattern OP_DUP :: Word8
pattern OP_DUP = 0x76

pattern OP_NIP :: Word8
pattern OP_NIP = 0x77

pattern OP_OVER :: Word8
pattern OP_OVER = 0x78

pattern OP_PICK :: Word8
pattern OP_PICK = 0x79

pattern OP_ROLL :: Word8
pattern OP_ROLL = 0x7a

pattern OP_ROT :: Word8
pattern OP_ROT = 0x7b

pattern OP_SWAP :: Word8
pattern OP_SWAP = 0x7c

pattern OP_TUCK :: Word8
pattern OP_TUCK = 0x7d

pattern OP_CAT :: Word8
pattern OP_CAT = 0x7e

pattern OP_SUBSTR :: Word8
pattern OP_SUBSTR = 0x7f

pattern OP_LEFT :: Word8
pattern OP_LEFT = 0x80

pattern OP_RIGHT :: Word8
pattern OP_RIGHT = 0x81

pattern OP_SIZE :: Word8
pattern OP_SIZE = 0x82

pattern OP_INVERT :: Word8
pattern OP_INVERT = 0x83

pattern OP_AND :: Word8
pattern OP_AND = 0x84

pattern OP_OR :: Word8
pattern OP_OR = 0x85

pattern OP_XOR :: Word8
pattern OP_XOR = 0x86

pattern OP_EQUAL :: Word8
pattern OP_EQUAL = 0x87

pattern OP_EQUALVERIFY :: Word8
pattern OP_EQUALVERIFY = 0x88

pattern OP_RESERVED1 :: Word8
pattern OP_RESERVED1 = 0x89

pattern OP_RESERVED2 :: Word8
pattern OP_RESERVED2 = 0x8a

pattern OP_1ADD :: Word8
pattern OP_1ADD = 0x8b

pattern OP_1SUB :: Word8
pattern OP_1SUB = 0x8c

pattern OP_2MUL :: Word8
pattern OP_2MUL = 0x8d

pattern OP_2DIV :: Word8
pattern OP_2DIV = 0x8e

pattern OP_NEGATE :: Word8
pattern OP_NEGATE = 0x8f

pattern OP_ABS :: Word8
pattern OP_ABS = 0x90

pattern OP_NOT :: Word8
pattern OP_NOT = 0x91

pattern OP_0NOTEQUAL :: Word8
pattern OP_0NOTEQUAL = 0x92

pattern OP_ADD :: Word8
pattern OP_ADD = 0x93

pattern OP_SUB :: Word8
pattern OP_SUB = 0x94

pattern OP_MUL :: Word8
pattern OP_MUL = 0x95

pattern OP_DIV :: Word8
pattern OP_DIV = 0x96

pattern OP_MOD :: Word8
pattern OP_MOD = 0x97

pattern OP_LSHIFT :: Word8
pattern OP_LSHIFT = 0x98

pattern OP_RSHIFT :: Word8
pattern OP_RSHIFT = 0x99

pattern OP_BOOLAND :: Word8
pattern OP_BOOLAND = 0x9a

pattern OP_BOOLOR :: Word8
pattern OP_BOOLOR = 0x9b

pattern OP_NUMEQUAL :: Word8
pattern OP_NUMEQUAL = 0x9c

pattern OP_NUMEQUALVERIFY :: Word8
pattern OP_NUMEQUALVERIFY = 0x9d

pattern OP_NUMNOTEQUAL :: Word8
pattern OP_NUMNOTEQUAL = 0x9e

pattern OP_LESSTHAN :: Word8
pattern OP_LESSTHAN = 0x9f

pattern OP_GREATERTHAN :: Word8
pattern OP_GREATERTHAN = 0xa0

pattern OP_LESSTHANOREQUAL :: Word8
pattern OP_LESSTHANOREQUAL = 0xa1

pattern OP_GREATERTHANOREQUAL :: Word8
pattern OP_GREATERTHANOREQUAL = 0xa2

pattern OP_MIN :: Word8
pattern OP_MIN = 0xa3

pattern OP_MAX :: Word8
pattern OP_MAX = 0xa4

pattern OP_WITHIN :: Word8
pattern OP_WITHIN = 0xa5

pattern OP_RIPEMD160 :: Word8
pattern OP_RIPEMD160 = 0xa6

pattern OP_SHA1 :: Word8
pattern OP_SHA1 = 0xa7

pattern OP_SHA256 :: Word8
pattern OP_SHA256 = 0xa8

pattern OP_HASH160 :: Word8
pattern OP_HASH160 = 0xa9

pattern OP_HASH256 :: Word8
pattern OP_HASH256 = 0xaa

pattern OP_CODESEPARATOR :: Word8
pattern OP_CODESEPARATOR = 0xab

pattern OP_CHECKSIG :: Word8
pattern OP_CHECKSIG = 0xac

pattern OP_CHECKSIGVERIFY :: Word8
pattern OP_CHECKSIGVERIFY = 0xad

pattern OP_CHECKMULTISIG :: Word8
pattern OP_CHECKMULTISIG = 0xae

pattern OP_CHECKMULTISIGVERIFY :: Word8
pattern OP_CHECKMULTISIGVERIFY = 0xaf

pattern OP_NOP1 :: Word8
pattern OP_NOP1 = 0xb0

pattern OP_CHECKLOCKTIMEVERIFY :: Word8
pattern OP_CHECKLOCKTIMEVERIFY = 0xb1

pattern OP_CHECKSEQUENCEVERIFY :: Word8
pattern OP_CHECKSEQUENCEVERIFY = 0xb2

pattern OP_NOP4 :: Word8
pattern OP_NOP4 = 0xb3

pattern OP_NOP5 :: Word8
pattern OP_NOP5 = 0xb4

pattern OP_NOP6 :: Word8
pattern OP_NOP6 = 0xb5

pattern OP_NOP7 :: Word8
pattern OP_NOP7 = 0xb6

pattern OP_NOP8 :: Word8
pattern OP_NOP8 = 0xb7

pattern OP_NOP9 :: Word8
pattern OP_NOP9 = 0xb8

pattern OP_NOP10 :: Word8
pattern OP_NOP10 = 0xb9

pattern OP_CHECKSIGADD :: Word8
pattern OP_CHECKSIGADD = 0xba

pattern OP_INVALIDOPCODE :: Word8
pattern OP_INVALIDOPCODE = 0xff

