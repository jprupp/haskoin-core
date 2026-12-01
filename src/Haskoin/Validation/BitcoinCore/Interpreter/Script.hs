{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE CPP #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}
#ifdef LIQUID
{-# OPTIONS_GHC -fplugin=LiquidHaskell #-}
#endif

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter.Script
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Scripts as the interpreter of Bitcoin Core sees them: a string of bytes,
-- read one opcode at a time (@CScript::GetOp@ of @script\/script.h@ and
-- @GetScriptOp@ of @script\/script.cpp@), and the tests on whole scripts that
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
-- constructors of t'Haskoin.Script.Common.ScriptOp': import this module
-- qualified, or only the names you need.
--
-- The counter of signature operations of the transaction rules reads
-- scripts with 'readOp' as well.
--
-- = What Liquid Haskell proves here
--
-- The module is checked by Liquid Haskell (@scripts\/liquid.sh@, and
-- @doc\/validation\/liquid-haskell.md@ for what that means). The refinements
-- guarantee that 'readOp' takes at least one byte and never more than the
-- string has, also when it fails, and that the data of a push fit in what
-- it took; that 'walkOps', the loop of the interpreter, 'findAndDelete' and
-- 'isPushOnly' end on every script and never read outside it.
module Haskoin.Validation.BitcoinCore.Interpreter.Script
  ( -- * Reading opcodes
    OpResult (..),
    readOp,
    walkOps,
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

-- The refinement of the constructors: a push that fails has moved over at
-- least its opcode, and an opcode takes at least one byte, more than the
-- data it pushes.
{-@ data OpResult
      = OpEnd
      | OpBad {badUsed :: {v : Int | v > 0}}
      | OpNext {nextOp :: Word8, nextData :: ByteString, nextUsed :: {v : Int | v > bslen nextData}}
  @-}

-- How many bytes a result of 'readOp' says it took: none at the end.
{-@ measure opUsed :: OpResult -> Int
      opUsed (OpEnd) = 0
      opUsed (OpBad n) = n
      opUsed (OpNext o d n) = n
  @-}

-- | Read the opcode at the start of a string: @GetScriptOp@. An opcode up
-- to @OP_PUSHDATA4@ is followed by its data; any other byte is an opcode
-- alone, whether it has a meaning or not.
--
-- Checked by Liquid Haskell: the bytes taken, 'OpBad' and 'OpNext' alike,
-- are at least one and at most the length of the string, and the data of
-- an 'OpNext' are shorter than what it took. So a reader that moves on by
-- what 'readOp' took never reads past the end of a script and always
-- moves forward.
{-@ readOp :: bs : ByteString -> {r : OpResult | opUsed r <= bslen bs} @-}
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
    {-@ withData :: Word8 -> used : {v : Int | v > 0} -> Word32 -> rest : ByteString
                 -> {r : OpResult | opUsed r <= used + bslen rest} @-}
    withData :: Word8 -> Int -> Word32 -> ByteString -> OpResult
    withData op used size rest
      | B.length rest < fromIntegral size = OpBad used
      | otherwise = OpNext op (B.take (fromIntegral size) rest) (used + fromIntegral size)

-- | Run a script from its first opcode to its end: the loop of
-- @EvalScript@, which reads the next opcode with @GetScriptOp@ until the
-- end, or until a step fails.
--
-- The step is given the opcode, the data it pushes, the position after
-- it, and how many opcodes came before it. At the end of the script the
-- state goes to the first function. A push that the script cuts short
-- goes to the second, with the position where the reading stopped.
--
-- Checked by Liquid Haskell: the loop ends, whatever the step does,
-- since each round moves forward by at least one byte and never past
-- the end of the script. The interpreter runs its scripts with it, so
-- that its loop is the one that is proved to end.
{-@ walkOps :: (a -> Either e r) -> (Int -> Either e r)
            -> (Word8 -> ByteString -> Int -> Int -> a -> Either e a)
            -> ByteString -> a -> Either e r @-}
walkOps ::
  (a -> Either e r) ->
  (Int -> Either e r) ->
  (Word8 -> ByteString -> Int -> Int -> a -> Either e a) ->
  ByteString ->
  a ->
  Either e r
walkOps onEnd onBad onOp script = go 0 0
  where
    {-@ go :: {pc : Nat | pc <= bslen script} -> Int -> _ -> _ / [bslen script - pc] @-}
    go pc count acc = case readOp (B.drop pc script) of
      OpEnd -> onEnd acc
      OpBad used -> onBad (pc + used)
      OpNext op pushed used -> case onOp op pushed (pc + used) count acc of
        Left e -> Left e
        Right acc' -> go (pc + used) (count + 1) acc'
{-# INLINE walkOps #-}

-- | A length of one, two or four bytes, little-endian.
littleEndian :: ByteString -> Word32
littleEndian = B.foldr' (\b acc -> (acc `shiftL` 8) .|. fromIntegral b) 0

-- | @CScript::IsPushOnly@: whether every opcode of a script reads and is a
-- push, @OP_RESERVED@ included as in the node.
{-@ isPushOnly :: bs : ByteString -> Bool / [bslen bs] @-}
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
      | otherwise =
          B.pack
            [ OP_PUSHDATA4,
              fromIntegral size,
              fromIntegral (size `div` 0x100),
              fromIntegral (size `div` 0x10000),
              fromIntegral (size `div` 0x1000000)
            ]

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
  | otherwise = deleteAll script needle

-- | 'findAndDelete' of a string that is not empty.
{-@ deleteAll :: script : ByteString -> {needle : ByteString | bslen needle > 0} -> (Int, ByteString) @-}
deleteAll :: ByteString -> ByteString -> (Int, ByteString)
deleteAll script needle = go 0 0 0 []
  where
    needleSize = B.length needle
    -- pc2 is where the bytes not yet kept start, pc where reading is. The
    -- reading moves forward on each round, as 'readOp' takes at least one
    -- byte, and stays inside the script: Liquid Haskell checks both, with
    -- what is left of the script as the measure that decreases.
    {-@ go :: Int -> Int -> {pc : Nat | pc <= bslen script} -> [ByteString] -> (Int, ByteString)
            / [bslen script - pc] @-}
    go :: Int -> Int -> Int -> [ByteString] -> (Int, ByteString)
    go found pc2 pc kept =
      let kept' = slice pc2 pc : kept
       in case skip pc found of
            (pc', found') -> case readOp (B.drop pc' script) of
              OpNext _ _ used -> go found' pc' (pc' + used) kept'
              _
                | found' > 0 -> (found', B.concat (reverse (B.drop pc' script : kept')))
                | otherwise -> (0, script)
    -- Every copy that starts here, one after the other; each is at least
    -- one byte, so pc grows.
    {-@ skip :: {pc : Nat | pc <= bslen script} -> Int
             -> ({pc' : Nat | pc <= pc' && pc' <= bslen script}, Int) / [bslen script - pc] @-}
    skip :: Int -> Int -> (Int, Int)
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

-- | The byte @0x00@ of the opcode @OP_0@.
pattern OP_0 :: Word8
pattern OP_0 = 0x00

-- | The byte @0x4c@ of the opcode @OP_PUSHDATA1@.
pattern OP_PUSHDATA1 :: Word8
pattern OP_PUSHDATA1 = 0x4c

-- | The byte @0x4d@ of the opcode @OP_PUSHDATA2@.
pattern OP_PUSHDATA2 :: Word8
pattern OP_PUSHDATA2 = 0x4d

-- | The byte @0x4e@ of the opcode @OP_PUSHDATA4@.
pattern OP_PUSHDATA4 :: Word8
pattern OP_PUSHDATA4 = 0x4e

-- | The byte @0x4f@ of the opcode @OP_1NEGATE@.
pattern OP_1NEGATE :: Word8
pattern OP_1NEGATE = 0x4f

-- | The byte @0x50@ of the opcode @OP_RESERVED@.
pattern OP_RESERVED :: Word8
pattern OP_RESERVED = 0x50

-- | The byte @0x51@ of the opcode @OP_1@.
pattern OP_1 :: Word8
pattern OP_1 = 0x51

-- | The byte @0x52@ of the opcode @OP_2@.
pattern OP_2 :: Word8
pattern OP_2 = 0x52

-- | The byte @0x53@ of the opcode @OP_3@.
pattern OP_3 :: Word8
pattern OP_3 = 0x53

-- | The byte @0x54@ of the opcode @OP_4@.
pattern OP_4 :: Word8
pattern OP_4 = 0x54

-- | The byte @0x55@ of the opcode @OP_5@.
pattern OP_5 :: Word8
pattern OP_5 = 0x55

-- | The byte @0x56@ of the opcode @OP_6@.
pattern OP_6 :: Word8
pattern OP_6 = 0x56

-- | The byte @0x57@ of the opcode @OP_7@.
pattern OP_7 :: Word8
pattern OP_7 = 0x57

-- | The byte @0x58@ of the opcode @OP_8@.
pattern OP_8 :: Word8
pattern OP_8 = 0x58

-- | The byte @0x59@ of the opcode @OP_9@.
pattern OP_9 :: Word8
pattern OP_9 = 0x59

-- | The byte @0x5a@ of the opcode @OP_10@.
pattern OP_10 :: Word8
pattern OP_10 = 0x5a

-- | The byte @0x5b@ of the opcode @OP_11@.
pattern OP_11 :: Word8
pattern OP_11 = 0x5b

-- | The byte @0x5c@ of the opcode @OP_12@.
pattern OP_12 :: Word8
pattern OP_12 = 0x5c

-- | The byte @0x5d@ of the opcode @OP_13@.
pattern OP_13 :: Word8
pattern OP_13 = 0x5d

-- | The byte @0x5e@ of the opcode @OP_14@.
pattern OP_14 :: Word8
pattern OP_14 = 0x5e

-- | The byte @0x5f@ of the opcode @OP_15@.
pattern OP_15 :: Word8
pattern OP_15 = 0x5f

-- | The byte @0x60@ of the opcode @OP_16@.
pattern OP_16 :: Word8
pattern OP_16 = 0x60

-- | The byte @0x61@ of the opcode @OP_NOP@.
pattern OP_NOP :: Word8
pattern OP_NOP = 0x61

-- | The byte @0x62@ of the opcode @OP_VER@.
pattern OP_VER :: Word8
pattern OP_VER = 0x62

-- | The byte @0x63@ of the opcode @OP_IF@.
pattern OP_IF :: Word8
pattern OP_IF = 0x63

-- | The byte @0x64@ of the opcode @OP_NOTIF@.
pattern OP_NOTIF :: Word8
pattern OP_NOTIF = 0x64

-- | The byte @0x65@ of the opcode @OP_VERIF@.
pattern OP_VERIF :: Word8
pattern OP_VERIF = 0x65

-- | The byte @0x66@ of the opcode @OP_VERNOTIF@.
pattern OP_VERNOTIF :: Word8
pattern OP_VERNOTIF = 0x66

-- | The byte @0x67@ of the opcode @OP_ELSE@.
pattern OP_ELSE :: Word8
pattern OP_ELSE = 0x67

-- | The byte @0x68@ of the opcode @OP_ENDIF@.
pattern OP_ENDIF :: Word8
pattern OP_ENDIF = 0x68

-- | The byte @0x69@ of the opcode @OP_VERIFY@.
pattern OP_VERIFY :: Word8
pattern OP_VERIFY = 0x69

-- | The byte @0x6a@ of the opcode @OP_RETURN@.
pattern OP_RETURN :: Word8
pattern OP_RETURN = 0x6a

-- | The byte @0x6b@ of the opcode @OP_TOALTSTACK@.
pattern OP_TOALTSTACK :: Word8
pattern OP_TOALTSTACK = 0x6b

-- | The byte @0x6c@ of the opcode @OP_FROMALTSTACK@.
pattern OP_FROMALTSTACK :: Word8
pattern OP_FROMALTSTACK = 0x6c

-- | The byte @0x6d@ of the opcode @OP_2DROP@.
pattern OP_2DROP :: Word8
pattern OP_2DROP = 0x6d

-- | The byte @0x6e@ of the opcode @OP_2DUP@.
pattern OP_2DUP :: Word8
pattern OP_2DUP = 0x6e

-- | The byte @0x6f@ of the opcode @OP_3DUP@.
pattern OP_3DUP :: Word8
pattern OP_3DUP = 0x6f

-- | The byte @0x70@ of the opcode @OP_2OVER@.
pattern OP_2OVER :: Word8
pattern OP_2OVER = 0x70

-- | The byte @0x71@ of the opcode @OP_2ROT@.
pattern OP_2ROT :: Word8
pattern OP_2ROT = 0x71

-- | The byte @0x72@ of the opcode @OP_2SWAP@.
pattern OP_2SWAP :: Word8
pattern OP_2SWAP = 0x72

-- | The byte @0x73@ of the opcode @OP_IFDUP@.
pattern OP_IFDUP :: Word8
pattern OP_IFDUP = 0x73

-- | The byte @0x74@ of the opcode @OP_DEPTH@.
pattern OP_DEPTH :: Word8
pattern OP_DEPTH = 0x74

-- | The byte @0x75@ of the opcode @OP_DROP@.
pattern OP_DROP :: Word8
pattern OP_DROP = 0x75

-- | The byte @0x76@ of the opcode @OP_DUP@.
pattern OP_DUP :: Word8
pattern OP_DUP = 0x76

-- | The byte @0x77@ of the opcode @OP_NIP@.
pattern OP_NIP :: Word8
pattern OP_NIP = 0x77

-- | The byte @0x78@ of the opcode @OP_OVER@.
pattern OP_OVER :: Word8
pattern OP_OVER = 0x78

-- | The byte @0x79@ of the opcode @OP_PICK@.
pattern OP_PICK :: Word8
pattern OP_PICK = 0x79

-- | The byte @0x7a@ of the opcode @OP_ROLL@.
pattern OP_ROLL :: Word8
pattern OP_ROLL = 0x7a

-- | The byte @0x7b@ of the opcode @OP_ROT@.
pattern OP_ROT :: Word8
pattern OP_ROT = 0x7b

-- | The byte @0x7c@ of the opcode @OP_SWAP@.
pattern OP_SWAP :: Word8
pattern OP_SWAP = 0x7c

-- | The byte @0x7d@ of the opcode @OP_TUCK@.
pattern OP_TUCK :: Word8
pattern OP_TUCK = 0x7d

-- | The byte @0x7e@ of the opcode @OP_CAT@.
pattern OP_CAT :: Word8
pattern OP_CAT = 0x7e

-- | The byte @0x7f@ of the opcode @OP_SUBSTR@.
pattern OP_SUBSTR :: Word8
pattern OP_SUBSTR = 0x7f

-- | The byte @0x80@ of the opcode @OP_LEFT@.
pattern OP_LEFT :: Word8
pattern OP_LEFT = 0x80

-- | The byte @0x81@ of the opcode @OP_RIGHT@.
pattern OP_RIGHT :: Word8
pattern OP_RIGHT = 0x81

-- | The byte @0x82@ of the opcode @OP_SIZE@.
pattern OP_SIZE :: Word8
pattern OP_SIZE = 0x82

-- | The byte @0x83@ of the opcode @OP_INVERT@.
pattern OP_INVERT :: Word8
pattern OP_INVERT = 0x83

-- | The byte @0x84@ of the opcode @OP_AND@.
pattern OP_AND :: Word8
pattern OP_AND = 0x84

-- | The byte @0x85@ of the opcode @OP_OR@.
pattern OP_OR :: Word8
pattern OP_OR = 0x85

-- | The byte @0x86@ of the opcode @OP_XOR@.
pattern OP_XOR :: Word8
pattern OP_XOR = 0x86

-- | The byte @0x87@ of the opcode @OP_EQUAL@.
pattern OP_EQUAL :: Word8
pattern OP_EQUAL = 0x87

-- | The byte @0x88@ of the opcode @OP_EQUALVERIFY@.
pattern OP_EQUALVERIFY :: Word8
pattern OP_EQUALVERIFY = 0x88

-- | The byte @0x89@ of the opcode @OP_RESERVED1@.
pattern OP_RESERVED1 :: Word8
pattern OP_RESERVED1 = 0x89

-- | The byte @0x8a@ of the opcode @OP_RESERVED2@.
pattern OP_RESERVED2 :: Word8
pattern OP_RESERVED2 = 0x8a

-- | The byte @0x8b@ of the opcode @OP_1ADD@.
pattern OP_1ADD :: Word8
pattern OP_1ADD = 0x8b

-- | The byte @0x8c@ of the opcode @OP_1SUB@.
pattern OP_1SUB :: Word8
pattern OP_1SUB = 0x8c

-- | The byte @0x8d@ of the opcode @OP_2MUL@.
pattern OP_2MUL :: Word8
pattern OP_2MUL = 0x8d

-- | The byte @0x8e@ of the opcode @OP_2DIV@.
pattern OP_2DIV :: Word8
pattern OP_2DIV = 0x8e

-- | The byte @0x8f@ of the opcode @OP_NEGATE@.
pattern OP_NEGATE :: Word8
pattern OP_NEGATE = 0x8f

-- | The byte @0x90@ of the opcode @OP_ABS@.
pattern OP_ABS :: Word8
pattern OP_ABS = 0x90

-- | The byte @0x91@ of the opcode @OP_NOT@.
pattern OP_NOT :: Word8
pattern OP_NOT = 0x91

-- | The byte @0x92@ of the opcode @OP_0NOTEQUAL@.
pattern OP_0NOTEQUAL :: Word8
pattern OP_0NOTEQUAL = 0x92

-- | The byte @0x93@ of the opcode @OP_ADD@.
pattern OP_ADD :: Word8
pattern OP_ADD = 0x93

-- | The byte @0x94@ of the opcode @OP_SUB@.
pattern OP_SUB :: Word8
pattern OP_SUB = 0x94

-- | The byte @0x95@ of the opcode @OP_MUL@.
pattern OP_MUL :: Word8
pattern OP_MUL = 0x95

-- | The byte @0x96@ of the opcode @OP_DIV@.
pattern OP_DIV :: Word8
pattern OP_DIV = 0x96

-- | The byte @0x97@ of the opcode @OP_MOD@.
pattern OP_MOD :: Word8
pattern OP_MOD = 0x97

-- | The byte @0x98@ of the opcode @OP_LSHIFT@.
pattern OP_LSHIFT :: Word8
pattern OP_LSHIFT = 0x98

-- | The byte @0x99@ of the opcode @OP_RSHIFT@.
pattern OP_RSHIFT :: Word8
pattern OP_RSHIFT = 0x99

-- | The byte @0x9a@ of the opcode @OP_BOOLAND@.
pattern OP_BOOLAND :: Word8
pattern OP_BOOLAND = 0x9a

-- | The byte @0x9b@ of the opcode @OP_BOOLOR@.
pattern OP_BOOLOR :: Word8
pattern OP_BOOLOR = 0x9b

-- | The byte @0x9c@ of the opcode @OP_NUMEQUAL@.
pattern OP_NUMEQUAL :: Word8
pattern OP_NUMEQUAL = 0x9c

-- | The byte @0x9d@ of the opcode @OP_NUMEQUALVERIFY@.
pattern OP_NUMEQUALVERIFY :: Word8
pattern OP_NUMEQUALVERIFY = 0x9d

-- | The byte @0x9e@ of the opcode @OP_NUMNOTEQUAL@.
pattern OP_NUMNOTEQUAL :: Word8
pattern OP_NUMNOTEQUAL = 0x9e

-- | The byte @0x9f@ of the opcode @OP_LESSTHAN@.
pattern OP_LESSTHAN :: Word8
pattern OP_LESSTHAN = 0x9f

-- | The byte @0xa0@ of the opcode @OP_GREATERTHAN@.
pattern OP_GREATERTHAN :: Word8
pattern OP_GREATERTHAN = 0xa0

-- | The byte @0xa1@ of the opcode @OP_LESSTHANOREQUAL@.
pattern OP_LESSTHANOREQUAL :: Word8
pattern OP_LESSTHANOREQUAL = 0xa1

-- | The byte @0xa2@ of the opcode @OP_GREATERTHANOREQUAL@.
pattern OP_GREATERTHANOREQUAL :: Word8
pattern OP_GREATERTHANOREQUAL = 0xa2

-- | The byte @0xa3@ of the opcode @OP_MIN@.
pattern OP_MIN :: Word8
pattern OP_MIN = 0xa3

-- | The byte @0xa4@ of the opcode @OP_MAX@.
pattern OP_MAX :: Word8
pattern OP_MAX = 0xa4

-- | The byte @0xa5@ of the opcode @OP_WITHIN@.
pattern OP_WITHIN :: Word8
pattern OP_WITHIN = 0xa5

-- | The byte @0xa6@ of the opcode @OP_RIPEMD160@.
pattern OP_RIPEMD160 :: Word8
pattern OP_RIPEMD160 = 0xa6

-- | The byte @0xa7@ of the opcode @OP_SHA1@.
pattern OP_SHA1 :: Word8
pattern OP_SHA1 = 0xa7

-- | The byte @0xa8@ of the opcode @OP_SHA256@.
pattern OP_SHA256 :: Word8
pattern OP_SHA256 = 0xa8

-- | The byte @0xa9@ of the opcode @OP_HASH160@.
pattern OP_HASH160 :: Word8
pattern OP_HASH160 = 0xa9

-- | The byte @0xaa@ of the opcode @OP_HASH256@.
pattern OP_HASH256 :: Word8
pattern OP_HASH256 = 0xaa

-- | The byte @0xab@ of the opcode @OP_CODESEPARATOR@.
pattern OP_CODESEPARATOR :: Word8
pattern OP_CODESEPARATOR = 0xab

-- | The byte @0xac@ of the opcode @OP_CHECKSIG@.
pattern OP_CHECKSIG :: Word8
pattern OP_CHECKSIG = 0xac

-- | The byte @0xad@ of the opcode @OP_CHECKSIGVERIFY@.
pattern OP_CHECKSIGVERIFY :: Word8
pattern OP_CHECKSIGVERIFY = 0xad

-- | The byte @0xae@ of the opcode @OP_CHECKMULTISIG@.
pattern OP_CHECKMULTISIG :: Word8
pattern OP_CHECKMULTISIG = 0xae

-- | The byte @0xaf@ of the opcode @OP_CHECKMULTISIGVERIFY@.
pattern OP_CHECKMULTISIGVERIFY :: Word8
pattern OP_CHECKMULTISIGVERIFY = 0xaf

-- | The byte @0xb0@ of the opcode @OP_NOP1@.
pattern OP_NOP1 :: Word8
pattern OP_NOP1 = 0xb0

-- | The byte @0xb1@ of the opcode @OP_CHECKLOCKTIMEVERIFY@.
pattern OP_CHECKLOCKTIMEVERIFY :: Word8
pattern OP_CHECKLOCKTIMEVERIFY = 0xb1

-- | The byte @0xb2@ of the opcode @OP_CHECKSEQUENCEVERIFY@.
pattern OP_CHECKSEQUENCEVERIFY :: Word8
pattern OP_CHECKSEQUENCEVERIFY = 0xb2

-- | The byte @0xb3@ of the opcode @OP_NOP4@.
pattern OP_NOP4 :: Word8
pattern OP_NOP4 = 0xb3

-- | The byte @0xb4@ of the opcode @OP_NOP5@.
pattern OP_NOP5 :: Word8
pattern OP_NOP5 = 0xb4

-- | The byte @0xb5@ of the opcode @OP_NOP6@.
pattern OP_NOP6 :: Word8
pattern OP_NOP6 = 0xb5

-- | The byte @0xb6@ of the opcode @OP_NOP7@.
pattern OP_NOP7 :: Word8
pattern OP_NOP7 = 0xb6

-- | The byte @0xb7@ of the opcode @OP_NOP8@.
pattern OP_NOP8 :: Word8
pattern OP_NOP8 = 0xb7

-- | The byte @0xb8@ of the opcode @OP_NOP9@.
pattern OP_NOP9 :: Word8
pattern OP_NOP9 = 0xb8

-- | The byte @0xb9@ of the opcode @OP_NOP10@.
pattern OP_NOP10 :: Word8
pattern OP_NOP10 = 0xb9

-- | The byte @0xba@ of the opcode @OP_CHECKSIGADD@.
pattern OP_CHECKSIGADD :: Word8
pattern OP_CHECKSIGADD = 0xba

-- | The byte @0xff@ of the opcode @OP_INVALIDOPCODE@.
pattern OP_INVALIDOPCODE :: Word8
pattern OP_INVALIDOPCODE = 0xff

