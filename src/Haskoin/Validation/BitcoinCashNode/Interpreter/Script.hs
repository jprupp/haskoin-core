{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE CPP #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE PatternSynonyms #-}
#ifdef LIQUID
{-# OPTIONS_GHC -fplugin=LiquidHaskell #-}
#endif

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Script
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Scripts as Bitcoin Cash Node 29.2.0 reads them, byte by byte: a port of
-- @GetScriptOp@, @CheckMinimalPush@ and the predicates of @CScript@
-- (@script.cpp@), and of @FindAndDelete@ (@interpreter.cpp@).
--
-- A script here is the raw 'ByteString' and a position in it, as in the
-- node, and not a list of t'Haskoin.Script.Common.ScriptOp'. Consensus
-- depends on what happens to a script that does not parse: the interpreter
-- runs it up to the bad byte and only then fails, the signature hash of a
-- legacy input writes the bytes up to where the reader stopped, and a
-- signature check may hash bytes after the point where execution stands.
-- None of that can be said of a parsed list.
--
-- Liquid Haskell checks this module (@doc\/validation\/liquid-haskell.md@): 'getScriptOp'
-- leaves the reader after the position it started from and not past the end
-- of the script, with the data of the opcode in between, and 'scriptOps' and
-- 'findAndDelete' end on every script.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Script
  ( -- * Reading
    ScriptOp (..),
    getScriptOp,
    scriptOps,

    -- * Pushes
    checkMinimalPush,
    pushDataScript,

    -- * Templates
    isPushOnly,
    isPayToScriptHash,
    isWitnessProgram,
    isUnspendable,

    -- * Editing
    findAndDelete,
  )
where

import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Word (Word32, Word8)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
import Haskoin.Validation.BitcoinCashNode.Interpreter.Metrics (maxScriptSize)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Opcode

-- | One step of the reader.
data ScriptOp
  = -- | An opcode, the data it pushes (empty for an opcode that pushes
    -- nothing), and the position after it.
    ScriptOp !Word8 !ByteString !Int
  | -- | The end of the script: the position was at or past its end.
    ScriptEnd
  | -- | A push that runs past the end of the script, with the position
    -- where the node's reader stopped: after the opcode, or after the
    -- bytes of the length. Code that reuses the position, as the legacy
    -- signature hash does, needs it.
    ScriptBad !Int
  deriving (Eq, Show)

-- Where a step leaves the reader: the position after the opcode, or
-- where a bad push stopped. Nothing for the end.
{-@ measure stepNext :: ScriptOp -> Int
      stepNext (ScriptOp o d n) = n
      stepNext (ScriptEnd) = 0
      stepNext (ScriptBad n) = n
  @-}

-- Whether a step is an opcode read whole.
{-@ measure isStep :: ScriptOp -> Bool
      isStep (ScriptOp o d n) = true
      isStep (ScriptEnd) = false
      isStep (ScriptBad n) = false
  @-}

-- The length of the data an opcode pushes.
{-@ measure stepDataLen :: ScriptOp -> Int
      stepDataLen (ScriptOp o d n) = bslen d
      stepDataLen (ScriptEnd) = 0
      stepDataLen (ScriptBad n) = 0
  @-}

-- | Read the opcode at a position (@GetScriptOp@).
--
-- Checked by Liquid Haskell: an opcode read, or a bad push, leaves the
-- reader after the position it started from and not past the end of the
-- script, and the data of an opcode fit between the two. So a reader
-- that goes on from 'stepNext' never reads outside the script and
-- always moves forward.
{-@ getScriptOp :: s : ByteString -> pc : Int
                -> {r : ScriptOp | (isStep r || stepNext r /= 0)
                                   => (pc < stepNext r && stepNext r <= bslen s
                                       && pc + stepDataLen r < stepNext r)} @-}
getScriptOp :: ByteString -> Int -> ScriptOp
getScriptOp script pc
  | pc < 0 = ScriptEnd
  | pc >= B.length script = ScriptEnd
  | otherwise = case B.uncons (B.drop pc script) of
      Nothing -> ScriptEnd
      Just (op, rest)
        | op < OP_PUSHDATA1 -> payload op (fromIntegral op) (pc + 1) rest
        | op == OP_PUSHDATA1 -> lengthed op 1 (pc + 1) rest
        | op == OP_PUSHDATA2 -> lengthed op 2 (pc + 1) rest
        | op == OP_PUSHDATA4 -> lengthed op 4 (pc + 1) rest
        | otherwise -> ScriptOp op B.empty (pc + 1)
  where
    -- A push whose length is in the n bytes after the opcode
    {-@ lengthed :: Word8 -> n : Nat -> pos : Int -> rest : ByteString
                 -> {r : ScriptOp | 0 <= stepDataLen r && pos + stepDataLen r <= stepNext r
                                    && stepNext r <= pos + bslen rest} @-}
    lengthed :: Word8 -> Int -> Int -> ByteString -> ScriptOp
    lengthed op n pos rest
      | B.length rest < n = ScriptBad pos
      | otherwise = payload op (littleEndian (B.take n rest)) (pos + n) (B.drop n rest)
    {-@ payload :: Word8 -> Word32 -> pos : Int -> rest : ByteString
                -> {r : ScriptOp | 0 <= stepDataLen r && pos + stepDataLen r == stepNext r
                                   && stepNext r <= pos + bslen rest} @-}
    payload :: Word8 -> Word32 -> Int -> ByteString -> ScriptOp
    payload op size pos rest
      | B.length rest < n = ScriptBad pos
      | otherwise = ScriptOp op (B.take n rest) (pos + n)
      where
        -- A 'Word32' fits in an 'Int' of 64 bits
        n = fromIntegral size
    littleEndian :: ByteString -> Word32
    littleEndian = B.foldr (\b acc -> acc `shiftL` 8 .|. fromIntegral b) 0

-- | Every step of a script from the start, ending with 'ScriptEnd' or
-- 'ScriptBad'. The list is lazy and each step moves forward, so it ends.
scriptOps :: ByteString -> [ScriptOp]
scriptOps script = go 0
  where
    {-@ go :: pc : Int -> [ScriptOp] / [bslen script - pc] @-}
    go pc = case getScriptOp script pc of
      step@(ScriptOp _ _ next) -> step : go next
      other -> [other]

-- | Is the push the shortest one for its data (@CheckMinimalPush@)? Only
-- for the opcodes from @OP_0@ to @OP_PUSHDATA4@.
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

-- | The script that pushes some data (@CScript << std::vector@): a direct
-- push below 76 bytes, then @OP_PUSHDATA1@, @2@ and @4@. Unlike a minimal
-- push it never uses @OP_0@ to @OP_16@: the empty string is the byte 0.
pushDataScript :: ByteString -> ByteString
pushDataScript bytes
  | size < 76 = B.cons (fromIntegral size) bytes
  | size <= 0xff = B.pack [OP_PUSHDATA1, fromIntegral size] <> bytes
  | size <= 0xffff = B.pack (OP_PUSHDATA2 : le 2) <> bytes
  | otherwise = B.pack (OP_PUSHDATA4 : le 4) <> bytes
  where
    size = B.length bytes
    le :: Int -> [Word8]
    le n =
      take
        n
        [ fromIntegral size,
          fromIntegral (size `div` 0x100),
          fromIntegral (size `div` 0x10000),
          fromIntegral (size `div` 0x1000000)
        ]

-- | Does the script only push (@CScript::IsPushOnly@)? @OP_RESERVED@ and
-- @OP_1NEGATE@ to @OP_16@ count as pushes; a script that does not parse
-- does not.
isPushOnly :: ByteString -> Bool
isPushOnly = all ok . scriptOps
  where
    ok (ScriptOp op _ _) = op <= OP_16
    ok ScriptEnd = True
    ok (ScriptBad _) = False

-- | Is the script a P2SH output (@CScript::IsPayToScriptHash@)? The first
-- 'Bool' is whether it is one at all, the second whether it is the
-- 32-byte form, which only counts with 'enableP2SH32'.
isPayToScriptHash :: ScriptFlags -> ByteString -> (Bool, Bool)
isPayToScriptHash flags script
  | B.length script == 23,
    B.take 2 script == B.pack [OP_HASH160, 0x14],
    B.drop 22 script == B.singleton OP_EQUAL =
      (True, False)
  | hasFlag flags enableP2SH32,
    B.length script == 35,
    B.take 2 script == B.pack [OP_HASH256, 0x20],
    B.drop 34 script == B.singleton OP_EQUAL =
      (True, True)
  | otherwise = (False, False)

-- | Is the script a witness program of segwit (@CScript::IsWitnessProgram@):
-- a version opcode and one direct push of 2 to 40 bytes?
isWitnessProgram :: ByteString -> Bool
isWitnessProgram script = case B.unpack (B.take 2 script) of
  [version, len] ->
    B.length script >= 4
      && B.length script <= 42
      && (version == OP_0 || (version >= OP_1 && version <= OP_16))
      && fromIntegral len + 2 == B.length script
  _ -> False

-- | Can no input ever spend an output with this locking script
-- (@CScript::IsUnspendable@)? It starts with @OP_RETURN@, or is over
-- 'maxScriptSize' bytes. The node does not even add such an output to its
-- set of coins (@CCoinsViewCache::AddCoin@), and refuses an input that
-- spends one. Give it the locking script without its token prefix.
isUnspendable :: ByteString -> Bool
isUnspendable s = B.take 1 s == B.singleton OP_RETURN || B.length s > maxScriptSize

-- | Remove every occurrence of a script that starts at an opcode boundary
-- (@FindAndDelete@), and say how many were removed. The script is only
-- copied when something was found. The search stops where the reader
-- stops: at the end, or at a push that runs past it.
findAndDelete :: ByteString -> ByteString -> (Int, ByteString)
findAndDelete script needle
  | B.null needle = (0, script)
  | otherwise = deleteAll script needle

-- | 'findAndDelete' of a script that is not empty. Each round moves
-- forward, which Liquid Haskell checks, with what is left of the script as
-- the measure that decreases.
{-@ deleteAll :: script : ByteString -> {needle : ByteString | bslen needle > 0} -> (Int, ByteString) @-}
deleteAll :: ByteString -> ByteString -> (Int, ByteString)
deleteAll script needle = go 0 0 0 []
  where
    -- pc: the position of the next opcode; kept: where the bytes to keep
    -- start; found: the count so far; acc: the kept pieces, reversed.
    {-@ go :: {pc : Nat | pc <= bslen script} -> Int -> Int -> [ByteString] -> (Int, ByteString)
            / [bslen script - pc] @-}
    go :: Int -> Int -> Int -> [ByteString] -> (Int, ByteString)
    go pc kept found acc =
      let acc' = slice kept pc : acc
       in case skipMatches pc found of
            (pc', found') -> case getScriptOp script pc' of
              ScriptOp _ _ next -> go next pc' found' acc'
              _
                | found' > 0 -> (found', B.concat (reverse (B.drop pc' script : acc')))
                | otherwise -> (0, script)
    {-@ skipMatches :: {pc : Nat | pc <= bslen script} -> Int
                    -> ({pc' : Nat | pc <= pc' && pc' <= bslen script}, Int) / [bslen script - pc] @-}
    skipMatches :: Int -> Int -> (Int, Int)
    skipMatches pc found
      | B.length script - pc >= B.length needle && B.take (B.length needle) (B.drop pc script) == needle =
          skipMatches (pc + B.length needle) (found + 1)
      | otherwise = (pc, found)
    slice from to = B.take (to - from) (B.drop from script)
