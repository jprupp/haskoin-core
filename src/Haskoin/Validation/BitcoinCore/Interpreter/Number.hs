{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE CPP #-}
{-# LANGUAGE ImportQualifiedPost #-}
#ifdef LIQUID
{-# OPTIONS_GHC -fplugin=LiquidHaskell #-}
#endif

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter.Number
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The numbers of scripts: @CScriptNum@ of @script\/script.h@ in Bitcoin
-- Core, and @CastToBool@ of @script\/interpreter.cpp@.
--
-- A number on the stack is a byte string, little-endian, with the sign in
-- the top bit of its last byte. An arithmetic opcode reads at most four
-- bytes ('defaultMaxNumSize'), @OP_CHECKLOCKTIMEVERIFY@ and
-- @OP_CHECKSEQUENCEVERIFY@ five. So a number read is below 2^39 in
-- magnitude, and the sum or difference of two numbers read is below 2^40:
-- an 'Int64' holds every value the interpreter computes, without the
-- overflow that the node guards against with assertions. A result may be
-- longer than four bytes; it is only refused when it is read again as a
-- number, as in the node.
--
-- Liquid Haskell checks this module (@doc\/validation\/liquid-haskell.md@): a number is
-- read only from bytes no longer than the limit, and 'numToInt' returns a
-- value in the range of @int32_t@. The bound on the values above, which
-- rules out an overflow of 'Int64', is an argument, not a proof: Liquid
-- Haskell does not model the width of 'Int64'.
module Haskoin.Validation.BitcoinCore.Interpreter.Number
  ( defaultMaxNumSize,
    decodeNum,
    encodeNum,
    numToInt,
    castToBool,
  )
where

import Data.Bits (complement, shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Int (Int64)
import Data.List (unfoldr)
import Data.Word (Word64)
import Haskoin.Validation.BitcoinCore.Interpreter.Error (ScriptError (..))

-- | The longest number that an arithmetic opcode reads, in bytes:
-- @CScriptNum::nDefaultMaxNumSize@.
defaultMaxNumSize :: Int
defaultMaxNumSize = 4

-- | Read a number from the stack: the constructor
-- @CScriptNum(vch, fRequireMinimal, nMaxNumSize)@. 'ErrScriptNum' when it
-- is longer than the limit, or, when the first argument asks for minimal
-- numbers (@MINIMALDATA@), when it is not in its shortest form, which
-- includes a negative zero.
--
-- The limit is at most 8; the interpreter passes 4 or 5.
--
-- Checked by Liquid Haskell: a number is read only from bytes no longer
-- than the limit.
{-@ decodeNum :: Bool -> maxSize : Int -> bytes : ByteString
              -> Either ScriptError {v : Int64 | bslen bytes <= maxSize} @-}
decodeNum :: Bool -> Int -> ByteString -> Either ScriptError Int64
decodeNum requireMinimal maxSize bytes
  | B.length bytes > maxSize = Left ErrScriptNum
  | requireMinimal, not (isMinimal bytes) = Left ErrScriptNum
  | otherwise = Right (setVch bytes)

-- | Whether a number is in its shortest form. The last byte, without the
-- sign bit, must not be zero, unless the byte before it has its top bit
-- set, which the sign bit would otherwise take.
isMinimal :: ByteString -> Bool
isMinimal bytes = case B.unsnoc bytes of
  Nothing -> True
  Just (rest, lastByte)
    | lastByte .&. 0x7f /= 0 -> True
    | otherwise -> case B.unsnoc rest of
        Nothing -> False
        Just (_, beforeLast) -> beforeLast .&. 0x80 /= 0

-- | @CScriptNum::set_vch@: the value of a string of at most 8 bytes.
setVch :: ByteString -> Int64
setVch bytes = case B.unsnoc bytes of
  Nothing -> 0
  Just (_, lastByte)
    | lastByte .&. 0x80 /= 0 -> negate (fromIntegral (magnitude .&. complement signBit))
    | otherwise -> fromIntegral magnitude
  where
    magnitude :: Word64
    magnitude = B.foldr' (\b acc -> (acc `shiftL` 8) .|. fromIntegral b) 0 bytes
    signBit = 0x80 `shiftL` (8 * (B.length bytes - 1)) :: Word64

-- | Write a number in its shortest form: @CScriptNum::serialize@. Zero is
-- the empty string.
encodeNum :: Int64 -> ByteString
encodeNum value
  | value == 0 = B.empty
  | otherwise = case B.unsnoc digits of
      Nothing -> B.empty
      Just (rest, top)
        | top .&. 0x80 /= 0 -> B.snoc digits (if negative then 0x80 else 0x00)
        | negative -> B.snoc rest (top .|. 0x80)
        | otherwise -> digits
  where
    negative = value < 0
    -- The magnitude as a 64-bit unsigned number, which also holds the
    -- magnitude of the least 'Int64', as in the node
    absValue :: Word64
    absValue
      | negative = complement (fromIntegral value) + 1
      | otherwise = fromIntegral value
    digits = B.pack (unfoldr step absValue)
    step w
      | w == 0 = Nothing
      | otherwise = Just (fromIntegral (w .&. 0xff), w `shiftR` 8)

-- | @CScriptNum::getint@: the value clamped to the range of a 32-bit
-- signed integer.
--
-- Checked by Liquid Haskell: the result is in the range of an @int32_t@,
-- whatever the number.
{-@ numToInt :: Int64 -> {v : Int | -2147483648 <= v && v <= 2147483647} @-}
numToInt :: Int64 -> Int
numToInt n
  | n > 2147483647 = 2147483647
  | n < -2147483648 = -2147483648
  | otherwise = fromIntegral n

-- | The truth of a stack item: @CastToBool@. False for the empty string
-- and for any string of zero bytes, also with the sign bit set in the last
-- one (a negative zero); true otherwise.
castToBool :: ByteString -> Bool
castToBool bytes = case B.unsnoc bytes of
  Nothing -> False
  Just (rest, lastByte) -> B.any (/= 0) rest || (lastByte /= 0 && lastByte /= 0x80)
