{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE ImportQualifiedPost #-}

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
-- The limit of a read is a t'NumSize', which has only the two sizes the
-- node uses, so no code can ask for a number wider than 5 bytes, and
-- 'numToInt' returns an 'Int32', the type of @int32_t@. That a number is
-- read only from bytes no longer than the limit, and that 'numToInt'
-- clamps as the node does, are properties of the tests (@InvariantSpec@).
-- The bound on the values above, which rules out an overflow of 'Int64', is
-- an argument, checked by the vectors of the node, not by a type.
module Haskoin.Validation.BitcoinCore.Interpreter.Number
  ( NumSize (..),
    numSizeBytes,
    defaultMaxNumSize,
    decodeNum,
    encodeNum,
    numToInt,
    castToBool,
  )
where

import Data.Bits (complement, shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Int (Int32, Int64)
import Data.List (unfoldr)
import Data.Word (Word64)
import Haskoin.Validation.BitcoinCore.Interpreter.Error (ScriptError (..))

-- | The longest number that a read accepts. The node takes any size, but
-- its interpreter and its policy pass only these two, and the reading of
-- the value ('decodeNum') is exact only up to 8 bytes: a type with only the
-- sizes in use rules out the others when the program compiles.
data NumSize
  = -- | 4 bytes: @CScriptNum::nDefaultMaxNumSize@, for arithmetic
    NumSize4
  | -- | 5 bytes: the operand of @OP_CHECKLOCKTIMEVERIFY@ and
    -- @OP_CHECKSEQUENCEVERIFY@
    NumSize5
  deriving (Eq, Show, Enum, Bounded)

-- | The size in bytes.
numSizeBytes :: NumSize -> Int
numSizeBytes NumSize4 = 4
numSizeBytes NumSize5 = 5

-- | The longest number that an arithmetic opcode reads:
-- @CScriptNum::nDefaultMaxNumSize@.
defaultMaxNumSize :: NumSize
defaultMaxNumSize = NumSize4

-- | Read a number from the stack: the constructor
-- @CScriptNum(vch, fRequireMinimal, nMaxNumSize)@. 'ErrScriptNum' when it
-- is longer than the limit, or, when the first argument asks for minimal
-- numbers (@MINIMALDATA@), when it is not in its shortest form, which
-- includes a negative zero.
--
-- A number is read only from bytes no longer than the limit.
decodeNum :: Bool -> NumSize -> ByteString -> Either ScriptError Int64
decodeNum requireMinimal maxSize bytes
  | B.length bytes > numSizeBytes maxSize = Left ErrScriptNum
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

-- | @CScriptNum::set_vch@: the value of a string of at most 8 bytes
-- ('decodeNum' gives it at most 5).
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
-- signed integer, an 'Int32' as the @int@ of the node.
numToInt :: Int64 -> Int32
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
