{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE ImportQualifiedPost #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Number
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The numbers of scripts of Bitcoin Cash: a port of @CScriptNum@,
-- @ScriptBigInt@ and @FastBigNum@ (@script.h@, @script.cpp@,
-- @bigint.cpp@) and of @script_num_encoding.cpp@.
--
-- A number on the stack is a byte string, little endian, with the sign in
-- the top bit of the last byte (sign and magnitude, not two's complement).
-- Since upgrade 11 (May 2025) a number can take up to 10,000 bytes, so it
-- lies in [-2^79999 + 1, 2^79999 - 1]; before it, 8 bytes and
-- [-2^63 + 1, 2^63 - 1].
--
-- The node keeps a number in an @int64_t@ while it fits and switches to a
-- big integer of GMP when it does not (@FastBigNum@). That is a speed-up
-- with no effect on results, as long as every result is checked against the
-- range. Here a number is an 'Integer', which GHC already keeps small when
-- it can, and the range is checked after each operation as the node checks
-- it. Division and remainder truncate toward zero, as in C++ ('quot' and
-- 'rem'); shifts to the right round toward minus infinity, as in C++20.
--
-- The size of a read is a t'NumberSize', with only the three sizes of the
-- node. A number is read only from bytes no longer than that size, and
-- 'clampInt32' and 'toInt64Clamped' return the value clamped to the range
-- of their type, so that their conversion from 'Integer' never wraps
-- around: properties of the tests (@InvariantSpec@) check both, the clamps
-- at each bound and across the whole 'Integer' domain.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Number
  ( -- * Limits
    maxIntegerSizeLegacy,
    maxIntegerSizeBigInt,
    NumberSize (..),
    numberSizeBytes,
    inNumberRange,

    -- * Encoding
    decodeNumber,
    encodeNumber,
    isMinimallyEncoded,
    minimallyEncode,
    checkNumberEncoding,

    -- * Conversions of the node
    clampInt32,
    toInt64Clamped,
  )
where

import Data.Bits (shiftL, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Int (Int32, Int64)
import Haskoin.Util.Helpers (bsToInteger, integerToBS)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Error

-- | The largest number in bytes before upgrade 11, and the size of the
-- numbers that index the stack, a string or a transaction even after it
-- (@CScriptNum::MAXIMUM_ELEMENT_SIZE_64_BIT@).
maxIntegerSizeLegacy :: Int
maxIntegerSizeLegacy = 8

-- | The largest number in bytes since upgrade 11
-- (@MAXIMUM_ELEMENT_SIZE_BIG_INT@).
maxIntegerSizeBigInt :: Int
maxIntegerSizeBigInt = 10000

-- | The longest number that a read accepts. The node takes any size; its
-- interpreter passes only these three, and the error of a number too long
-- depends on which. A type with only the sizes in use rules out any other
-- when the program compiles, and names the error by a match.
data NumberSize
  = -- | 5 bytes: the operand of @OP_CHECKLOCKTIMEVERIFY@ and
    -- @OP_CHECKSEQUENCEVERIFY@
    NumberSize5
  | -- | 'maxIntegerSizeLegacy' bytes
    NumberSizeLegacy
  | -- | 'maxIntegerSizeBigInt' bytes
    NumberSizeBigInt
  deriving (Eq, Show, Enum, Bounded)

-- | The size in bytes.
numberSizeBytes :: NumberSize -> Int
numberSizeBytes size = case size of
  NumberSize5 -> 5
  NumberSizeLegacy -> maxIntegerSizeLegacy
  NumberSizeBigInt -> maxIntegerSizeBigInt
{-# INLINE numberSizeBytes #-}

-- | Is the number in the range of the node (@validRange@)? With 'True', the
-- range of big integers, [-2^79999 + 1, 2^79999 - 1]; with 'False', that of
-- @int64_t@ without its smallest value, [-2^63 + 1, 2^63 - 1].
inNumberRange :: Bool -> Integer -> Bool
inNumberRange bigInt n = abs n <= limit
  where
    limit
      | bigInt = bigIntMax
      | otherwise = 2 ^ (63 :: Int) - 1

-- | 2^79999 - 1, computed once.
bigIntMax :: Integer
bigIntMax = 1 `shiftL` (maxIntegerSizeBigInt * 8 - 1) - 1

-- | Check that bytes are a number of at most the given size, and minimally
-- encoded when asked (@throwIfInvalidScriptNumEncoding@). A string too long
-- fails with the error of the range of that size: big integer, 64 bits,
-- or 32 bits for the 5 bytes of the operand of @OP_CHECKLOCKTIMEVERIFY@.
--
-- It succeeds only on bytes no longer than the size.
checkNumberEncoding :: Bool -> NumberSize -> ByteString -> Either ScriptError ()
checkNumberEncoding requireMinimal maxSize bytes
  | B.length bytes > numberSizeBytes maxSize = Left rangeError
  | requireMinimal && not (isMinimallyEncoded maxSize bytes) = Left ErrMinimalNum
  | otherwise = Right ()
  where
    rangeError = case maxSize of
      NumberSizeBigInt -> ErrInvalidNumberRangeBigInt
      NumberSizeLegacy -> ErrInvalidNumberRange64Bit
      NumberSize5 -> ErrInvalidNumberRange32Bit

-- | Read a number off the stack, as the constructor of @CScriptNum@ or
-- @FastBigNum@ does: the arguments are whether minimal encoding is
-- required (@MINIMALDATA@) and the largest size in bytes.
--
-- A number is read only from bytes no longer than the size.
decodeNumber :: Bool -> NumberSize -> ByteString -> Either ScriptError Integer
decodeNumber requireMinimal maxSize bytes =
  fromBytes bytes <$ checkNumberEncoding requireMinimal maxSize bytes

-- | The value of bytes without any check (@set_vch@, @unserialize@): a
-- negative zero is zero.
fromBytes :: ByteString -> Integer
fromBytes bytes = case B.unsnoc bytes of
  Nothing -> 0
  Just (body, top) ->
    let magnitude = bsToInteger (B.reverse (B.snoc body (top .&. 0x7f)))
     in if top .&. 0x80 /= 0 then negate magnitude else magnitude

-- | The minimal encoding of a number (@getvch@, @serialize@): zero is the
-- empty string.
encodeNumber :: Integer -> ByteString
encodeNumber n
  | n == 0 = B.empty
  | otherwise = case B.unsnoc magnitude of
      Nothing -> B.empty
      Just (body, top)
        | top .&. 0x80 /= 0 -> B.snoc magnitude (if n < 0 then 0x80 else 0x00)
        | n < 0 -> B.snoc body (top .|. 0x80)
        | otherwise -> magnitude
  where
    magnitude = B.reverse (integerToBS (fromInteger (abs n)))

-- | Is the number encoded in the fewest bytes, and no longer than the
-- size given (@ScriptNumEncoding::IsMinimallyEncoded@)? A negative zero is
-- not minimal.
isMinimallyEncoded :: NumberSize -> ByteString -> Bool
isMinimallyEncoded maxSize bytes
  | B.length bytes > numberSizeBytes maxSize = False
  | otherwise = case B.unsnoc bytes of
      Nothing -> True
      Just (body, top)
        | top .&. 0x7f /= 0 -> True
        | otherwise -> case B.unsnoc body of
            Nothing -> False
            Just (_, next) -> next .&. 0x80 /= 0

-- | The minimal encoding of the same number
-- (@ScriptNumEncoding::MinimallyEncode@), used by @OP_NUM2BIN@ and
-- @OP_BIN2NUM@. It keeps the sign of a value that is not zero, and makes a
-- zero of any sign the empty string.
minimallyEncode :: ByteString -> ByteString
minimallyEncode bytes = case B.unsnoc bytes of
  Nothing -> bytes
  Just (body, lastByte)
    | lastByte .&. 0x7f /= 0 -> bytes
    | otherwise -> case B.unsnoc body of
        Nothing -> B.empty
        Just (_, next)
          | next .&. 0x80 /= 0 -> bytes
          | otherwise ->
              -- Drop the zero bytes below the sign, then put the sign back
              -- on the highest byte left, or on a byte of its own when that
              -- byte has its top bit set.
              let trimmed = B.dropWhileEnd (== 0) body
               in case B.unsnoc trimmed of
                    Nothing -> B.empty
                    Just (rest, high)
                      | high .&. 0x80 /= 0 -> B.snoc trimmed lastByte
                      | otherwise -> B.snoc rest (high .|. lastByte)

-- | @getint32@ of the node: the number clamped to the range of @int32_t@.
--
-- The result is in that range, so the conversion to 'Int32' never wraps.
clampInt32 :: Integer -> Int32
clampInt32 n
  | n > 2147483647 = 2147483647
  | n < -2147483648 = -2147483648
  | otherwise = fromInteger n

-- | A number read with the legacy size of 8 bytes as an @int64_t@
-- (@getint64@). Such a number always fits; the clamp keeps the function
-- total.
--
-- The result is in the range of @int64_t@, so the conversion to 'Int64'
-- never wraps.
toInt64Clamped :: Integer -> Int64
toInt64Clamped n
  | n > 9223372036854775807 = 9223372036854775807
  | n < -9223372036854775807 - 1 = -9223372036854775807 - 1
  | otherwise = fromInteger n

