{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Common
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The variable-length integers and strings of the serialization of Bitcoin:
-- the compact size that comes before every list and every string of bytes
-- in a transaction or a block, as Bitcoin Core writes and reads it
-- (@WriteCompactSize@, @ReadCompactSize@ in @serialize.h@).
--
-- Every list reader here refuses a count above 'maxListSize', as the node
-- does, so that a count read from untrusted bytes cannot make the reader
-- allocate without bound.
module Haskoin.Network.Common
  ( VarInt (..),
    VarString (..),
    putVarInt,
    maxListSize,
    getVarIntList,
    putVarIntList,
    getVarIntBytes,
    putVarIntBytes,
  )
where

import Control.DeepSeq
import Control.Monad (when)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytewise
import Data.Word (Word16, Word32, Word64, Word8)
import GHC.Generics (Generic)

-- | Data type representing a variable-length integer. The t'VarInt' type
-- usually precedes an array or a string that can vary in length.
newtype VarInt = VarInt {get :: Word64}
  deriving (Eq, Show, Read, Generic)
  deriving newtype (NFData)

-- | Only the shortest encoding of a value is accepted, as in the
-- @ReadCompactSize@ function of Bitcoin Core. A value below 253 must use one
-- byte, below 0x10000 three bytes, and below 0x100000000 five bytes.
instance Serial VarInt where
  -- Almost every count is one byte. That case is copied to where a count
  -- is read; the longer ones are a call.
  get = do
    first <- get @Word8
    if first < 0xfd
      then return (VarInt (fromIntegral first))
      else VarInt <$> getLongVarInt first
  {-# INLINE get #-}

  put (VarInt x)
    | x < 0xfd =
        put @Word8 $ fromIntegral x
    | x <= 0xffff = do
        put @Word8 0xfd
        putLE @Word16 $ fromIntegral x
    | x <= 0xffffffff = do
        put @Word8 0xfe
        putLE @Word32 $ fromIntegral x
    | otherwise = do
        put @Word8 0xff
        putLE @Word64 x
  {-# INLINEABLE put #-}

  byteSize (VarInt x)
    | x < 0xfd = 1
    | x <= 0xffff = 3
    | x <= 0xffffffff = 5
    | otherwise = 9
  {-# INLINE byteSize #-}

-- | The value of a t'VarInt' of more than one byte, after its first byte.
getLongVarInt :: Word8 -> Get Word64
getLongVarInt 0xff = do
  x <- getLE @Word64
  when (x < 0x100000000) $ nonCanonical 9 x
  return x
getLongVarInt 0xfe = do
  x <- getLE @Word32
  when (x < 0x10000) $ nonCanonical 5 x
  return $ fromIntegral x
getLongVarInt _ = do
  x <- getLE @Word16
  when (x < 0xfd) $ nonCanonical 3 x
  return $ fromIntegral x
{-# NOINLINE getLongVarInt #-}

-- | Refuse a t'VarInt' written in more bytes than its value needs.
nonCanonical :: (Show a) => Int -> a -> Get ()
nonCanonical n x =
  fail $
    unwords
      [ "VarInt: non-canonical",
        show n ++ "-byte encoding of",
        show x
      ]

-- | Write a count or a length as a compact size, the t'VarInt' of the
-- protocol: one byte below 0xfd, then 0xfd, 0xfe or 0xff and two, four or
-- eight bytes, little-endian. The number is converted to 'Word64' first, so
-- a negative one wraps; pass only counts. It saves wrapping the number in
-- t'VarInt' at every list and string a serializer writes.
putVarInt :: (Integral a) => a -> Put ()
putVarInt = put . VarInt . fromIntegral
{-# INLINE putVarInt #-}

-- | Largest number of elements that a serialized list may announce, and
-- largest number of bytes that a serialized string may announce. Bitcoin Core
-- refuses larger counts when it reads a compact size (@MAX_SIZE@).
maxListSize :: Word64
maxListSize = 0x02000000

-- | Read a list that starts with its element count as a t'VarInt'. A count
-- above 'maxListSize' fails the parse. Without this check a huge count would
-- wrap around to a negative 'Int' and read as an empty list.
--
-- The loop is copied to where it is used, so that it calls the reader of
-- the elements directly.
getVarIntList :: Get a -> Get [a]
getVarIntList element = do
  VarInt count <- get
  when (count > maxListSize) $ countTooLarge "List" count
  getListOf (fromIntegral count) element
{-# INLINE getVarIntList #-}

-- | Refuse a count above 'maxListSize'.
countTooLarge :: String -> Word64 -> Get ()
countTooLarge what count = fail (what ++ " count too large: " ++ show count)
{-# NOINLINE countTooLarge #-}

-- | Write a list with its element count as a t'VarInt' in front.
putVarIntList :: (a -> Put ()) -> [a] -> Put ()
putVarIntList element xs = do
  putVarInt (length xs)
  mapM_ element xs
{-# INLINEABLE putVarIntList #-}

-- | Read bytes that start with their count as a t'VarInt'. A count above
-- 'maxListSize' fails the parse. A count of zero gives the one shared empty
-- byte string, so that a long run of empty items, as untrusted bytes can put in a
-- witness, costs a list cell each and no more.
getVarIntBytes :: Get ByteString
getVarIntBytes = do
  VarInt count <- get
  when (count > maxListSize) $ countTooLarge "Byte" count
  if count == 0
    then return B.empty
    else getByteString (fromIntegral count)
{-# INLINEABLE getVarIntBytes #-}

-- | Write bytes with their count as a t'VarInt' in front.
putVarIntBytes :: ByteString -> Put ()
putVarIntBytes bs = do
  putVarInt (B.length bs)
  putByteString bs
{-# INLINEABLE putVarIntBytes #-}

-- | Data type for serialization of variable-length strings.
newtype VarString = VarString {get :: ByteString}
  deriving (Eq, Show, Read, Generic)
  deriving newtype (NFData)

instance Serial VarString where
  get = VarString <$> getVarIntBytes
  put (VarString bs) = putVarIntBytes bs
