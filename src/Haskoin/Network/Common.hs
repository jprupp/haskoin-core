{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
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
-- The module keeps its name from the time when it also held the messages of
-- the peer-to-peer protocol, which the library does not have: a node speaks
-- to its peers, and the library reads and writes what a node gives it.
-- Every list reader here refuses a count above 'maxListSize', as the node
-- does, so that a count read from untrusted bytes cannot make the reader
-- allocate without bound.
module Haskoin.Network.Common
  ( VarInt (..),
    VarString (..),
    putVarInt,
    maxListSize,
    getVarIntList,
    getVarIntListMax,
    putVarIntList,
    getVarIntBytes,
    putVarIntBytes,
  )
where

import Control.DeepSeq
import Control.Monad (when)
import Data.Binary (Binary (..))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Serialize (Serialize (..))
import Data.Word (Word64)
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
  deserialize = VarInt <$> (getWord8 >>= go)
    where
      go 0xff = do
        x <- getWord64le
        when (x < 0x100000000) $ nonCanonical 9 x
        return x
      go 0xfe = do
        x <- getWord32le
        when (x < 0x10000) $ nonCanonical 5 x
        return $ fromIntegral x
      go 0xfd = do
        x <- getWord16le
        when (x < 0xfd) $ nonCanonical 3 x
        return $ fromIntegral x
      go x = return $ fromIntegral x
      nonCanonical :: (MonadGet m, Show a) => Int -> a -> m ()
      nonCanonical n x =
        fail $
          unwords
            [ "VarInt: non-canonical",
              show n ++ "-byte encoding of",
              show x
            ]
  {-# INLINEABLE deserialize #-}

  serialize (VarInt x)
    | x < 0xfd =
        putWord8 $ fromIntegral x
    | x <= 0xffff = do
        putWord8 0xfd
        putWord16le $ fromIntegral x
    | x <= 0xffffffff = do
        putWord8 0xfe
        putWord32le $ fromIntegral x
    | otherwise = do
        putWord8 0xff
        putWord64le x
  {-# INLINEABLE serialize #-}

instance Binary VarInt where
  put = serialize
  get = deserialize

instance Serialize VarInt where
  put = serialize
  get = deserialize

-- | Write a count or a length as a compact size, the t'VarInt' of the
-- protocol: one byte below 0xfd, then 0xfd, 0xfe or 0xff and two, four or
-- eight bytes, little-endian. The number is converted to 'Word64' first, so
-- a negative one wraps; pass only counts. It saves wrapping the number in
-- t'VarInt' at every list and string a serializer writes.
putVarInt :: (MonadPut m, Integral a) => a -> m ()
putVarInt = serialize . VarInt . fromIntegral
{-# INLINE putVarInt #-}

-- | Largest number of elements that a serialized list may announce, and
-- largest number of bytes that a serialized string may announce. Bitcoin Core
-- refuses larger counts when it reads a compact size (@MAX_SIZE@).
maxListSize :: Word64
maxListSize = 0x02000000

-- | Read a list that starts with its element count as a t'VarInt'. A count
-- above 'maxListSize' fails the parse. Without this check a huge count would
-- wrap around to a negative 'Int' and read as an empty list.
getVarIntList :: (MonadGet m) => m a -> m [a]
getVarIntList element = do
  VarInt count <- deserialize
  when (count > maxListSize) $
    fail ("List count too large: " ++ show count)
  getElements count element
{-# INLINEABLE getVarIntList #-}

-- | Read the given number of elements, in a loop that keeps nothing but the
-- elements read so far.
getElements :: (MonadGet m) => Word64 -> m a -> m [a]
getElements count element = go count []
  where
    go 0 acc = return (reverse acc)
    go n acc = do
      x <- element
      go (n - 1) (x : acc)
{-# INLINEABLE getElements #-}

-- | Read a list like 'getVarIntList', and fail when its count is above the
-- given limit. The count is checked right after it is read, before any
-- element. The name is that of the message, for the error text.
getVarIntListMax :: (MonadGet m) => String -> Word64 -> m a -> m [a]
getVarIntListMax name limit element = do
  VarInt count <- deserialize
  when (count > limit) $
    fail (name ++ ": too many entries: " ++ show count ++ ", the limit is " ++ show limit)
  getElements count element
{-# INLINEABLE getVarIntListMax #-}

-- | Write a list with its element count as a t'VarInt' in front.
putVarIntList :: (MonadPut m) => (a -> m ()) -> [a] -> m ()
putVarIntList element xs = do
  putVarInt (length xs)
  mapM_ element xs
{-# INLINEABLE putVarIntList #-}

-- | Read bytes that start with their count as a t'VarInt'. A count above
-- 'maxListSize' fails the parse. A count of zero gives the one shared empty
-- byte string, so that a long run of empty items, as a peer can put in a
-- witness, costs a list cell each and no more.
getVarIntBytes :: (MonadGet m) => m ByteString
getVarIntBytes = do
  VarInt count <- deserialize
  when (count > maxListSize) $
    fail ("Byte count too large: " ++ show count)
  if count == 0
    then return B.empty
    else getByteString (fromIntegral count)
{-# INLINEABLE getVarIntBytes #-}

-- | Write bytes with their count as a t'VarInt' in front.
putVarIntBytes :: (MonadPut m) => ByteString -> m ()
putVarIntBytes bs = do
  putVarInt (B.length bs)
  putByteString bs
{-# INLINEABLE putVarIntBytes #-}

-- | Data type for serialization of variable-length strings.
newtype VarString = VarString {get :: ByteString}
  deriving (Eq, Show, Read, Generic)
  deriving newtype (NFData)

instance Serial VarString where
  deserialize = VarString <$> getVarIntBytes
  serialize (VarString bs) = putVarIntBytes bs

instance Binary VarString where
  put = serialize
  get = deserialize

instance Serialize VarString where
  put = serialize
  get = deserialize
