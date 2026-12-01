{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}

-- |
-- Module      : Haskoin.Network.AddrMan.Serial
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The reader and writer of the address manager's binary formats: addresses
-- in the @addr@ and @addrv2@ forms, and @peers.dat@ and @anchors.dat@.
--
-- The reader is a small parser of its own rather than "Data.Serialize":
-- when the node refuses a file it throws an exception with a message, and
-- the tests compare the library's refusals with those, constructor by
-- constructor. A parser that can only 'fail' with a string would lose that.
-- Each refusal of the nodes is one constructor of 'SerialError';
-- 'serialErrorMessage' gives the node's own wording.
module Haskoin.Network.AddrMan.Serial
  ( -- * Errors
    SerialError (..),
    serialErrorMessage,

    -- * Reading
    Reader,
    runReader,
    runReaderPartial,
    readerFail,
    getBytes,
    getWord8,
    getWord16be,
    getWord32le,
    getInt32le,
    getWord64le,
    getInt64le,
    getCompactSize,
    getCompactSizeUnchecked,
    skipBytes,
    isEmpty,
    remaining,

    -- * Writing
    Builder,
    toStrict,
    putBytes,
    putWord8,
    putWord16be,
    putWord32le,
    putInt32le,
    putWord64le,
    putInt64le,
    putCompactSize,
  )
where

import Control.DeepSeq (NFData)
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder (Builder)
import Data.ByteString.Builder qualified as BB
import Data.ByteString.Lazy qualified as BL
import Data.Int (Int32, Int64)
import Data.Word (Word16, Word32, Word64, Word8)
import GHC.Generics (Generic)

-- | Why the reader refused bytes: each constructor is one exception that a
-- node throws while it reads the same bytes.
data SerialError
  = -- | the bytes end too soon (@"end of data"@)
    EndOfData
  | -- | a @CompactSize@ written in more bytes than it needs
    NonCanonicalCompactSize
  | -- | a @CompactSize@ above @MAX_SIZE@ (2^25)
    CompactSizeTooLarge
  | -- | an @addrv2@ address longer than 512 bytes, with its length
    AddressTooLong !Word64
  | -- | a known BIP 155 network with an address of the wrong length: the
    -- node's name of the network, the length read, the length it must have
    BadAddressLength !String !Word64 !Int
  | -- | the version field of an address on disk has bits the node does not
    -- know (Bitcoin Core: @"Unsupported CAddress disk format version"@)
    UnsupportedDiskVersion !Word32
  | -- | the @peers.dat@ compatibility byte is below 32 (Bitcoin Core)
    CompatTooLow !Word8
  | -- | the file needs a newer node: its format, and the oldest format that
    -- can read it (Bitcoin Core's @InvalidAddrManVersionError@; Bitcoin Cash
    -- Node gives the format twice)
    UnsupportedFormat !Word8 !Word8
  | -- | the key size byte of Bitcoin Cash Node is not 32
    BadKeySize !Word8
  | -- | the count of new addresses is out of range
    BadNewCount !Int32
  | -- | the count of tried addresses is out of range
    BadTriedCount !Int32
  | -- | the consistency check failed after reading, with its code
    ConsistencyFailed !Int
  | -- | the first four bytes are not the magic of the network
    BadMagic !ByteString
  | -- | the hash at the end of the file does not match its contents
    ChecksumMismatch
  | -- | bytes left after the end of the data
    TrailingBytes !Int
  deriving (Eq, Show, Generic, NFData)

-- | The message of the node for an error, where it has one.
serialErrorMessage :: SerialError -> String
serialErrorMessage = \case
  EndOfData -> "end of data"
  NonCanonicalCompactSize -> "non-canonical ReadCompactSize()"
  CompactSizeTooLarge -> "ReadCompactSize(): size too large"
  AddressTooLong n -> "Address too long: " <> show n <> " > 512"
  BadAddressLength net n expected ->
    "BIP155 " <> net <> " address with length " <> show n <> " (should be " <> show expected <> ")"
  UnsupportedDiskVersion _ -> "Unsupported CAddress disk format version"
  CompatTooLow c ->
    "Corrupted addrman database: The compat value ("
      <> show c
      <> ") is lower than the expected minimum value 32."
  UnsupportedFormat f l ->
    "Unsupported format of addrman database: "
      <> show f
      <> ". It is compatible with formats >="
      <> show l
      <> ", but the maximum supported by this version of Bitcoin Core is 4."
  BadKeySize _ -> "Incorrect keysize in addrman deserialization"
  BadNewCount n -> "Corrupt AddrMan serialization: nNew=" <> show n <> ", should be in [0, 65536]"
  BadTriedCount n -> "Corrupt AddrMan serialization: nTried=" <> show n <> ", should be in [0, 16384]"
  ConsistencyFailed c -> "Corrupt data. Consistency check failed with code " <> show c
  BadMagic _ -> "Invalid network magic number"
  ChecksumMismatch -> "Checksum mismatch, data corrupted"
  TrailingBytes n -> show n <> " bytes after the end of the data"

-- | A parser of bytes that fails with a 'SerialError'.
newtype Reader a = Reader {unReader :: ByteString -> Either SerialError (a, ByteString)}

instance Functor Reader where
  fmap f (Reader g) = Reader $ \bs -> case g bs of
    Left e -> Left e
    Right (a, rest) -> Right (f a, rest)

instance Applicative Reader where
  pure a = Reader $ \bs -> Right (a, bs)
  Reader f <*> Reader g = Reader $ \bs -> case f bs of
    Left e -> Left e
    Right (h, rest) -> case g rest of
      Left e -> Left e
      Right (a, rest') -> Right (h a, rest')

instance Monad Reader where
  Reader g >>= k = Reader $ \bs -> case g bs of
    Left e -> Left e
    Right (a, rest) -> unReader (k a) rest

-- | Read all the bytes: bytes left over are an error.
runReader :: Reader a -> ByteString -> Either SerialError a
runReader r bs = case unReader r bs of
  Left e -> Left e
  Right (a, rest)
    | B.null rest -> Right a
    | otherwise -> Left (TrailingBytes (B.length rest))

-- | Read from the start of the bytes, and give what is left.
runReaderPartial :: Reader a -> ByteString -> Either SerialError (a, ByteString)
runReaderPartial = unReader

-- | Fail with an error.
readerFail :: SerialError -> Reader a
readerFail e = Reader (const (Left e))

-- | Whether all the bytes have been read.
isEmpty :: Reader Bool
isEmpty = Reader $ \bs -> Right (B.null bs, bs)

-- | How many bytes are left.
remaining :: Reader Int
remaining = Reader $ \bs -> Right (B.length bs, bs)

-- | So many bytes.
getBytes :: Int -> Reader ByteString
getBytes n = Reader $ \bs ->
  if B.length bs < n
    then Left EndOfData
    else Right (B.splitAt n bs)

-- | Skip so many bytes, as @DataStream::ignore@.
skipBytes :: Int -> Reader ()
skipBytes n = () <$ getBytes n

-- | One byte.
getWord8 :: Reader Word8
getWord8 = Reader $ \bs -> case B.uncons bs of
  Nothing -> Left EndOfData
  Just (w, rest) -> Right (w, rest)

leWord :: (Num a) => ByteString -> a
leWord = B.foldr' (\b acc -> acc * 256 + fromIntegral b) 0

-- | Two bytes, big-endian: a port.
getWord16be :: Reader Word16
getWord16be = B.foldl' (\acc b -> acc `shiftL` 8 .|. fromIntegral b) 0 <$> getBytes 2

-- | Four bytes, little-endian.
getWord32le :: Reader Word32
getWord32le = leWord <$> getBytes 4

-- | A signed integer of four bytes, little-endian (an @int@ of the nodes).
getInt32le :: Reader Int32
getInt32le = fromIntegral <$> getWord32le

-- | Eight bytes, little-endian.
getWord64le :: Reader Word64
getWord64le = leWord <$> getBytes 8

-- | A signed integer of eight bytes, little-endian.
getInt64le :: Reader Int64
getInt64le = fromIntegral <$> getWord64le

-- | @ReadCompactSize@ with the range check: canonical, and at most 2^25.
getCompactSize :: Reader Word64
getCompactSize = do
  n <- getCompactSizeUnchecked
  if n > 0x02000000 then readerFail CompactSizeTooLarge else return n

-- | @ReadCompactSize(is, false)@: canonical, any size. The service flags of
-- @addrv2@ are read this way.
getCompactSizeUnchecked :: Reader Word64
getCompactSizeUnchecked = do
  c <- getWord8
  case c of
    0xfd -> do
      n <- fromIntegral . (leWord :: ByteString -> Word16) <$> getBytes 2
      if n < 0xfd then readerFail NonCanonicalCompactSize else return n
    0xfe -> do
      n <- fromIntegral <$> getWord32le
      if n < 0x10000 then readerFail NonCanonicalCompactSize else return n
    0xff -> do
      n <- getWord64le
      if n < 0x100000000 then readerFail NonCanonicalCompactSize else return n
    _ -> return (fromIntegral c)

-- | The bytes that a builder writes.
toStrict :: Builder -> ByteString
toStrict = BL.toStrict . BB.toLazyByteString

-- | Bytes as they are.
putBytes :: ByteString -> Builder
putBytes = BB.byteString

-- | One byte.
putWord8 :: Word8 -> Builder
putWord8 = BB.word8

-- | Two bytes, big-endian.
putWord16be :: Word16 -> Builder
putWord16be = BB.word16BE

-- | Four bytes, little-endian.
putWord32le :: Word32 -> Builder
putWord32le = BB.word32LE

-- | A signed integer of four bytes, little-endian.
putInt32le :: Int32 -> Builder
putInt32le = BB.int32LE

-- | Eight bytes, little-endian.
putWord64le :: Word64 -> Builder
putWord64le = BB.word64LE

-- | A signed integer of eight bytes, little-endian.
putInt64le :: Int64 -> Builder
putInt64le = BB.int64LE

-- | @WriteCompactSize@.
putCompactSize :: Word64 -> Builder
putCompactSize n
  | n < 0xfd = BB.word8 (fromIntegral n)
  | n <= 0xffff = BB.word8 0xfd <> BB.word16LE (fromIntegral n)
  | n <= 0xffffffff = BB.word8 0xfe <> BB.word32LE (fromIntegral n)
  | otherwise = BB.word8 0xff <> BB.word64LE n
