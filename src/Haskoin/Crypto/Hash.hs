{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Crypto.Hash
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Hashing functions and corresponding data types.
--
-- SHA-256, which Bitcoin hashes nearly everything with, is computed by the
-- kernel in C of this package ("Haskoin.Crypto.Hash.Kernel"), with the SHA
-- instructions of the processor where it has them: 'sha256',
-- 'doubleSHA256', 'doubleSHA256Pair', 'doubleSHA256Pairs', 'checkSum32',
-- 'taggedHash' and the SHA-256 of 'addressHash', and so the ids of
-- transactions and blocks, the Merkle root and the signature hashes,
-- Taproot's included, that are built on them. With the release build on an AMD Ryzen 9 3900X, the double
-- SHA-256 of 32, 64, 80 and 250 bytes and of 1 MB takes 148, 185, 181,
-- 281 ns and 0.46 ms, where the C code of crypton took 598, 825, 801,
-- 1,472 ns and 3.06 ms. A processor without the instructions takes the
-- portable implementation of the kernel (458, 641, 644, 1,210 ns and
-- 2.91 ms on the same machine): as fast as crypton's on long messages, and
-- faster on short ones, as it makes one foreign call where crypton's
-- interface makes three. The CHANGELOG has the other figures.
--
-- The other hashes are crypton's: SHA-512, RIPEMD-160, SHA-1 and the HMACs
-- ('hmac256' is HMAC-SHA256, with crypton's SHA-256 inside), which no hot
-- path of the library computes.
--
-- @h.get@ gives the bytes of a hash, with @OverloadedRecordDot@. For
-- t'Hash512', t'Hash256' and t'Hash160' it is not a field: see the
-- instances of 'GHC.Records.HasField' below for why.
module Haskoin.Crypto.Hash
  ( -- * Hashes
    Hash512,
    Hash256,
    Hash160,
    CheckSum32 (get),
    sha512,
    sha256,
    ripemd160,
    sha1,
    doubleSHA256,
    doubleSHA256Pair,
    doubleSHA256Pairs,
    addressHash,
    checkSum32,
    hmac512,
    hmac256,
    split512,
    join512,
    taggedHash,
  )
where

import Control.DeepSeq
import Control.Monad (forM, forM_, guard)
import Crypto.Hash
import Crypto.Hash.IO (hashInternalContextSize, hashInternalFinalize, hashInternalInit, hashInternalUpdate)
import Crypto.MAC.HMAC (HMAC, hmac)
import Data.Binary (Binary (..))
import Data.Bits (shiftL, (.|.))
import Data.ByteArray (ByteArrayAccess, convert)
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (ShortByteString, fromShort, toShort)
import Data.ByteString.Short qualified as Short
import Data.ByteString.Short.Internal qualified as Short (copyToPtr)
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial (Serial (..))
import Data.Function (on)
import Data.Hashable (Hashable)
import Data.Serialize (Serialize (..))
import Data.String (IsString, fromString)
import Data.String.Conversions (cs)
import Data.Word (Word32, Word8)
import Foreign.Marshal.Alloc (allocaBytesAligned)
import Foreign.Ptr (Ptr, castPtr, plusPtr)
import GHC.Generics (Generic)
import GHC.Records (HasField (..))
import Haskoin.Crypto.Hash.Kernel qualified as Kernel
import Haskoin.Util.Direct (getShortBytes, putShortBytes)
import Haskoin.Util.Helpers
import System.IO.Unsafe (unsafeDupablePerformIO)
import Text.Read as R

-- | 'Word32' wrapped for type-safe 32-bit checksums.
newtype CheckSum32 = CheckSum32
  { get :: Word32
  }
  deriving (Eq, Ord, Show, Read, Generic)
  deriving newtype (Hashable, NFData)

instance Serial CheckSum32 where
  serialize (CheckSum32 c) = putWord32be c
  {-# INLINEABLE serialize #-}
  deserialize = CheckSum32 <$> getWord32be

instance Serialize CheckSum32 where
  put = serialize
  get = deserialize

instance Binary CheckSum32 where
  put = serialize
  get = deserialize

-- | Decode a hex string that must hold exactly the given number of bytes. The
-- text forms of the hash types use it so that a hash can never have the wrong
-- length.
decodeHexBytes :: Int -> String -> Maybe ByteString
decodeHexBytes n str = do
  bs <- decodeHex (cs str)
  guard (B.length bs == n)
  return bs

-- | Type for 512-bit hashes: 64 bytes, read with @h.get@.
newtype Hash512 = Hash512 ShortByteString
  deriving (Eq, Ord, Generic)
  deriving newtype (Hashable, NFData)

-- | Type for 256-bit hashes: 32 bytes, read with @h.get@.
newtype Hash256 = Hash256 ShortByteString
  deriving (Eq, Ord, Generic)
  deriving newtype (Hashable, NFData)

-- | Type for 160-bit hashes: 20 bytes, read with @h.get@.
newtype Hash160 = Hash160 ShortByteString
  deriving (Eq, Ord, Generic)
  deriving newtype (Hashable, NFData)

-- | The bytes of a hash, read as @h.get@.
--
-- @get@ is not a field, on purpose. The constructors are hidden, so that
-- every hash has the length of its type: the hash functions, the readers
-- and the text forms make no other. A field that the module exports would
-- read the bytes, but it would also let a record update replace them, as
-- in @hash {get = bytes}@, and an update checks nothing. A t'Hash256' of
-- three bytes would then be written as three bytes in a transaction or a
-- message, which no reader takes back. These instances give the reading
-- without the update. The one way around the length left is @to@ of
-- 'GHC.Generics.Generic', which no program calls by accident.
--
-- t'CheckSum32' keeps its field: every 'Word32' is a checksum.
instance HasField "get" Hash512 ShortByteString where
  getField (Hash512 bytes) = bytes

instance HasField "get" Hash256 ShortByteString where
  getField (Hash256 bytes) = bytes

instance HasField "get" Hash160 ShortByteString where
  getField (Hash160 bytes) = bytes

instance Show Hash512 where
  showsPrec _ = shows . encodeHex . fromShort . (.get)

instance Read Hash512 where
  readPrec = do
    R.String str <- lexP
    maybe pfail (return . Hash512 . toShort) (decodeHexBytes 64 str)

instance Show Hash256 where
  showsPrec _ = shows . encodeHex . fromShort . (.get)

instance Read Hash256 where
  readPrec = do
    R.String str <- lexP
    maybe pfail (return . Hash256 . toShort) (decodeHexBytes 32 str)

instance Show Hash160 where
  showsPrec _ = shows . encodeHex . fromShort . (.get)

instance Read Hash160 where
  readPrec = do
    R.String str <- lexP
    maybe pfail (return . Hash160 . toShort) (decodeHexBytes 20 str)

instance IsString Hash512 where
  fromString = maybe e (Hash512 . toShort) . decodeHexBytes 64
    where
      e = error "Could not decode hash from hex string"

instance Serial Hash512 where
  deserialize = Hash512 <$> getShortBytes 64
  {-# INLINE deserialize #-}
  serialize = putShortBytes . (.get)
  {-# INLINE serialize #-}

instance Serialize Hash512 where
  put = serialize
  get = deserialize

instance Binary Hash512 where
  put = serialize
  get = deserialize

instance IsString Hash256 where
  fromString = maybe e (Hash256 . toShort) . decodeHexBytes 32
    where
      e = error "Could not decode hash from hex string"

instance Serial Hash256 where
  deserialize = Hash256 <$> getShortBytes 32
  {-# INLINE deserialize #-}
  serialize = putShortBytes . (.get)
  {-# INLINE serialize #-}

instance Serialize Hash256 where
  put = serialize
  get = deserialize

instance Binary Hash256 where
  put = serialize
  get = deserialize

instance IsString Hash160 where
  fromString = maybe e (Hash160 . toShort) . decodeHexBytes 20
    where
      e = error "Could not decode hash from hex string"

instance Serial Hash160 where
  deserialize = Hash160 <$> getShortBytes 20
  {-# INLINE deserialize #-}
  serialize = putShortBytes . (.get)
  {-# INLINE serialize #-}

instance Serialize Hash160 where
  put = serialize
  get = deserialize

instance Binary Hash160 where
  put = serialize
  get = deserialize

-- | Calculate SHA512 hash.
sha512 :: (ByteArrayAccess b) => b -> Hash512
sha512 = Hash512 . toShort . convert . hashWith SHA512

-- | Calculate SHA256 hash.
--
-- It hashes with the kernel of "Haskoin.Crypto.Hash.Kernel", with the SHA
-- instructions where the processor has them, and allocates only its result.
sha256 :: (ByteArrayAccess b) => b -> Hash256
sha256 b =
  Hash256 . unsafeDupablePerformIO . BA.withByteArray b $ \input ->
    withDigest $ \digest -> do
      Kernel.sha256Into input (BA.length b) digest
      Short.packCStringLen (castPtr digest, 32)
{-# INLINEABLE sha256 #-}
{-# SPECIALIZE sha256 :: ByteString -> Hash256 #-}

-- | Calculate RIPEMD160 hash.
ripemd160 :: (ByteArrayAccess b) => b -> Hash160
ripemd160 = Hash160 . toShort . convert . hashWith RIPEMD160

-- | Claculate SHA1 hash.
sha1 :: (ByteArrayAccess b) => b -> Hash160
sha1 = Hash160 . toShort . convert . hashWith SHA1

-- | Compute two rounds of SHA-256: the id of a transaction or a block.
--
-- Like 'sha256' it hashes with the kernel of "Haskoin.Crypto.Hash.Kernel",
-- in one foreign call for both rounds.
doubleSHA256 :: (ByteArrayAccess b) => b -> Hash256
doubleSHA256 b =
  Hash256 . unsafeDupablePerformIO . BA.withByteArray b $ \input ->
    withDigest $ \digest -> do
      Kernel.doubleSha256Into input (BA.length b) digest
      Short.packCStringLen (castPtr digest, 32)
{-# INLINEABLE doubleSHA256 #-}
{-# SPECIALIZE doubleSHA256 :: ByteString -> Hash256 #-}

-- | Two rounds of SHA-256 over two hashes written one after the other: the
-- parent of two nodes of a Merkle tree. A block of @n@ transactions takes
-- about @n@ of them, so a node computes one for nearly every transaction
-- that it downloads.
--
-- It is 'doubleSHA256' of the 64 bytes of the two hashes, but it copies them
-- into the memory that it holds for the call instead of building them as a
-- 'ByteString' first. Writing them with 'runPutS', as this library did,
-- allocates a buffer of the default size, about 15 kB, for each pair, and
-- the garbage collector then spends more time on a block than the hashing.
-- The only memory left on the heap is the 32 bytes of the result.
doubleSHA256Pair :: Hash256 -> Hash256 -> Hash256
doubleSHA256Pair (Hash256 a) (Hash256 b) =
  Hash256 . unsafeDupablePerformIO $
    -- the digest is written over the input once it is read
    allocaBytesAligned 64 16 $ \input -> do
      let -- a hash is always 32 bytes; the lengths guard the copy all the same
          la = min 32 (Short.length a)
          lb = min 32 (Short.length b)
      Short.copyToPtr a 0 input la
      Short.copyToPtr b 0 (input `plusPtr` la) lb
      Kernel.doubleSha256Into input (la + lb) input
      Short.packCStringLen (castPtr input, 32)

-- | 'doubleSHA256Pair' of each pair, in one call of the kernel: the parents
-- of the nodes of one level of a Merkle tree.
--
-- A processor with AVX2 and without the SHA instructions, such as the Intel
-- processors of most servers before 2021, hashes eight pairs at once, one in
-- each lane of its vector registers, and a level about four times as fast as
-- one pair after the other. With the SHA instructions the pairs are hashed
-- one after the other, and the call saves the cost of a foreign call and of
-- the memory for each pair. The pairs and their parents are copied through
-- memory held for the call; the only memory left on the heap is the 32
-- bytes of each parent.
doubleSHA256Pairs :: [(Hash256, Hash256)] -> [Hash256]
doubleSHA256Pairs [] = []
doubleSHA256Pairs pairs =
  unsafeDupablePerformIO $
    allocaBytesAligned (96 * count) 16 $ \memory -> do
      let output = memory `plusPtr` (64 * count)
      forM_ (zip [0 ..] pairs) $ \(i, (Hash256 a, Hash256 b)) -> do
        let at = memory `plusPtr` (64 * i)
        -- a hash is always 32 bytes; the lengths guard the copy all the same
        Short.copyToPtr a 0 at (min 32 (Short.length a))
        Short.copyToPtr b 0 (at `plusPtr` 32) (min 32 (Short.length b))
      Kernel.doubleSha256PairsInto memory count output
      forM [0 .. count - 1] $ \i ->
        Hash256 <$> Short.packCStringLen (castPtr output `plusPtr` (32 * i), 32)
  where
    count = length pairs

-- | Memory for a digest of 32 bytes, held for the length of the call.
--
-- 'sha256' and 'doubleSHA256' hash every transaction and every block
-- header that a program reads, most of them a few hundred bytes long. A
-- pure interface that allocates a context, copies it for every step and
-- copies the digest on its way to a 'ShortByteString', as that of crypton
-- does, costs more than the hashing of a short input: about 1.5 kB and
-- 400 ns for each hash. These functions write the digest here and copy it
-- once.
withDigest :: (Ptr Word8 -> IO a) -> IO a
withDigest = allocaBytesAligned 32 16
{-# INLINE withDigest #-}

-- | Compute SHA-256 followed by RIPEMD-160: the hash of a key or a script
-- in an address of Bitcoin.
--
-- The SHA-256 is that of the kernel of "Haskoin.Crypto.Hash.Kernel", and
-- the RIPEMD-160 that of crypton, both in memory held for the call.
addressHash :: (ByteArrayAccess b) => b -> Hash160
addressHash b =
  Hash160 . unsafeDupablePerformIO . BA.withByteArray b $ \input ->
    -- the context of RIPEMD-160, then the SHA-256, then the result over it
    allocaBytesAligned (size + 32) 16 $ \memory -> do
      let context = castPtr memory :: Ptr (Context RIPEMD160)
          digest = memory `plusPtr` size
      Kernel.sha256Into input (BA.length b) digest
      hashInternalInit context
      hashInternalUpdate context digest 32
      hashInternalFinalize context (castPtr digest)
      Short.packCStringLen (castPtr digest, 20)
  where
    size = hashInternalContextSize RIPEMD160
{-# INLINEABLE addressHash #-}
{-# SPECIALIZE addressHash :: ByteString -> Hash160 #-}

{- CheckSum -}

-- | Computes a 32 bit checksum: the first four bytes of two rounds of
-- SHA-256, read big-endian. It is read from the bytes directly rather than
-- parsed, as it is part of every 'Haskoin.Address.Base58.encodeBase58Check'.
--
-- The hash is 'doubleSHA256', which allocates only its result. Through the
-- pure interface of crypton the two rounds allocated about 3 kB, many times
-- the size of the payload that a Base58 string checks.
checkSum32 :: (ByteArrayAccess b) => b -> CheckSum32
checkSum32 b =
  CheckSum32 (Short.foldl' (\acc w -> acc `shiftL` 8 .|. fromIntegral w) 0 (Short.take 4 digest))
  where
    Hash256 digest = doubleSHA256 b
{-# INLINEABLE checkSum32 #-}
{-# SPECIALIZE checkSum32 :: ByteString -> CheckSum32 #-}

{- HMAC -}

-- | Computes HMAC over SHA-512.
hmac512 :: ByteString -> ByteString -> Hash512
hmac512 key msg =
  Hash512 $ toShort $ convert (hmac key msg :: HMAC SHA512)

-- | Computes HMAC over SHA-256.
hmac256 :: (ByteArrayAccess k, ByteArrayAccess m) => k -> m -> Hash256
hmac256 key msg =
  Hash256 $ toShort $ convert (hmac key msg :: HMAC SHA256)

-- | Split a t'Hash512' into a pair of t'Hash256'.
split512 :: Hash512 -> (Hash256, Hash256)
split512 h =
  (Hash256 (toShort a), Hash256 (toShort b))
  where
    (a, b) = B.splitAt 32 $ fromShort h.get

-- | Join a pair of t'Hash256' into a t'Hash512'.
join512 :: (Hash256, Hash256) -> Hash512
join512 (a, b) = Hash512 (toShort (a.get `app` b.get))
  where
    app = B.append `on` fromShort

-- | The tagged hash of BIP 340: the SHA-256 of the SHA-256 of the tag,
-- twice, then the message. Taproot hashes each kind of thing under a tag of
-- its own (@TapLeaf@, @TapBranch@, @TapTweak@, @TapSighash@), so that a hash
-- made for one purpose can never be taken for one made for another.
--
-- It hashes with the kernel of "Haskoin.Crypto.Hash.Kernel", the message
-- after the two hashes of the tag without copying them together. Versions
-- before 4.0.0 had @initTaggedHash@, which gave a context of crypton with the
-- tag already hashed, to be fed and finished with crypton's functions; the
-- kernel's contexts are not crypton's, and a hash of the tag costs about 100
-- nanoseconds, so a function of the whole message is all there is now. Give
-- it the parts of a message joined, as "Haskoin.Transaction.Taproot" does.
--
-- @since 4.0.0
taggedHash ::
  -- | the tag
  ByteString ->
  -- | the message
  ByteString ->
  Hash256
taggedHash tag message = Hash256 (toShort (Kernel.sha256Pieces [tagHash, tagHash, message]))
  where
    tagHash = Kernel.sha256 tag
