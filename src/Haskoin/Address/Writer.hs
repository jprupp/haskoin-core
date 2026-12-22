{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Address.Writer
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The writers that the encoders of addresses share: text written straight
-- into a buffer, a byte at a time, and turned into a 'Text', a
-- 'ByteString' or a 'Data.ByteString.Builder.Builder' at the end.
--
-- A server that indexes the chain writes the address of every output that it
-- shows, so these few writers decide much of the time of its JSON. Each one
-- takes the place to write at and gives the place after its last byte, as a
-- 'Data.ByteString.Builder.Prim.BoundedPrim' does, so the same code writes
-- into a string of its own or into the buffer of a 'Data.ByteString.Builder.Builder', with no
-- intermediate list or string. Every byte that they write is a printable
-- ASCII character, so the bytes are UTF-8 as they stand.
module Haskoin.Address.Writer
  ( -- * Writers
    Writer,
    writtenText,
    writtenBytes,
    fillBytes,
    fillShort,

    -- * Base58
    pokeBase58,
    pokeBase58Check,
    base58Bound,

    -- * SegWit in Bech32 and Bech32m
    pokeSegWit,
    segWitBound,

    -- * CashAddr
    pokeCashAddr,
    cashAddrBound,

    -- * Checksums, for "Haskoin.Address.Reader"
    bech32Step,
    cashStep,
  )
where

import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString.Internal qualified as BI
import Data.ByteString.Short (ShortByteString)
import Data.ByteString.Short qualified as SBS
import Data.ByteString.Short.Internal qualified as SBSI
import Data.ByteString.Unsafe qualified as BU
import Data.Char (ord)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Foreign qualified as TF
import Data.Word (Word32, Word64, Word8)
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Ptr (Ptr, castPtr, minusPtr, plusPtr)
import Foreign.Storable (peekByteOff, peekElemOff, pokeByteOff, pokeElemOff)
import Haskoin.Crypto.Hash.Kernel (doubleSha256Into)
import System.IO.Unsafe (unsafeDupablePerformIO)

-- | Writes ASCII at a place, and gives the place after the last byte.
type Writer = Ptr Word8 -> IO (Ptr Word8)

-- | The text that a writer writes, given the most bytes that it can write.
-- The bytes go to a buffer of that size, then once into the 'Text'.
writtenText :: Int -> Writer -> Text
writtenText bound write = unsafeDupablePerformIO . allocaBytes bound $ \start -> do
  end <- write start
  TF.fromPtr start (fromIntegral (end `minusPtr` start))
{-# INLINE writtenText #-}

-- | The bytes that a writer writes, given the most that it can write: a
-- string of that size, cut to the bytes written.
writtenBytes :: Int -> Writer -> ByteString
writtenBytes bound write = BI.unsafeCreateUptoN bound $ \start -> (`minusPtr` start) <$> write start
{-# INLINE writtenBytes #-}

-- | Copies the bytes of a 'ByteString' to a place: a filler for the writers
-- that take one.
fillBytes :: ByteString -> Ptr Word8 -> IO ()
fillBytes bytes at = BU.unsafeUseAsCStringLen bytes $ \(from, size) -> copyBytes at (castPtr from) size
{-# INLINE fillBytes #-}

-- | Copies the bytes of a 'ShortByteString' to a place: a filler for the
-- writers that take one.
fillShort :: ShortByteString -> Ptr Word8 -> IO ()
fillShort bytes at = SBSI.copyToPtr bytes 0 at (SBS.length bytes)
{-# INLINE fillShort #-}

-- | Writes the characters of a 'Text' of ASCII, as they are.
pokeText :: Text -> Writer
pokeText t at = do
  TF.unsafeCopyToPtr t at
  pure (at `plusPtr` fromIntegral (TF.lengthWord8 t))
{-# INLINE pokeText #-}

-- | The place of so many bytes at the end of the room of a writer: the
-- bytes that 'pokeGroups' reads, with no buffer of their own, which would
-- be pinned memory on the heap for each address. Their groups take 8
-- characters for each 5 bytes and start before them, so the writer
-- passes a byte only once it has read it: when it reads byte i of n, it
-- has written 1.6 i characters of groups, and the byte is 1.6 n - n + i
-- plus the 6 or 8 characters of the checksum after their start.
inRoomEnd :: Ptr Word8 -> Int -> Int -> Ptr Word8
inRoomEnd out room count = out `plusPtr` (room - count)
{-# INLINE inRoomEnd #-}

-- | Writes bytes in groups of five bits, most significant first, as Bech32
-- and CashAddr write their data: one character of 'charOf' for each group,
-- the last group padded with zeros. Each group also goes into a checksum, by
-- the step given. The bytes are read from a place, so many of them. Gives
-- the checksum and the place after the last character.
pokeGroups :: (c -> Word -> c) -> c -> Int -> Ptr Word8 -> Ptr Word8 -> IO (c, Ptr Word8)
pokeGroups step = go 0 0 0
  where
    -- the bits not yet written are the low ones of acc: at most 12. The
    -- place is strict too: else it is boxed at each character.
    go !i !acc !bits !checksum !count !from !at
      | bits >= 5 = do
          let w = (acc `shiftR` (bits - 5)) .&. 31
          pokeByteOff at 0 (charOf w)
          go i acc (bits - 5) (step checksum w) count from (at `plusPtr` 1)
      | i < count = do
          b <- peekByteOff from i :: IO Word8
          go (i + 1) ((acc `shiftL` 8 .|. fromIntegral b) .&. 0xfff) (bits + 8) checksum count from at
      | bits > 0 = do
          let w = (acc `shiftL` (5 - bits)) .&. 31
          pokeByteOff at 0 (charOf w)
          pure (step checksum w, at `plusPtr` 1)
      | otherwise = pure (checksum, at)
{-# INLINE pokeGroups #-}

-- | The character of a group of five bits, in the alphabet that Bech32 and
-- CashAddr share. Only the low five bits are read.
charOf :: Word -> Word8
charOf w = BU.unsafeIndex "qpzry9x8gf2tvdw0s3jn54khce6mua7l" (fromIntegral (w .&. 31))
{-# INLINE charOf #-}

-- Base58

-- | The most characters of the Base58 of so many bytes: a byte takes
-- log 256 \/ log 58, under 1.38 digits, and a zero byte at the start one.
base58Bound :: Int -> Int
base58Bound size = size * 138 `div` 100 + 1

-- | Writes the Base58 of bytes, as Bitcoin writes it: a @1@ for each zero
-- byte at the start, then the digits of the number of the other bytes,
-- most significant first. At most 'base58Bound' characters.
--
-- The number is kept in limbs of 58^5, least significant first: each
-- piece of 4 bytes, most significant first, multiplies the number by
-- 2^32 and adds itself, with one division of a machine word for each
-- limb. Each limb then gives 5 digits. Bitcoin Core keeps one digit for
-- each limb, and so divides five times as often. The time grows with the
-- square of the length, as for any Base58: nothing in Bitcoin is longer
-- than the 82 bytes of an extended key.
pokeBase58 :: ByteString -> Writer
pokeBase58 bytes out = BU.unsafeUseAsCStringLen bytes $ \(at, size) -> pokeBase58At (castPtr at) size out

-- | 'pokeBase58' of so many bytes at a place.
pokeBase58At :: Ptr Word8 -> Int -> Writer
pokeBase58At bytes size out = do
  zeros <- countZeros 0
  mapM_ (\i -> pokeByteOff out i (49 :: Word8)) [0 .. zeros - 1]
  -- A limb holds more than 29 bits, so 4 bytes make at most 1.1 limbs
  allocaBytes (8 * (2 + (size - zeros) `div` 3)) $ \limbs -> do
    -- The first piece takes the bytes that pieces of 4 leave over
    let left = (size - zeros) `mod` 4
    count <- pieces limbs zeros (zeros + if left == 0 then 4 else left) 0
    digits limbs count (out `plusPtr` zeros)
  where
    countZeros :: Int -> IO Int
    countZeros i
      | i < size = do
          b <- peekByteOff bytes i
          if (b :: Word8) == 0 then countZeros (i + 1) else pure i
      | otherwise = pure i
    -- Adds the piece of the bytes from start to end, then those of 4
    -- bytes after it, to a number of so many limbs
    pieces :: Ptr Word64 -> Int -> Int -> Int -> IO Int
    pieces limbs start end count
      | start >= size = pure count
      | otherwise = do
          piece <- bigEndian start end 0
          addPiece limbs (8 * (end - start)) piece 0 count >>= pieces limbs end (end + 4)
    bigEndian :: Int -> Int -> Word64 -> IO Word64
    bigEndian i end acc
      | i < end = do
          b <- peekByteOff bytes i
          bigEndian (i + 1) end (acc `shiftL` 8 .|. fromIntegral (b :: Word8))
      | otherwise = pure acc
    -- The number times 2^shift plus a carry, from limb i on: gives the
    -- count of limbs
    addPiece :: Ptr Word64 -> Int -> Word64 -> Int -> Int -> IO Int
    addPiece limbs shift carry i count
      | i < count = do
          limb <- peekElemOff limbs i
          let (next, low) = (limb `shiftL` shift + carry) `quotRem` limbBase
          pokeElemOff limbs i low
          addPiece limbs shift next (i + 1) count
      | carry > 0 = do
          let (next, low) = carry `quotRem` limbBase
          pokeElemOff limbs i low
          addPiece limbs shift next (i + 1) count
      | otherwise = pure i
    -- The digits of the limbs, most significant first: those of the top
    -- limb without the zeros before them, then five for each other limb
    digits :: Ptr Word64 -> Int -> Ptr Word8 -> IO (Ptr Word8)
    digits limbs count at
      | count == 0 = pure at
      | otherwise = do
          top <- fromIntegral <$> peekElemOff limbs (count - 1)
          let width = length (takeWhile (<= top) [58, 3364, 195112, 11316496]) + 1
          pokeDigits width top at
          rest (count - 2) (at `plusPtr` width)
      where
        rest i place
          | i < 0 = pure place
          | otherwise = do
              limb <- peekElemOff limbs i
              pokeDigits 5 (fromIntegral limb) place
              rest (i - 1) (place `plusPtr` 5)

-- | Writes Base58 with a checksum: so many bytes, which the action given
-- writes at a place, then the first 4 bytes of their double SHA-256, from
-- the kernel in C ("Haskoin.Crypto.Hash.Kernel"). The bytes and the hash
-- are in one buffer on the stack, so that nothing is allocated on the heap.
-- At most 'base58Bound' of the count plus 4 characters.
pokeBase58Check :: Int -> (Ptr Word8 -> IO ()) -> Writer
pokeBase58Check size fill out = allocaBytes (size + 32) $ \buffer -> do
  fill buffer
  doubleSha256Into buffer size (buffer `plusPtr` size)
  pokeBase58At buffer (size + 4) out
{-# INLINE pokeBase58Check #-}

-- | 58^5, the base of the limbs of 'pokeBase58': under 2^30, so that a
-- limb times 2^32 plus a carry fits in 64 bits.
limbBase :: Word64
limbBase = 656356768

-- | Writes the last so many digits of Base58 of a number, most
-- significant first.
pokeDigits :: Int -> Word32 -> Ptr Word8 -> IO ()
pokeDigits width number at = go (width - 1) number
  where
    go i n
      | i < 0 = pure ()
      | otherwise = do
          let (q, r) = divMod58 n
          pokeByteOff at i (BU.unsafeIndex base58Alphabet (fromIntegral r))
          go (i - 1) q

-- | A number divided by 58, and its remainder, by a multiplication: for
-- any number of 32 bits, x div 58 is x times 2,369,637,129 shifted 37
-- bits right, as 2,369,637,129 is 2^37 divided by 58 and rounded up,
-- and 58 times it is above 2^37 by 10, under 2^5. A division
-- instruction costs several times as much, and GHC makes one for a
-- division by a constant.
divMod58 :: Word32 -> (Word32, Word32)
divMod58 x = (q, x - 58 * q)
  where
    q = fromIntegral ((fromIntegral x * 2369637129 :: Word64) `shiftR` 37)

-- | The characters of Base58, by value.
base58Alphabet :: ByteString
base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

-- SegWit

-- | The characters of a SegWit address of a human-readable part and a
-- program of so many bytes.
segWitBound :: Text -> Int -> Int
segWitBound hrp size = T.length hrp + 2 + (size * 8 + 4) `div` 5 + 6

-- | Writes a SegWit address: the human-readable part, @1@, the version
-- and the program in groups of five bits, and the checksum of BIP 173,
-- or of BIP 350 for a version above 0. The part must be in lowercase
-- ASCII, the version at most 16: the callers check them. The program has
-- so many bytes, which the filler puts in place. 'segWitBound' characters.
pokeSegWit :: Text -> Word8 -> Int -> (Ptr Word8 -> IO ()) -> Writer
pokeSegWit hrp version count fill out = do
  -- The program goes to the end of the room of the address, which its
  -- characters reach only once they have read it ('inRoomEnd')
  let from = inRoomEnd out (segWitBound hrp count) count
  fill from
  after <- pokeText hrp out
  pokeByteOff after 0 (49 :: Word8)
  let first = after `plusPtr` 1
      -- the checksum of the part: its high bits, a zero, its low bits
      high = T.foldl' (\c ch -> bech32Step c (fromIntegral (ord ch `shiftR` 5))) 1 hrp
      start = T.foldl' (\c ch -> bech32Step c (fromIntegral (ord ch .&. 31))) (bech32Step high 0) hrp
  pokeByteOff first 0 (charOf (fromIntegral version))
  (checksum, end) <-
    pokeGroups bech32Step (bech32Step start (fromIntegral version)) count from (first `plusPtr` 1)
  let final = foldl bech32Step checksum [0, 0, 0, 0, 0, 0] `xor` constant
  mapM_ (\i -> pokeByteOff end i (charOf (final `shiftR` (5 * (5 - i))))) [0 .. 5]
  pure (end `plusPtr` 6)
  where
    constant = if version == 0 then 1 else 0x2bc830a3

-- | One step of the checksum of Bech32 (@bech32_polymod@ of BIP 173): the
-- checksum so far, and the next group of five bits.
bech32Step :: Word -> Word -> Word
bech32Step checksum value =
  shifted
    `xor` (0x3b6a57b2 .&. mask 0)
    `xor` (0x26508e6d .&. mask 1)
    `xor` (0x1ea119fa .&. mask 2)
    `xor` (0x3d4233dd .&. mask 3)
    `xor` (0x2a1462b3 .&. mask 4)
  where
    top = checksum `shiftR` 25
    shifted = ((checksum .&. 0x1ffffff) `shiftL` 5) `xor` value
    -- all ones when bit i of the top is set
    mask :: Int -> Word
    mask i = negate ((top `shiftR` i) .&. 1)
{-# INLINE bech32Step #-}

-- CashAddr

-- | The characters of a CashAddr of a prefix and a payload of so many bytes.
cashAddrBound :: Text -> Int -> Int
cashAddrBound prefix size = T.length prefix + 1 + (size * 8 + 4) `div` 5 + 8

-- | Writes a CashAddr: the prefix, @:@, the payload in groups of five bits,
-- and the checksum of 40 bits of the specification, which covers the low
-- five bits of each character of the prefix, a zero, and the groups. The
-- prefix must be in lowercase ASCII letters: the callers check it. The
-- payload has so many bytes, which the filler puts in place: an address
-- puts its version byte and then its hash. 'cashAddrBound' characters.
pokeCashAddr :: Text -> Int -> (Ptr Word8 -> IO ()) -> Writer
pokeCashAddr prefix count fill out = do
  let from = inRoomEnd out (cashAddrBound prefix count) count
  fill from
  after <- pokeText prefix out
  pokeByteOff after 0 (58 :: Word8)
  let start = cashStep (T.foldl' (\c ch -> cashStep c (fromIntegral (ord ch .&. 31))) 1 prefix) 0
  (checksum, end) <- pokeGroups cashStep start count from (after `plusPtr` 1)
  let final = foldl cashStep checksum [0, 0, 0, 0, 0, 0, 0, 0] `xor` 1
  mapM_ (\i -> pokeByteOff end i (charOf (fromIntegral (final `shiftR` (5 * (7 - i)))))) [0 .. 7]
  pure (end `plusPtr` 8)

-- | One step of the checksum of CashAddr (@PolyMod@ of the specification):
-- the checksum so far, of 40 bits, and the next group of five bits.
cashStep :: Word64 -> Word -> Word64
cashStep checksum value =
  shifted
    `xor` (0x98f2bc8e61 .&. mask 0)
    `xor` (0x79b76d99e2 .&. mask 1)
    `xor` (0xf33e5fb3c4 .&. mask 2)
    `xor` (0xae2eabe2a8 .&. mask 3)
    `xor` (0x1e4f43e470 .&. mask 4)
  where
    top = checksum `shiftR` 35
    shifted = ((checksum .&. 0x07ffffffff) `shiftL` 5) `xor` fromIntegral value
    mask :: Int -> Word64
    mask i = negate ((top `shiftR` i) .&. 1)
{-# INLINE cashStep #-}
