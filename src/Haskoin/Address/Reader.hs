{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MagicHash #-}

-- |
-- Module      : Haskoin.Address.Reader
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The readers that the decoders of addresses share: the bytes of a 'Text'
-- read where they are, a byte at a time, into a buffer that lives for the
-- call, and the bytes that they stand for copied once into a 'ByteString'
-- at the end. They are the other half of "Haskoin.Address.Writer".
--
-- A 'Text' is UTF-8, and every character of an address is ASCII, so a
-- reader looks at bytes: a byte of a character outside ASCII is 0x80 or
-- above, and no reader takes one. No reader makes a list, a big number, a
-- lowercase copy of the text or a string of its bytes. The checksums of
-- Bech32 and of CashAddr are computed in a machine word while the
-- characters are read, and that of Base58 by the kernel in C
-- ("Haskoin.Crypto.Hash.Kernel"), on the buffer.
--
-- A text that is not what a reader reads gives 'Nothing', and nothing else:
-- no reader skips white space or stops at a character that it does not know.
module Haskoin.Address.Reader
  ( -- * Base58
    readBase58,
    readBase58Check,

    -- * Bech32 and Bech32m
    readBech32,
    readSegWit,

    -- * CashAddr
    readCashAddr,
    readCash32,

    -- * Groups of five bits
    readGroups,
  )
where

import Data.Bits (shiftL, shiftR, testBit, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Internal qualified as BI
import Data.ByteString.Unsafe qualified as BU
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Array qualified as TA
import Data.Text.Internal qualified as TI
import Data.Word (Word32, Word64, Word8)
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Marshal.Utils (fillBytes)
import Foreign.Ptr (Ptr, castPtr, plusPtr)
import Foreign.Storable (peekByteOff, peekElemOff, pokeByteOff, pokeElemOff)
import GHC.Exts (indexWord8OffAddr#, word2Int#)
import GHC.ForeignPtr (unsafeWithForeignPtr)
import GHC.Word (Word (W#), Word8 (W8#))
import Haskoin.Address.Writer (bech32Step, cashStep)
import Haskoin.Crypto.Hash.Kernel (doubleSha256Into)
import System.IO.Unsafe (unsafeDupablePerformIO)

-- | The byte at an index of the array of a text, in a machine word.
--
-- A function with a loop over the bytes of an array takes the array with a
-- bang. Without one the array is a lazy argument, and the loop evaluates it
-- again for every byte, with a frame of all its variables saved on the stack
-- and read back: Base58 took 16 ns for a digit so, twice what it takes.
byteAt :: TA.Array -> Int -> Word
byteAt arr i = fromIntegral (TA.unsafeIndex arr i)
{-# INLINE byteAt #-}

-- | Whether a byte is an ASCII capital letter, or a small one. A byte below
-- the first letter wraps around to a large number.
isUpper, isLower :: Word -> Bool
isUpper b = b - 0x41 < 26
isLower b = b - 0x61 < 26
{-# INLINE isUpper #-}
{-# INLINE isLower #-}

-- | A byte with an ASCII capital letter made small.
lower :: Word -> Word
lower b = if isUpper b then b + 0x20 else b
{-# INLINE lower #-}

-- | Copies so many bytes at a place into a 'ByteString'.
bytesAt :: Ptr Word8 -> Int -> IO ByteString
bytesAt at size = B.packCStringLen (castPtr at, size)
{-# INLINE bytesAt #-}

-- | Whether so many bytes of one array, made lowercase, are those of
-- another as they stand.
sameLower :: TA.Array -> Int -> TA.Array -> Int -> Int -> Bool
sameLower !arr !off !other !otherOff !count = go 0
  where
    go i
      | i >= count = True
      | lower (byteAt arr (off + i)) == byteAt other (otherOff + i) = go (i + 1)
      | otherwise = False

-- | What Bech32 and CashAddr ask of a whole text, in one pass over its
-- bytes: where its last separator is, and whether it has a capital letter,
-- a small one, or a byte outside the range given. The answer is the index of
-- the separator in the text plus one, or zero without one, times 8, plus 1
-- for a capital letter, 2 for a small one, and 4 for a byte outside the
-- range.
shapeOf :: Word -> Word -> Word -> TA.Array -> Int -> Int -> Int
shapeOf !separator !lowest !highest !arr !off !len = go 0 0 0
  where
    go :: Int -> Int -> Int -> Int
    go !i !after !flags
      | i >= len = after * 8 + flags
      | otherwise =
          let b = byteAt arr (off + i)
              capital = if isUpper b then 1 else 0
              small = if isLower b then 2 else 0
              outside = if b - lowest > highest - lowest then 4 else 0
           in go (i + 1) (if b == separator then i + 1 else after) (flags .|. capital .|. small .|. outside)

-- | Whether the flags of 'shapeOf' refuse a text: a byte outside the range,
-- or letters of both cases.
mixed :: Int -> Bool
mixed shape = shape .&. 4 /= 0 || shape .&. 3 == 3
{-# INLINE mixed #-}

-- Base58

-- | The bytes of a text of Base58, as Bitcoin reads it: a zero byte for
-- each @1@ at the start, then the bytes of the number that the other digits
-- write, most significant first, with no zero byte before them. 'Nothing'
-- for a text with a byte that is not a digit, white space included.
--
-- The time grows with the square of the length, as for any Base58: bound
-- the length of a text from outside.
readBase58 :: Text -> Maybe ByteString
readBase58 (TI.Text arr off len) = unsafeDupablePerformIO $ do
  fp <- BI.mallocByteString len
  size <- unsafeWithForeignPtr fp (base58Bytes arr off len)
  pure $! if size < 0 then Nothing else Just (BI.BS fp size)

-- | The bytes of a text of Base58 with a checksum, without the checksum:
-- the last 4 bytes must be the first 4 of the double SHA-256 of the others.
-- The bytes are read into a buffer that lives for the call, and hashed
-- there by the kernel in C.
readBase58Check :: Text -> Maybe ByteString
readBase58Check (TI.Text arr off len) = unsafeDupablePerformIO . allocaBytes (len + 32) $ \buffer -> do
  size <- base58Bytes arr off len buffer
  if size < 4
    then pure Nothing
    else do
      let body = size - 4
          hash = buffer `plusPtr` len
      doubleSha256Into buffer body hash
      same <- sameBytes (buffer `plusPtr` body) hash 4
      if same then Just <$> bytesAt buffer body else pure Nothing

-- | Whether so many bytes at two places are the same.
sameBytes :: Ptr Word8 -> Ptr Word8 -> Int -> IO Bool
sameBytes !a !b !count = go 0
  where
    go i
      | i >= count = pure True
      | otherwise = do
          x <- peekByteOff a i :: IO Word8
          y <- peekByteOff b i
          if x == y then go (i + 1) else pure False

-- | Reads the Base58 in so many bytes of the array of a text, and writes
-- its bytes at a place with room for as many bytes as there are characters:
-- a digit holds less than a byte, and a @1@ at the start gives one. Gives
-- the count of the bytes written, or -1 for a byte that is not a digit.
--
-- The number is kept in limbs of 32 bits, least significant first. The
-- digits are taken five at a time, most significant first: five digits make
-- a number below 58^5, under 2^30, and the number so far is multiplied by
-- 58^5 and takes them as its carry, with one multiplication of a machine
-- word for each limb. Bitcoin Core multiplies each of its bytes for each
-- digit, twenty times as often.
base58Bytes :: TA.Array -> Int -> Int -> Ptr Word8 -> IO Int
base58Bytes !arr !off !len !out = do
  fillBytes out 0 zeros
  if digits == 0
    then pure zeros
    else allocaBytes (4 * (digits `div` 5 + 2)) $ \limbs -> do
      -- The first piece takes the digits that pieces of five leave over
      let left = digits `rem` 5
      count <- pieces limbs start (start + if left == 0 then 5 else left) 0
      if count < 0 then pure (-1) else (zeros +) <$> bigEndian limbs count (out `plusPtr` zeros)
  where
    end = off + len
    start = ones off
    zeros = start - off
    digits = end - start
    ones i
      | i < end && byteAt arr i == 0x31 = ones (i + 1)
      | otherwise = i
    -- Adds the piece of the digits from one index to another, then those
    -- of five digits after it, to a number of so many limbs: gives the
    -- count of limbs, or -1 for a byte that is not a digit
    pieces :: Ptr Word32 -> Int -> Int -> Int -> IO Int
    pieces !limbs !from !to !count
      | from >= end = pure count
      | otherwise = piece from to 0 0 1
      where
        -- the value of the piece, the or of its digits, and 58 to the count of
        -- them. A digit is under 64 and a byte that is not one gives 0xff, so
        -- the or is above 63 when one of them is not a digit.
        piece :: Int -> Int -> Word64 -> Word -> Word64 -> IO Int
        piece !i !j !value !seen !scale
          | i < j =
              let digit = base58Value (byteAt arr i)
               in piece (i + 1) j (value * 58 + fromIntegral digit) (seen .|. digit) (scale * 58)
          | seen > 63 = pure (-1)
          | otherwise = add limbs scale value 0 count >>= pieces limbs to (to + 5)
    -- The number times a scale plus a carry, from limb i on: gives the
    -- count of limbs. A limb times a scale under 2^30 plus a carry under
    -- 2^32 fits in 64 bits, and leaves a carry under 2^30 again.
    add :: Ptr Word32 -> Word64 -> Word64 -> Int -> Int -> IO Int
    add !limbs !scale !carry !i !count
      | i < count = do
          limb <- peekElemOff limbs i
          let wide = fromIntegral limb * scale + carry
          pokeElemOff limbs i (fromIntegral wide)
          add limbs scale (wide `shiftR` 32) (i + 1) count
      | carry > 0 = do
          pokeElemOff limbs i (fromIntegral carry)
          pure (i + 1)
      | otherwise = pure count

-- | Writes a number of so many limbs of 32 bits, least significant first,
-- as bytes, most significant first, without the zero bytes before them. The
-- top limb is not zero. Gives the count of the bytes.
bigEndian :: Ptr Word32 -> Int -> Ptr Word8 -> IO Int
bigEndian !limbs !count !out = do
  top <- peekElemOff limbs (count - 1)
  let width
        | top >= 0x1000000 = 4
        | top >= 0x10000 = 3
        | top >= 0x100 = 2
        | otherwise = 1
  pokeLimb width top out
  rest (count - 2) (out `plusPtr` width)
  pure (width + 4 * (count - 1))
  where
    rest :: Int -> Ptr Word8 -> IO ()
    rest !i !at
      | i < 0 = pure ()
      | otherwise = do
          limb <- peekElemOff limbs i
          pokeLimb 4 limb at
          rest (i - 1) (at `plusPtr` 4)
    -- the low bytes of a limb, so many, most significant first
    pokeLimb :: Int -> Word32 -> Ptr Word8 -> IO ()
    pokeLimb !width !limb !at = go 0
      where
        go i
          | i >= width = pure ()
          | otherwise = do
              pokeByteOff at i (fromIntegral (limb `shiftR` (8 * (width - 1 - i))) :: Word8)
              go (i + 1)

-- | The value of a digit of Base58 from the byte of its character, or 0xff
-- for a byte that is not one. The table has an entry for each byte, and is
-- a literal of the program, read in place (see @hexDigitValue@ of
-- "Haskoin.Util.Helpers").
base58Value :: Word -> Word
base58Value (W# w) =
  fromIntegral
    ( W8#
        ( indexWord8OffAddr#
            "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\x00\x01\x02\x03\x04\x05\x06\x07\x08\xff\xff\xff\xff\xff\xff\
            \\xff\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\xff\x11\x12\x13\x14\x15\xff\
            \\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20\xff\xff\xff\xff\xff\
            \\xff\x21\x22\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\xff\x2c\x2d\x2e\
            \\x2f\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"#
            (word2Int# w)
        )
    )
{-# INLINE base58Value #-}

-- Groups of five bits

-- | The value of a character of the alphabet that Bech32 and CashAddr
-- share, from its byte, or 0xff for a byte that is not one. A letter has its
-- value in both cases: the readers refuse a text of mixed case as a whole
-- ('shapeOf'), so a character needs no lowercase form to be looked up. The
-- byte must be below 256.
groupValue :: Word -> Word
groupValue (W# w) =
  fromIntegral
    ( W8#
        ( indexWord8OffAddr#
            "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\x0f\xff\x0a\x11\x15\x14\x1a\x1e\x07\x05\xff\xff\xff\xff\xff\xff\
            \\xff\x1d\xff\x18\x0d\x19\x09\x08\x17\xff\x12\x16\x1f\x1b\x13\xff\
            \\x01\x00\x03\x10\x0b\x1c\x0c\x0e\x06\x04\x02\xff\xff\xff\xff\xff\
            \\xff\x1d\xff\x18\x0d\x19\x09\x08\x17\xff\x12\x16\x1f\x1b\x13\xff\
            \\x01\x00\x03\x10\x0b\x1c\x0c\x0e\x06\x04\x02\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
            \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"#
            (word2Int# w)
        )
    )
{-# INLINE groupValue #-}

-- | Reads so many characters of the array of a text as groups of five
-- bits, writes the value of each in a byte at a place, and takes each into
-- a checksum by the step given. Gives the checksum, or the failure given
-- for a byte that is not a character of the alphabet.
groupsAt :: (c -> Word -> c) -> c -> c -> TA.Array -> Int -> Int -> Ptr Word8 -> IO c
groupsAt step failure start !arr !from !count !out = go 0 start
  where
    go !i !checksum
      | i >= count = pure checksum
      | otherwise = do
          let value = groupValue (byteAt arr (from + i))
          if value > 31
            then pure failure
            else do
              pokeByteOff out i (fromIntegral value :: Word8)
              go (i + 1) (step checksum value)
{-# INLINE groupsAt #-}

-- | Writes the bytes of so many groups of five bits, one in a byte at a
-- place, most significant first, at another place. Gives the count of the
-- whole bytes. The bits left over, fewer than 8, are dropped. When they
-- must be padding, the answer is -1 for five of them or more, which would
-- hold a whole group, and for any that is not zero: the groups are then not
-- the canonical form of their bytes.
regroup :: Bool -> Ptr Word8 -> Int -> Ptr Word8 -> IO Int
regroup !padding !from !count !out = go 0 0 0 0
  where
    -- the bits not yet written are the low ones of acc: at most 12
    go :: Int -> Word -> Int -> Int -> IO Int
    go !i !acc !bits !written
      | bits >= 8 = do
          pokeByteOff out written (fromIntegral (acc `shiftR` (bits - 8)) :: Word8)
          go i acc (bits - 8) (written + 1)
      | i < count = do
          group <- peekByteOff from i :: IO Word8
          go (i + 1) ((acc `shiftL` 5 .|. fromIntegral group) .&. 0xfff) (bits + 5) written
      | padding && (bits >= 5 || acc .&. (1 `shiftL` bits - 1) /= 0) = pure (-1)
      | otherwise = pure written

-- | The bytes of groups of five bits, one in each byte of a string, with
-- canonical padding: 'Nothing' for five bits or more left over, and for
-- bits left over that are not zero. The same conversion that the readers of
-- SegWit and CashAddr addresses make.
readGroups :: ByteString -> Maybe ByteString
readGroups groups = unsafeDupablePerformIO . BU.unsafeUseAsCStringLen groups $ \(from, count) ->
  allocaBytes (count + 1) $ \out -> do
    size <- regroup True (castPtr from) count out
    if size < 0 then pure Nothing else Just <$> bytesAt out size

-- Bech32

-- | The longest Bech32 string, in characters (BIP 173).
maxBech32 :: Int
maxBech32 = 90

-- | Reads the Bech32 or Bech32m string in so many bytes of the array of a
-- text, and writes its groups of five bits, checksum included, one in a
-- byte, at a place with room for 'maxBech32' bytes. Gives twice the length
-- of the human-readable part, plus one for the checksum of Bech32m, or -1
-- for what is not such a string.
--
-- As BIP 173 has it: at most 90 characters, all between @!@ and @~@,
-- letters of one case only, a human-readable part that is not empty before
-- the last @1@, and at least the 6 characters of the checksum after it. The
-- checksum is that of the lowercase form.
bech32Groups :: TA.Array -> Int -> Int -> Ptr Word8 -> IO Int
bech32Groups !arr !off !len !out
  | len > maxBech32 || mixed shape || hrp < 1 || count < 6 = pure (-1)
  | otherwise = do
      checksum <- groupsAt bech32Step 0 (low 0 (bech32Step (high 0 1) 0)) arr (off + hrp + 1) count out
      pure $! if checksum == 1 then 2 * hrp else if checksum == 0x2bc830a3 then 2 * hrp + 1 else -1
  where
    shape = shapeOf 0x31 0x21 0x7e arr off len
    hrp = shape `shiftR` 3 - 1
    count = len - hrp - 1
    -- the checksum of the part: its high bits, a zero, its low bits
    high, low :: Int -> Word -> Word
    high !i !checksum
      | i >= hrp = checksum
      | otherwise = high (i + 1) (bech32Step checksum (lower (byteAt arr (off + i)) `shiftR` 5))
    low !i !checksum
      | i >= hrp = checksum
      | otherwise = low (i + 1) (bech32Step checksum (lower (byteAt arr (off + i)) .&. 31))

-- | Reads a Bech32 or Bech32m string: whether its checksum is that of
-- Bech32m, its human-readable part in lowercase, and its groups of five
-- bits without the checksum, one in each byte.
readBech32 :: Text -> Maybe (Bool, Text, ByteString)
readBech32 (TI.Text arr off len)
  | len > maxBech32 = Nothing
  | otherwise = unsafeDupablePerformIO . allocaBytes maxBech32 $ \groups -> do
      code <- bech32Groups arr off len groups
      if code < 0
        then pure Nothing
        else do
          let hrp = code `shiftR` 1
          bytes <- bytesAt groups (len - hrp - 7)
          pure (Just (testBit code 0, T.toLower (TI.Text arr off hrp), bytes))

-- | Reads a SegWit address with the human-readable part given, which the
-- lowercase form of the one of the text must equal: whether the checksum is
-- that of Bech32m, the witness version, and the program. The padding of the
-- program must be canonical ('readGroups'). The version and the length of
-- the program are for the caller to check against the checksum.
--
-- A text that does not start with the part and its @1@ is refused at once,
-- before anything else is read: 'Haskoin.Address.textToAddr' tries this
-- reader on every legacy address of a Bitcoin network.
readSegWit :: Text -> Text -> Maybe (Bool, Word8, ByteString)
readSegWit (TI.Text expected expectedOff hrp) (TI.Text arr off len)
  | len > maxBech32 || len < hrp + 8 = Nothing
  | byteAt arr (off + hrp) /= 0x31 = Nothing
  | not (sameLower arr off expected expectedOff hrp) = Nothing
  | otherwise = unsafeDupablePerformIO . allocaBytes (2 * maxBech32) $ \groups -> do
      code <- bech32Groups arr off len groups
      -- the last 1 of the text may be after the one found above
      if code < 0 || code `shiftR` 1 /= hrp
        then pure Nothing
        else do
          version <- peekByteOff groups 0
          let out = groups `plusPtr` maxBech32
          size <- regroup True (groups `plusPtr` 1) (len - hrp - 8) out
          if size < 0
            then pure Nothing
            else do
              program <- bytesAt out size
              pure (Just (testBit code 0, version, program))

-- CashAddr

-- | The longest data part of a CashAddr, in characters, checksum included.
-- The largest hash is 64 bytes. With the version byte that is 65 bytes, or
-- 520 bits, which take 104 characters of five bits. The checksum adds 8.
maxCashData :: Int
maxCashData = 112

-- | The checksum of CashAddr after a prefix of so many bytes of the array
-- of a text and the zero that follows it: the low five bits of each
-- letter. The prefix must be one ASCII letter or more, or the answer is a
-- number above any checksum. The letters are taken in lowercase, or must be
-- in it.
cashPrefix :: Bool -> TA.Array -> Int -> Int -> Word64
cashPrefix !anyCase !arr !off !count
  | count < 1 = maxBound
  | otherwise = go 0 1
  where
    go !i !checksum
      | i >= count = cashStep checksum 0
      | isLower b = go (i + 1) (cashStep checksum (b .&. 31))
      | otherwise = maxBound
      where
        b = if anyCase then lower (byteAt arr (off + i)) else byteAt arr (off + i)

-- | Reads the data part of a CashAddr, so many characters from an index of
-- the array of a text, after a prefix with the checksum given: writes its
-- groups of five bits, checksum included, at a place, and tells whether
-- every character is one of the alphabet and the checksum of 40 bits holds.
cashGroups :: Word64 -> TA.Array -> Int -> Int -> Ptr Word8 -> IO Bool
cashGroups !start !arr !from !count !out = (== 1) <$> groupsAt cashStep 0 start arr from count out

-- | Reads a CashAddr of the prefix given, written with the prefix or
-- without it: the bytes of its data part, which are a version byte and a
-- hash, for the caller to check. The padding must be canonical
-- ('readGroups').
--
-- The text must be ASCII, with letters of one case only. With a colon, what
-- is before the last one must be the prefix, in either case. The data part
-- has at most 112 characters, and at least the 8 of the checksum. A text
-- longer than the prefix, the colon and 112 characters is refused before
-- anything of it is read.
readCashAddr :: Text -> Text -> Maybe ByteString
readCashAddr (TI.Text expected expectedOff prefix) (TI.Text arr off len)
  | len > prefix + 1 + maxCashData || mixed shape = Nothing
  | colon /= 0 && (colon - 1 /= prefix || not (sameLower arr off expected expectedOff prefix)) = Nothing
  | count > maxCashData || count < 8 || start == maxBound = Nothing
  | otherwise = unsafeDupablePerformIO . allocaBytes (2 * maxCashData) $ \groups -> do
      good <- cashGroups start arr (off + colon) count groups
      if not good
        then pure Nothing
        else do
          let out = groups `plusPtr` maxCashData
          size <- regroup True groups (count - 8) out
          if size < 0 then pure Nothing else Just <$> bytesAt out size
  where
    shape = shapeOf 0x3a 0 0x7f arr off len
    -- the index after the last colon: zero without one
    colon = shape `shiftR` 3
    count = len - colon
    start = cashPrefix False expected expectedOff prefix

-- | Reads a string of the encoding of CashAddr with any prefix: the prefix
-- in lowercase, and the bytes of the data part.
--
-- The text must be ASCII, with letters of one case only, and a prefix of
-- one letter or more before its last colon. The data part has at least the
-- 8 characters of the checksum, which must hold.
--
-- For an address, the padding must be canonical ('readGroups'), and the
-- data part has at most 112 characters: a text without a colon among its
-- last 113 bytes is refused first, in a time that does not depend on its
-- length. For any data, bits left over are dropped, and nothing bounds the
-- length.
readCash32 :: Bool -> Text -> Maybe (Text, ByteString)
readCash32 address (TI.Text arr off len)
  | address && not (colonIn (max 0 (len - maxCashData - 1))) = Nothing
  | mixed shape || count < 8 || start == maxBound = Nothing
  | otherwise = unsafeDupablePerformIO . allocaBytes (2 * count) $ \groups -> do
      good <- cashGroups start arr (off + colon) count groups
      if not good
        then pure Nothing
        else do
          let out = groups `plusPtr` count
          size <- regroup address groups (count - 8) out
          if size < 0
            then pure Nothing
            else do
              bytes <- bytesAt out size
              pure (Just (T.toLower (TI.Text arr off (colon - 1)), bytes))
  where
    colonIn i = i < len && (byteAt arr (off + i) == 0x3a || colonIn (i + 1))
    shape = shapeOf 0x3a 0 0x7f arr off len
    colon = shape `shiftR` 3
    count = len - colon
    -- no colon, or nothing before it, is no prefix
    start = cashPrefix True arr off (colon - 1)
