{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE MagicHash #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeOperators #-}

-- |
-- Module      : Haskoin.Util.Helpers
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- This module defines various utility functions used across the library:
-- hexadecimal and integer forms of bytes, small helpers of 'Maybe' and
-- 'Either', the options of the JSON instances, and the binary encoding of
-- the stored forms of the library and of haskoin-store, in which counts are
-- 64-bit big-endian words. Those serialization helpers are not the Bitcoin
-- protocol, which counts with a t'Haskoin.Network.Common.VarInt': use them
-- for storage only.
module Haskoin.Util.Helpers
  ( -- * ByteString Helpers
    bsToInteger,
    integerToBS,
    hexEncoding,
    hexBuilder,
    encodeHex,
    encodeHexLazy,
    encodeHexReversed,
    hexEncodingReversed,
    decodeHex,
    decodeHexLazy,
    getBits,

    -- * Maybe & Either Helpers
    eitherToMaybe,
    maybeToEither,

    -- * Other Helpers
    updateIndex,
    matchTemplate,

    -- * Triples
    fst3,
    lst3,

    -- * Serialization Helpers
    putList,
    getList,
    putMaybe,
    getMaybe,
    putLengthBytes,
    getLengthBytes,
    putInteger,
    getInteger,
    getIntMap,
    putIntMap,
    isEmpty,
    encodingToValue,
    lookAhead,
    tryGet,
    getShortBytes,
    putShortBytes,
    runPutSized,
    runGetPure,

    -- * Words at an offset
    word32LEAt,
    word32BEAt,
    word64LEAt,
    word64BEAt,
  )
where

import Control.Exception (catch, displayException)
import Control.Monad
import Data.Aeson (Value, eitherDecode)
import Data.Aeson.Encoding
import Data.Bits
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder
import Data.ByteString.Builder.Prim qualified as BP
import Data.ByteString.Builder.Prim.Internal qualified as BPI
import Data.ByteString.Internal qualified as BI
import Data.ByteString.Lazy qualified as LB
import Data.ByteString.Short (ShortByteString)
import Data.ByteString.Short qualified as SBS
import Data.ByteString.Short.Internal qualified as SBI
import Data.ByteString.Unsafe qualified as BU
import Data.IORef (newIORef, readIORef)
import Data.Int
import Data.IntMap (IntMap)
import Data.IntMap qualified as IntMap
import Data.List.NonEmpty (NonEmpty (..))
import Data.Persist
  ( Get,
    Persist (..),
    Put,
    getBE,
    getByteString,
    getBytes,
    grow,
    putBE,
    putByteString,
    remaining,
  )
import Data.Persist.Internal (Chunk (..), Get (..), GetException, Put (..), PutEnv (..), runGetIO, (:!:) (..))
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Array qualified as TA
import Data.Text.Encoding qualified as T
import Data.Text.Internal qualified as TI
import Data.Text.Lazy qualified as LT
import Data.Word
import Foreign.Marshal.Alloc (free)
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Ptr (Ptr, minusPtr, plusPtr)
import Foreign.Storable (peekByteOff, pokeByteOff)
import GHC.Exts (indexWord8OffAddr#, word2Int#, word8ToWord#)
import GHC.ForeignPtr (plusForeignPtr, unsafeWithForeignPtr)
import GHC.Num (integerLog2, integerToNatural)
import GHC.Word (Word8 (W8#))
import Numeric.Natural (Natural)
import System.IO.Unsafe (unsafeDupablePerformIO)

-- ByteString helpers

-- | Decode a big endian 'Integer' from a 'ByteString' of any length. No
-- bytes, and zero bytes only, are the number zero.
--
-- Up to eight bytes are read into a machine word. A longer string is cut in
-- two halves, which are read on their own and joined, so that the big
-- numbers are few. Adding one byte at a time would move the whole number at
-- every step, which takes time that grows with the square of the length:
-- this takes close to linear time.
bsToInteger :: ByteString -> Integer
bsToInteger bytes
  | B.length bytes <= 8 = toInteger (B.foldl' push (0 :: Word64) bytes)
  | otherwise = bsToInteger high `shiftL` (8 * B.length low) .|. bsToInteger low
  where
    (high, low) = B.splitAt (B.length bytes `div` 2) bytes
    push acc byte = acc `shiftL` 8 .|. fromIntegral byte

-- | Encode a 'Natural' to a 'ByteString' as big endian, in the fewest bytes
-- that hold it: zero is one zero byte. A negative number has no such form,
-- and the type takes none. 'GHC.Num.integerToNatural' gives the absolute
-- value of an 'Integer'.
--
-- The time is close to linear in the length of the number: it is cut in
-- halves that are written on their own, as 'bsToInteger' reads them.
integerToBS :: Natural -> ByteString
integerToBS m = BI.unsafeCreate count (\ptr -> pokeBigEndian ptr count n)
  where
    n = toInteger m
    count = byteCount n

-- | The number of bytes that hold a number that is not negative. Zero takes
-- one byte.
byteCount :: Integer -> Int
byteCount 0 = 1
byteCount n = fromIntegral (integerLog2 n) `div` 8 + 1

-- | Write the low @count@ bytes of a number at a pointer, most significant
-- first. The number must fit that many bytes.
--
-- Up to eight bytes are written from a machine word. A longer number is cut
-- in two halves, which are written on their own, so that the big numbers
-- are few. Taking one byte at a time would move the whole number at every
-- step, which takes time that grows with the square of the length.
pokeBigEndian :: Ptr Word8 -> Int -> Integer -> IO ()
pokeBigEndian ptr count n
  | count <= 8 = forM_ [0 .. count - 1] $ \i -> pokeByteOff ptr i (byteAt (count - 1 - i))
  | otherwise = do
      pokeBigEndian ptr (count - low) (n `shiftR` (8 * low))
      pokeBigEndian (ptr `plusPtr` (count - low)) low (n .&. (bit (8 * low) - 1))
  where
    -- the half of the bytes that are least significant
    low = count `div` 2
    low64 = fromInteger n :: Word64
    byteAt :: Int -> Word8
    byteAt i = fromIntegral (low64 `shiftR` (8 * i))

-- Hexadecimal
--
-- Two ways of writing hex are used here, each where it is fastest.
--
-- Inside a builder, the hex is the builder's own, 'lazyByteStringHex' of
-- bytestring. It looks up the two digits of each byte in a table and writes
-- them straight into the output buffer, so it allocates nothing of its own.
-- It is faster than a loop that makes a strict string first and copies it
-- in, at every size, at @-O1@ and at @-O2@.
--
-- Outside a builder, the result is a strict string or text of a known
-- length, so the bytes are allocated once and filled by a loop over the
-- input that writes each pair of digits with 'BP.word8HexFixed', the same
-- table lookup that the builder uses. It costs less than running a builder
-- for a short string.
--
-- The table is the one of bytestring, a literal with a fixed address, which
-- GHC reads in place at @-O1@, the level this package is built at unless the
-- user asks otherwise, as at @-O2@. A table in a 'ByteString' is looked up
-- again for every byte at @-O1@, which is slower. No option of the compiler
-- is needed to get the speed.

-- | JSON string of the hex of bytes, in lowercase.
--
-- This is 'hexBuilder' between two quotes. Hex has no character that JSON
-- escapes, so nothing else is needed. Use it to write a script, a
-- transaction or a block as one field of a JSON object without building the
-- text first.
hexEncoding :: LB.ByteString -> Encoding
hexEncoding b =
  unsafeToEncoding $
    char7 '"' <> hexBuilder b <> char7 '"'

-- | Hex of bytes, in lowercase, to append to other output.
--
-- This is 'lazyByteStringHex' of bytestring, which writes the digits into
-- the buffer of the builder. Use this function when the hex goes into a
-- response or a file. For hex that you keep as a value, 'encodeHex' costs
-- less than running a builder.
hexBuilder :: LB.ByteString -> Builder
hexBuilder = lazyByteStringHex

-- | Hex of bytes, in lowercase.
--
-- The text is the ASCII digits, written in one pass.
encodeHex :: ByteString -> Text
encodeHex = T.decodeLatin1 . encodeHexBytes

-- | Hex of bytes, in lowercase, as the bytes of its ASCII digits.
--
-- The result is allocated once, at twice the length of the input, and
-- filled in one pass.
encodeHexBytes :: ByteString -> ByteString
encodeHexBytes bs =
  BI.unsafeCreate (2 * n) $ \out ->
    BU.unsafeUseAsCString bs $ \inp ->
      let go !i
            | i >= n = return ()
            | otherwise = do
                w <- peekByteOff inp i
                pokeHex (out `plusPtr` (2 * i)) w
                go (i + 1)
       in go 0
  where
    n = B.length bs

-- | Hex of lazy bytes, in lowercase, as lazy text with a chunk for each
-- chunk of the input.
encodeHexLazy :: LB.ByteString -> LT.Text
encodeHexLazy = LT.fromChunks . map encodeHex . LB.toChunks

-- | Hex of bytes in reverse order, as hashes are shown, in lowercase.
--
-- The hash of a block or of a transaction is kept in the order of its bytes
-- on the wire and shown in the opposite order. Reading the bytes backwards
-- while writing the digits saves serializing the hash and reversing it.
encodeHexReversed :: ShortByteString -> Text
encodeHexReversed h =
  T.decodeLatin1 . BI.unsafeCreate (2 * n) $ \out ->
    let go !i
          | i >= n = return ()
          | otherwise = pokeHex (out `plusPtr` (2 * i)) (SBS.index h (n - 1 - i)) >> go (i + 1)
     in go 0
  where
    n = SBS.length h

-- | JSON string of the hex of bytes in reverse order, as hashes are shown.
--
-- A hash of 32 bytes, the size of the hashes of blocks and transactions, is
-- written in one step of 66 bytes, straight from its bytes into the buffer
-- of the encoder. Any other length is reversed and given to 'hexEncoding'.
hexEncodingReversed :: ShortByteString -> Encoding
hexEncodingReversed h
  | SBS.length h == 32 = unsafeToEncoding (BP.primFixed quotedHash h)
  | otherwise = hexEncoding (LB.fromStrict (B.reverse (SBS.fromShort h)))
  where
    quotedHash = BPI.fixedPrim 66 $ \x p -> do
      pokeByteOff p 0 quote
      let go !i
            | i >= 32 = return ()
            | otherwise = pokeHex (p `plusPtr` (1 + 2 * i)) (SBS.index x (31 - i)) >> go (i + 1)
      go 0
      pokeByteOff p 65 quote
    quote = 0x22 :: Word8

-- | Write the two lowercase hex digits of a byte at an address. The digits
-- come from the table of bytestring, through the primitive that its builder
-- writes hex with.
pokeHex :: Ptr Word8 -> Word8 -> IO ()
pokeHex out w = BPI.runF BP.word8HexFixed w out
{-# INLINE pokeHex #-}

-- | Bytes from their hex, in lowercase, uppercase or both mixed. 'Nothing'
-- for text with an odd number of digits, or with any character that is not
-- one of @0-9@, @a-f@ and @A-F@: a space, a sign, a prefix @0x@ and a digit
-- of another script are refused. The empty text is the empty string.
--
-- Its specs check each edge of this behaviour. The decoder is the package's
-- own, so that it builds with the libraries that a distribution packages,
-- and because it reads the input once, without copying the text into a
-- string of bytes first.
--
-- Here the loop reads the UTF-8 bytes of the text where they are, and
-- allocates the result once, at half their length. It looks up the value
-- of each character in a table of 256 entries that marks
-- every byte that is not a digit with 0xff, and writes each pair of values
-- as a byte without looking at them. It keeps the bitwise or of every value
-- it looked up, and only once the loop has ended does that tell whether a
-- character was not a digit. So the loop has no branch for the data, and
-- the bytes of a character that is not ASCII, all 0x80 or above, are
-- refused as any other.
--
-- The table is a literal of the program, at a fixed address, as the table
-- of bytestring that 'encodeHex' takes its digits from: GHC reads it in
-- place at @-O1@ as at @-O2@ (see the note on hex above).
decodeHex :: Text -> Maybe ByteString
decodeHex (TI.Text arr off len)
  | odd len = Nothing
  | len == 0 = Just B.empty
  | otherwise = unsafeDupablePerformIO $ do
      fp <- BI.mallocByteString n
      seen <- unsafeWithForeignPtr fp $ \out -> decodeHexLoop arr off n out
      return $! if seen > 0x0f then Nothing else Just (BI.BS fp n)
  where
    n = len `quot` 2

-- | Decode @n@ bytes from the @2 * n@ bytes of hex at an offset of an
-- array, and give the bitwise or of the values of all the digits: above
-- 0x0f when a byte was not a digit, and then what was written is garbage.
--
-- The values and their or are kept in a machine word, and cut to a byte
-- only where a byte is written, so that GHC does not cut the or to eight
-- bits at every step.
decodeHexLoop :: TA.Array -> Int -> Int -> Ptr Word8 -> IO Word
decodeHexLoop arr off n out = go 0 off 0
  where
    go !i !j !seen
      | i >= n = return seen
      | otherwise = do
          let high = digit (TA.unsafeIndex arr j)
              low = digit (TA.unsafeIndex arr (j + 1))
          pokeByteOff out i (fromIntegral (high `unsafeShiftL` 4 .|. low) :: Word8)
          go (i + 1) (j + 2) (seen .|. high .|. low)
    digit = fromIntegral . hexDigitValue :: Word8 -> Word
{-# INLINE decodeHexLoop #-}

-- | The value of a hex digit from the byte of its ASCII character, or 0xff
-- for a byte that is not a digit.
--
-- The table has an entry for each byte: the value of the digit at the bytes
-- of @0-9@, @A-F@ and @a-f@, and 0xff elsewhere. It is a primitive string
-- literal, which GHC keeps at a fixed address in the program, so a lookup is
-- one load from memory with nothing to find first.
hexDigitValue :: Word8 -> Word8
hexDigitValue (W8# w) =
  W8#
    ( indexWord8OffAddr#
        "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\xff\xff\xff\xff\xff\xff\
        \\xff\x0a\x0b\x0c\x0d\x0e\x0f\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\x0a\x0b\x0c\x0d\x0e\x0f\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\
        \\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"#
        (word2Int# (word8ToWord# w))
    )
{-# INLINE hexDigitValue #-}

-- | Bytes from lazy hex, as 'decodeHex' reads them from the text joined
-- together: a chunk may end between the two digits of a byte, and the
-- chunks of the text do not decide those of the result.
--
-- Each chunk is decoded where it is, without joining the text first. A chunk
-- with an odd number of bytes leaves its last digit to be decoded with the
-- first of the next chunk.
decodeHexLazy :: LT.Text -> Maybe LB.ByteString
decodeHexLazy = go [] . LT.toChunks
  where
    go done [] = Just (LB.fromChunks (reverse done))
    go done (c : cs) = case T.unsnoc c of
      Just (body, lastDigit)
        | odd (utf8Length c) -> do
            b <- decodeHex body
            carry (b : done) lastDigit cs
      _ -> do
        b <- decodeHex c
        go (b : done) cs
    -- the first digit of a byte, and the chunks where its second is
    carry _ _ [] = Nothing
    carry done high (c : cs) = case T.uncons c of
      Nothing -> carry done high cs
      Just (low, rest) -> do
        b <- decodeHex (T.pack [high, low])
        go (b : done) (rest : cs)
    utf8Length (TI.Text _ _ len) = len

-- | Obtain 'Int' bits from beginning of 'ByteString'. Resulting 'ByteString'
-- will be smallest required to hold that many bits, padded with zeroes to the
-- right. 'Nothing' when the 'ByteString' does not hold that many bits, or
-- for a negative count, instead of returning fewer bits than asked.
getBits :: Int -> ByteString -> Maybe ByteString
getBits b bs
  | b < 0 || b > 8 * B.length bs = Nothing
  | r == 0 = Just (B.take q bs)
  | otherwise = do
      (i, l) <- B.unsnoc (B.take (q + 1) bs)
      -- zero unneeded bits
      return (i `B.snoc` (l .&. (0xff `shiftL` (8 - r))))
  where
    (q, r) = b `quotRem` 8

-- Maybe and Either monad helpers

-- | Transform an 'Either' value into a 'Maybe' value. 'Right' is mapped to
-- 'Just' and 'Left' is mapped to 'Nothing'. The value inside 'Left' is lost.
eitherToMaybe :: Either a b -> Maybe b
eitherToMaybe (Right b) = Just b
eitherToMaybe _ = Nothing

-- | Transform a 'Maybe' value into an 'Either' value. 'Just' is mapped to
-- 'Right' and 'Nothing' is mapped to 'Left'. Default 'Left' required.
maybeToEither :: b -> Maybe a -> Either b a
maybeToEither err = maybe (Left err) Right

-- Various helpers

-- | Applies a function to only one element of a list defined by its index.  If
-- the index is out of the bounds of the list, the original list is returned.
-- The list is read only as far as the index, and never counted, so a list
-- with no end is answered too.
updateIndex ::
  -- | index of the element to change
  Int ->
  -- | list of elements
  [a] ->
  -- | function to apply
  (a -> a) ->
  -- | result with one element changed
  [a]
updateIndex i xs f
  | i < 0 = xs
  | otherwise = case splitAt i xs of
      (before, x : after) -> before ++ f x : after
      _ -> xs

-- | Use the list @[b]@ as a template and try to match the elements of @[a]@
-- against it. For each element of @[b]@ return the (first) matching element of
-- @[a]@, or 'Nothing'. Output list has same size as @[b]@ and contains results
-- in same order. Elements of @[a]@ can only appear once.
matchTemplate ::
  -- | input list
  [a] ->
  -- | list to serve as a template
  [b] ->
  -- | comparison function
  (a -> b -> Bool) ->
  [Maybe a]
matchTemplate [] bs _ = replicate (length bs) Nothing
matchTemplate _ [] _ = []
matchTemplate as (b : bs) f = case break (`f` b) as of
  (l, r : rs) -> Just r : matchTemplate (l ++ rs) bs f
  _ -> Nothing : matchTemplate as bs f

-- | Returns the first value of a triple.
fst3 :: (a, b, c) -> a
fst3 (a, _, _) = a

-- | Returns the last value of a triple.
lst3 :: (a, b, c) -> c
lst3 (_, _, c) = c

--
-- Serialization helpers
--

-- | Write a signed 32-bit number as four bytes, two's complement, most
-- significant first, for the short form of 'putInteger'. 'getInt32be' reads
-- it back.
putInt32be :: Int32 -> Put ()
putInt32be n
  | n < 0 = putBE @Word32 (complement (fromIntegral (abs n)) + 1)
  | otherwise = putBE @Word32 (fromIntegral (abs n))
{-# INLINEABLE putInt32be #-}

-- | Read what 'putInt32be' wrote: four bytes, two's complement, most
-- significant first.
getInt32be :: Get Int32
getInt32be = do
  n <- getBE @Word32
  if testBit n 31
    then return (negate (complement (fromIntegral n) + 1))
    else return (fromIntegral n)
{-# INLINEABLE getInt32be #-}

-- | Write an 'Integer' of any size, in a form of its own:
--
-- * a number that fits 32 bits is the byte 0x00, then its four bytes in
--   two's complement, most significant first
-- * any other number is the byte 0x01, a sign byte (0x01, or 0xff for a
--   negative number), the count of its bytes as 64 bits, and the bytes of
--   its absolute value, least significant first and as few as hold it
--
-- 'getInteger' reads it back, and refuses any other way to write a number.
putInteger :: Integer -> Put ()
putInteger n
  | n >= lo && n <= hi = do
      put @Word8 0x00
      putInt32be (fromIntegral n)
  | otherwise = do
      put @Word8 0x01
      put @Word8 (fromIntegral (signum n))
      putLengthBytes (B.reverse (integerToBS (integerToNatural n)))
  where
    lo = fromIntegral (minBound :: Int32)
    hi = fromIntegral (maxBound :: Int32)
{-# INLINEABLE putInteger #-}

-- | Read an 'Integer' that 'putInteger' wrote. A number has one encoding, and
-- any other way to write it is refused:
--
-- * the tag byte is 0x00 for a number that fits 32 bits, and 0x01 otherwise
-- * the sign byte of the wide form is 0x01, or 0xff for a negative number
-- * the bytes of the wide form are the shortest that hold the number, so the
--   last one is not zero
--
-- The bytes are read in one piece and turned into a number by
-- 'bsToInteger', in close to linear time, so a long number cannot stall the
-- reader.
getInteger :: Get Integer
getInteger =
  get @Word8 >>= \case
    0x00 -> fromIntegral <$> getInt32be
    0x01 -> do
      sign <-
        get @Word8 >>= \case
          0x01 -> return 1
          0xff -> return (-1)
          _ -> fail "getInteger: the sign byte is not 0x01 or 0xff"
      bytes <- getLengthBytes
      let n = sign * bsToInteger (B.reverse bytes)
      when (B.null bytes || B.last bytes == 0x00 || fitsInt32 n) $
        fail "getInteger: the number is not in its shortest form"
      return n
    _ -> fail "getInteger: the tag byte is not 0x00 or 0x01"
  where
    fitsInt32 n =
      n >= fromIntegral (minBound :: Int32) && n <= fromIntegral (maxBound :: Int32)
{-# INLINEABLE getInteger #-}

-- | Write a value that may be absent: the byte 0x00 for 'Nothing', and the
-- byte 0x01 then the value for 'Just'.
putMaybe :: (a -> Put ()) -> Maybe a -> Put ()
putMaybe _ Nothing = put @Word8 0x00
putMaybe f (Just x) = put @Word8 0x01 >> f x
{-# INLINEABLE putMaybe #-}

-- | Read what 'putMaybe' wrote. A tag byte other than 0x00 and 0x01 is
-- refused, whatever follows it, so that a value has one encoding.
getMaybe :: Get a -> Get (Maybe a)
getMaybe f =
  get @Word8 >>= \case
    0x00 -> return Nothing
    0x01 -> Just <$> f
    _ -> fail "Not a Maybe"
{-# INLINEABLE getMaybe #-}

-- | Write bytes after their length as a 64-bit big-endian count. This is the
-- form of the storage encodings of this library and of haskoin-store, not of
-- the Bitcoin protocol, which counts with a t'Haskoin.Network.Common.VarInt'.
-- 'getLengthBytes' reads it back.
putLengthBytes :: ByteString -> Put ()
putLengthBytes bs = do
  putBE @Word64 (fromIntegral (B.length bs))
  putByteString bs
{-# INLINEABLE putLengthBytes #-}

-- | Read what 'putLengthBytes' wrote. A count that does not fit an 'Int' fails
-- the parse (@getCount@).
getLengthBytes :: Get ByteString
getLengthBytes = getByteString =<< getCount
{-# INLINEABLE getLengthBytes #-}

-- | A 64-bit count that must fit an 'Int'. A larger one fails the parse
-- instead of wrapping around to a negative number.
getCount :: Get Int
getCount = do
  n <- getBE @Word64
  when (n > fromIntegral (maxBound :: Int)) $
    fail ("Count too large: " <> show n)
  return (fromIntegral n)
{-# INLINEABLE getCount #-}

-- | Read a map as a count and that many pairs of key and element. The keys
-- must come in ascending order, each one once, which is how 'putIntMap'
-- writes them. A key given twice is refused.
getIntMap :: Get Int -> Get a -> Get (IntMap a)
getIntMap i m = do
  entries <- getList (getTwo i m)
  let keys = map fst entries
  unless (and (zipWith (<) keys (drop 1 keys))) $
    fail "getIntMap: the keys are not in ascending order"
  return (IntMap.fromDistinctAscList entries)
{-# INLINEABLE getIntMap #-}

-- | Write a map as a 64-bit count and its pairs in ascending order of key,
-- each key with the first function and each element with the second, the
-- only order that 'getIntMap' accepts.
putIntMap :: (Int -> Put ()) -> (a -> Put ()) -> IntMap a -> Put ()
putIntMap f g = putList (putTwo f g) . IntMap.toAscList
{-# INLINEABLE putIntMap #-}

-- | Write a pair, the first element with the first function and the second
-- with the second. 'getTwo' reads it back.
putTwo :: (a -> Put ()) -> (b -> Put ()) -> (a, b) -> Put ()
putTwo f g (x, y) = f x >> g y
{-# INLINEABLE putTwo #-}

-- | Read a pair that 'putTwo' wrote: the first element, then the second.
getTwo :: Get a -> Get b -> Get (a, b)
getTwo f g = (,) <$> f <*> g
{-# INLINEABLE getTwo #-}

-- | Write a list as a 64-bit big-endian count, then each element with the
-- function given. This is the list of the storage encodings of this library,
-- such as a derivation path; the Bitcoin protocol counts a list with a
-- t'Haskoin.Network.Common.VarInt' instead. 'getList' reads it back.
putList :: (a -> Put ()) -> [a] -> Put ()
putList f ls = do
  putBE @Word64 (fromIntegral (length ls))
  mapM_ f ls
{-# INLINEABLE putList #-}

-- | Read what 'putList' wrote. A count that does not fit an 'Int' fails the
-- parse (@getCount@), and so does a count of more elements than the input
-- holds.
getList :: Get a -> Get [a]
getList f = do
  l <- getCount
  replicateM l f
{-# INLINEABLE getList #-}

-- | Whether the input is used up. A reader that must consume all of its
-- input asks it after the value, as 'Haskoin.Util.Marshal.decodeSerial' does.
isEmpty :: Get Bool
isEmpty = (== 0) <$> remaining
{-# INLINE isEmpty #-}

-- | Run a reader and give back what it read, leaving the position where it
-- was, so that the bytes are read again after it. A reader that fails fails
-- the whole parse. It looks at a tag to choose how to read what follows.
lookAhead :: Get a -> Get a
lookAhead (Get reader) = Get $ \env start -> do
  _ :!: result <- reader env start
  pure $! start :!: result
{-# INLINE lookAhead #-}

-- | Run a reader, and if it fails go back to where it started and give
-- 'Nothing'. persist has no 'Control.Applicative.Alternative' for t'Get', so
-- this is how a reader tries one reading and then another.
tryGet :: forall a. Get a -> Get (Maybe a)
tryGet (Get reader) = Get $ \env start ->
  ( do
      end :!: result <- reader env start
      pure $! end :!: Just result
  )
    `catch` failed start
  where
    failed :: Ptr Word8 -> GetException -> IO (Ptr Word8 :!: Maybe a)
    failed start _ = pure $! start :!: Nothing
{-# INLINE tryGet #-}

-- | Read the given number of bytes as a short byte string, which is how the
-- hashes of this library hold their bytes. The bytes are copied once.
getShortBytes :: Int -> Get ShortByteString
getShortBytes n = SBS.toShort <$> getBytes n
{-# INLINE getShortBytes #-}

-- | Write the bytes of a short byte string, as they are, with no count in
-- front: the counterpart of 'getShortBytes'.
putShortBytes :: ShortByteString -> Put ()
putShortBytes bytes = do
  grow n
  Put $ \_ p -> do
    SBI.copyToPtr bytes 0 p n
    pure $! p `plusPtr` n :!: ()
  where
    n = SBS.length bytes
{-# INLINE putShortBytes #-}

-- | A value read from bytes, as 'Data.Persist.runGet' gives it, with its
-- errors and their texts.
--
-- 'Data.Persist.runGet' runs its reader in @unsafePerformIO@, which
-- calls @noDuplicate#@: on a runtime of several cores, that pauses the
-- thread (@threadPaused@ walks its stack) at each value read. A reader
-- of bytes that do not change can run twice without harm, so this one
-- runs in 'unsafeDupablePerformIO'. On one transaction of the indexer,
-- some ten such reads made threadPaused 5.8 % of the samples, against
-- 2.7 % with the reader of cereal (2026-12-22).
runGetPure :: Get a -> ByteString -> Either String a
runGetPure reader bytes = unsafeDupablePerformIO (catch (Right <$!> runGetIO reader bytes) failed)
  where
    failed (e :: GetException) = pure (Left (displayException e))
{-# INLINE runGetPure #-}

-- | The bytes that a serializer writes, as 'Data.Persist.runPut' gives
-- them, written into a buffer of the length given: the length that the
-- serializer is known to write, such as the 80 bytes of a block header.
--
-- 'Data.Persist.runPut' cannot know the length. It starts in 64 KiB taken
-- with @malloc@, shrinks it with @realloc@ and hands it to a finalizer
-- that frees it after the garbage collector finds it unused. For the many
-- small values that are hashed or stored one by one, that is the main
-- cost. Here the buffer is one piece of memory of the garbage collector,
-- of the length given, with no finalizer.
--
-- The length is a guess, and the bytes do not depend on it: a serializer
-- that writes less gives the bytes it wrote, and one that writes more
-- gets more memory as it would in 'Data.Persist.runPut', and its bytes
-- are joined in a new string. Only the speed is lost.
runPutSized :: Int -> Put a -> ByteString
runPutSized size (Put writer) = unsafeDupablePerformIO $ do
  -- the first 8 bytes are the scratch memory of persist (@tmp@), which
  -- converts floating point numbers through it; the output follows
  buffer <- BI.mallocByteString (8 + n)
  unsafeWithForeignPtr buffer $ \scratch -> do
    let start = scratch `plusPtr` 8
        limit = start `plusPtr` n
    chunks <- newIORef (Chunk start limit :| [])
    end <- newIORef limit
    stop :!: _ <- writer (PutEnv chunks end scratch) start
    readIORef chunks >>= \case
      _ :| [] -> pure $! BI.BS (buffer `plusForeignPtr` 8) (stop `minusPtr` start)
      -- persist took more memory, newest first: the oldest chunk is the
      -- buffer, and the newest was written up to @stop@
      Chunk newest _ :| older -> joinChunks (reverse (Chunk newest stop : older))
  where
    n = max 0 size
    -- the chunks, oldest first: the buffer, then those that persist took
    -- with @malloc@, which are freed once copied
    joinChunks pieces = do
      let len (Chunk from to) = to `minusPtr` from
      joined <- BI.create (sum (map len pieces)) $ \out ->
        foldM_ (\at piece@(Chunk from _) -> copyBytes at from (len piece) >> pure (at `plusPtr` len piece)) out pieces
      mapM_ (\(Chunk from _) -> free from) (drop 1 pieces)
      pure joined
{-# INLINE runPutSized #-}

-- | The word of 4 bytes at the offset, little-endian: what @getLE \@Word32@
-- reads there. 'Nothing' when the bytes end before the word does.
word32LEAt :: Int -> ByteString -> Maybe Word32
word32LEAt = wordAt 4 False
{-# INLINE word32LEAt #-}

-- | The word of 4 bytes at the offset, big-endian: what @getBE \@Word32@
-- reads there. 'Nothing' when the bytes end before the word does.
word32BEAt :: Int -> ByteString -> Maybe Word32
word32BEAt = wordAt 4 True
{-# INLINE word32BEAt #-}

-- | The word of 8 bytes at the offset, little-endian: what @getLE \@Word64@
-- reads there. 'Nothing' when the bytes end before the word does.
word64LEAt :: Int -> ByteString -> Maybe Word64
word64LEAt = wordAt 8 False
{-# INLINE word64LEAt #-}

-- | The word of 8 bytes at the offset, big-endian: what @getBE \@Word64@
-- reads there. 'Nothing' when the bytes end before the word does.
word64BEAt :: Int -> ByteString -> Maybe Word64
word64BEAt = wordAt 8 True
{-# INLINE word64BEAt #-}

-- | A word of the given number of bytes at the offset, big-endian or
-- little-endian, read byte by byte after one check of the bounds. It runs
-- no reader: 'Data.Persist.runGet' costs more than the read of a word.
wordAt :: (Bits w, Num w) => Int -> Bool -> Int -> ByteString -> Maybe w
wordAt width bigEndian at bytes
  | at < 0 || B.length bytes - at < width = Nothing
  | otherwise = Just $! foldl' step 0 order
  where
    order = if bigEndian then [0 .. width - 1] else [width - 1, width - 2 .. 0]
    step acc i = acc `shiftL` 8 .|. fromIntegral (BU.unsafeIndex bytes (at + i))
{-# INLINE wordAt #-}

--

-- | The JSON value of an encoding, read back from the text it writes. A
-- 'Data.Aeson.ToJSON' instance writes its JSON once, in 'Data.Aeson.toEncoding',
-- and defines @toJSON = encodingToValue . toEncoding@. The encoding of a
-- library type is always valid JSON, so a failure to read it back is a bug
-- in the instance, and it is an 'error' that says so.
encodingToValue :: Encoding -> Value
encodingToValue enc = case eitherDecode (encodingToLazyByteString enc) of
  Left e -> error ("encodingToValue: the encoding is not valid JSON: " ++ e)
  Right v -> v
