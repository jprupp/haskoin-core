{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE MagicHash #-}
{-# LANGUAGE MultiParamTypeClasses #-}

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
    encodeHexBytes,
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
    convertBits,

    -- * Triples
    fst3,
    snd3,
    lst3,

    -- * JSON Utilities

    -- * Serialization Helpers
    putList,
    getList,
    putMaybe,
    getMaybe,
    putLengthBytes,
    getLengthBytes,
    putInteger,
    getInteger,
    putInt32be,
    getInt32be,
    putInt64be,
    getInt64be,
    getIntMap,
    putIntMap,
    getTwo,
    putTwo,

    -- * Test Helpers
    customCerealID,
    readTestFile,
    readTestFileParser,
  )
where

import Control.Monad
import Data.Aeson (eitherDecodeFileStrict)
import Data.Aeson.Encoding
import Data.Aeson.Types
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
import Data.ByteString.Unsafe qualified as BU
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Int
import Data.IntMap (IntMap)
import Data.IntMap qualified as IntMap
import Data.Serialize qualified as S
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Array qualified as TA
import Data.Text.Encoding qualified as T
import Data.Text.Internal qualified as TI
import Data.Text.Lazy qualified as LT
import Data.Word
import Foreign.Ptr (Ptr, plusPtr)
import Foreign.Storable (peekByteOff, pokeByteOff)
import GHC.Exts (indexWord8OffAddr#, word2Int#, word8ToWord#)
import GHC.ForeignPtr (unsafeWithForeignPtr)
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
-- and the type takes none: version 3.0.0 took an 'Integer' and raised an
-- error for a negative one. 'GHC.Num.integerToNatural' gives the absolute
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
-- Two ways of writing hex are used here, each where it measured fastest.
--
-- Inside a builder, the hex is the builder's own, 'lazyByteStringHex' of
-- bytestring. It looks up the two digits of each byte in a table and writes
-- them straight into the output buffer, so it allocates nothing of its own.
-- Version 1.6.4 replaced it with a loop that made a strict string first and
-- copied it in, and that was slower at every size, at @-O1@ and at @-O2@.
--
-- Outside a builder, the result is a strict string or text of a known
-- length, so the bytes are allocated once and filled by a loop over the
-- input that writes each pair of digits with 'BP.word8HexFixed', the same
-- table lookup that the builder uses. On a transaction of 250 bytes that
-- takes less than half the time of base16, which 'encodeHex' used until
-- 1.6.3, and it costs less than running a builder for a short string.
--
-- The loop of 1.6.4 kept a table of its own in a 'ByteString'. GHC found
-- where that table was once, before the loop, only at @-O2@, where its
-- liberate-case pass runs. At @-O1@, the level this package is built at
-- unless the user asks otherwise, it looked again for every byte, and
-- 'encodeHex' was slower than the base16 it had replaced. The table of
-- bytestring is a literal with a fixed address, so the loop below is as
-- fast at @-O1@ as at @-O2@, and no option of the compiler is needed to
-- get its speed.
--
-- The benchmark of this package measures every function below at both
-- levels. The README says how to run it. Version 4.0.0 dropped base16, the
-- reference of the encoders and the decoders there until then; its last run,
-- twice at each level, timed 'encodeHex' at 0.31 to 0.54 of base16's time
-- (0.46 to 0.54 on 250 bytes) and 'encodeHexLazy' at 0.29 to 0.52.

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
-- the buffer of the builder. Version 1.6.4 used a loop of its own for chunks
-- of 256 bytes and more. On a megabyte that took 1.5 times as long at @-O2@
-- and five times as long at @-O1@, so version 2.0.0 went back. Use this
-- function when the hex goes into a response or a file. For hex that you
-- keep as a value, 'encodeHex' and 'encodeHexBytes' cost less than running
-- a builder.
hexBuilder :: LB.ByteString -> Builder
hexBuilder = lazyByteStringHex

-- | Hex of bytes, in lowercase.
--
-- The text is the digits of 'encodeHexBytes', which are ASCII.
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
-- while writing the digits saves serializing the hash and reversing it,
-- which is what showing a hash cost until 1.6.3.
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
-- This is the behaviour of base16 2.0, which this function called until
-- 4.0.0, and its specs check each edge of it. The decoder is the package's
-- own so that it builds with the libraries that a distribution packages,
-- which base16 is not one of, and because it is faster: base16 read the
-- input twice, once to check it and once to decode it, and copied the text
-- into a string of bytes before either.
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
-- place at @-O1@ as at @-O2@ (see the note on hex above). Two tables of
-- 16-bit entries, one with the high digit already shifted, were as fast but
-- depend on the byte order of the machine; reading eight digits as one word
-- gained nothing measurable. Neither was worth its code.
--
-- Against base16 2.0, parse and decode as 3.0.1 did, in the same run of the
-- benchmark of this package, twice at each level, this function took this
-- share of base16's time:
--
-- >          32 B         250 B        1 MB
-- > -O1   0.16 - 0.18   0.14 - 0.16   0.14 - 0.15
-- > -O2   0.32 - 0.33   0.55 - 0.58   0.53 - 0.85
--
-- 250 bytes took about 250 ns, a megabyte 0.85 ms, at either level. base16
-- is faster at @-O2@ because its loop is inlined into the caller, and so
-- compiled at the caller's level.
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
-- only where a byte is written. With the or kept in a 'Word8', the loop
-- took twice as long at @-O1@: GHC cut the or to eight bits at every step.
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
-- Each chunk is decoded where it is, without joining the text first, which
-- base16 did. A chunk with an odd number of bytes leaves its last digit to
-- be decoded with the first of the next chunk.
--
-- In the same runs as those of 'decodeHex', this took 0.42 to 0.55 of the
-- time of base16 at @-O1@, and 0.47 to 0.58 at @-O2@, from 32 bytes to a
-- megabyte, in one chunk, in the chunks of a serialized block, or in chunks
-- of 100 bytes.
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
-- for a negative count, instead of returning fewer bits than asked; version
-- 3.0.0 raised an error.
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

-- | Returns the second value of a triple.
snd3 :: (a, b, c) -> b
snd3 (_, b, _) = b

-- | Returns the last value of a triple.
lst3 :: (a, b, c) -> c
lst3 (_, _, c) = c

-- | Convert from one power-of-two base to another, as long as it fits in a
-- 'Word'. With padding, leftover bits fill one more output digit. Without
-- padding, the conversion fails when the leftover bits could hold a whole
-- input digit, or when they are not all zero. That is the rule Bitcoin Core
-- applies. It rejects strings that are not the canonical encoding of their
-- payload.
--
-- The conversion also fails for a digit that does not fit the width it is
-- converted from, as the reference code of BIP 173 does, and for widths that
-- are not positive or whose sum is above the 64 bits of a 'Word', however
-- large they are.
convertBits :: Bool -> Int -> Int -> [Word] -> Maybe [Word]
convertBits pad frombits tobits i
  -- The sum of the widths is not taken: for a width near the largest 'Int'
  -- it wraps around to a negative number, which is below any bound.
  | frombits < 1 || tobits < 1 || frombits > 64 - tobits = Nothing
  | any (>= 1 `shiftL` frombits) i = Nothing
  | pad = Just . reverse $ if xbits == 0 then xout else leftover : xout
  | xbits >= frombits = Nothing
  | leftover /= 0 = Nothing
  | otherwise = Just (reverse xout)
  where
    (xacc, xbits, xout) = foldl' outer (0, 0, []) i
    -- The leftover bits, moved to the top of one output digit.
    leftover = (xacc `shiftL` (tobits - xbits)) .&. maxv
    maxv = 1 `shiftL` tobits - 1
    -- Only this many bits of the accumulator are ever read. Masking to them
    -- keeps the accumulator from overflowing on long inputs.
    maxAcc = 1 `shiftL` (frombits + tobits - 1) - 1
    outer (acc, bits, out) it =
      let acc' = ((acc `shiftL` frombits) .|. it) .&. maxAcc
          bits' = bits + frombits
          (out', bits'') = inner acc' out bits'
       in (acc', bits'', out')
    inner acc out bits
      | bits >= tobits =
          let bits' = bits - tobits
              out' = ((acc `shiftR` bits') .&. maxv) : out
           in inner acc out' bits'
      | otherwise = (out, bits)

--
-- Serialization helpers
--

-- | Write a signed 32-bit number as four bytes, two's complement, most
-- significant first. The serializers of the library write unsigned words;
-- this is for the few stored numbers that can be negative, such as the
-- short form of 'putInteger'. 'getInt32be' reads it back.
putInt32be :: (MonadPut m) => Int32 -> m ()
putInt32be n
  | n < 0 = putWord32be (complement (fromIntegral (abs n)) + 1)
  | otherwise = putWord32be (fromIntegral (abs n))
{-# INLINEABLE putInt32be #-}

-- | Read what 'putInt32be' wrote: four bytes, two's complement, most
-- significant first.
getInt32be :: (MonadGet m) => m Int32
getInt32be = do
  n <- getWord32be
  if testBit n 31
    then return (negate (complement (fromIntegral n) + 1))
    else return (fromIntegral n)
{-# INLINEABLE getInt32be #-}

-- | Write a signed 64-bit number as eight bytes, two's complement, most
-- significant first. 'getInt64be' reads it back.
putInt64be :: (MonadPut m) => Int64 -> m ()
putInt64be n
  | n < 0 = putWord64be (complement (fromIntegral (abs n)) + 1)
  | otherwise = putWord64be (fromIntegral (abs n))
{-# INLINEABLE putInt64be #-}

-- | Read what 'putInt64be' wrote: eight bytes, two's complement, most
-- significant first.
getInt64be :: (MonadGet m) => m Int64
getInt64be = do
  n <- getWord64be
  if testBit n 63
    then return (negate (complement (fromIntegral n) + 1))
    else return (fromIntegral n)
{-# INLINEABLE getInt64be #-}

-- | Write an 'Integer' of any size, in the encoding of the @Integer@
-- instance of cereal, which versions before 0.20 used for the chain work of
-- a stored header:
--
-- * a number that fits 32 bits is the byte 0x00, then its four bytes in
--   two's complement, most significant first
-- * any other number is the byte 0x01, a sign byte (0x01, or 0xff for a
--   negative number), the count of its bytes as 64 bits, and the bytes of
--   its absolute value, least significant first and as few as hold it
--
-- 'getInteger' reads it back, and refuses any other way to write a number.
putInteger :: (MonadPut m) => Integer -> m ()
putInteger n
  | n >= lo && n <= hi = do
      putWord8 0x00
      putInt32be (fromIntegral n)
  | otherwise = do
      putWord8 0x01
      putWord8 (fromIntegral (signum n))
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
-- This is the encoding that 'putInteger' has always written, so stored data
-- reads as before. The bytes are read in one piece and turned into a number
-- by 'bsToInteger', in close to linear time, so a long number cannot stall
-- the reader.
getInteger :: (MonadGet m) => m Integer
getInteger =
  getWord8 >>= \case
    0x00 -> fromIntegral <$> getInt32be
    0x01 -> do
      sign <-
        getWord8 >>= \case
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
putMaybe :: (MonadPut m) => (a -> m ()) -> Maybe a -> m ()
putMaybe _ Nothing = putWord8 0x00
putMaybe f (Just x) = putWord8 0x01 >> f x
{-# INLINEABLE putMaybe #-}

-- | Read what 'putMaybe' wrote. A tag byte other than 0x00 and 0x01 is
-- refused, whatever follows it, so that a value has one encoding.
getMaybe :: (MonadGet m) => m a -> m (Maybe a)
getMaybe f =
  getWord8 >>= \case
    0x00 -> return Nothing
    0x01 -> Just <$> f
    _ -> fail "Not a Maybe"
{-# INLINEABLE getMaybe #-}

-- | Write bytes after their length as a 64-bit big-endian count. This is the
-- form of the storage encodings of this library and of haskoin-store, not of
-- the Bitcoin protocol, which counts with a t'Haskoin.Network.Common.VarInt'.
-- 'getLengthBytes' reads it back.
putLengthBytes :: (MonadPut m) => ByteString -> m ()
putLengthBytes bs = do
  putWord64be (fromIntegral (B.length bs))
  putByteString bs
{-# INLINEABLE putLengthBytes #-}

-- | Read what 'putLengthBytes' wrote. A count that does not fit an 'Int' fails
-- the parse (@getCount@).
getLengthBytes :: (MonadGet m) => m ByteString
getLengthBytes = getByteString =<< getCount
{-# INLINEABLE getLengthBytes #-}

-- | A 64-bit count that must fit an 'Int'. A larger one fails the parse
-- instead of wrapping around to a negative number.
getCount :: (MonadGet m) => m Int
getCount = do
  n <- getWord64be
  when (n > fromIntegral (maxBound :: Int)) $
    fail ("Count too large: " <> show n)
  return (fromIntegral n)
{-# INLINEABLE getCount #-}

-- | Read a map as a count and that many pairs of key and element. The keys
-- must come in ascending order, each one once, which is how 'putIntMap'
-- writes them. A key given twice is refused. It used to be read, and the
-- second element silently replaced the first.
getIntMap :: (MonadGet m) => m Int -> m a -> m (IntMap a)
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
putIntMap :: (MonadPut m) => (Int -> m ()) -> (a -> m ()) -> IntMap a -> m ()
putIntMap f g = putList (putTwo f g) . IntMap.toAscList
{-# INLINEABLE putIntMap #-}

-- | Write a pair, the first element with the first function and the second
-- with the second. 'getTwo' reads it back.
putTwo :: (MonadPut m) => (a -> m ()) -> (b -> m ()) -> (a, b) -> m ()
putTwo f g (x, y) = f x >> g y
{-# INLINEABLE putTwo #-}

-- | Read a pair that 'putTwo' wrote: the first element, then the second.
getTwo :: (MonadGet m) => m a -> m b -> m (a, b)
getTwo f g = (,) <$> f <*> g
{-# INLINEABLE getTwo #-}

-- | Write a list as a 64-bit big-endian count, then each element with the
-- function given. This is the list of the storage encodings of this library,
-- such as a derivation path; the Bitcoin protocol counts a list with a
-- t'Haskoin.Network.Common.VarInt' instead. 'getList' reads it back.
putList :: (MonadPut m) => (a -> m ()) -> [a] -> m ()
putList f ls = do
  putWord64be (fromIntegral (length ls))
  mapM_ f ls
{-# INLINEABLE putList #-}

-- | Read what 'putList' wrote. A count that does not fit an 'Int' fails the
-- parse (@getCount@), and so does a count of more elements than the input
-- holds.
getList :: (MonadGet m) => m a -> m [a]
getList f = do
  l <- getCount
  replicateM l f
{-# INLINEABLE getList #-}

--
-- Test Helpers
--

-- | Whether the putter and the getter of cereal given read a value back as
-- it was written: the identity test of a serializer written by hand, for a
-- property test. 'Haskoin.Util.Arbitrary.Util.testIdentity' covers the
-- serializers of the classes.
customCerealID :: (Eq a) => S.Get a -> S.Putter a -> a -> Bool
customCerealID g p a = (S.runGet g . S.runPut . p) a == Right a

-- | Read a JSON file of test vectors from the folder @data@ of the package,
-- failing with the name of the file and the error of aeson. It is for the
-- test suite, which runs from the root of the package.
readTestFile :: (FromJSON a) => FilePath -> IO a
readTestFile fp =
  eitherDecodeFileStrict ("data/" <> fp) >>= either (fail . message) return
  where
    message aesonErr = "Could not read test file " <> fp <> ": " <> aesonErr

-- | Like 'readTestFile', reading the JSON with the parser given, for vectors
-- whose layout no 'FromJSON' instance fits.
readTestFileParser :: (Value -> Parser a) -> FilePath -> IO a
readTestFileParser p fp = do
  v <- readTestFile fp
  case parse p v of
    Error s -> fail s
    Success x -> return x
