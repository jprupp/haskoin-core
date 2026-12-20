{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Address.CashAddr
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Support for Bitcoin Cash (BCH) CashAddr format.
module Haskoin.Address.CashAddr
  ( -- * CashAddr
    CashPrefix,
    CashVersion,
    CashAddr,
    Cash32,
    cashAddrDecode,
    cashAddrEncode,
    cash32decodeType,
    cash32encodeType,
    cash32decode,
    cash32encode,
    decodeVersionByte,
    encodeVersionByte,
  )
where

import Control.Monad (guard)
import Data.Bits
  ( Bits
      ( shiftL,
        shiftR,
        testBit,
        xor,
        (.&.),
        (.|.)
      ),
  )
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.ByteString.Unsafe qualified as BU
import Data.Char (isAscii, isAsciiLower, isAsciiUpper)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeLatin1, encodeUtf8)
import Data.Word (Word64, Word8)
import Haskoin.Network.Constants (KnownNetwork (..))
import Haskoin.Network.Data (Network)
import Haskoin.Util.Helpers (convertBits)

-- | 'CashAddr' prefix, usually shown before the colon in addresses, but sometimes
-- omitted. It is used in the checksum calculation to avoid parsing an address
-- from the wrong network.
type CashPrefix = Text

-- | 'CashAddr' type. Zero is P2PKH and one is P2SH. Two and three are their
-- token-aware forms, introduced with CashTokens.
type CashVersion = Word8

-- | High level 'CashAddr' human-readable string, with explicit or implicit prefix.
type CashAddr = Text

-- | Low level 'Cash32' is the human-readable low-level encoding used by 'CashAddr'.
-- It need not encode a valid address but any binary data.
type Cash32 = Text

-- | Symbols for encoding 'Cash32' data in human-readable strings.
charset :: String
charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

-- | Number of five-bit characters in a 'Cash32' checksum.
checkSumLength :: Int
checkSumLength = 8

-- | An ASCII letter of either case.
isAsciiLetter :: Char -> Bool
isAsciiLetter c = isAsciiLower c || isAsciiUpper c

-- | The longest data part of a 'CashAddr', in characters, checksum included.
-- The largest hash is 64 bytes. With the version byte that is 65 bytes, or
-- 520 bits, which take 104 characters of five bits. The checksum adds
-- 'checkSumLength' characters: 104 + 8 = 112.
maxCashAddrDataLength :: Int
maxCashAddrDataLength = 112

-- | The value of each byte as a 'Cash32' character, or 0xff for a byte that
-- is not one. Only lowercase letters and digits are in the table. It has an
-- entry for each of the 256 bytes, so that a byte is always an index in it.
base32table :: ByteString
base32table =
  B.pack [maybe 0xff fromIntegral (B.elemIndex i charsetBytes) | i <- [0 .. 255]]

-- | Turn lowercase 'Cash32' characters into their five-bit values. Fails if
-- a byte is not a 'Cash32' character.
base32values :: ByteString -> Maybe ByteString
base32values dat = do
  let values = B.map (BU.unsafeIndex base32table . fromIntegral) dat
  guard (B.all (/= 0xff) values)
  return values

-- | A 'CashAddr' string must be all lowercase or all uppercase. A mix of both
-- must be rejected. Only ASCII is allowed, so no character from another
-- alphabet can stand in for a letter.
singleCase :: Text -> Bool
singleCase t = T.all isAscii t && (T.toUpper t == t || T.toLower t == t)

-- | High-Level: decode 'CashAddr' string if it is valid on the network of
-- the proxy (a t'Network' will do). Prefix may be omitted from the string.
--
-- A string longer than the prefix of the network, the colon and 112
-- characters is refused before any other work. No
-- valid address is longer, since the largest hash the format has is 64 bytes.
cashAddrDecode :: forall n proxy. (KnownNetwork n) => proxy n -> CashAddr -> Maybe (CashVersion, ByteString)
cashAddrDecode _ ca = do
  epfx <- (network :: Network n).cashAddrPrefix
  guard (T.length ca <= T.length epfx + 1 + maxCashAddrDataLength)
  guard (singleCase ca)
  let (cpfx, cdat) = T.breakOnEnd ":" (T.toLower ca)
  guard (T.null cpfx || T.stripSuffix ":" cpfx == Just epfx)
  (dpfx, ver, bs) <- cash32decodeType (epfx <> ":" <> cdat)
  guard (dpfx == epfx)
  return (ver, bs)

-- | High-Level: encode 'CashAddr' string for the network of the proxy and a hash.
-- Fails if the 'CashVersion' or length of hash 'ByteString' is invalid.
cashAddrEncode :: forall n proxy. (KnownNetwork n) => proxy n -> CashVersion -> ByteString -> Maybe CashAddr
cashAddrEncode _ cv bs = do
  pfx <- (network :: Network n).cashAddrPrefix
  cash32encodeType pfx cv bs

-- | Mid-Level: decode 'CashAddr' string containing arbitrary prefix, plus a
-- version byte before the 'ByteString' that encodes type and length. The
-- string must be the canonical encoding of its payload: padding bits must be
-- zero and there must be fewer than five of them.
--
-- A string with more than 112 characters after its colon is refused
-- before any other work, in a time that does not depend on its length. No
-- such string is valid, since the largest hash that a version
-- byte can name is 64 bytes, so the bound changes no answer. It is there for
-- a string from outside: the conversion of the data to bytes holds hundreds
-- of bytes for each character, which a megabyte of text would turn into
-- hundreds of megabytes, only to be refused. The prefix has no limit, as in
-- the specification and in Bitcoin Cash Node, and it is never converted: the
-- time and the memory grow in proportion to its length, by about a dozen
-- bytes for each character. A caller that knows its prefixes can compare the
-- whole length first, as 'cashAddrDecode' does.
cash32decodeType :: Cash32 -> Maybe (CashPrefix, CashVersion, ByteString)
cash32decodeType ca = do
  guard (dataPartFits ca)
  (dpfx, groups) <- cash32decodeGroups ca
  bs <- toBase256 groups
  (vb, pay) <- B.uncons bs
  (ver, len) <- decodeVersionByte vb
  guard (B.length pay == len)
  return (dpfx, ver, pay)

-- | Whether the part of a 'Cash32' string after its colon has at most
-- @maxCashAddrDataLength@ characters: whether the colon is among the last
-- @maxCashAddrDataLength@ + 1 characters. Only those are read, whatever the
-- length of the string. A string without a colon has no prefix, so it is no
-- 'Cash32' string, and the answer is 'False' for it too.
dataPartFits :: Cash32 -> Bool
dataPartFits = T.any (== ':') . T.takeEnd (maxCashAddrDataLength + 1)

-- | Mid-Level: encode 'CashAddr' string containing arbitrary prefix and
-- 'CashVersion'. Length must be among those allowed by the standard.
cash32encodeType :: CashPrefix -> CashVersion -> ByteString -> Maybe Cash32
cash32encodeType pfx cv bs = do
  let len = B.length bs
  vb <- encodeVersionByte cv len
  let pl = vb `B.cons` bs
  cash32encode pfx pl

-- | Low-Level: decode 'Cash32' string. 'CashPrefix' must be part of the string.
-- No version or hash length validation is performed. The data may be any
-- sequence of five-bit groups, so bits left over after the last whole byte
-- are dropped. 'cash32decodeType' is the layer that enforces canonical
-- padding.
--
-- The prefix must be one or more letters, and the string has one colon, as
-- in the decoder of Bitcoin Cash Node. There is no limit on the length here,
-- since the data is arbitrary. The time and the memory grow in proportion to
-- the length, by hundreds of bytes for each character of data: limit the
-- length of a string from outside. 'cash32decodeType' has a limit, because
-- an address has a longest form.
cash32decode :: Cash32 -> Maybe (CashPrefix, ByteString)
cash32decode text = do
  (pfx, groups) <- cash32decodeGroups text
  return (pfx, wholeBytes groups)

-- | Check the checksum of a 'Cash32' string and return its prefix and its
-- data as five-bit groups, one per byte, without the checksum.
cash32decodeGroups :: Cash32 -> Maybe (CashPrefix, ByteString)
cash32decodeGroups text = do
  guard (singleCase text)
  let bs = encodeUtf8 (T.toLower text)
      (pfx', dat) = C.breakEnd (== ':') bs
  pfx <- case B.unsnoc pfx' of
    Just (p, _) | not (B.null p) -> Just p
    _ -> Nothing
  -- Letters only: no digit and no second colon. The text is lowercase here.
  guard (C.all isAsciiLower pfx)
  b32 <- base32values dat
  guard (B.length b32 >= checkSumLength)
  let px = B.map (.&. 0x1f) pfx
      pd = px <> B.singleton 0 <> b32
      cs = cash32Polymod pd
  guard (verifyCash32Polymod cs)
  return (decodeLatin1 pfx, B.take (B.length b32 - checkSumLength) b32)

-- | Low-Level: encode 'Cash32' string for 'CashPrefix' provided. Can encode
-- arbitrary data, of any length.
--
-- The prefix must be one or more ASCII letters, which is what 'cash32decode'
-- and Bitcoin Cash Node read back. It is written in lowercase, so that the
-- string is never of mixed case. Any other prefix fails.
cash32encode :: CashPrefix -> ByteString -> Maybe Cash32
cash32encode prefix bs = do
  guard (not (T.null prefix) && T.all isAsciiLetter prefix)
  let pfx = T.toLower prefix
  let b32 = toBase32 bs
      px = B.map (.&. 0x1f) (encodeUtf8 pfx)
      pd = px <> B.singleton 0 <> b32 <> B.replicate checkSumLength 0
      cs = cash32Polymod pd
      c32 = B.map charOf (b32 <> cs)
  return (pfx <> ":" <> decodeLatin1 c32)

-- | 'charset' as bytes, to look up characters in constant time. It has 32
-- bytes, one for each five-bit group.
charsetBytes :: ByteString
charsetBytes = C.pack charset

-- | The character of a five-bit group. 'toBase32' and 'cash32Polymod' give
-- groups below 32 only; a larger value is a broken invariant, which raises
-- an error rather than be masked into another character.
charOf :: Word8 -> Word8
charOf w
  | w < 32 = BU.unsafeIndex charsetBytes (fromIntegral w)
  | otherwise = error ("cash32encode: a five-bit group of value " <> show w)

-- | Convert base of 'ByteString' from eight bits per byte to five bits per
-- byte, adding padding as necessary.
toBase32 :: ByteString -> ByteString
toBase32 bs = fst $ B.unfoldrN groups group 0
  where
    groups = (B.length bs * 8 + 4) `div` 5
    byte i
      | Just b <- B.indexMaybe bs i = fromIntegral b :: Word
      | otherwise = 0
    -- the five bits that start this many bits into the input, from the two
    -- bytes that hold them, padded with zeros after the end
    group bit =
      let i = bit `shiftR` 3
          pair = (byte i `shiftL` 8) .|. byte (i + 1)
       in Just (fromIntegral ((pair `shiftR` (11 - (bit .&. 7))) .&. 0x1f), bit + 5)

-- | Convert five-bit groups to the bytes they fill completely, dropping any
-- bits left over at the end.
wholeBytes :: ByteString -> ByteString
wholeBytes groups =
  case convertBits True 5 8 (map fromIntegral (B.unpack groups)) of
    -- Padding never fails for these widths, and the groups are below 32.
    Nothing -> error "wholeBytes: a group above five bits"
    Just ws -> B.take (5 * B.length groups `div` 8) (B.pack (map fromIntegral ws))

-- | Convert base of 'ByteString' from five to eight bits per byte. Fails if
-- the padding bits are not zero, or if there are enough of them to hold a
-- whole five-bit group, because the input is then not the canonical encoding
-- of its payload.
toBase256 :: ByteString -> Maybe ByteString
toBase256 =
  fmap (B.pack . map fromIntegral)
    . convertBits False 5 8
    . map fromIntegral
    . B.unpack

-- | Obtain 'CashVersion' and payload length from 'CashAddr' version byte.
decodeVersionByte :: Word8 -> Maybe (CashVersion, Int)
decodeVersionByte vb = do
  guard (vb .&. 0x80 == 0)
  return (ver, len)
  where
    ver = vb `shiftR` 3
    len = case vb .&. 0x07 of
      0 -> 20
      1 -> 24
      2 -> 28
      3 -> 32
      4 -> 40
      5 -> 48
      6 -> 56
      _ -> 64

-- | Encode 'CashVersion' and length into version byte. Fail if version is
-- larger than four bits, or length incorrect, since that is invalid.
encodeVersionByte :: CashVersion -> Int -> Maybe Word8
encodeVersionByte ver len = do
  guard (ver == ver .&. 0x0f)
  l <- case len of
    20 -> Just 0
    24 -> Just 1
    28 -> Just 2
    32 -> Just 3
    40 -> Just 4
    48 -> Just 5
    56 -> Just 6
    64 -> Just 7
    _ -> Nothing
  return ((ver `shiftL` 3) .|. l)

-- | Calculate or validate checksum from base32 'ByteString' (excluding prefix).
cash32Polymod :: ByteString -> ByteString
cash32Polymod v =
  B.pack
    [fromIntegral (polymod `shiftR` (5 * (7 - i))) .&. 0x1f | i <- [0 .. 7 :: Int]]
  where
    polymod = B.foldl' outer (1 :: Word64) v `xor` 1
    outer c d =
      let c0 = c `shiftR` 35
          c' = ((c .&. 0x07ffffffff) `shiftL` 5) `xor` fromIntegral d
       in g 4 0x1e4f43e470 c0
            . g 3 0xae2eabe2a8 c0
            . g 2 0xf33e5fb3c4 c0
            . g 1 0x79b76d99e2 c0
            $ g 0 0x98f2bc8e61 c0 c'
    g :: Int -> Word64 -> Word64 -> Word64 -> Word64
    g b gen c0 c
      | c0 `testBit` b = c `xor` gen
      | otherwise = c

-- | Validate that polymod 'ByteString' (eight bytes) is equal to zero.
verifyCash32Polymod :: ByteString -> Bool
verifyCash32Polymod = (== B.replicate checkSumLength 0)
