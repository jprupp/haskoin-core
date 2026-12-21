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
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Char (isAsciiLower, isAsciiUpper)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word8)
import Foreign.Ptr (Ptr, plusPtr)
import Foreign.Storable (pokeByteOff)
import Haskoin.Address.Reader (readCash32, readCashAddr)
import Haskoin.Address.Writer (cashAddrBound, fillBytes, pokeCashAddr, writtenText)
import Haskoin.Network.Constants (KnownNetwork (..))
import Haskoin.Network.Data (Network)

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

-- | An ASCII letter of either case.
isAsciiLetter :: Char -> Bool
isAsciiLetter c = isAsciiLower c || isAsciiUpper c

-- | High-Level: decode 'CashAddr' string if it is valid on the network of
-- the proxy (a t'Network' will do). Prefix may be omitted from the string.
-- With a colon, what is before the last one must be the prefix of the
-- network, in either case. The rest is as for 'cash32decodeType'.
--
-- A string longer than the prefix of the network, the colon and 112
-- characters is refused before any other work. No
-- valid address is longer, since the largest hash the format has is 64 bytes.
--
-- The characters are read where they are in the text, and the checksum is
-- computed in a machine word while they are read ("Haskoin.Address.Reader").
cashAddrDecode :: forall n proxy. (KnownNetwork n) => proxy n -> CashAddr -> Maybe (CashVersion, ByteString)
cashAddrDecode _ ca = do
  epfx <- (network :: Network n).cashAddrPrefix
  typed =<< readCashAddr epfx ca

-- | The type and the hash of the bytes of the data part of a 'CashAddr': a
-- version byte, then a hash of the length that the byte names.
typed :: ByteString -> Maybe (CashVersion, ByteString)
typed bs = do
  (vb, pay) <- B.uncons bs
  (ver, len) <- decodeVersionByte vb
  guard (B.length pay == len)
  return (ver, pay)

-- | High-Level: encode 'CashAddr' string for the network of the proxy and a hash.
-- Fails if the 'CashVersion' or length of hash 'ByteString' is invalid.
cashAddrEncode :: forall n proxy. (KnownNetwork n) => proxy n -> CashVersion -> ByteString -> Maybe CashAddr
cashAddrEncode _ cv bs = do
  pfx <- (network :: Network n).cashAddrPrefix
  cash32encodeType pfx cv bs

-- | Mid-Level: decode 'CashAddr' string containing arbitrary prefix, plus a
-- version byte before the 'ByteString' that encodes type and length. The
-- string must be the canonical encoding of its payload: padding bits must be
-- zero and there must be fewer than five of them. The rest is as for
-- 'cash32decode'.
--
-- A string with more than 112 characters after its colon is refused
-- before any other work, in a time that does not depend on its length. No
-- such string is valid, since the largest hash that a version
-- byte can name is 64 bytes, so the bound changes no answer. The prefix has
-- no limit, as in the specification and in Bitcoin Cash Node: the time grows
-- in proportion to its length. A caller that knows its prefixes can compare
-- the whole length first, as 'cashAddrDecode' does.
cash32decodeType :: Cash32 -> Maybe (CashPrefix, CashVersion, ByteString)
cash32decodeType ca = do
  (dpfx, bs) <- readCash32 True ca
  (ver, pay) <- typed bs
  return (dpfx, ver, pay)

-- | Mid-Level: encode 'CashAddr' string containing arbitrary prefix and
-- 'CashVersion'. Length must be among those allowed by the standard.
cash32encodeType :: CashPrefix -> CashVersion -> ByteString -> Maybe Cash32
cash32encodeType pfx cv bs = do
  vb <- encodeVersionByte cv size
  cash32encodeWith pfx (size + 1) $ \at -> do
    pokeByteOff at 0 vb
    fillBytes bs (at `plusPtr` 1)
  where
    size = B.length bs

-- | Low-Level: decode 'Cash32' string. 'CashPrefix' must be part of the string.
-- No version or hash length validation is performed. The data may be any
-- sequence of five-bit groups, so bits left over after the last whole byte
-- are dropped. 'cash32decodeType' is the layer that enforces canonical
-- padding.
--
-- The string must be ASCII, with letters of one case only. The prefix must
-- be one or more letters, and the string has one colon, as in the decoder of
-- Bitcoin Cash Node. The prefix is given in lowercase. After the colon come
-- characters of the alphabet that end in the eight of the checksum.
--
-- There is no limit on the length here, since the data is arbitrary. The
-- time and the memory grow in proportion to the length, by two bytes for
-- each character of data. 'cash32decodeType' has a limit, because an address
-- has a longest form.
cash32decode :: Cash32 -> Maybe (CashPrefix, ByteString)
cash32decode = readCash32 False

-- | Low-Level: encode 'Cash32' string for 'CashPrefix' provided. Can encode
-- arbitrary data, of any length.
--
-- The prefix must be one or more ASCII letters, which is what 'cash32decode'
-- and Bitcoin Cash Node read back. It is written in lowercase, so that the
-- string is never of mixed case. Any other prefix fails.
cash32encode :: CashPrefix -> ByteString -> Maybe Cash32
cash32encode prefix bs = cash32encodeWith prefix (B.length bs) (fillBytes bs)

-- | 'cash32encode' of so many bytes, which the filler puts in place. The text is
-- written straight into its buffer, and the checksum is computed in a
-- machine word while it is written.
cash32encodeWith :: CashPrefix -> Int -> (Ptr Word8 -> IO ()) -> Maybe Cash32
cash32encodeWith prefix size fill = do
  guard (not (T.null prefix) && T.all isAsciiLetter prefix)
  let pfx = T.toLower prefix
  return (writtenText (cashAddrBound pfx size) (pokeCashAddr pfx size fill))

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
