{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Address.Base58
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Support for legacy 'Base58' addresses. Bitcoin SegWit (BTC) uses Bech32 and
-- Bitcoin Cash (BCH) uses CashAddr for newer addresses.
module Haskoin.Address.Base58
  ( -- * Base58
    Base58,
    encodeBase58,
    decodeBase58,
    encodeBase58Check,
    decodeBase58Check,
  )
where

import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Text (Text)
import Haskoin.Address.Reader (readBase58, readBase58Check)
import Haskoin.Address.Writer (base58Bound, fillBytes, pokeBase58, pokeBase58Check, writtenText)

-- | 'Base58' classic Bitcoin address format.
type Base58 = Text

-- | Encode an arbitrary 'ByteString' into its 'Base58' representation,
-- preserving leading zeroes.
--
-- The digits are written straight into the text, from a number kept in
-- limbs of 58^5 in machine words. The time still grows with the square of the
-- length, as for 'decodeBase58'. That does not matter for anything in
-- Bitcoin, where the longest input is an extended key of 82 bytes, but
-- Base58 is not a format for large data.
encodeBase58 :: ByteString -> Base58
encodeBase58 bs = writtenText (base58Bound (B.length bs)) (pokeBase58 bs)

-- | Decode a 'Base58'-encoded 'Text' to a 'ByteString'. Returns 'Nothing' if
-- the input contains any character outside the 'Base58' alphabet. White space
-- is one, also before and after the digits, where @DecodeBase58@ of Bitcoin
-- Core skips it: the readers of addresses and keys built on this function
-- refuse a text with white space around it, and the caller trims.
--
-- The digits are read where they are in the text, five at a time, into a
-- number kept in limbs of 32 bits, with no big number and no list. The time
-- still grows with the square of the length of the input, as for any
-- Base58. Bound the length before decoding text from an untrusted source.
-- No Bitcoin address is longer than 35 characters and no extended key
-- longer than 112; 'Haskoin.Address.textToAddr',
-- 'Haskoin.Crypto.Keys.Common.fromWif' and
-- 'Haskoin.Crypto.Keys.Extended.xPrvImport' apply those bounds themselves.
decodeBase58 :: Base58 -> Maybe ByteString
decodeBase58 = readBase58

-- | Computes a checksum for the input 'ByteString' and encodes the input and
-- the checksum as 'Base58'.
encodeBase58Check :: ByteString -> Base58
encodeBase58Check bs =
  writtenText (base58Bound (size + 4)) (pokeBase58Check size (fillBytes bs))
  where
    size = B.length bs

-- | Decode a 'Base58'-encoded string that contains a checksum. This function
-- returns 'Nothing' if the input string contains invalid 'Base58' characters,
-- if it is too short to hold a checksum, or if the checksum fails. The bytes
-- are hashed where they were read, by the kernel in C. The cost grows with
-- the square of the length, as for 'decodeBase58': bound the length of
-- untrusted input first.
decodeBase58Check :: Base58 -> Maybe ByteString
decodeBase58Check = readBase58Check
