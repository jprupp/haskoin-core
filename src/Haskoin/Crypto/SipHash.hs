{-# LANGUAGE ImportQualifiedPost #-}

-- |
-- Module      : Haskoin.Crypto.SipHash
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- SipHash-2-4, the keyed hash of 64 bits that the reference nodes use
-- where an attacker must not be able to choose collisions: the short ids of
-- compact blocks (BIP 152, "Haskoin.Network.CompactBlock") and the
-- priorities of the transaction download of Bitcoin Core
-- ("Haskoin.Validation.BitcoinCore.Mempool.TxRequest").
--
-- It is @CSipHasher@ of @src\/crypto\/siphash.cpp@ in both nodes, for a
-- whole message at once: two rounds per word of eight bytes, the last word
-- holding what is left of the message and its length in the top byte, then
-- four rounds. The additions wrap at 64 bits, as they do in C++. Both nodes
-- also have a hasher specialised for one 256-bit hash with extra words;
-- that is this function on the bytes of the hash, not a separate one, and
-- is left out.
--
-- It is not a cryptographic hash of the kind of SHA-256: it resists
-- collisions only while its key is secret. Use it for what the nodes use
-- it for.
module Haskoin.Crypto.SipHash
  ( sipHash24,
  )
where

import Data.Bits (rotateL, shiftL, xor, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Word (Word64)

-- | SipHash-2-4 of some bytes, with the two halves of the key: the first
-- eight bytes of the key as a little-endian number, then the next eight.
sipHash24 :: Word64 -> Word64 -> ByteString -> Word64
sipHash24 k0 k1 bytes =
  let v0 = k0 `xor` 0x736f6d6570736575
      v1 = k1 `xor` 0x646f72616e646f6d
      v2 = k0 `xor` 0x6c7967656e657261
      v3 = k1 `xor` 0x7465646279746573
      (whole, rest) = B.splitAt (B.length bytes - B.length bytes `mod` 8) bytes
      st = absorb (St v0 v1 v2 v3) whole
      -- the last word: what is left, and the length in its top byte
      final = word rest .|. (fromIntegral (B.length bytes) `shiftL` 56)
      St a b c d = compress st final
      St e f g h = rounds 4 (St a b (c `xor` 0xff) d)
   in e `xor` f `xor` g `xor` h
  where
    absorb st bs
      | B.length bs < 8 = st
      | otherwise = absorb (compress st (word (B.take 8 bs))) (B.drop 8 bs)
    compress (St a b c d) m =
      let St a' b' c' d' = rounds 2 (St a b c (d `xor` m))
       in St (a' `xor` m) b' c' d'
    -- up to eight bytes as a number, the first byte lowest
    word = B.foldr (\x acc -> acc `shiftL` 8 .|. fromIntegral x) 0

-- | The state of SipHash: four words.
data St = St !Word64 !Word64 !Word64 !Word64

-- | So many rounds of SipHash.
rounds :: Int -> St -> St
rounds n st
  | n <= 0 = st
  | otherwise = rounds (n - 1) (sipRound st)

-- | One round (@SIPROUND@).
sipRound :: St -> St
sipRound (St v0 v1 v2 v3) =
  let a0 = v0 + v1
      b1 = rotateL v1 13 `xor` a0
      a0' = rotateL a0 32
      c2 = v2 + v3
      d3 = rotateL v3 16 `xor` c2
      a0'' = a0' + d3
      d3' = rotateL d3 21 `xor` a0''
      c2' = c2 + b1
      b1' = rotateL b1 17 `xor` c2'
      c2'' = rotateL c2' 32
   in St a0'' b1' c2'' d3'
