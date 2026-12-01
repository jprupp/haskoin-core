{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Crypto.ChaCha20Poly1305
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The ciphers of BIP 324, the encrypted transport of the Bitcoin network, as
-- Bitcoin Core 32.1 has them: ChaCha20 and the AEAD ChaCha20-Poly1305 of RFC
-- 8439 (@src\/crypto\/chacha20.*@, @poly1305.*@, @chacha20poly1305.*@), the
-- two forward-secure wrappers that BIP 324 builds on them, @FSChaCha20@ and
-- @FSChaCha20Poly1305@, and @HKDF-SHA256-L32@ (@src\/crypto\/hkdf_sha256_32.*@).
--
-- = What is new here and what is not
--
-- The primitives are those of crypton, in C: the ChaCha20 block function and
-- its keystream buffer ("Crypto.Cipher.ChaCha"), Poly1305
-- ("Crypto.MAC.Poly1305"), HMAC-SHA256 and HKDF ("Crypto.KDF.HKDF"). This
-- module writes only what BIP 324 composes from them, in the order Bitcoin
-- Core does: where the AEAD takes its Poly1305 key (the first 32 bytes of
-- block 0), where the ciphertext starts (block 1), the padding and lengths
-- the tag covers, and the two ways of moving to a new key. The test vectors
-- of RFC 8439 and of Bitcoin Core (@crypto_tests.cpp@) check that the
-- composition and crypton agree with the node byte for byte.
--
-- = The nonce
--
-- Bitcoin Core writes a 96-bit nonce as two numbers, t'Nonce96': the first
-- 32 bits and the last 64 bits, each little-endian on the wire. A block
-- counter of 32 bits runs alongside. When the counter overflows, the first
-- part of the nonce goes up by one, as in Bitcoin Core and in crypton.
--
-- = Forward secrecy by rekeying
--
-- BIP 324 changes the key of each direction every 224 messages, so that a
-- key stolen from memory decrypts no message sent before the last change:
--
-- * t'FSChaCha20' encrypts the 3-byte length of each packet. Its messages
--   are pieces of one ChaCha20 stream under the nonce @(0, n)@, where @n@
--   counts the keys so far. After 224 pieces, the next 32 bytes of the
--   stream are the new key, and the stream starts again at block 0 of nonce
--   @(0, n + 1)@.
--
-- * t'FSChaCha20Poly1305' encrypts the contents of each packet. Packet @i@
--   since the last change is sealed with the nonce @(i, n)@. After 224
--   packets, the new key is the first 32 bytes of block 1 of the nonce
--   @(0xffffffff, n)@ under the old key, a nonce no packet uses.
--
-- A failed decryption still counts as a packet, as in Bitcoin Core: the
-- connection is closed after one anyway.
--
-- = Timing, honestly
--
-- What runs on secret data is crypton's C code: the ChaCha20 block function
-- is additions, rotations and exclusive ors with no branch and no table, and
-- Poly1305 is arithmetic on limbs without a branch on their values. The
-- comparison of tags is 'Data.ByteArray.constEq', which looks at every byte
-- whatever the first difference, as @timingsafe_bcmp@ does in the node. The
-- Haskell code around them branches only on lengths and counters, which are
-- public. That is as far as the claim goes. Unlike Bitcoin Core, nothing here
-- wipes a key from memory: keys live in ordinary 'ByteString's and crypton
-- states, which the garbage collector copies and frees without clearing. A
-- program that must resist a reader of its memory should not rely on the
-- forward secrecy of this module.
module Haskoin.Crypto.ChaCha20Poly1305
  ( -- * Keys and nonces
    ChaChaKey,
    chaChaKey,
    chaChaKeyBytes,
    Nonce96 (..),
    nonce96Bytes,

    -- * ChaCha20
    ChaCha20,
    chaCha20,
    chaCha20Crypt,
    chaCha20Keystream,

    -- * ChaCha20-Poly1305
    aeadExpansion,
    aeadEncrypt,
    aeadDecrypt,
    aeadKeystream,

    -- * Forward-secure ciphers of BIP 324
    FSChaCha20,
    fsChaCha20,
    fsChaCha20Crypt,
    FSChaCha20Poly1305,
    fsChaCha20Poly1305,
    fsChaCha20Poly1305Encrypt,
    fsChaCha20Poly1305Decrypt,

    -- * HKDF
    hkdfSha256L32,
    hkdfSha256L32Key,
  )
where

import Control.DeepSeq (NFData (..), rwhnf)
import Crypto.Cipher.ChaCha qualified as ChaCha
import Crypto.Hash (SHA256)
import Crypto.KDF.HKDF qualified as HKDF
import Crypto.MAC.Poly1305 qualified as Poly1305
import Data.Bits (shiftR)
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Word (Word32, Word64, Word8)
import GHC.Generics (Generic)

-- | A key of ChaCha20: 32 bytes. 'Show' does not print it.
newtype ChaChaKey = ChaChaKey ByteString
  deriving (Eq, Generic, NFData)

instance Show ChaChaKey where
  showsPrec _ _ = showString "ChaChaKey <redacted>"

-- | A key from its 32 bytes. 'Nothing' for any other length.
chaChaKey :: ByteString -> Maybe ChaChaKey
chaChaKey bs
  | B.length bs == 32 = Just (ChaChaKey bs)
  | otherwise = Nothing

-- | The 32 bytes of a key.
chaChaKeyBytes :: ChaChaKey -> ByteString
chaChaKeyBytes (ChaChaKey bs) = bs

-- | The 96-bit nonce of Bitcoin Core (@ChaCha20::Nonce96@): the first 32 bits
-- and the last 64 bits, each written little-endian.
data Nonce96 = Nonce96
  { first :: !Word32,
    second :: !Word64
  }
  deriving (Eq, Ord, Show, Read, Generic, NFData)

-- | The 12 bytes of a nonce.
nonce96Bytes :: Nonce96 -> ByteString
nonce96Bytes n = le 4 (fromIntegral n.first) <> le 8 n.second

-- | A number as so many bytes, little-endian.
le :: Int -> Word64 -> ByteString
le n w = B.pack [fromIntegral (w `shiftR` (8 * i)) :: Word8 | i <- [0 .. n - 1]]

-- | A ChaCha20 stream at some position, as the class @ChaCha20@ of Bitcoin
-- Core: the state keeps the unused rest of the last block, so that pieces of
-- any length follow each other in one stream.
newtype ChaCha20 = ChaCha20 ChaCha.State

instance NFData ChaCha20 where
  rnf = rwhnf

instance Show ChaCha20 where
  showsPrec _ _ = showString "ChaCha20 <redacted>"

-- | A stream at the start of a block of a nonce (@ChaCha20::Seek@).
chaCha20 :: ChaChaKey -> Nonce96 -> Word32 -> ChaCha20
chaCha20 (ChaChaKey key) nonce block =
  ChaCha20 (ChaCha.setCounter32 block (ChaCha.initialize 20 key (nonce96Bytes nonce)))

-- | Encrypt or decrypt the next bytes of a stream (@ChaCha20::Crypt@).
chaCha20Crypt :: ByteString -> ChaCha20 -> (ByteString, ChaCha20)
chaCha20Crypt input (ChaCha20 st) =
  let (out, st') = ChaCha.combine st input in (out, ChaCha20 st')

-- | The next bytes of the keystream (@ChaCha20::Keystream@).
chaCha20Keystream :: Int -> ChaCha20 -> (ByteString, ChaCha20)
chaCha20Keystream n (ChaCha20 st) =
  let (out, st') = ChaCha.generate st n in (out, ChaCha20 st')

-- | Bytes that the AEAD adds to a plaintext: the 16 bytes of the tag
-- (@AEADChaCha20Poly1305::EXPANSION@).
aeadExpansion :: Int
aeadExpansion = 16

-- | @ComputeTag@: Poly1305, under the first 32 bytes of block 0 of the nonce,
-- of the associated data and the ciphertext, each padded with zeros to a
-- multiple of 16 bytes, then their two lengths as 64-bit little-endian
-- numbers.
computeTag :: ChaChaKey -> Nonce96 -> ByteString -> ByteString -> ByteString
computeTag key nonce aad cipher =
  BA.convert (Poly1305.auth polyKey macData)
  where
    (polyKey, _) = chaCha20Keystream 32 (chaCha20 key nonce 0)
    macData =
      B.concat
        [ aad,
          pad16 (B.length aad),
          cipher,
          pad16 (B.length cipher),
          le 8 (fromIntegral (B.length aad)),
          le 8 (fromIntegral (B.length cipher))
        ]
    pad16 n = B.replicate ((16 - n `mod` 16) `mod` 16) 0

-- | Seal a plaintext with associated data (@AEADChaCha20Poly1305::Encrypt@):
-- the ChaCha20 stream from block 1 encrypts it, and the tag follows the
-- ciphertext, 'aeadExpansion' bytes longer than the plaintext. This is the
-- AEAD of RFC 8439, section 2.8.
aeadEncrypt :: ChaChaKey -> Nonce96 -> ByteString -> ByteString -> ByteString
aeadEncrypt key nonce aad plain = cipher <> computeTag key nonce aad cipher
  where
    (cipher, _) = chaCha20Crypt plain (chaCha20 key nonce 1)

-- | Open what 'aeadEncrypt' sealed (@AEADChaCha20Poly1305::Decrypt@): the tag
-- is checked first, in constant time, and the ciphertext is decrypted only
-- when it matches. 'Nothing' when it does not, or when the input is shorter
-- than a tag.
aeadDecrypt :: ChaChaKey -> Nonce96 -> ByteString -> ByteString -> Maybe ByteString
aeadDecrypt key nonce aad input
  | B.length input < aeadExpansion = Nothing
  | BA.constEq tag (computeTag key nonce aad cipher) =
      Just (fst (chaCha20Crypt cipher (chaCha20 key nonce 1)))
  | otherwise = Nothing
  where
    (cipher, tag) = B.splitAt (B.length input - aeadExpansion) input

-- | Keystream from block 1 of a nonce, the bytes that 'aeadEncrypt' would
-- use to encrypt (@AEADChaCha20Poly1305::Keystream@).
aeadKeystream :: ChaChaKey -> Nonce96 -> Int -> ByteString
aeadKeystream key nonce n = fst (chaCha20Keystream n (chaCha20 key nonce 1))

-- | @FSChaCha20@: a ChaCha20 stream that takes a new key every so many
-- messages. See the module header.
data FSChaCha20 = FSChaCha20
  { stream :: !ChaCha20,
    -- | messages between two keys (@m_rekey_interval@)
    interval :: !Word32,
    -- | messages since the last key (@m_chunk_counter@)
    chunk :: !Word32,
    -- | keys before this one (@m_rekey_counter@)
    rekey :: !Word64
  }
  deriving (Show, Generic, NFData)

-- | A new stream that takes a new key after every so many messages.
fsChaCha20 :: ChaChaKey -> Word32 -> FSChaCha20
fsChaCha20 key interval =
  FSChaCha20 {stream = chaCha20 key (Nonce96 0 0) 0, interval, chunk = 0, rekey = 0}

-- | @FSChaCha20::Crypt@: encrypt or decrypt one message, then move to a new
-- key if it was the last of its key. The counter of messages is 32 bits, as
-- in the node.
fsChaCha20Crypt :: ByteString -> FSChaCha20 -> (ByteString, FSChaCha20)
fsChaCha20Crypt input fs
  | chunk' == fs.interval =
      let (newKey, _) = chaCha20Keystream 32 stream'
          rekey' = fs.rekey + 1
       in ( out,
            fs
              { stream = chaCha20 (ChaChaKey newKey) (Nonce96 0 rekey') 0,
                chunk = 0,
                rekey = rekey'
              }
          )
  | otherwise = (out, fs {stream = stream', chunk = chunk'})
  where
    (out, stream') = chaCha20Crypt input fs.stream
    chunk' = fs.chunk + 1

-- | @FSChaCha20Poly1305@: the AEAD with a new key every so many packets. See
-- the module header.
data FSChaCha20Poly1305 = FSChaCha20Poly1305
  { key :: !ChaChaKey,
    -- | packets between two keys (@m_rekey_interval@)
    interval :: !Word32,
    -- | packets since the last key (@m_packet_counter@)
    packet :: !Word32,
    -- | keys before this one (@m_rekey_counter@)
    rekey :: !Word64
  }
  deriving (Show, Generic, NFData)

-- | A new AEAD that takes a new key after every so many packets.
fsChaCha20Poly1305 :: ChaChaKey -> Word32 -> FSChaCha20Poly1305
fsChaCha20Poly1305 key interval =
  FSChaCha20Poly1305 {key, interval, packet = 0, rekey = 0}

-- | @FSChaCha20Poly1305::NextPacket@: count a packet, and take the new key
-- after the last packet of a key.
nextPacket :: FSChaCha20Poly1305 -> FSChaCha20Poly1305
nextPacket fs
  | packet' == fs.interval =
      let newKey = aeadKeystream fs.key (Nonce96 0xffffffff fs.rekey) 32
       in fs {key = ChaChaKey newKey, packet = 0, rekey = fs.rekey + 1}
  | otherwise = fs {packet = packet'}
  where
    packet' = fs.packet + 1

-- | @FSChaCha20Poly1305::Encrypt@: seal the next packet with its associated
-- data. The first argument is the associated data.
fsChaCha20Poly1305Encrypt ::
  ByteString -> ByteString -> FSChaCha20Poly1305 -> (ByteString, FSChaCha20Poly1305)
fsChaCha20Poly1305Encrypt aad plain fs =
  (aeadEncrypt fs.key (Nonce96 fs.packet fs.rekey) aad plain, nextPacket fs)

-- | @FSChaCha20Poly1305::Decrypt@: open the next packet. The packet counts
-- whether or not it opens.
fsChaCha20Poly1305Decrypt ::
  ByteString -> ByteString -> FSChaCha20Poly1305 -> (Maybe ByteString, FSChaCha20Poly1305)
fsChaCha20Poly1305Decrypt aad input fs =
  (aeadDecrypt fs.key (Nonce96 fs.packet fs.rekey) aad input, nextPacket fs)

-- | @CHKDF_HMAC_SHA256_L32@: HKDF with SHA-256 (RFC 5869) that gives 32 bytes,
-- from the input key material, the salt and the info, in that order. This is
-- one HMAC to extract and one to expand.
hkdfSha256L32 :: ByteString -> ByteString -> ByteString -> ByteString
hkdfSha256L32 ikm salt info = HKDF.expand prk info 32
  where
    prk = HKDF.extract salt ikm :: HKDF.PRK SHA256

-- | 'hkdfSha256L32' as a key of ChaCha20, which its 32 bytes always are.
hkdfSha256L32Key :: ByteString -> ByteString -> ByteString -> ChaChaKey
hkdfSha256L32Key ikm salt info = ChaChaKey (hkdfSha256L32 ikm salt info)
