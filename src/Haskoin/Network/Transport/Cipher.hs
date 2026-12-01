{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Transport.Cipher
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The packet cipher of BIP 324, as @BIP324Cipher@ of Bitcoin Core 32.1
-- (@src\/bip324.*@): the key exchange, the derivation of the keys, and the
-- encryption of one packet. "Haskoin.Network.Transport" builds the
-- connection on it; a program needs this module only to test or to build a
-- transport of its own.
--
-- = From two public keys to four ciphers
--
-- Each side has a secret key and sends its public key encoded with
-- ElligatorSwift ("Crypto.Secp256k1.EllSwift"), 64 bytes that look random.
-- The x-only Diffie-Hellman exchange of the two gives a shared secret of 32
-- bytes. HKDF-SHA256, with the salt @bitcoin_v2_shared_secret@ followed by
-- the four magic bytes of the network, expands it into:
--
-- * @initiator_L@ and @initiator_P@: the keys of the lengths and of the
--   contents of the packets that the initiator sends;
-- * @responder_L@ and @responder_P@: the same for the responder;
-- * @garbage_terminators@: 32 bytes, the first 16 end the garbage of the
--   initiator, the last 16 that of the responder;
-- * @session_id@: 32 bytes that both sides can show to a user, who compares
--   them to detect a man in the middle.
--
-- The magic in the salt keeps the networks apart: a node of testnet and one
-- of the main network derive different keys from the same exchange.
--
-- = One packet
--
-- A packet is the length of its contents, 3 bytes little-endian, encrypted
-- with t'FSChaCha20' under the L key; then a header byte and the contents,
-- sealed with t'FSChaCha20Poly1305' under the P key, with associated data
-- that is empty except in the first packet of each side, which carries the
-- garbage that side sent. The high bit of the header is the ignore bit of a
-- decoy packet. A packet is 20 bytes longer than its contents
-- ('expansion').
--
-- The length is encrypted, but not authenticated on its own: a receiver
-- must read it to know where the packet ends. A tampered length makes the
-- receiver read a packet of the wrong size, whose tag then fails.
module Haskoin.Network.Transport.Cipher
  ( -- * Constants
    sessionIdLength,
    garbageTerminatorLength,
    rekeyInterval,
    lengthLength,
    headerLength,
    expansion,
    ignoreBit,

    -- * The cipher
    Bip324Cipher (..),
    initializeCipher,
    encryptPacket,
    decryptLength,
    decryptPacket,
  )
where

import Control.DeepSeq (NFData)
import Crypto.Secp256k1 (SecKey)
import Crypto.Secp256k1.EllSwift (EllSwift, Party (..), ellSwiftXdhBip324)
import Data.Bits (shiftL, shiftR, testBit, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Word (Word32, Word8)
import GHC.Generics (Generic)
import Haskoin.Crypto.ChaCha20Poly1305
import Haskoin.Network.Data (Network (..))

-- | Bytes of a session id (@SESSION_ID_LEN@).
sessionIdLength :: Int
sessionIdLength = 32

-- | Bytes of a garbage terminator (@GARBAGE_TERMINATOR_LEN@).
garbageTerminatorLength :: Int
garbageTerminatorLength = 16

-- | Packets between two keys of each cipher (@REKEY_INTERVAL@).
rekeyInterval :: Word32
rekeyInterval = 224

-- | Bytes of the encrypted length of a packet (@LENGTH_LEN@).
lengthLength :: Int
lengthLength = 3

-- | Bytes of the header of a packet (@HEADER_LEN@).
headerLength :: Int
headerLength = 1

-- | Bytes that a packet adds to its contents: the length, the header and the
-- tag (@EXPANSION@).
expansion :: Int
expansion = lengthLength + headerLength + aeadExpansion

-- | The bit of the header that marks a decoy packet, which the receiver
-- ignores (@IGNORE_BIT@).
ignoreBit :: Word8
ignoreBit = 0x80

-- | The state of the packet cipher of a connection once the keys are known:
-- the four ciphers, at the position of the next packet in each direction,
-- and the values that the exchange gave.
data Bip324Cipher = Bip324Cipher
  { sendL :: !FSChaCha20,
    recvL :: !FSChaCha20,
    sendP :: !FSChaCha20Poly1305,
    recvP :: !FSChaCha20Poly1305,
    sessionId :: !ByteString,
    -- | the garbage terminator to send
    sendTerminator :: !ByteString,
    -- | the garbage terminator to expect
    recvTerminator :: !ByteString
  }
  deriving (Show, Generic, NFData)

-- | @BIP324Cipher::Initialize@: the cipher of a connection, from the network,
-- our secret key, our encoded public key, the other side's, whether we
-- initiated the connection, and the @self_decrypt@ switch of the tests of the
-- node, which swaps the keys of the two directions so that a cipher can
-- decrypt what it encrypted. Our encoded key must be the one of our secret
-- key, or the other side derives other keys; this is not checked.
initializeCipher :: Network -> SecKey -> EllSwift -> EllSwift -> Bool -> Bool -> Bip324Cipher
initializeCipher net key ours theirs initiator selfDecrypt =
  Bip324Cipher
    { sendL = fsChaCha20 (if side then initL else respL) rekeyInterval,
      recvL = fsChaCha20 (if side then respL else initL) rekeyInterval,
      sendP = fsChaCha20Poly1305 (if side then initP else respP) rekeyInterval,
      recvP = fsChaCha20Poly1305 (if side then respP else initP) rekeyInterval,
      sessionId = expand "session_id",
      sendTerminator = if initiator then firstHalf else secondHalf,
      recvTerminator = if initiator then secondHalf else firstHalf
    }
  where
    salt = "bitcoin_v2_shared_secret" <> magicBytes net.magic
    secret
      | initiator = ellSwiftXdhBip324 ours theirs key PartyA
      | otherwise = ellSwiftXdhBip324 theirs ours key PartyB
    side = initiator /= selfDecrypt
    expand = hkdfSha256L32 secret salt
    key32 = hkdfSha256L32Key secret salt
    initL = key32 "initiator_L"
    initP = key32 "initiator_P"
    respL = key32 "responder_L"
    respP = key32 "responder_P"
    terminators = expand "garbage_terminators"
    firstHalf = B.take garbageTerminatorLength terminators
    secondHalf = B.drop (32 - garbageTerminatorLength) terminators

-- | The four bytes of the magic of a network, as a header starts with them.
magicBytes :: Word32 -> ByteString
magicBytes m = B.pack [fromIntegral (m `shiftR` s) | s <- [24, 16, 8, 0]]

-- | @BIP324Cipher::Encrypt@: a packet from its contents, its associated data
-- and the ignore bit. The contents must be shorter than 2^24 bytes, the
-- largest length that 3 bytes hold; a longer one would have its length cut,
-- as in the node, which never sends one.
encryptPacket :: ByteString -> ByteString -> Bool -> Bip324Cipher -> (ByteString, Bip324Cipher)
encryptPacket contents aad ignore c =
  (encLen <> sealed, c {sendL = sendL', sendP = sendP'})
  where
    n = B.length contents
    len = B.pack [fromIntegral n, fromIntegral (n `shiftR` 8), fromIntegral (n `shiftR` 16)]
    (encLen, sendL') = fsChaCha20Crypt len c.sendL
    header = B.singleton (if ignore then ignoreBit else 0)
    (sealed, sendP') = fsChaCha20Poly1305Encrypt aad (header <> contents) c.sendP

-- | @BIP324Cipher::DecryptLength@: the length of the contents of the next
-- packet, from its first 3 bytes, which the caller must give, and no more:
-- the length is read little-endian from the bytes given, and the stream
-- moves on by as many.
decryptLength :: ByteString -> Bip324Cipher -> (Word32, Bip324Cipher)
decryptLength input c = (B.foldr' (\b a -> (a `shiftL` 8) .|. fromIntegral b) 0 buf, c {recvL = recvL'})
  where
    (buf, recvL') = fsChaCha20Crypt input c.recvL

-- | @BIP324Cipher::Decrypt@: the rest of a packet after its length, with its
-- associated data. 'Just' the ignore bit and the contents when the tag
-- matches; 'Nothing' when it does not. The packet counts either way.
decryptPacket :: ByteString -> ByteString -> Bip324Cipher -> (Maybe (Bool, ByteString), Bip324Cipher)
decryptPacket input aad c =
  (open <$> opened, c {recvP = recvP'})
  where
    (opened, recvP') = fsChaCha20Poly1305Decrypt aad input c.recvP
    open plain = case B.uncons plain of
      Just (h, contents) -> (testBit h 7, contents)
      -- A plaintext always has its header: the input is at least a tag and
      -- a header long whenever the transport calls this. A shorter one has
      -- no contents and no ignore bit.
      Nothing -> (False, B.empty)
