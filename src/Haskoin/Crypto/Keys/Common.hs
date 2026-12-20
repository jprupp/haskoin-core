{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# OPTIONS_GHC -fno-warn-orphans #-}

-- |
-- Module      : Haskoin.Crypto.Keys.Common
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- ECDSA private and public key functions.
module Haskoin.Crypto.Keys.Common
  ( -- * Bitcoin Public & Private Keys
    PublicKey (..),
    PrivateKey (..),
    wrapPubKey,
    decodePubKey,
    derivePublicKey,
    wrapSecKey,
    decodeSecKey,
    fromMiniKey,
    tweakPubKey,
    tweakSecKey,

    -- ** Private Key Wallet Import Format (WIF)
    fromWif,
    toWif,

    -- ** Compressed public keys
    CompressedKey (..),
    toCompressed,
    fromCompressed,
  )
where

import Control.DeepSeq
import Control.Monad (guard, unless, (<=<))
import Crypto.Secp256k1
import Data.Aeson
  ( FromJSON,
    ToJSON (..),
    Value (String),
    parseJSON,
    withText,
  )
import Data.Aeson.Encoding (text)
import Data.Binary (Binary (..))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Hashable
import Data.Serialize (Serialize (..))
import Data.Text qualified as T
import GHC.Generics (Generic)
import Haskoin.Address.Base58
import Haskoin.Crypto.Hash
import Haskoin.Network.Data
import Haskoin.Util

-- | Elliptic curve public key type with expected serialized compression flag.
data PublicKey = PublicKey
  { point :: !PubKey,
    compress :: !Bool
  }
  deriving (Generic, Show, Read, Hashable, Eq, NFData)

instance ToJSON PublicKey where
  toJSON = String . encodeHex . runPutS . serialize

  toEncoding = hexEncoding . runPutL . serialize

instance FromJSON PublicKey where
  parseJSON =
    withText "PublicKey" $ \t -> do
      bs <- maybe (fail "Expected hex public key") return $ decodeHex t
      either fail return $ decodePubKey bs

instance Serial PublicKey where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  deserialize = do
    c <-
      lookAhead $
        getWord8 >>= \case
          0x02 -> return True
          0x03 -> return True
          0x04 -> return False
          _ -> fail "Not a public key"
    bs <- getByteString $ if c then 33 else 65
    case importPubKey bs of
      Nothing -> fail "Could not decode public key"
      Just k -> return $ PublicKey k c

  serialize pk =
    putByteString $ exportPubKey pk.compress pk.point

instance Binary PublicKey where
  put = serialize
  get = deserialize

instance Serialize PublicKey where
  put = serialize
  get = deserialize

-- | Wrap a public key from secp256k1 library adding information about compression.
wrapPubKey :: Bool -> PubKey -> PublicKey
wrapPubKey c p = PublicKey p c

-- | Decode a public key from bytes that must hold the key and nothing else:
-- 33 bytes starting with 0x02 or 0x03, or 65 bytes starting with 0x04. A key
-- pushed in a script, a witness or a PSBT record is the whole item, so use
-- this function, or 'decodeSerial', for those. 'deserialize' reads a key from the
-- start of a longer stream and leaves the rest.
--
-- A hybrid key, 65 bytes starting with 0x06 or 0x07, is refused. On Bitcoin,
-- consensus takes that form, but the relay rules of Bitcoin Core do not, and
-- no wallet makes one. On Bitcoin Cash consensus refuses it too: a signature
-- check of a key that is not compressed or uncompressed fails in every block
-- (@SCRIPT_VERIFY_STRICTENC@, one of the @MANDATORY_SCRIPT_VERIFY_FLAGS@ of
-- Bitcoin Cash Node). So this function reads the keys that a block of
-- Bitcoin Cash can hold, and 'importPubKey', which takes a hybrid key, reads
-- more.
decodePubKey :: ByteString -> Either String PublicKey
decodePubKey = runGetS $ do
  k <- deserialize
  done <- isEmpty
  unless done $ fail "Trailing bytes after public key"
  return k

-- | A public key that is written in its compressed form, 33 bytes: the only
-- form that a SegWit version 0 output and its spend take. BIP 143 makes a
-- witness spend of an uncompressed key non-standard, so Bitcoin Core does
-- not relay it (@SCRIPT_VERIFY_WITNESS_PUBKEYTYPE@), and coins sent to the
-- P2WPKH address of such a key could not be spent through the network. The
-- functions that make such an address from a key take this type, so an
-- uncompressed key there is a type error, not a 'Nothing' found at run time.
--
-- Every point of the curve has a compressed form, so the constructor is
-- total: wrap the 'PubKey' of an extended key, which is always compressed,
-- or of a secret key ('derivePubKey'). A t'PublicKey' whose flag is run-time
-- data, such as one decoded from bytes or derived from a WIF key, goes
-- through 'toCompressed', which refuses an uncompressed one: for a private
-- key, @'toCompressed' ('derivePublicKey' key)@. 'fromCompressed' gives the
-- t'PublicKey' back, to hash or serialize it.
--
-- Taproot keys are x-only and have no compression flag: they stay a
-- 'PubKey'. Data read from a script, a witness or a PSBT keeps the
-- t'PublicKey' it was written with, since a block may hold a SegWit spend
-- of an uncompressed key, and the signer may make one on purpose.
newtype CompressedKey = CompressedKey {point :: PubKey}
  deriving (Generic, Show, Read, Hashable, Eq, NFData)

-- | The compressed form of a public key, or 'Nothing' when the key is
-- written uncompressed. The point is the same either way, but the hash of
-- the key, and so its address, is not: the key is not turned into its
-- compressed form, since that would be the key of other coins.
toCompressed :: PublicKey -> Maybe CompressedKey
toCompressed pk = do
  guard pk.compress
  return (CompressedKey pk.point)

-- | The t'PublicKey' of a compressed key, with its flag set: it serializes
-- to the 33 bytes of the key, whose 'Haskoin.Address.pubKeyHash' is the
-- hash of its SegWit addresses.
fromCompressed :: CompressedKey -> PublicKey
fromCompressed ck = PublicKey ck.point True

-- | Derives a public key from a private key. This function will preserve
-- compression flag.
derivePublicKey :: PrivateKey -> PublicKey
derivePublicKey (PrivateKey d c) = PublicKey (derivePubKey d) c

-- | Tweak a public key.
tweakPubKey :: PubKey -> Hash256 -> Maybe PubKey
tweakPubKey p =
  tweakAddPubKey p <=< tweak . runPutS . serialize

-- | Elliptic curve private key type with expected public key compression
-- information. Compression information is stored in private key WIF formats and
-- needs to be preserved to generate the correct address from the corresponding
-- public key.
data PrivateKey = PrivateKey
  { key :: !SecKey,
    compress :: !Bool
  }
  deriving (Eq, Generic, NFData)

-- | The secret is not shown. A key that ends up in a log, an error message
-- or a REPL session must not give its coins away. There is no 'Read'
-- instance for the same reason: use 'toWif' and 'fromWif' to write a key
-- out and read it back.
--
-- The 'SecKey' inside is protected in the same way. Its 'Show' instance
-- comes from the secp256k1 binding and prints
-- @SecKey \<redacted\>@, so @show privateKey.key@ and a record of your own
-- that holds a 'SecKey' and derives 'Show' do not give the secret away
-- either. 'Read' still parses the hex of a 'SecKey', so it is not the inverse
-- of 'Show' for that type.
instance Show PrivateKey where
  showsPrec d p =
    showParen (d > 10) $
      showString "PrivateKey {key = <redacted>, compress = "
        . shows p.compress
        . showString "}"

instance Serial PrivateKey where
  serialize p = do
    putByteString p.key.get
    serialize p.compress
  deserialize = do
    bs <- getByteString 32
    c <- deserialize
    case decodeSecKey bs of
      Nothing -> fail "Secret key is zero or not below the curve order"
      Just k -> return PrivateKey {key = k, compress = c}

instance MarshalJSON (Network n) PrivateKey where
  marshalValue net = String . toWif net
  marshalEncoding net = text . toWif net
  unmarshalValue net =
    withText "PrivateKey" $
      maybe (fail "Could not decode WIF") return . fromWif net

-- | Wrap private key with corresponding public key compression flag.
wrapSecKey :: Bool -> SecKey -> PrivateKey
wrapSecKey c d = PrivateKey d c

-- | Build a secret key from its 32 big-endian bytes. Fails when there are not
-- 32 bytes, and when the value is zero or not below the curve order: a secret
-- key is a number from 1 to n-1. Every form of a private key in this library
-- is read through this function: WIF, mini keys, extended keys and the binary
-- form.
--
-- The checks are those of 'Crypto.Secp256k1.secKey', which this function
-- calls.
decodeSecKey :: ByteString -> Maybe SecKey
decodeSecKey = secKey

-- | Tweak a private key.
tweakSecKey :: SecKey -> Hash256 -> Maybe SecKey
tweakSecKey k =
  tweakAddSecKey k <=< tweak . runPutS . serialize

-- | Decode a Casascius mini private key, as the Bitcoin wiki describes the
-- format (<https://en.bitcoin.it/wiki/Mini_private_key_format>):
--
-- * 30 characters, or the 22 characters of the first series of coins, and
--   no other length: the page names no other, and its own code takes 30
-- * every character from the Base58 alphabet, the first one the letter @S@
-- * SHA-256 of the key followed by @?@ starts with a zero byte
--
-- The private key is SHA-256 of the mini key, and its public key is
-- uncompressed. A string that breaks one of these rules is not a mini key,
-- even when its check byte happens to be zero, which one string in 256 has.
fromMiniKey :: ByteString -> Maybe PrivateKey
fromMiniKey bs = do
  guard (BS.length bs `elem` [22, 30])
  guard (BS.take 1 bs == BS.singleton letterS)
  guard (BS.all (`BS.elem` base58Alphabet) bs)
  guard (BS.take 1 checkHash == BS.singleton 0x00)
  wrapSecKey False <$> (decodeSecKey . runPutS . serialize . sha256) bs
  where
    checkHash = runPutS $ serialize $ sha256 $ bs `BS.append` "?"
    letterS = 0x53
    base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

-- | Longest Base58 string a WIF can take. A WIF holds at most 38 bytes with
-- its checksum, which never need more than 52 digits because 58^52 is larger
-- than 256^38. Longer strings are rejected before decoding, since the time to
-- decode Base58 grows with the square of the length.
maxWifLength :: Int
maxWifLength = 52

-- | Decode private key from WIF (wallet import format) string. Fails on a
-- string of another network, of the wrong length, or holding a key that is
-- zero or not below the curve order.
--
-- The text must be the WIF and nothing else. White space around it is
-- refused, where Bitcoin Core skips it, so trim text that comes from a user,
-- such as a line of a file. A refusal cannot give a wrong key, and every
-- reader of Base58 text in this library refuses white space the same way.
fromWif :: Network n -> Base58 -> Maybe PrivateKey
fromWif net wif = do
  guard (T.length wif <= maxWifLength)
  bs <- decodeBase58Check wif
  (prefix, rest) <- BS.uncons bs
  -- Check that this is a private key
  guard (prefix == net.secretPrefix)
  case (BS.length rest, BS.unsnoc rest) of
    -- Uncompressed format
    (32, _) -> wrapSecKey False <$> decodeSecKey rest
    -- Compressed format: the key is followed by a 0x01 flag byte
    (33, Just (key, flag)) -> do
      guard $ flag == 0x01
      wrapSecKey True <$> decodeSecKey key
    -- Bad length
    _ -> Nothing

-- | Encode private key into a WIF string.
toWif :: Network n -> PrivateKey -> Base58
toWif net (PrivateKey k c) =
  encodeBase58Check . BS.cons net.secretPrefix $
    if c then k.get `BS.snoc` 0x01 else k.get
