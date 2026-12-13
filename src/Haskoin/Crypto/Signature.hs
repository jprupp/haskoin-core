{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
-- The instances of 'Sig' are orphans on purpose: the type belongs to
-- secp256k1-haskell, and the classes to other packages that it does not know.
{-# OPTIONS_GHC -Wno-orphans #-}

-- |
-- Module      : Haskoin.Crypto.Signature
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- ECDSA signatures using secp256k1 curve, and the Schnorr signatures of
-- Bitcoin Cash, which 'verifyCashSchnorr' verifies. Uses functions from
-- upstream secp256k1 library.
module Haskoin.Crypto.Signature
  ( -- * Signatures
    signHash,
    hashToMsg,
    verifyHashSig,
    isCanonicalHalfOrder,
    decodeStrictSig,
    exportSig,

    -- * Schnorr signatures of Bitcoin Cash
    verifyCashSchnorr,
    isCashSchnorrLength,
  )
where

import Control.Monad (unless, when)
import Crypto.Secp256k1 hiding (sig)
import Crypto.Secp256k1.Internal.Base (Msg (..))
import Data.Aeson
import Data.Binary (Binary (..))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as L
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Maybe (catMaybes)
import Data.Serialize (Serialize (..))
import GHC.Num (integerToNatural)
import Haskoin.Crypto.Hash
import Haskoin.Util.Helpers
import Numeric (showHex)

-- | Convert 256-bit hash into a t'Msg' for signing or verification. A
-- 'Hash256' always has the 32 bytes of a message: its constructor is not
-- exported, and every function that makes one makes 32 bytes.
hashToMsg :: Hash256 -> Msg
hashToMsg = Msg . runPutS . serialize

-- | Sign a 256-bit hash using secp256k1 elliptic curve.
signHash :: SecKey -> Hash256 -> Sig
signHash k = signMsg k . hashToMsg

-- | Verify an ECDSA signature for a 256-bit hash.
--
-- A signature with a high s verifies like its low-S form: the s is brought
-- below half the curve order first, as libsecp256k1 asks. So 'True' does not
-- say that the s is low. Where a high s is refused, on Bitcoin Cash in every
-- block and on Bitcoin by the relay policy, check 'isCanonicalHalfOrder' as
-- well.
verifyHashSig :: Hash256 -> Sig -> PubKey -> Bool
verifyHashSig h s p = verifySig p (normalizeSig s) (hashToMsg h)

instance Serial Sig where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  deserialize = do
    l <- lookAhead $ do
      t <- getWord8
      -- 0x30 is DER sequence type
      unless (t == 0x30) $
        fail $
          "Bad DER identifier byte 0x" ++ showHex t ". Expecting 0x30"
      l <- getWord8
      when (l == 0x00) $ fail "Indeterminate form unsupported"
      when (l >= 0x80) $ fail "Multi-octect length not supported"
      return $ fromIntegral l
    bs <- getByteString $ l + 2
    case decodeStrictSig bs of
      Just s -> return s
      Nothing -> fail "Invalid signature"

  serialize s = putByteString $ exportSig s

instance Binary Sig where
  put = serialize
  get = deserialize

instance Serialize Sig where
  put = serialize
  get = deserialize

instance ToJSON Sig where
  toJSON = String . encodeHex . exportSig
  toEncoding = hexEncoding . L.fromStrict . exportSig

instance FromJSON Sig where
  -- Decoding applies the same rules as the binary form, 'decodeStrictSig'.
  -- The error message does not repeat the text. The text comes from outside
  -- and can be of any length.
  parseJSON =
    withText "Sig" $ \t ->
      case decodeHex t >>= decodeStrictSig of
        Nothing -> fail "Could not decode signature"
        Just s -> return s

-- | Is the s component at most half the curve order? This is the low-S rule
-- (@SCRIPT_VERIFY_LOW_S@), and the two chains give it another weight:
--
-- * On Bitcoin it is a rule of the relay policy, one of the standard flags
--   of Bitcoin Core. It is not a consensus rule, so a block may hold a
--   signature with a high s.
-- * On Bitcoin Cash it is a consensus rule, one of the
--   @MANDATORY_SCRIPT_VERIFY_FLAGS@ of Bitcoin Cash Node: no block holds an
--   ECDSA signature with a high s, and a node refuses a transaction with
--   one.
--
-- The decoders of this module do not apply the rule, and 'verifyHashSig'
-- does not tell a high s from a low one. Check it with this function where
-- the relay rules of Bitcoin matter, and always on Bitcoin Cash. 'signHash'
-- always makes a signature that passes.
isCanonicalHalfOrder :: Sig -> Bool
isCanonicalHalfOrder = isLowS

-- | Decode a signature from its strict DER encoding, the encoding that BIP 66
-- made a consensus rule (@IsValidSignatureEncoding@ in Bitcoin Core, without
-- the hash type byte).
--
-- A signature whose r or s is zero, or not below the curve order, is refused
-- as well. BIP 66 allows such an encoding, but the signature can never
-- verify. 'importSig' applies both rules.
--
-- A high s is accepted, since BIP 66 allows it and such signatures are in the
-- block chain of Bitcoin. Use 'isCanonicalHalfOrder' for the low-S rule: a
-- rule of the relay policy on Bitcoin, and a consensus rule on Bitcoin Cash,
-- where what this function reads is more than a block can hold.
--
-- On Bitcoin Cash the length matters too. A signature of 64 bytes is a
-- Schnorr signature there ('verifyCashSchnorr'), also when it is the strict
-- DER form of an ECDSA signature that verifies: this function reads it, and
-- no block of Bitcoin Cash holds it as an ECDSA signature. Check
-- 'isCashSchnorrLength' there. 'Haskoin.Script.SigHash.decodeTxSig' does.
decodeStrictSig :: ByteString -> Maybe Sig
decodeStrictSig = importSig

-- | Is the DER form of this ECDSA signature 64 bytes long? On Bitcoin Cash
-- a signature of that length is a Schnorr signature, whatever its bytes
-- (@IsSchnorrSig@ in Bitcoin Cash Node). The node verifies it as one in
-- @OP_CHECKSIG@, where an ECDSA signature fails, and takes no signature of
-- that length in a multisig that has no field of bits. So no block of
-- Bitcoin Cash holds such an ECDSA signature, and a node refuses a
-- transaction with one. On Bitcoin it is an ordinary signature.
--
-- The DER form has 6 bytes besides r and s, which mostly take 32 or 33
-- bytes each. Here they take 58 together. The specification of the Schnorr
-- signatures of Bitcoin Cash gives one chance in 2^49 that a signer makes
-- such a signature, but a computer makes one on purpose in a minute, with
-- a key of its own.
--
-- This is, with 'isCanonicalHalfOrder', what to check of a signature read
-- by 'decodeStrictSig' before it is verified for Bitcoin Cash.
-- 'Haskoin.Script.SigHash.decodeTxSig' refuses such a signature on a
-- network with a fork id, and 'Haskoin.Transaction.Builder.Sign.makeSignature'
-- does not hand one out there.
isCashSchnorrLength :: Sig -> Bool
isCashSchnorrLength = (== 64) . BS.length . exportSig

-- | Verify a Schnorr signature of Bitcoin Cash: 64 bytes, @r@ then @s@,
-- of a public key over a 32-byte digest. Any other length is 'False', also
-- when the bytes hold the numbers of a valid signature.
--
-- Bitcoin Cash has these in @OP_CHECKSIG@, where a signature of 64 bytes
-- and the hash type byte is one, and most of its wallets make them. They are not the Schnorr signatures of BIP 340,
-- which Taproot uses: the key is a full public key and not its x
-- coordinate, the challenge is a plain SHA-256 of @r@, the compressed
-- key and the digest, and @R@ is told from its negation by its y
-- coordinate being a square. libsecp256k1 has no function for them, so
-- this builds the check out of the operations it has on points:
--
-- > e = SHA-256(r || compressed P || m) mod n
-- > R = s*G - e*P
-- > valid when R is not at infinity, x(R) = r, and y(R) is a square mod p
--
-- This is the check of @secp256k1_schnorr_sig_verify@ in Bitcoin Cash
-- Node, and the tests hold it to the test vectors of that code. It only
-- verifies: nothing here is secret, so it is not written to run in
-- constant time.
verifyCashSchnorr :: PubKey -> ByteString -> Hash256 -> Bool
verifyCashSchnorr pub sig h
  | BS.length sig /= 64 = False
  | r >= fieldP || s >= orderN = False
  | otherwise = case combined of
      Nothing -> False
      Just point ->
        let (x, y) = BS.splitAt 32 (BS.drop 1 (exportPubKey False point))
         in bsToInteger x == r && isSquare (bsToInteger y)
  where
    (rBytes, sBytes) = BS.splitAt 32 sig
    r = bsToInteger rBytes
    s = bsToInteger sBytes
    digest = runPutS (serialize h)
    e = bsToInteger (runPutS (serialize (sha256 (rBytes <> exportPubKey True pub <> digest)))) `mod` orderN
    -- s*G, when s is not zero
    sG = derivePubKey <$> secKey (word256 s)
    -- -e*P, when e is not zero
    eP = tweak (word256 ((orderN - e) `mod` orderN)) >>= tweakMulPubKey pub
    -- their sum, which is nothing when it is the point at infinity
    combined = case catMaybes [sG, eP] of
      [] -> Nothing
      points -> combinePubKeys points
    -- Euler's criterion
    isSquare y = powMod y ((fieldP - 1) `div` 2) fieldP == 1
    -- every number written here is reduced modulo a positive one; a
    -- negative one is a broken invariant, not a number to take the
    -- absolute value of
    word256 n
      | n < 0 = error "verifyCashSchnorr: a negative number where every number is reduced modulo a positive one"
      | otherwise = let b = integerToBS (integerToNatural n) in BS.replicate (32 - BS.length b) 0 <> b
    fieldP = 2 ^ (256 :: Int) - 2 ^ (32 :: Int) - 977 :: Integer
    orderN = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 :: Integer
    powMod _ 0 _ = 1
    powMod b k m
      | even k = let half = powMod b (k `div` 2) m in half * half `mod` m
      | otherwise = b * powMod b (k - 1) m `mod` m
