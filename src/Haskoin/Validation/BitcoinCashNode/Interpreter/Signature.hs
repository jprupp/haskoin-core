{-# LANGUAGE ImportQualifiedPost #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Signature
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The rules on the form of signatures and public keys, and their
-- verification, as Bitcoin Cash Node 29.2.0 applies them: a port of
-- @sigencoding.cpp@, @bitfield.cpp@, and of the parts of @pubkey.cpp@ that
-- the interpreter calls (@ecdsa_signature_parse_der_lax@, @CheckLowS@,
-- @VerifyECDSA@, @VerifySchnorr@).
--
-- On Bitcoin Cash a signature of 64 bytes (65 with the hash type) is a
-- Schnorr signature and anything else is ECDSA. Without the flags of strict
-- encoding the node still verifies a signature that is not strict DER: it
-- reads it with the lax parser of Bitcoin Core, which this module ports,
-- since 'Haskoin.Crypto.Signature.decodeStrictSig' only reads strict DER.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Signature
  ( -- * Rules of form
    checkTransactionSignatureEncoding,
    checkTransactionECDSASignatureEncoding,
    checkTransactionSchnorrSignatureEncoding,
    checkDataSignatureEncoding,
    checkPubKeyEncoding,
    validPubKeySize,
    isValidDERSignatureEncoding,
    checkLowS,
    sigHashTypeOf,

    -- * Verification
    verifySignature,
    parseDerLax,

    -- * Field of bits of multisig
    decodeBitfield,
  )
where

import Crypto.Secp256k1 (compactSig, importCompactSig, importPubKey, normalizeSig, verifySig)
import Control.Monad (guard, when)
import Data.Bits (shiftL, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Maybe (isJust)
import Data.Word (Word32)
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Crypto.Signature (hashToMsg, verifyCashSchnorr)
import Haskoin.Util.Helpers (bsToInteger)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Error
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags

-- | The hash type of a signature: its last byte, or 0 for the empty
-- signature, as the node does (@GetHashType@ of
-- @src\/script\/sigencoding.h@ in Bitcoin Cash Node 29.2.0).
sigHashTypeOf :: ByteString -> Word32
sigHashTypeOf sig = maybe 0 (fromIntegral . snd) (B.unsnoc sig)

-- | Is the signature, without its hash type, in strict DER
-- (@IsValidDERSignatureEncoding@, BIP 66)?
isValidDERSignatureEncoding :: ByteString -> Bool
isValidDERSignatureEncoding sig = isJust $ do
  -- the checks of the node, in its order: once the lengths are checked,
  -- every byte read is inside the string, and a missing one fails the test
  let size = B.length sig
      byte = B.indexMaybe sig
  guard (size >= 8 && size <= 72)
  b0 <- byte 0
  guard (b0 == 0x30)
  b1 <- byte 1
  guard (fromIntegral b1 == size - 2)
  b2 <- byte 2
  guard (b2 == 0x02)
  lenR <- fromIntegral <$> byte 3
  guard (lenR /= (0 :: Int))
  b4 <- byte 4
  guard (b4 .&. 0x80 == 0)
  guard (lenR <= size - 7)
  when (lenR > 1 && b4 == 0) $ do
    b5 <- byte 5
    guard (b5 .&. 0x80 /= 0)
  let startS = lenR + 4
  sTag <- byte startS
  guard (sTag == 0x02)
  lenS <- fromIntegral <$> byte (startS + 1)
  guard (lenS /= (0 :: Int))
  s0 <- byte (startS + 2)
  guard (s0 .&. 0x80 == 0)
  guard (startS + lenS + 2 == size)
  when (lenS > 1 && s0 == 0) $ do
    s1 <- byte (startS + 3)
    guard (s1 .&. 0x80 /= 0)

-- | Read an ECDSA signature as loosely as Bitcoin Core does
-- (@ecdsa_signature_parse_der_lax@), to its 64 bytes of r and s. 'Nothing'
-- when it does not parse at all; a value of r or s of more than 32 bytes, or
-- not below the order of the curve, gives the signature of zeros, which
-- parses but never verifies.
parseDerLax :: ByteString -> Maybe ByteString
parseDerLax input = do
  pos1 <- tag 0x30 0
  pos2 <- seqLength pos1
  pos3 <- tag 0x02 pos2
  (rlen, rpos) <- intLength pos3
  let pos4 = rpos + rlen
  pos5 <- tag 0x02 pos4
  (slen, spos) <- intLength pos5
  let r = stripZeros (slice rpos rlen)
      s = stripZeros (slice spos slen)
  return $
    if B.length r > 32 || B.length s > 32 || bsToInteger r >= order || bsToInteger s >= order
      then B.replicate 64 0
      else pad r <> pad s
  where
    inputlen = B.length input
    slice from n = B.take n (B.drop from input)
    stripZeros = B.dropWhile (== 0)
    pad b = B.replicate (32 - B.length b) 0 <> b
    -- a position at the end of the input has no byte, which fails the parse
    tag t pos = case B.indexMaybe input pos of
      Just b | b == t -> Just (pos + 1)
      _ -> Nothing
    seqLength pos = B.indexMaybe input pos >>= seqLengthFrom pos
    seqLengthFrom pos lenbyte
      | lenbyte .&. 0x80 /= 0 =
          let n = fromIntegral (lenbyte - 0x80)
           in if n > inputlen - (pos + 1) then Nothing else Just (pos + 1 + n)
      | otherwise = Just (pos + 1)
    intLength pos = B.indexMaybe input pos >>= intLengthFrom pos
    intLengthFrom pos lenbyte
      | lenbyte .&. 0x80 /= 0 = do
          let n = fromIntegral (lenbyte - 0x80) :: Int
              start = pos + 1
          if n > inputlen - start
            then Nothing
            else do
              let zeros = B.length (B.takeWhile (== 0) (slice start n))
                  digits = slice (start + zeros) (n - zeros)
              if B.length digits >= 4
                then Nothing
                else do
                  let len = B.foldl' (\acc b -> acc `shiftL` 8 .|. fromIntegral b) 0 digits
                      dataPos = start + n
                  if len > inputlen - dataPos then Nothing else Just (len, dataPos)
      | otherwise =
          let len = fromIntegral lenbyte
              dataPos = pos + 1
           in if len > inputlen - dataPos then Nothing else Just (len, dataPos)

-- | The order of the curve.
order :: Integer
order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

-- | Is the S of an ECDSA signature at most half the order
-- (@CPubKey::CheckLowS@)? A signature that does not parse fails; one whose
-- values overflow reads as zeros, and passes.
checkLowS :: ByteString -> Bool
checkLowS sig = case parseDerLax sig of
  Nothing -> False
  Just rs -> bsToInteger (B.drop 32 rs) <= order `div` 2

-- | @CheckRawECDSASignatureEncoding@.
checkRawECDSA :: ScriptFlags -> ByteString -> Either ScriptError ()
checkRawECDSA flags sig
  | B.length sig == 64 = Left ErrSigBadLength
  | anyFlag [verifyDerSig, verifyLowS, verifyStrictEnc] && not (isValidDERSignatureEncoding sig) =
      Left ErrSigDer
  | hasFlag flags verifyLowS && not (checkLowS sig) = Left ErrSigHighS
  | otherwise = Right ()
  where
    anyFlag = any (hasFlag flags)

-- | @CheckRawSchnorrSignatureEncoding@.
checkRawSchnorr :: ScriptFlags -> ByteString -> Either ScriptError ()
checkRawSchnorr _ sig
  | B.length sig == 64 = Right ()
  | otherwise = Left ErrSigNonSchnorr

-- | @CheckRawSignatureEncoding@: 64 bytes is Schnorr, anything else ECDSA.
checkRaw :: ScriptFlags -> ByteString -> Either ScriptError ()
checkRaw flags sig
  | B.length sig == 64 = Right ()
  | otherwise = checkRawECDSA flags sig

-- | The rules on the signature of @OP_CHECKDATASIG@
-- (@CheckDataSignatureEncoding@): no hash type.
checkDataSignatureEncoding :: ScriptFlags -> ByteString -> Either ScriptError ()
checkDataSignatureEncoding flags sig
  | B.null sig = Right ()
  | otherwise = checkRaw flags sig

-- | @CheckSighashEncoding@.
checkSighashEncoding :: ScriptFlags -> ByteString -> Either ScriptError ()
checkSighashEncoding flags sig
  | not (hasFlag flags verifyStrictEnc) = Right ()
  | not defined = Left ErrSigHashtype
  | not forkEnabled && usesFork = Left ErrIllegalForkId
  | forkEnabled && not usesFork = Left ErrMustUseForkId
  | hasUtxos && (not (hasFlag flags enableTokens) || not usesFork || not forkEnabled || anyoneCanPay) =
      Left ErrSigHashtype
  | otherwise = Right ()
  where
    sh = sigHashTypeOf sig
    -- the hash type without the bits of FORKID, ANYONECANPAY and UTXOS
    defined = let b = sh .&. 0x1f in b >= 1 && b <= 3
    usesFork = sh .&. 0x40 /= 0
    hasUtxos = sh .&. 0x20 /= 0
    anyoneCanPay = sh .&. 0x80 /= 0
    forkEnabled = hasFlag flags enableSigHashForkId

-- | @CheckTransactionSignatureEncodingImpl@: the empty signature passes;
-- otherwise the rule on the signature without its hash type, then the
-- rules on the hash type.
checkTxSig ::
  (ScriptFlags -> ByteString -> Either ScriptError ()) ->
  ScriptFlags ->
  ByteString ->
  Either ScriptError ()
checkTxSig rule flags sig = case B.unsnoc sig of
  Nothing -> Right ()
  Just (body, _) -> rule flags body >> checkSighashEncoding flags sig

-- | The rules on a signature of @OP_CHECKSIG@
-- (@CheckTransactionSignatureEncoding@).
checkTransactionSignatureEncoding :: ScriptFlags -> ByteString -> Either ScriptError ()
checkTransactionSignatureEncoding = checkTxSig checkRaw

-- | The rules on a signature of the legacy @OP_CHECKMULTISIG@
-- (@CheckTransactionECDSASignatureEncoding@).
checkTransactionECDSASignatureEncoding :: ScriptFlags -> ByteString -> Either ScriptError ()
checkTransactionECDSASignatureEncoding = checkTxSig checkRawECDSA

-- | The rules on a signature of the Schnorr @OP_CHECKMULTISIG@
-- (@CheckTransactionSchnorrSignatureEncoding@).
checkTransactionSchnorrSignatureEncoding :: ScriptFlags -> ByteString -> Either ScriptError ()
checkTransactionSchnorrSignatureEncoding = checkTxSig checkRawSchnorr

-- | With 'verifyStrictEnc', a public key is compressed (33 bytes, 0x02 or
-- 0x03) or uncompressed (65 bytes, 0x04) (@CheckPubKeyEncoding@).
checkPubKeyEncoding :: ScriptFlags -> ByteString -> Either ScriptError ()
checkPubKeyEncoding flags pub
  | hasFlag flags verifyStrictEnc && not canonical = Left ErrPubkeyType
  | otherwise = Right ()
  where
    canonical = case B.uncons pub of
      Just (h, _)
        | B.length pub == 33 -> h == 0x02 || h == 0x03
        | B.length pub == 65 -> h == 0x04
      _ -> False

-- | Verify a signature, without hash type, of a digest
-- (@BaseSignatureChecker::VerifySignature@): Schnorr for 64 bytes, ECDSA
-- with the lax parser and a normalized S otherwise. The public key must
-- have the length its first byte announces (@CPubKey::IsValid@), hybrid
-- keys included, and be a point of the curve.
verifySignature :: ByteString -> ByteString -> Hash256 -> Bool
verifySignature sig pub digest
  | not (validPubKeySize pub) = False
  | otherwise = case importPubKey pub of
      Nothing -> False
      Just key
        | B.length sig == 64 -> verifyCashSchnorr key sig digest
        | otherwise -> case parseDerLax sig >>= compactSig >>= importCompactSig of
            Nothing -> False
            Just s -> verifySig key (normalizeSig s) (hashToMsg digest)

-- | Does the public key have the length its first byte announces
-- (@CPubKey::ValidSize@)? 33 bytes for 0x02 and 0x03, 65 for 0x04 and the
-- hybrid 0x06 and 0x07. The verifier of signatures and the template of
-- bare multisig of "Haskoin.Validation.BitcoinCashNode.Policy" both ask.
validPubKeySize :: ByteString -> Bool
validPubKeySize pub = case B.uncons pub of
  Just (h, _)
    | h == 2 || h == 3 -> B.length pub == 33
    | h == 4 || h == 6 || h == 7 -> B.length pub == 65
  _ -> False

-- | Read the dummy item of a Schnorr multisig as a field of bits, one for
-- each of the given number of keys (@DecodeBitfield@).
decodeBitfield :: ByteString -> Int -> Either ScriptError Word32
decodeBitfield bytes size
  | size > 32 = Left ErrInvalidBitfieldSize
  | B.length bytes /= (size + 7) `div` 8 = Left ErrInvalidBitfieldSize
  | field .&. mask /= field = Left ErrInvalidBitRange
  | otherwise = Right field
  where
    field = B.foldr (\b acc -> acc `shiftL` 8 .|. fromIntegral b) 0 bytes :: Word32
    mask = fromInteger ((1 `shiftL` size) - 1 :: Integer) :: Word32
