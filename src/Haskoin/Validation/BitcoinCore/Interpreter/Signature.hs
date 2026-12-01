{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE ImportQualifiedPost #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter.Signature
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The checks of signatures and public keys of the interpreter of Bitcoin
-- Core: the rules on their encoding (@IsValidSignatureEncoding@,
-- @IsLowDERSignature@, @IsDefinedHashtypeSignature@,
-- @CheckSignatureEncoding@, @CheckPubKeyEncoding@ of
-- @script\/interpreter.cpp@), and the verification of an ECDSA signature
-- as @CPubKey::Verify@ of @pubkey.cpp@ does it.
--
-- = Why a parser of its own
--
-- A signature that breaks strict DER is valid in a block when the flag
-- @DERSIG@ is off, which the test vectors of the node do, and it was valid
-- in every block before BIP 66. The node reads such a signature with a
-- lax parser of its own (@ecdsa_signature_parse_der_lax@), which takes
-- lengths of several bytes, skips the length of the sequence, and turns a
-- value too large into a signature that never verifies instead of a
-- failure. 'Haskoin.Crypto.Signature.decodeStrictSig' reads strict DER
-- only, which would refuse a spend that a node takes. So this module ports
-- the lax parser, and hands libsecp256k1 the compact form of what it
-- reads, as the node does.
module Haskoin.Validation.BitcoinCore.Interpreter.Signature
  ( -- * Versions of signatures
    SigVersion (..),

    -- * Encoding rules
    checkSignatureEncoding,
    checkPubKeyEncoding,
    isValidSignatureEncoding,
    isDefinedHashtypeSignature,
    isCompressedOrUncompressedPubKey,
    isCompressedPubKey,

    -- * ECDSA
    parseDerLax,
    checkLowS,
    verifyEcdsa,
    isValidPubKeySize,
  )
where

import Crypto.Secp256k1
  ( compactSig,
    importCompactSig,
    importPubKey,
    msg,
    normalizeSig,
    verifySig,
  )
import Data.Bits (shiftL, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Maybe (fromMaybe)
import Data.Word (Word8)
import Haskoin.Validation.BitcoinCore.Interpreter.Error (ScriptError (..))
import Haskoin.Validation.BitcoinCore.Interpreter.Flags

-- | Which rules a signature is checked and hashed under: @SigVersion@ of
-- @script\/interpreter.h@.
data SigVersion
  = -- | bare scripts and the redeem scripts of P2SH
    SigBase
  | -- | witness version 0: P2WPKH and P2WSH (BIP 141 and 143)
    SigWitnessV0
  | -- | the key path of a Taproot output (BIP 341). No script runs.
    SigTaproot
  | -- | a tapscript, the script path of a Taproot output with leaf version
    -- @0xc0@ (BIP 342)
    SigTapscript
  deriving (Eq, Ord, Show, Read, Enum, Bounded)

-- | The byte at a position, or zero past the end. Every read of the
-- functions below is guarded by a test of the length first, as in the
-- node, so the zero is never used; it only keeps the function total.
at :: ByteString -> Int -> Word8
at bytes i = fromMaybe 0 (B.indexMaybe bytes i)

-- | @IsValidSignatureEncoding@: strict DER (BIP 66), followed by one byte
-- of hash type. The checks are those of the node, in its order.
isValidSignatureEncoding :: ByteString -> Bool
isValidSignatureEncoding sig =
  and
    [ size >= 9,
      size <= 73,
      at sig 0 == 0x30,
      fromIntegral (at sig 1) == size - 3,
      5 + lenR < size,
      lenR + lenS + 7 == size,
      at sig 2 == 0x02,
      lenR /= 0,
      at sig 4 .&. 0x80 == 0,
      not (lenR > 1 && at sig 4 == 0x00 && at sig 5 .&. 0x80 == 0),
      at sig (lenR + 4) == 0x02,
      lenS /= 0,
      at sig (lenR + 6) .&. 0x80 == 0,
      not (lenS > 1 && at sig (lenR + 6) == 0x00 && at sig (lenR + 7) .&. 0x80 == 0)
    ]
  where
    -- 'and' stops at the first false, so lenS is read only once 5 + lenR
    -- is known to be inside the signature
    size = B.length sig
    lenR = fromIntegral (at sig 3) :: Int
    lenS = fromIntegral (at sig (5 + lenR)) :: Int

-- | @IsDefinedHashtypeSignature@: the last byte, without
-- @SIGHASH_ANYONECANPAY@, is @ALL@, @NONE@ or @SINGLE@.
isDefinedHashtypeSignature :: ByteString -> Bool
isDefinedHashtypeSignature sig = case B.unsnoc sig of
  Nothing -> False
  Just (_, hashType) ->
    let base = hashType .&. 0x7f
     in base >= 1 && base <= 3

-- | @CheckSignatureEncoding@: the encoding rules that the flags turn on, for
-- a signature with its hash type byte. The empty signature passes: it is
-- the way to give a signature that fails.
checkSignatureEncoding :: ScriptFlags -> ByteString -> Either ScriptError ()
checkSignatureEncoding flags sig
  | B.null sig = Right ()
  | strictDer && not (isValidSignatureEncoding sig) = Left ErrSigDer
  | hasFlag VerifyLowS flags = isLowDERSignature sig >> hashType
  | otherwise = hashType
  where
    strictDer = any (`hasFlag` flags) [VerifyDerSig, VerifyLowS, VerifyStrictEnc]
    hashType
      | hasFlag VerifyStrictEnc flags && not (isDefinedHashtypeSignature sig) = Left ErrSigHashType
      | otherwise = Right ()

-- | @IsLowDERSignature@: strict DER, and an S at most half the order of the
-- curve.
isLowDERSignature :: ByteString -> Either ScriptError ()
isLowDERSignature sig
  | not (isValidSignatureEncoding sig) = Left ErrSigDer
  | not (checkLowS (B.take (B.length sig - 1) sig)) = Left ErrSigHighS
  | otherwise = Right ()

-- | @IsCompressedOrUncompressedPubKey@: 33 bytes starting with 2 or 3, or
-- 65 bytes starting with 4.
isCompressedOrUncompressedPubKey :: ByteString -> Bool
isCompressedOrUncompressedPubKey key = case B.uncons key of
  _ | B.length key < 33 -> False
  Just (0x04, _) -> B.length key == 65
  Just (p, _) | p == 0x02 || p == 0x03 -> B.length key == 33
  _ -> False

-- | @IsCompressedPubKey@: 33 bytes starting with 2 or 3.
isCompressedPubKey :: ByteString -> Bool
isCompressedPubKey key =
  B.length key == 33 && (at key 0 == 0x02 || at key 0 == 0x03)

-- | @CheckPubKeyEncoding@: the encoding rules that the flags turn on for a
-- public key under a signature version.
checkPubKeyEncoding :: ScriptFlags -> SigVersion -> ByteString -> Either ScriptError ()
checkPubKeyEncoding flags sigVersion key
  | hasFlag VerifyStrictEnc flags && not (isCompressedOrUncompressedPubKey key) = Left ErrPubKeyType
  | hasFlag VerifyWitnessPubKeyType flags
      && sigVersion == SigWitnessV0
      && not (isCompressedPubKey key) =
      Left ErrWitnessPubKeyType
  | otherwise = Right ()

-- | @CPubKey::IsValid@ after @CPubKey(vch)@: the length that the first
-- byte asks for (33 for 2 and 3, 65 for 4, 6 and 7, the last two being the
-- hybrid keys), and nothing else.
isValidPubKeySize :: ByteString -> Bool
isValidPubKeySize key = case B.uncons key of
  Just (p, _)
    | p == 0x02 || p == 0x03 -> B.length key == 33
    | p == 0x04 || p == 0x06 || p == 0x07 -> B.length key == 65
  _ -> False

-- | The order of the curve, big-endian.
curveOrder :: ByteString
curveOrder =
  B.pack
    [ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
      0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
      0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41
    ]

-- | Half the order of the curve, rounded down, big-endian.
halfOrder :: ByteString
halfOrder =
  B.pack
    [ 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
      0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0
    ]

-- | @ecdsa_signature_parse_der_lax@ of @pubkey.cpp@, followed by the
-- parsing of the compact form: 'Nothing' when the node fails to parse,
-- otherwise R and S as 32 bytes each, big-endian. A value of more than 32
-- bytes, or not below the order of the curve, gives zero for both, as the
-- node does: a signature that parses and never verifies.
--
-- The signature is without its hash type byte.
parseDerLax :: ByteString -> Maybe (ByteString, ByteString)
parseDerLax input = do
  -- Sequence tag byte, and its length, which is skipped
  pos1 <- tag 0x30 0
  pos2 <- seqLength pos1
  -- R
  pos3 <- tag 0x02 pos2
  (rpos, rlen) <- intLength pos3
  -- S
  pos4 <- tag 0x02 (rpos + rlen)
  (spos, slen) <- intLength pos4
  let r = stripZeros rpos rlen
      s = stripZeros spos slen
  return $ case (pad32 r, pad32 s) of
    (Just r32, Just s32)
      | r32 < curveOrder && s32 < curveOrder -> (r32, s32)
    _ -> (zeros, zeros)
  where
    inputLen = B.length input
    zeros = B.replicate 32 0
    tag t pos
      | pos == inputLen || at input pos /= t = Nothing
      | otherwise = Just (pos + 1)
    seqLength pos
      | pos == inputLen = Nothing
      | lenByte .&. 0x80 /= 0 =
          let n = lenByte - 0x80
           in if n > inputLen - (pos + 1) then Nothing else Just (pos + 1 + n)
      | otherwise = Just (pos + 1)
      where
        lenByte = fromIntegral (at input pos) :: Int
    -- The position of the value and its length
    intLength pos
      | pos == inputLen = Nothing
      | lenByte .&. 0x80 /= 0 = do
          let n = lenByte - 0x80
          if n > inputLen - (pos + 1) then Nothing else Just ()
          -- Leading zeros of the length are skipped
          let zerosOfLength = B.length (B.takeWhile (== 0) (B.take n (B.drop (pos + 1) input)))
              n' = n - zerosOfLength
              start = pos + 1 + zerosOfLength
          if n' >= 4 then Nothing else Just ()
          let len = B.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) 0 (B.take n' (B.drop start input))
              valuePos = start + n'
          if len > inputLen - valuePos then Nothing else Just (valuePos, len)
      | otherwise =
          let valuePos = pos + 1
           in if lenByte > inputLen - valuePos then Nothing else Just (valuePos, lenByte)
      where
        lenByte = fromIntegral (at input pos) :: Int
    stripZeros pos len = B.dropWhile (== 0) (B.take len (B.drop pos input))
    pad32 v
      | B.length v > 32 = Nothing
      | otherwise = Just (B.replicate (32 - B.length v) 0 <> v)

-- | @CPubKey::CheckLowS@: the signature, without its hash type byte,
-- parses with 'parseDerLax' and its S is not above half the order. A
-- signature whose values were too large parses as zero, which is low.
checkLowS :: ByteString -> Bool
checkLowS sig = case parseDerLax sig of
  Nothing -> False
  Just (_, s) -> s <= halfOrder

-- | @CPubKey::Verify@: whether an ECDSA signature, without its hash type
-- byte, signs a digest of 32 bytes for a public key. The key must have the
-- length its first byte asks for and be a point of the curve (hybrid keys
-- included, as libsecp256k1 reads them); the signature is read with
-- 'parseDerLax', and its S brought low before it is verified, since the
-- node does not require a low S in a block.
verifyEcdsa :: ByteString -> ByteString -> ByteString -> Bool
verifyEcdsa sig key digest = fromMaybe False $ do
  if isValidPubKeySize key then Just () else Nothing
  pub <- importPubKey key
  (r, s) <- parseDerLax sig
  compact <- compactSig (r <> s)
  parsed <- importCompactSig compact
  m <- msg digest
  return (verifySig pub (normalizeSig parsed) m)
