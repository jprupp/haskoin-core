{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MonoLocalBinds #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- |
-- Module      : IndexerAddressText
-- Description : The address encoder of haskoin-indexer, as a reference
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
--
-- The encoder of @Haskoin.Indexer.Web.AddressText@ of haskoin-indexer
-- (master b92a4f0), copied unchanged into the benchmarks, to time it on the
-- same machine and the same addresses as 'addrToText'. Only its types are
-- those of this library: a typed network, a total 'addrToText', and the
-- SHA-256 kernel of this library in place of the kernel of the indexer,
-- which is the same C code. Its fallback is 'addrToText', as in the indexer:
-- it writes CashAddr through haskoin-core.
module IndexerAddressText
  ( addressText,
    addressJsonBytes,
  )
where

import Control.Monad (when)
import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder (toLazyByteString)
import Data.ByteString.Builder.Prim (primBounded)
import Data.ByteString.Builder.Prim.Internal (BoundedPrim, boundedPrim, runB, sizeBound)
import Data.ByteString.Internal qualified as BI
import Data.ByteString.Lazy qualified as L
import Data.ByteString.Short (ShortByteString)
import Data.ByteString.Short qualified as SBS
import Data.ByteString.Unsafe qualified as BU
import Data.Maybe (isJust)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Data.Word (Word32, Word64, Word8)
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Ptr (Ptr, minusPtr, plusPtr)
import Foreign.Storable (peekElemOff, pokeByteOff, pokeElemOff)
import Haskoin
import Haskoin.Crypto.Hash.Kernel (doubleSha256)

addressText :: forall n. (KnownNetwork n) => Address n -> ByteString
addressText address = case formOf address of
  Written form -> L.toStrict (toLazyByteString (primBounded (formPrim False) form))
  Other -> encodeUtf8 (addrToText address)

addressJsonBytes :: forall n. (KnownNetwork n) => Address n -> ByteString
addressJsonBytes address = case formOf address of
  Written form -> BI.unsafeCreateUptoN (sizeBound prim) $ \start -> (`minusPtr` start) <$> runB prim form start
  Other -> "\"" <> encodeUtf8 (addrToText address) <> "\""
  where
    prim = formPrim True

data Form = Written !Written | Other

data Written
  = Base58 !Word8 !ShortByteString
  | SegWit !ByteString !Word8 !ShortByteString

formOf :: forall n. (KnownNetwork n) => Address n -> Form
formOf address
  | isJust net.cashAddrPrefix = Other
  | otherwise = case address of
      PubKeyAddress h -> Written (Base58 net.addrPrefix h.get)
      ScriptAddress h -> Written (Base58 net.scriptPrefix h.get)
      WitnessPubKeyAddress h -> segWit 0 h.get
      WitnessScriptAddress h -> segWit 0 h.get
      WitnessAddress version program -> segWit version (SBS.toShort program)
      _ -> Other
  where
    net = network :: Network n
    segWit version program = case net.bech32Prefix of
      Just hrp
        | plainPart hrp,
          version <= 16,
          if version == 0
            then SBS.length program `elem` [20, 32]
            else SBS.length program >= 2 && SBS.length program <= 40,
          T.length hrp + 1 + (1 + groupsOf program) + 6 <= 90 ->
            Written (SegWit (encodeUtf8 hrp) version program)
      _ -> Other
    plainPart hrp = not (T.null hrp) && T.all (\c -> c >= '!' && c <= '~' && not (c >= 'A' && c <= 'Z')) hrp

groupsOf :: ShortByteString -> Int
groupsOf bytes = (SBS.length bytes * 8 + 4) `div` 5

formPrim :: Bool -> BoundedPrim Written
formPrim quoted = boundedPrim 92 $ \form start -> do
  let quote at = if quoted then pokeByteOff at 0 (34 :: Word8) >> pure (at `plusPtr` 1) else pure at
  begin <- quote start
  end <- case form of
    Base58 version hash -> pokeBase58 (base58Check version hash) begin
    SegWit hrp version program -> pokeSegWit hrp version program begin
  quote end

base58Check :: Word8 -> ShortByteString -> ByteString
base58Check version hash = payload <> B.take 4 (doubleSha256 payload)
  where
    payload = B.cons version (SBS.fromShort hash)

pokeBase58 :: ByteString -> Ptr Word8 -> IO (Ptr Word8)
pokeBase58 bytes out = do
  ones 0
  allocaBytes (8 * (2 + (size - zeros) `div` 3)) $ \limbs -> do
    count <- pieces limbs zeros (zeros + first) 0
    digits limbs count (out `plusPtr` zeros)
  where
    size = B.length bytes
    zeros = B.length (B.takeWhile (== 0) bytes)
    ones i = when (i < zeros) (pokeByteOff out i (49 :: Word8) >> ones (i + 1))
    first = let left = (size - zeros) `mod` 4 in if left == 0 then 4 else left
    pieces :: Ptr Word64 -> Int -> Int -> Int -> IO Int
    pieces limbs start end count
      | start >= size = pure count
      | otherwise = addPiece limbs (8 * (end - start)) (bigEndian start end) 0 count >>= pieces limbs end (end + 4)
    bigEndian start end = go start 0
      where
        go i acc
          | i < end = go (i + 1) (acc `shiftL` 8 .|. fromIntegral (BU.unsafeIndex bytes i))
          | otherwise = acc
    addPiece :: Ptr Word64 -> Int -> Word64 -> Int -> Int -> IO Int
    addPiece limbs shift carry i count
      | i < count = do
          limb <- peekElemOff limbs i
          let (next, low) = (limb `shiftL` shift + carry) `quotRem` limbBase
          pokeElemOff limbs i low
          addPiece limbs shift next (i + 1) count
      | carry > 0 = do
          let (next, low) = carry `quotRem` limbBase
          pokeElemOff limbs i low
          addPiece limbs shift next (i + 1) count
      | otherwise = pure i
    digits :: Ptr Word64 -> Int -> Ptr Word8 -> IO (Ptr Word8)
    digits limbs count at
      | count == 0 = pure at
      | otherwise = do
          top <- fromIntegral <$> peekElemOff limbs (count - 1)
          let width = length (takeWhile (<= top) [58, 3364, 195112, 11316496]) + 1
          pokeDigits width top at
          rest (count - 2) (at `plusPtr` width)
      where
        rest i place
          | i < 0 = pure place
          | otherwise = do
              limb <- peekElemOff limbs i
              pokeDigits 5 (fromIntegral limb) place
              rest (i - 1) (place `plusPtr` 5)

limbBase :: Word64
limbBase = 656356768

pokeDigits :: Int -> Word32 -> Ptr Word8 -> IO ()
pokeDigits width number at = go (width - 1) number
  where
    go i n
      | i < 0 = pure ()
      | otherwise = do
          let (q, r) = divMod58 n
          pokeByteOff at i (BU.unsafeIndex base58Alphabet (fromIntegral r))
          go (i - 1) q

divMod58 :: Word32 -> (Word32, Word32)
divMod58 x = (q, x - 58 * q)
  where
    q = fromIntegral ((fromIntegral x * 2369637129 :: Word64) `shiftR` 37)

base58Alphabet :: ByteString
base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

pokeSegWit :: ByteString -> Word8 -> ShortByteString -> Ptr Word8 -> IO (Ptr Word8)
pokeSegWit hrp version program out = do
  mapM_ (\i -> pokeByteOff out i (BU.unsafeIndex hrp i)) [0 .. B.length hrp - 1]
  pokeByteOff out (B.length hrp) (49 :: Word8)
  let first = out `plusPtr` (B.length hrp + 1)
      start =
        B.foldl'
          (\c b -> step c (fromIntegral (b .&. 31)))
          (step (B.foldl' (\c b -> step c (fromIntegral (b `shiftR` 5))) 1 hrp) 0)
          hrp
  pokeByteOff first 0 (charOf (fromIntegral version))
  (checksum, end) <- groups (step start (fromIntegral version)) (first `plusPtr` 1) 0 0 0
  let final = foldl step checksum [0, 0, 0, 0, 0, 0] `xor` constant
  mapM_ (\i -> pokeByteOff end i (charOf ((final `shiftR` (5 * (5 - i))) .&. 31))) [0 .. 5]
  pure (end `plusPtr` 6)
  where
    constant = if version == 0 then 1 else 0x2bc830a3
    count = SBS.length program
    groups :: Word -> Ptr Word8 -> Int -> Word -> Int -> IO (Word, Ptr Word8)
    groups checksum at i acc bits
      | bits >= 5 = do
          let w = (acc `shiftR` (bits - 5)) .&. 31
          pokeByteOff at 0 (charOf w)
          groups (step checksum w) (at `plusPtr` 1) i acc (bits - 5)
      | i < count =
          groups checksum at (i + 1) ((acc `shiftL` 8 .|. fromIntegral (SBS.index program i)) .&. 0xfff) (bits + 8)
      | bits > 0 = do
          let w = (acc `shiftL` (5 - bits)) .&. 31
          pokeByteOff at 0 (charOf w)
          pure (step checksum w, at `plusPtr` 1)
      | otherwise = pure (checksum, at)

charOf :: Word -> Word8
charOf w = BU.unsafeIndex "qpzry9x8gf2tvdw0s3jn54khce6mua7l" (fromIntegral w)

step :: Word -> Word -> Word
step checksum value =
  shifted
    `xor` (0x3b6a57b2 .&. mask 0)
    `xor` (0x26508e6d .&. mask 1)
    `xor` (0x1ea119fa .&. mask 2)
    `xor` (0x3d4233dd .&. mask 3)
    `xor` (0x2a1462b3 .&. mask 4)
  where
    top = checksum `shiftR` 25
    shifted = ((checksum .&. 0x1ffffff) `shiftL` 5) `xor` value
    mask :: Int -> Word
    mask i = negate ((top `shiftR` i) .&. 1)
