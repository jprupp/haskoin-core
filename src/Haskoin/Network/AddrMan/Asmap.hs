{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.AddrMan.Asmap
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The map from IP addresses to autonomous systems that a node may be given
-- (@-asmap@), and its interpreter (@util\/asmap.cpp@).
--
-- Without a map, the address manager groups IPv4 addresses by their first
-- sixteen bits and IPv6 addresses by their first 32. That keeps an attacker
-- from filling the tables from one small range, but a large hosting company
-- holds many ranges: its addresses look diverse and are not. An asmap says
-- which autonomous system (the network of one operator on the Internet)
-- announces each address, and the manager then groups addresses by their
-- system instead (the defence against the Erebus attack).
--
-- The map is a compact program: a binary trie over the bits of the address,
-- written as instructions of variable length packed into bits, least
-- significant bit of each byte first. 'interpret' runs it for one address;
-- 'sanityCheck' runs every path of it once, so that a map that passes it
-- never makes 'interpret' fail. Both nodes read the same format and run the
-- same program; Bitcoin Core 32.1 keeps the bytes, Bitcoin Cash Node 29.2.0
-- unpacks them into bits first, which changes nothing but the
-- 'asmapVersion' that they write to @peers.dat@.
module Haskoin.Network.AddrMan.Asmap
  ( Asmap,
    asmapBytes,
    mkAsmap,
    interpret,
    sanityCheck,
    asmapVersion,
  )
where

import Control.DeepSeq (NFData)
import Crypto.Hash (Digest, SHA256, hash)
import Data.Bits (shiftL, shiftR, testBit, (.&.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Word (Word32, Word8)
import GHC.Generics (Generic)
import Haskoin.Network.AddrMan.Serial (putCompactSize, toStrict)
import Haskoin.Network.Data (ChainFamily (..))

-- | A map that passed 'sanityCheck' for addresses of 128 bits.
newtype Asmap = Asmap ByteString
  deriving (Eq, Show, Generic, NFData)

-- | The bytes of a map, as the file holds them.
asmapBytes :: Asmap -> ByteString
asmapBytes (Asmap bs) = bs

-- | A map from the bytes of an asmap file (@DecodeAsmap@), if it passes
-- 'sanityCheck' for 128 bits (@CheckStandardAsmap@). The nodes ignore a file
-- that fails, and run without a map. An empty file is no map either.
mkAsmap :: ByteString -> Maybe Asmap
mkAsmap bs
  | not (B.null bs) && sanityCheck bs 128 = Just (Asmap bs)
  | otherwise = Nothing

-- | The version of a map, written to @peers.dat@ so that a node given
-- another map knows to put the addresses back into buckets. Zeros without
-- a map. Bitcoin Core 32.1 takes the SHA-256 of the bytes
-- (@AsmapVersion@); Bitcoin Cash Node 29.2.0 the double SHA-256 of the bits
-- written as a vector of booleans (@SerializeHash(m_asmap)@: a
-- @CompactSize@ count of bits, then one byte for each bit).
asmapVersion :: ChainFamily -> Maybe Asmap -> ByteString
asmapVersion _ Nothing = B.replicate 32 0
asmapVersion Bitcoin (Just (Asmap bs)) = BA.convert (hash bs :: Digest SHA256)
asmapVersion BitcoinCash (Just (Asmap bs)) =
  let bits = B.pack [if testBit b i then 1 else 0 | b <- B.unpack bs, i <- [0 .. 7]]
      ser = toStrict (putCompactSize (fromIntegral (B.length bits))) <> bits
      once = BA.convert (hash ser :: Digest SHA256) :: ByteString
   in BA.convert (hash once :: Digest SHA256)

invalid :: Word32
invalid = 0xFFFFFFFF

bitLE :: ByteString -> Int -> Bool
bitLE bs pos = testBit (B.index bs (pos `shiftR` 3)) (pos .&. 7)

bitBE :: ByteString -> Int -> Bool
bitBE bs pos = testBit (B.index bs (pos `shiftR` 3)) (7 - (pos .&. 7))

-- | @DecodeBits@: a number of the variable-length code of the map.
decodeBits :: ByteString -> Int -> Word32 -> [Word8] -> (Word32, Int)
decodeBits asmap pos0 minval sizes0 = go pos0 minval sizes0
  where
    endpos = B.length asmap * 8
    go pos val (s : rest) =
      let lastClass = null rest
       in if not lastClass && pos >= endpos
            then (invalid, pos)
            else
              let (bit, pos') = if lastClass then (False, pos) else (bitLE asmap pos, pos + 1)
               in if bit
                    then go pos' (val + (1 `shiftL` fromIntegral s)) rest
                    else mantissa pos' val (fromIntegral s) 0
    go pos _ [] = (invalid, pos)
    mantissa pos val s b
      | b >= s = (val, pos)
      | pos >= endpos = (invalid, pos)
      | otherwise =
          let v = if bitLE asmap pos then 1 `shiftL` (s - 1 - b) else 0
           in mantissa (pos + 1) (val + v) s (b + 1)

data Instr = Return | Jump | Match | Default | Bad
  deriving (Eq)

decodeType :: ByteString -> Int -> (Instr, Int)
decodeType asmap pos =
  let (v, p) = decodeBits asmap pos 0 [0, 0, 1]
   in ( case v of
          0 -> Return
          1 -> Jump
          2 -> Match
          3 -> Default
          _ -> Bad,
        p
      )

decodeASN, decodeMatch, decodeJump :: ByteString -> Int -> (Word32, Int)
decodeASN asmap pos = decodeBits asmap pos 1 [15 .. 24]
decodeMatch asmap pos = decodeBits asmap pos 2 [1 .. 8]
decodeJump asmap pos = decodeBits asmap pos 17 [5 .. 30]

bitWidth :: Word32 -> Int
bitWidth 0 = 0
bitWidth w = 1 + bitWidth (w `shiftR` 1)

-- | The autonomous system of an address of sixteen bytes (@Interpret@): 0
-- where the map has none. 'Nothing' where the program of the map ends
-- without an answer, which the node asserts never happens: it cannot for a
-- map of 'mkAsmap'.
interpret :: Asmap -> ByteString -> Maybe Word32
interpret (Asmap asmap) ip = run 0 0 0
  where
    endpos = B.length asmap * 8
    ipEnd = B.length ip * 8
    run pos ipBit dflt
      | pos >= endpos = Nothing
      | otherwise = case decodeType asmap pos of
          (Return, p) ->
            let (asn, _) = decodeASN asmap p
             in if asn == invalid then Nothing else Just asn
          (Jump, p) ->
            let (jump, p') = decodeJump asmap p
             in if
                  | jump == invalid -> Nothing
                  | ipBit == ipEnd -> Nothing
                  | fromIntegral jump >= endpos - p' -> Nothing
                  | bitBE ip ipBit -> run (p' + fromIntegral jump) (ipBit + 1) dflt
                  | otherwise -> run p' (ipBit + 1) dflt
          (Match, p) ->
            let (m, p') = decodeMatch asmap p
                len = bitWidth m - 1
             in if
                  | m == invalid -> Nothing
                  | ipEnd - ipBit < len -> Nothing
                  | otherwise -> matchBits m len 0 p' ipBit dflt
          (Default, p) ->
            let (asn, p') = decodeASN asmap p
             in if asn == invalid then Nothing else run p' ipBit asn
          (Bad, _) -> Nothing
    matchBits m len b p ipBit dflt
      | b >= len = run p ipBit dflt
      | bitBE ip ipBit /= testBit m (len - 1 - b) = Just dflt
      | otherwise = matchBits m len (b + 1) p (ipBit + 1) dflt

-- | Whether every path of the map ends well for inputs of @bits@ bits
-- (@SanityCheckAsmap@): no jump out of range or into another instruction,
-- no unreachable code, no instruction that could be shorter, and at most
-- seven bits of zero padding at the end.
sanityCheck :: ByteString -> Int -> Bool
sanityCheck asmap bits0 = go 0 [] Jump False bits0
  where
    endpos = B.length asmap * 8
    -- jumps: targets yet to reach, the nearest first, with the bits left
    go :: Int -> [(Int, Int)] -> Instr -> Bool -> Int -> Bool
    go pos jumps prev hadIncomplete bits
      | pos == endpos = False
      | otherwise = case jumps of
          ((target, _) : _) | pos >= target -> False
          _ -> case decodeType asmap pos of
            (Return, p) ->
              if prev == Default
                then False
                else
                  let (asn, p') = decodeASN asmap p
                   in if
                        | asn == invalid -> False
                        | otherwise -> case jumps of
                            [] ->
                              endpos - p' <= 7 && all (not . bitLE asmap) [p' .. endpos - 1]
                            ((target, left) : rest) ->
                              p' == target && go p' rest Jump hadIncomplete left
            (Jump, p) ->
              let (jump, p') = decodeJump asmap p
                  target = p' + fromIntegral jump
               in if
                    | jump == invalid -> False
                    | fromIntegral jump > endpos - p' -> False
                    | bits == 0 -> False
                    | otherwise -> case jumps of
                        ((t, _) : _) | target >= t -> False
                        _ -> go p' ((target, bits - 1) : jumps) Jump hadIncomplete (bits - 1)
            (Match, p) ->
              let (m, p') = decodeMatch asmap p
                  len = bitWidth m - 1
                  had = prev == Match && hadIncomplete
               in if
                    | m == invalid -> False
                    | len < 8 && had -> False
                    | bits < len -> False
                    | otherwise -> go p' jumps Match (len < 8) (bits - len)
            (Default, p) ->
              if prev == Default
                then False
                else
                  let (asn, p') = decodeASN asmap p
                   in asn /= invalid && go p' jumps Default hadIncomplete bits
            (Bad, _) -> False
