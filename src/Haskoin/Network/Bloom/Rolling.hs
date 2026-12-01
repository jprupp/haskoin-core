{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Bloom.Rolling
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The rolling Bloom filter of the reference nodes (@CRollingBloomFilter@ of
-- @bloom.cpp@), a port of the class as Bitcoin Cash Node 29.2.0 has it. It
-- is the same class in Bitcoin Core: both nodes use it to remember, at a
-- fixed memory cost, the last few thousand transactions they refused
-- (@recentRejects@), the double-spend proofs they refused, and the
-- inventory a peer already knows.
--
-- A rolling filter remembers at least the last @n@ entries inserted, and
-- forgets older ones in batches: it keeps three generations of half of @n@
-- entries each, two bits per position telling which generation set it,
-- and wipes the oldest generation when a new one starts. An answer of
-- 'False' from 'rollingContains' is certain; 'True' may be a false positive
-- at about the rate asked for. Unlike a BIP 37 filter ("Haskoin.Network.Bloom"),
-- it is never sent over the network.
--
-- = Exactness
--
-- Sizes, hash functions and generations are those of the node, bit for bit,
-- so that two filters given the same tweak and the same inserts answer
-- every query alike, false positives included. The node draws the tweak at
-- random when it builds or resets a filter (@GetRand@); here the caller
-- passes it, and keeps the filter deterministic. The test vectors of the
-- node use the tweak of its deterministic random source, 'deterministicTweak'.
--
-- = Representation
--
-- The node keeps an array of 64-bit words, two words for each 64 positions.
-- A persistent array would copy all of it at each insert, so the words are
-- kept in an 'Data.IntMap.Strict.IntMap' of the non-zero pairs: an insert costs a few
-- logarithmic updates, and the filter is a value that a pure state machine
-- can hold. A filter of 120,000 entries at a rate of one in a million (the
-- @recentRejects@ of the nodes) has 80,875 pairs of words.
module Haskoin.Network.Bloom.Rolling
  ( RollingBloom,
    rollingBloom,
    rollingInsert,
    rollingContains,
    rollingReset,
    rollingHashFuncs,
    rollingWords,
    deterministicTweak,
  )
where

import Control.DeepSeq (NFData (..))
import Data.Bits (complement, shiftL, shiftR, testBit, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.Hash.Murmur (murmur3)
import Data.IntMap.Strict qualified as IM
import Data.Word (Word32, Word64)

-- | A pair of words: the low and the high bit of the generation of each of
-- 64 positions.
data Pair = Pair !Word64 !Word64
  deriving (Eq, Show)

-- | A rolling Bloom filter. Build it with 'rollingBloom'.
data RollingBloom = RollingBloom
  { -- | @nEntriesPerGeneration@
    perGeneration :: !Int,
    -- | @nEntriesThisGeneration@
    thisGeneration :: !Int,
    -- | @nGeneration@: 1, 2 or 3
    generation :: !Int,
    -- | the number of 64-bit words of the node's array (@data.size()@),
    -- always even
    words :: !Int,
    -- | the non-zero pairs of words, by the index of the pair
    pairs :: !(IM.IntMap Pair),
    -- | @nTweak@
    tweak :: !Word32,
    -- | @nHashFuncs@
    hashFuncs :: !Int
  }
  deriving (Eq, Show)

instance NFData RollingBloom where
  rnf b = rnf (IM.size b.pairs)

-- | The tweak that the node's deterministic random source gives a filter
-- (@GetRand@ with @g_mock_deterministic_tests@): the low 32 bits of the
-- first word of ChaCha20 with a zero key. The test vectors of the node
-- assume it.
deterministicTweak :: Word32
deterministicTweak = 0xade0b876

-- | A filter that remembers at least the last @n@ entries, with about this
-- rate of false positives, and this tweak (@CRollingBloomFilter@'s
-- constructor, then @reset@). The rate must be between 0 and 1. The number
-- of hash functions and the size follow the node's formulas in floating
-- point, as the node computes them.
rollingBloom :: Word32 -> Double -> Word32 -> RollingBloom
rollingBloom n rate tw =
  RollingBloom
    { perGeneration = perGen,
      thisGeneration = 0,
      generation = 1,
      words = fromIntegral (((filterBits + 63) `div` 64) `shiftL` 1 :: Word32),
      pairs = IM.empty,
      tweak = tw,
      hashFuncs
    }
  where
    logRate = log rate
    hashFuncs = max 1 (min (roundHalfAway (logRate / log 0.5)) 50)
    perGen = fromIntegral ((n + 1) `div` 2)
    maxElements = fromIntegral (fromIntegral perGen * 3 :: Word32) :: Double
    filterBits =
      ceilingWord32
        (-1.0 * fromIntegral hashFuncs * maxElements / log (1.0 - exp (logRate / fromIntegral hashFuncs)))

-- | @round@ of C: halves away from zero.
roundHalfAway :: Double -> Int
roundHalfAway x
  | x >= 0 = floor (x + 0.5)
  | otherwise = ceiling (x - 0.5)

-- | @uint32_t(ceil(x))@ for a value in range.
ceilingWord32 :: Double -> Word32
ceilingWord32 x = fromIntegral (ceiling x :: Integer)

-- | The number of hash functions (@nHashFuncs@).
rollingHashFuncs :: RollingBloom -> Int
rollingHashFuncs b = b.hashFuncs

-- | The size of the node's array, in 64-bit words.
rollingWords :: RollingBloom -> Int
rollingWords b = b.words

-- | Forget every entry, and take a new tweak (@reset@).
rollingReset :: Word32 -> RollingBloom -> RollingBloom
rollingReset tw b = b {thisGeneration = 0, generation = 1, pairs = IM.empty, tweak = tw}

-- | @RollingBloomHash@: MurmurHash3 with a seed from the number of the hash
-- function and the tweak.
rollingHash :: Int -> Word32 -> ByteString -> Word32
rollingHash n tw = murmur3 (fromIntegral n * 0xFBA4C795 + tw)

-- | @FastMod@: the position of a hash among @n@ words.
fastMod :: Word32 -> Int -> Int
fastMod x n = fromIntegral ((fromIntegral x * fromIntegral n :: Word64) `shiftR` 32)

-- | Insert an entry (@insert@). Starting a new generation wipes the
-- positions of the generation that the new one reuses.
rollingInsert :: ByteString -> RollingBloom -> RollingBloom
rollingInsert bytes b0 =
  b1
    { thisGeneration = b1.thisGeneration + 1,
      pairs = foldl set b1.pairs [0 .. b1.hashFuncs - 1]
    }
  where
    b1
      | b0.thisGeneration == b0.perGeneration = wipe b0
      | otherwise = b0
    gen = b1.generation
    low = fromIntegral (gen .&. 1) :: Word64
    high = fromIntegral (gen `shiftR` 1) :: Word64
    set !m n =
      let h = rollingHash n b1.tweak bytes
          bit = fromIntegral (h .&. 0x3f) :: Int
          i = fastMod h b1.words `shiftR` 1
          mask = complement (1 `shiftL` bit)
          Pair p1 p2 = IM.findWithDefault (Pair 0 0) i m
          p1' = (p1 .&. mask) .|. (low `shiftL` bit)
          p2' = (p2 .&. mask) .|. (high `shiftL` bit)
       in if p1' == 0 && p2' == 0 then IM.delete i m else IM.insert i (Pair p1' p2') m

-- | Start the next generation: 1, 2, 3, then 1 again, clearing every
-- position that the new generation number marks.
wipe :: RollingBloom -> RollingBloom
wipe b = b {thisGeneration = 0, generation = gen, pairs = IM.mapMaybe clear b.pairs}
  where
    gen = if b.generation + 1 == 4 then 1 else b.generation + 1
    mask1 = 0 - fromIntegral (gen .&. 1) :: Word64
    mask2 = 0 - fromIntegral (gen `shiftR` 1) :: Word64
    clear (Pair p1 p2) =
      let mask = (p1 `xor` mask1) .|. (p2 `xor` mask2)
          q1 = p1 .&. mask
          q2 = p2 .&. mask
       in if q1 == 0 && q2 == 0 then Nothing else Just (Pair q1 q2)

-- | Is the entry in the filter (@contains@)? 'False' is certain.
rollingContains :: ByteString -> RollingBloom -> Bool
rollingContains bytes b = all present [0 .. b.hashFuncs - 1]
  where
    present n =
      let h = rollingHash n b.tweak bytes
          bit = fromIntegral (h .&. 0x3f)
          i = fastMod h b.words `shiftR` 1
       in case IM.lookup i b.pairs of
            Nothing -> False
            Just (Pair p1 p2) -> testBit (p1 .|. p2) bit
