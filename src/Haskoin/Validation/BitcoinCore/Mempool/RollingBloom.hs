{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.RollingBloom
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- @CRollingBloomFilter@ of @common\/bloom.cpp@ in Bitcoin Core 32.1: a
-- Bloom filter that forgets. It holds the last few elements inserted,
-- between one and a half times and twice its size, and drops the oldest in
-- whole generations. The node keeps which transactions it rejected
-- recently, or saw confirmed, in such filters, so that it does not fetch
-- them again; which transactions a node treats as rejected is observable,
-- and depends on every detail here, false positives included. So this is
-- the filter of the node bit for bit, given the same tweak.
--
-- = Generations
--
-- Each element sets, for each of its hash functions, a two-bit counter to
-- the number of the current generation (1, 2 or 3). After a third of the
-- capacity of a generation has been inserted, the next generation begins,
-- and every counter that holds its number is cleared: the elements of the
-- generation before the last are forgotten.
--
-- = Randomness
--
-- The node draws the seed of the hashes (the tweak) at random when it
-- builds or resets a filter. Here the caller gives it, so that the filter
-- is a value and its behaviour can be reproduced.
--
-- "Haskoin.Network.Bloom" is the other filter of the library, that of BIP
-- 37, which a peer sends; it shares the hash (MurmurHash3) and nothing else.
module Haskoin.Validation.BitcoinCore.Mempool.RollingBloom
  ( RollingBloom,
    rollingBloom,
    rollingInsert,
    rollingContains,
    rollingReset,
    rollingHashFuncs,
    rollingWords,
  )
where

import Data.Bits (complement, shiftL, shiftR, testBit, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.Hash.Murmur (murmur3)
import Data.IntMap.Strict qualified as IntMap
import Data.Word (Word32, Word64)

-- | A rolling filter. The words of the data are kept in a map from their
-- index, those at zero left out, so that an insertion copies a path of the
-- map and not the whole filter.
data RollingBloom = RollingBloom
  { entriesPerGeneration :: !Int,
    entriesThisGeneration :: !Int,
    generation :: !Int,
    -- | the number of 64-bit words of the data, always even
    size :: !Int,
    words' :: !(IntMap.IntMap Word64),
    tweak :: !Word32,
    hashFuncs :: !Int
  }

-- | @CRollingBloomFilter(nElements, nFPRate)@ with the tweak that the node
-- would draw.
rollingBloom :: Int -> Double -> Word32 -> RollingBloom
rollingBloom elements fpRate tweak =
  RollingBloom
    { entriesPerGeneration = perGeneration,
      entriesThisGeneration = 0,
      generation = 1,
      size = ((fromIntegral filterBits + 63) `div` 64) * 2,
      words' = IntMap.empty,
      tweak,
      hashFuncs
    }
  where
    logFpRate = log fpRate
    hashFuncs = max 1 (min (roundHalfAway (logFpRate / log 0.5)) 50)
    perGeneration = (elements + 1) `div` 2
    maxElements = fromIntegral (perGeneration * 3) :: Word32
    filterBits =
      ceiling
        ( -1.0 * fromIntegral hashFuncs * fromIntegral maxElements
            / log (1.0 - exp (logFpRate / fromIntegral hashFuncs))
        ) ::
        Word32
    -- @round@ of C, which rounds halves away from zero
    roundHalfAway :: Double -> Int
    roundHalfAway x = if x < 0 then negate (floor (0.5 - x)) else floor (x + 0.5)

-- | @RollingBloomHash@: MurmurHash3 with a seed for each hash function.
rollingHash :: Int -> Word32 -> ByteString -> Word32
rollingHash n tweak = murmur3 (fromIntegral n * 0xFBA4C795 + tweak)

-- | @FastRange32@: a hash reduced to a range by multiplication.
fastRange32 :: Word32 -> Int -> Int
fastRange32 x n = fromIntegral ((fromIntegral x * fromIntegral n :: Word64) `shiftR` 32)

wordAt :: RollingBloom -> Int -> Word64
wordAt f i = IntMap.findWithDefault 0 i f.words'

-- | @CRollingBloomFilter::insert@.
rollingInsert :: ByteString -> RollingBloom -> RollingBloom
rollingInsert key f0 = foldl setBit' f2 [0 .. f2.hashFuncs - 1]
  where
    f1
      | f0.entriesThisGeneration == f0.entriesPerGeneration = nextGeneration f0
      | otherwise = f0
    f2 = f1 {entriesThisGeneration = f1.entriesThisGeneration + 1}
    gen = f2.generation
    setBit' f n =
      let h = rollingHash n f.tweak key
          bit = fromIntegral (h .&. 0x3f) :: Int
          pos = fastRange32 h f.size
          lo = pos .&. complement 1
          hi = pos .|. 1
          mask = complement (1 `shiftL` bit)
          v1 = (wordAt f lo .&. mask) .|. (fromIntegral (gen .&. 1) `shiftL` bit)
          v2 = (wordAt f hi .&. mask) .|. (fromIntegral (gen `shiftR` 1) `shiftL` bit)
       in f {words' = store hi v2 (store lo v1 f.words')}
    store i 0 m = IntMap.delete i m
    store i v m = IntMap.insert i v m

-- | The start of a generation: the next number, and every counter of that
-- number cleared.
nextGeneration :: RollingBloom -> RollingBloom
nextGeneration f =
  f
    { entriesThisGeneration = 0,
      generation = g,
      words' = IntMap.fromList (concatMap wipe pairs)
    }
  where
    g = if f.generation + 1 == 4 then 1 else f.generation + 1
    mask1 = 0 - fromIntegral (g .&. 1) :: Word64
    mask2 = 0 - fromIntegral (g `shiftR` 1) :: Word64
    pairs = IntMap.keys (IntMap.fromList [(k .&. complement 1, ()) | k <- IntMap.keys f.words'])
    wipe p =
      let p1 = wordAt f p
          p2 = wordAt f (p + 1)
          mask = (p1 `xor` mask1) .|. (p2 `xor` mask2)
       in [(i, v) | (i, v) <- [(p, p1 .&. mask), (p + 1, p2 .&. mask)], v /= 0]

-- | @CRollingBloomFilter::contains@.
rollingContains :: ByteString -> RollingBloom -> Bool
rollingContains key f = all present [0 .. f.hashFuncs - 1]
  where
    present n =
      let h = rollingHash n f.tweak key
          bit = fromIntegral (h .&. 0x3f) :: Int
          pos = fastRange32 h f.size
       in testBit (wordAt f (pos .&. complement 1) .|. wordAt f (pos .|. 1)) bit

-- | @CRollingBloomFilter::reset@, with the new tweak that the node would
-- draw.
rollingReset :: Word32 -> RollingBloom -> RollingBloom
rollingReset tweak f = f {entriesThisGeneration = 0, generation = 1, words' = IntMap.empty, tweak}

-- | The number of hash functions.
rollingHashFuncs :: RollingBloom -> Int
rollingHashFuncs f = f.hashFuncs

-- | The 64-bit words of the data, in order, as the node keeps them.
rollingWords :: RollingBloom -> [Word64]
rollingWords f = [wordAt f i | i <- [0 .. f.size - 1]]
