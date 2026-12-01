{-# LANGUAGE BangPatterns #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Random
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The fast generator of Bitcoin Core 32.1 that is not for secrets:
-- @InsecureRandomContext@ of @random.h@ (xoroshiro128++, seeded through
-- SplitMix64), with the helpers of @RandomMixin@ that the linearization
-- algorithm calls. It is ported bit for bit, with the cache of unused bits
-- that @randbits@ keeps, so that a linearization run with a given seed
-- makes the choices, and counts the cost, that the node makes with that
-- seed. That is what lets the tests of the node be run with their numbers.
--
-- The generator is a value: every draw returns the next state.
--
-- It must never be used for a key or a nonce. The node uses it where an
-- attacker who guesses the choices gains nothing but the ability to pick
-- clusters that are slow to order, and seeds it from its secure generator.
module Haskoin.Validation.BitcoinCore.Mempool.Random
  ( Rng,
    newRng,
    rand64,
    randBits,
    randRange,
    randBool,
  )
where

import Data.Bits (countLeadingZeros, rotateL, shiftL, shiftR, xor, (.&.), (.|.))
import Data.Word (Word64)

-- | The state of an @InsecureRandomContext@: the two words of
-- xoroshiro128++, then the bits drawn and not used yet with their count.
data Rng = Rng !Word64 !Word64 !Word64 !Int
  deriving (Eq, Show)

splitMix64 :: Word64 -> (Word64, Word64)
splitMix64 seed = (z3, seed')
  where
    seed' = seed + 0x9e3779b97f4a7c15
    z1 = (seed' `xor` (seed' `shiftR` 30)) * 0xbf58476d1ce4e5b9
    z2 = (z1 `xor` (z1 `shiftR` 27)) * 0x94d049bb133111eb
    z3 = z2 `xor` (z2 `shiftR` 31)

-- | @InsecureRandomContext(seedval)@.
newRng :: Word64 -> Rng
newRng seed = Rng s0 s1 0 0
  where
    (s0, seed') = splitMix64 seed
    (s1, _) = splitMix64 seed'

-- | @rand64@: the next 64 bits. The cache of bits is left as it is.
rand64 :: Rng -> (Word64, Rng)
rand64 (Rng s0 s1 buf n) = (result, Rng s0' s1' buf n)
  where
    result = rotateL (s0 + s1) 17 + s0
    t = s1 `xor` s0
    s0' = rotateL s0 49 `xor` t `xor` (t `shiftL` 21)
    s1' = rotateL t 28
{-# INLINE rand64 #-}

-- | @randbits(bits)@: a number of that many bits, from 0 to 64. A count
-- outside that range is taken as the nearest bound.
randBits :: Int -> Rng -> (Word64, Rng)
randBits bits0 rng@(Rng s0 s1 buf n)
  | bits >= 64 = rand64 rng
  | bits <= n = (buf .&. mask, Rng s0 s1 (buf `shiftR` bits) (n - bits))
  | otherwise =
      let (gen, Rng s0' s1' _ _) = rand64 rng
          ret = (gen `shiftL` n) .|. buf
       in (ret .&. mask, Rng s0' s1' (gen `shiftR` (bits - n)) (64 + n - bits))
  where
    bits = max 0 bits0
    mask = (1 `shiftL` bits) - 1
{-# INLINE randBits #-}

-- | @randrange(range)@: a number under a strictly positive range, each as
-- likely as the others. A range of zero gives zero without a draw, where
-- the node asks for a positive one.
randRange :: Word64 -> Rng -> (Word64, Rng)
randRange range rng0
  | range == 0 = (0, rng0)
  | otherwise = go rng0
  where
    maxval = range - 1
    bits = 64 - countLeadingZeros maxval
    go !rng =
      let (ret, rng') = randBits bits rng
       in if ret <= maxval then (ret, rng') else go rng'

-- | @randbool@: one bit.
randBool :: Rng -> (Bool, Rng)
randBool rng = let (b, rng') = randBits 1 rng in (b /= 0, rng')
{-# INLINE randBool #-}
