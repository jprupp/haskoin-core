{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.AddrMan.Random
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The random numbers of the address manager, drawn exactly as the reference
-- nodes draw them.
--
-- Both nodes give their address manager a @FastRandomContext@: a ChaCha20
-- key stream read eight bytes at a time, with a buffer of spare bits for
-- small draws. Which bucket 'Haskoin.Network.AddrMan.select' looks at, whether
-- an address gets one more place in the new table, which addresses a
-- @getaddr@ answer holds: all of them come from that stream. The unit tests
-- of the nodes run with the key of zeros, and pin what comes out. A generator
-- of the library that drew its numbers any other way could not be checked
-- against them, so t'Gen' is a port of @FastRandomContext@, bit for bit, in the
-- version of each node: Bitcoin Core 32.1 ('Bitcoin') and Bitcoin Cash Node
-- 29.2.0 ('BitcoinCash') read the same key stream but split it into bits in
-- two different ways.
--
-- A t'Gen' is a value. Each draw returns the number and the generator to use
-- for the next one. The library never seeds one itself, as it does no IO
-- here: a program makes one with 'genFromSeed' and 32 bytes of real entropy,
-- for example from @System.Entropy.getEntropy 32@ of the @entropy@ package,
-- which is what the nodes do on the first draw. 'zeroGen' is the
-- deterministic generator of the unit tests, and of a node started with
-- @-test=addrman@ (Bitcoin Core). Never use it outside tests: an attacker who
-- knows the generator knows which buckets the manager will pick.
module Haskoin.Network.AddrMan.Random
  ( Gen,
    zeroGen,
    genFromSeed,
    genFamily,
    rand64,
    randBits,
    randRange,
    randBool,
    rand256,
  )
where

import Control.DeepSeq (NFData (..), rwhnf)
import Crypto.Cipher.ChaCha qualified as ChaCha
import Data.Bits (finiteBitSize, countLeadingZeros, shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Word (Word64)
import GHC.Generics (Generic)
import Haskoin.Network.Data (ChainFamily (..))

-- | A @FastRandomContext@ of one node: the ChaCha20 state, the bytes of the
-- key stream not read yet, and the spare bits.
data Gen = Gen
  { family :: !ChainFamily,
    chacha :: !ChaCha.State,
    -- | key stream made but not read yet
    stream :: !ByteString,
    bitbuf :: !Word64,
    bitbufSize :: !Int
  }
  deriving (Generic)

instance NFData Gen where
  rnf = rwhnf

instance Show Gen where
  show g =
    "Gen {family = "
      <> show g.family
      <> ", buffered = "
      <> show (B.length g.stream)
      <> ", bits = "
      <> show g.bitbufSize
      <> "}"

-- | The node whose way of drawing a generator follows.
genFamily :: Gen -> ChainFamily
genFamily g = g.family

-- | The deterministic generator: ChaCha20 with the key of zeros,
-- @FastRandomContext(true)@ of both nodes.
zeroGen :: ChainFamily -> Gen
zeroGen fam = mkGen fam (B.replicate 32 0)

-- | A generator keyed with 32 bytes, as @FastRandomContext::RandomSeed@ keys
-- it with @GetRandHash()@. 'Nothing' unless the seed has 32 bytes. Feed it
-- real entropy.
genFromSeed :: ChainFamily -> ByteString -> Maybe Gen
genFromSeed fam seed
  | B.length seed == 32 = Just (mkGen fam seed)
  | otherwise = Nothing

mkGen :: ChainFamily -> ByteString -> Gen
mkGen fam key =
  Gen
    { family = fam,
      chacha = ChaCha.initialize 20 key (B.replicate 12 0),
      stream = B.empty,
      bitbuf = 0,
      bitbufSize = 0
    }

-- | The next block of 64 bytes of the key stream.
nextBlock :: Gen -> (ByteString, Gen)
nextBlock g =
  let (bs, st) = ChaCha.generate g.chacha 64
   in (bs, g {chacha = st})

-- | @n@ bytes of the key stream. Bitcoin Core reads the stream as one
-- continuous sequence (@ChaCha20::Keystream@). Bitcoin Cash Node reads a
-- buffer of one block, and starts a new block when fewer than @n@ bytes are
-- left in it, dropping those (@FastRandomContext::rand64@ and @rand256@).
takeBytes :: Int -> Gen -> (ByteString, Gen)
takeBytes n g
  | B.length g.stream >= n =
      let (a, b) = B.splitAt n g.stream in (a, g {stream = b})
  | otherwise = case g.family of
      Bitcoin ->
        let (blk, g') = nextBlock g
         in takeBytes n g' {stream = g.stream <> blk}
      BitcoinCash ->
        let (blk, g') = nextBlock g
         in takeBytes n g' {stream = blk}

-- | A random 64-bit number (@rand64@).
rand64 :: Gen -> (Word64, Gen)
rand64 g =
  let (bs, g') = takeBytes 8 g
   in (readLE64 bs, g')

readLE64 :: ByteString -> Word64
readLE64 = B.foldr' (\b acc -> acc `shiftL` 8 .|. fromIntegral b) 0

-- | 32 random bytes (@rand256@).
rand256 :: Gen -> (ByteString, Gen)
rand256 = takeBytes 32

-- | A random number of @bits@ bits, from 0 to 64 (@randbits@). The two nodes
-- keep spare bits in different ways, so they give different numbers from the
-- same key stream.
randBits :: Int -> Gen -> (Word64, Gen)
randBits bits g = case g.family of
  Bitcoin -> coreBits bits g
  BitcoinCash -> bchnBits bits g

-- | @RandomMixin::randbits@ of Bitcoin Core 32.1: the bits left in the
-- buffer, topped up from a new 64-bit number whose rest becomes the buffer.
coreBits :: Int -> Gen -> (Word64, Gen)
coreBits bits g
  | bits >= 64 = rand64 g
  | bits <= g.bitbufSize =
      ( g.bitbuf .&. mask,
        g {bitbuf = g.bitbuf `shiftR` bits, bitbufSize = g.bitbufSize - bits}
      )
  | otherwise =
      let (gen, g') = rand64 g
          ret = (gen `shiftL` g.bitbufSize) .|. g.bitbuf
       in ( ret .&. mask,
            g'
              { bitbuf = gen `shiftR` (bits - g.bitbufSize),
                bitbufSize = 64 + g.bitbufSize - bits
              }
          )
  where
    mask = (1 `shiftL` bits) - 1

-- | @FastRandomContext::randbits@ of Bitcoin Cash Node 29.2.0: more than 32
-- bits come from a new 64-bit number, fewer from a buffer that is refilled
-- whole when it holds too few, dropping what was left in it.
bchnBits :: Int -> Gen -> (Word64, Gen)
bchnBits bits g
  | bits <= 0 = (0, g)
  | bits > 32 =
      let (w, g') = rand64 g in (w `shiftR` (64 - bits), g')
  | g.bitbufSize < bits =
      let (w, g') = rand64 g in take' g' {bitbuf = w, bitbufSize = 64}
  | otherwise = take' g
  where
    take' h =
      ( h.bitbuf .&. (maxBound `shiftR` (64 - bits)),
        h {bitbuf = h.bitbuf `shiftR` bits, bitbufSize = h.bitbufSize - bits}
      )

-- | A random number from 0 to @range - 1@ (@randrange@), drawn by rejection
-- with as many bits as @range - 1@ has. The range must be above zero; a range
-- of zero gives zero without a draw (the nodes assert it never happens).
randRange :: Word64 -> Gen -> (Word64, Gen)
randRange range g0
  | range == 0 = (0, g0)
  | otherwise = go g0
  where
    maxval = range - 1
    bits = finiteBitSize maxval - countLeadingZeros maxval
    go g =
      let (r, g') = randBits bits g
       in if r <= maxval then (r, g') else go g'

-- | A random boolean (@randbool@), one bit.
randBool :: Gen -> (Bool, Gen)
randBool g = let (b, g') = randBits 1 g in (b /= 0, g')
