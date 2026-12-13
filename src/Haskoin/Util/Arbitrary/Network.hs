{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Util.Arbitrary.Network
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Generators of the variable-length integers and strings and of the Bloom
-- filters of "Haskoin.Network".
module Haskoin.Util.Arbitrary.Network where

import Data.Sequence qualified as Seq
import Haskoin.Network
import Haskoin.Util.Arbitrary.Util
import Test.QuickCheck

-- | Arbitrary t'VarInt'.
arbitraryVarInt :: Gen VarInt
arbitraryVarInt =
  VarInt
    <$> frequency
      [ -- the last value of each encoding length and the first of the next
        (1, elements [0, 0xfc, 0xfd, 0xffff, 0x10000, 0xffffffff, 0x100000000, maxBound]),
        (3, arbitrary)
      ]

-- | Arbitrary t'VarString'.
arbitraryVarString :: Gen VarString
arbitraryVarString = VarString <$> arbitraryBS

-- | Arbitrary bloom filter flags.
arbitraryBloomFlags :: Gen BloomFlags
arbitraryBloomFlags =
  elements
    [ BloomUpdateNone,
      BloomUpdateAll,
      BloomUpdateP2PubKeyOnly
    ]

-- | Arbitrary bloom filter with random bits, within the limits of BIP 37:
-- at most 'maxHashFuncs' hash functions.
arbitraryBloomFilter :: Gen BloomFilter
arbitraryBloomFilter = do
  len <- choose (0, 1000)
  bytes <- vectorOf len arbitrary
  BloomFilter (Seq.fromList bytes)
    <$> choose (0, maxHashFuncs)
    <*> arbitrary
    <*> arbitraryBloomFlags
