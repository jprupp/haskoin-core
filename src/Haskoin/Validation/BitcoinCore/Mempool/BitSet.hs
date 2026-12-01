{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.BitSet
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- A set of positions from 0 to 63 in one machine word: the @BitSet\<64\>@ of
-- @util\/bitset.h@ of Bitcoin Core 32.1, which the transaction graph uses
-- for every set of transactions of a cluster. A cluster holds at most 64
-- transactions (@MAX_CLUSTER_COUNT_LIMIT@), so every set of them fits, and
-- unions, intersections and counts are one instruction each. That is what
-- makes the linearization algorithm affordable, in the node and here.
--
-- The node has the type for any size, over arrays of words. Only the size
-- of 64 is ported: nothing else is used outside its tests.
--
-- Positions outside 0 to 63 are reduced modulo 64 where one is given, so
-- that every function is total.
module Haskoin.Validation.BitcoinCore.Mempool.BitSet
  ( BitSet (..),
    capacity,
    empty,
    singleton,
    fill,
    fromList,
    toList,
    member,
    insert,
    delete,
    union,
    difference,
    intersection,
    count,
    isEmpty,
    nonEmpty,
    first,
    lastOf,
    isSubsetOf,
    isSupersetOf,
    overlaps,
    foldlBits,
    foldrBits,
    nth,
  )
where

import Control.DeepSeq (NFData)
import Data.Bits
  ( bit,
    clearBit,
    complement,
    countLeadingZeros,
    countTrailingZeros,
    popCount,
    setBit,
    testBit,
    (.&.),
    (.|.),
  )
import Data.Word (Word64)

-- | A set of positions from 0 to 63. Bit @i@ of the word is position @i@.
newtype BitSet = BitSet Word64
  deriving stock (Eq, Ord)
  deriving newtype (NFData)

instance Show BitSet where
  showsPrec d s = showParen (d > 10) (showString "fromList " . shows (toList s))

-- | @BitSet::Size@: the number of positions, 64.
capacity :: Int
capacity = 64

-- | The empty set.
empty :: BitSet
empty = BitSet 0

-- | @BitSet::Singleton@.
singleton :: Int -> BitSet
singleton i = BitSet (bit (i .&. 63))
{-# INLINE singleton #-}

-- | @BitSet::Fill@: the positions under a count, which is taken between 0
-- and 64.
fill :: Int -> BitSet
fill n
  | n <= 0 = BitSet 0
  | n >= 64 = BitSet maxBound
  | otherwise = BitSet (bit n - 1)

-- | The set of the positions of a list.
fromList :: [Int] -> BitSet
fromList = foldl' (flip insert) empty

-- | The positions, from the lowest: the order in which the node iterates.
toList :: BitSet -> [Int]
toList = foldrBits (:) []

-- | @operator[]@.
member :: Int -> BitSet -> Bool
member i (BitSet w) = testBit w (i .&. 63)
{-# INLINE member #-}

-- | @Set@.
insert :: Int -> BitSet -> BitSet
insert i (BitSet w) = BitSet (setBit w (i .&. 63))
{-# INLINE insert #-}

-- | @Reset@.
delete :: Int -> BitSet -> BitSet
delete i (BitSet w) = BitSet (clearBit w (i .&. 63))
{-# INLINE delete #-}

-- | @operator|@.
union :: BitSet -> BitSet -> BitSet
union (BitSet a) (BitSet b) = BitSet (a .|. b)
{-# INLINE union #-}

-- | @operator-@.
difference :: BitSet -> BitSet -> BitSet
difference (BitSet a) (BitSet b) = BitSet (a .&. complement b)
{-# INLINE difference #-}

-- | @operator&@.
intersection :: BitSet -> BitSet -> BitSet
intersection (BitSet a) (BitSet b) = BitSet (a .&. b)
{-# INLINE intersection #-}

-- | @Count@.
count :: BitSet -> Int
count (BitSet w) = popCount w
{-# INLINE count #-}

-- | @None@.
isEmpty :: BitSet -> Bool
isEmpty (BitSet w) = w == 0
{-# INLINE isEmpty #-}

-- | @Any@.
nonEmpty :: BitSet -> Bool
nonEmpty (BitSet w) = w /= 0
{-# INLINE nonEmpty #-}

-- | @First@: the lowest position; 64 for the empty set, where the node
-- has undefined behaviour.
first :: BitSet -> Int
first (BitSet w) = countTrailingZeros w
{-# INLINE first #-}

-- | @Last@: the highest position; -1 for the empty set, where the node
-- has undefined behaviour.
lastOf :: BitSet -> Int
lastOf (BitSet w) = 63 - countLeadingZeros w
{-# INLINE lastOf #-}

-- | @IsSubsetOf@.
isSubsetOf :: BitSet -> BitSet -> Bool
isSubsetOf (BitSet a) (BitSet b) = a .&. complement b == 0
{-# INLINE isSubsetOf #-}

-- | @IsSupersetOf@.
isSupersetOf :: BitSet -> BitSet -> Bool
isSupersetOf a b = isSubsetOf b a
{-# INLINE isSupersetOf #-}

-- | @Overlaps@.
overlaps :: BitSet -> BitSet -> Bool
overlaps (BitSet a) (BitSet b) = a .&. b /= 0
{-# INLINE overlaps #-}

-- | A strict left fold over the positions, from the lowest.
foldlBits :: (a -> Int -> a) -> a -> BitSet -> a
foldlBits f = go
  where
    go !acc (BitSet w)
      | w == 0 = acc
      | otherwise = go (f acc (countTrailingZeros w)) (BitSet (w .&. (w - 1)))
{-# INLINE foldlBits #-}

-- | A lazy right fold over the positions, from the lowest.
foldrBits :: (Int -> a -> a) -> a -> BitSet -> a
foldrBits f z = go
  where
    go (BitSet w)
      | w == 0 = z
      | otherwise = f (countTrailingZeros w) (go (BitSet (w .&. (w - 1))))
{-# INLINE foldrBits #-}

-- | The position that comes after a number of lower ones, if the set has
-- that many.
nth :: Int -> BitSet -> Maybe Int
nth n s
  | n < 0 = Nothing
  | otherwise = go n s
  where
    go k (BitSet w)
      | w == 0 = Nothing
      | k == 0 = Just (countTrailingZeros w)
      | otherwise = go (k - 1) (BitSet (w .&. (w - 1)))
