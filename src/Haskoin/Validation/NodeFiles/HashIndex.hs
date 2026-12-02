{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.NodeFiles.HashIndex
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Hashes of 32 bytes in one string of bytes, and the row of each of them
-- found from the hash: the index by which the map of the chain
-- ("Haskoin.Validation.NodeFiles.ChainMap") links a million blocks.
--
-- = Why
--
-- The map links the blocks of a node by the hash of the block before, so
-- it looks a million hashes up. A 'Data.Map.Map' or a
-- 'Data.HashMap.Strict.HashMap' of the hashes takes about 110 bytes for
-- each on the heap, which the garbage collector copies at each major
-- collection; haskoin-indexer measured its build at most of the 19 seconds
-- that the linking of a mainnet chain took.
--
-- = The design
--
-- The hashes are the rows of a table: hash N is bytes 32 × N to 32 × N +
-- 31 of one string. The index is a hash table with open addressing in one
-- unboxed array of numbers: a slot holds a row, or nothing. The slot where
-- the search of a hash starts comes from its first 8 bytes, and a hash
-- that finds its slot taken by another goes to the next one. The array
-- has at least twice as many slots as there are hashes, so a search looks
-- at one or two slots, and always ends at a free one. The whole index
-- takes 16 to 32 bytes for each hash, beside the 32 of the hash, in two
-- objects that the collector never copies.
--
-- A search compares the 32 bytes, so the first 8 bytes decide its speed,
-- never its answer: they are evenly spread for the hash of a block or of
-- a transaction, and a table of made-up hashes that share them is still
-- right, only slower. A hash that is in the table more than once is found
-- at its first row.
--
-- Everything here is pure: the array is filled in 'Control.Monad.ST.ST',
-- which nothing outside 'indexHashes' sees.
--
-- = Credit
--
-- Ported from the module @Haskoin.Indexer.Node.HashIndex@ of
-- haskoin-indexer (MIT, Haskoin Developers), with a search that is total
-- by construction.
module Haskoin.Validation.NodeFiles.HashIndex
  ( HashIndex,
    indexHashes,
    hashSize,
    hashCount,
    hashAt,
    firstRow,
  )
where

import Control.Monad (forM_)
import Control.Monad.ST (ST)
import Data.Bits (shiftL, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Vector.Unboxed qualified as VU
import Data.Vector.Unboxed.Mutable qualified as VUM

-- | Hashes, and the row of each one from the hash.
data HashIndex = HashIndex
  { -- | the hashes one after the other, 32 bytes each
    hashes :: !ByteString,
    -- | Each slot holds the row of a hash, or 'free'. Their count is a
    -- power of two, at least twice the count of hashes.
    slots :: !(VU.Vector Int)
  }
  deriving (Eq, Show)

-- | Bytes of a hash: 32.
hashSize :: Int
hashSize = 32

-- | What a slot without a row holds.
free :: Int
free = -1

-- | The index of these hashes, 32 bytes each, one after the other. Bytes
-- after the last whole hash are not a hash.
indexHashes :: ByteString -> HashIndex
indexHashes hashes = HashIndex {hashes, slots}
  where
    count = B.length hashes `div` hashSize
    slotCount = slotsFor count
    slots = VU.create $ do
      table <- VUM.replicate slotCount free
      forM_ [0 .. count - 1] $ \row ->
        let hash = rowHash hashes row
         in place table hash row (home slotCount hash) slotCount
      pure table
    -- Takes the first free slot from this one, or stops without a change
    -- at a slot that holds the same hash, whose first row stays. At most
    -- one look at each slot: the counter falls at each step, and half the
    -- slots or more are free, so a free one comes long before it ends.
    place :: VUM.MVector s Int -> ByteString -> Int -> Int -> Int -> ST s ()
    place table hash row slot left
      | left <= 0 = pure ()
      | otherwise = do
          held <- VUM.read table slot
          if held == free
            then VUM.write table slot row
            else
              if rowHash hashes held == hash
                then pure ()
                else place table hash row (next slotCount slot) (left - 1)

-- | The count of slots for a count of hashes: the first power of two that
-- is at least twice the count, and at least 1.
slotsFor :: Int -> Int
slotsFor count = go 1
  where
    -- The count of hashes is at most the length of a string over 32, so
    -- the doubling ends long before it overflows
    go n
      | n >= 2 * count = n
      | otherwise = go (2 * n)

-- | The slot where the search of a hash starts: its first 8 bytes, as a
-- number, modulo the count of slots, which is a power of two.
home :: Int -> ByteString -> Int
home slotCount hash =
  B.foldl' (\n byte -> n `shiftL` 8 .|. fromIntegral byte) 0 (B.take 8 hash) .&. (slotCount - 1)

-- | The slot after a slot, around the end of the array.
next :: Int -> Int -> Int
next slotCount slot = (slot + 1) .&. (slotCount - 1)

-- | The hash of a row of these hashes: a slice of them.
rowHash :: ByteString -> Int -> ByteString
rowHash hashes row = B.take hashSize (B.drop (hashSize * row) hashes)

-- | The count of hashes of an index: its rows are 0 to this count less one.
hashCount :: HashIndex -> Int
hashCount index = B.length index.hashes `div` hashSize

-- | The 32 bytes of the hash of a row. A row that is not one raises an
-- error: rows are numbers that the index gave, and empty bytes would have
-- read as a hash that no block has. They are a slice of the index, and keep all of it alive: copy them
-- (@Data.ByteString.copy@) before they are kept without it.
hashAt :: HashIndex -> Int -> ByteString
hashAt index row
  | row < 0 || row >= hashCount index =
      error ("hashAt: the row " <> show row <> " is out of an index of " <> show (hashCount index))
  | otherwise = rowHash index.hashes row

-- | The first row that holds these 32 bytes, if one does.
firstRow :: HashIndex -> ByteString -> Maybe Int
firstRow index hash
  | B.length hash /= hashSize = Nothing
  | otherwise = search (home slotCount hash) slotCount
  where
    slotCount = VU.length index.slots
    -- At most one look at each slot, as in 'indexHashes'
    search slot left
      | left <= 0 = Nothing
      | otherwise = case index.slots VU.!? slot of
          Just held
            | held == free -> Nothing
            | hashAt index held == hash -> Just held
            | otherwise -> search (next slotCount slot) (left - 1)
          Nothing -> Nothing
