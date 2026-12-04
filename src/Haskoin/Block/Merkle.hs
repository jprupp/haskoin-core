{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Block.Merkle
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The Merkle root of the transactions of a block, which its header commits
-- to. A program that builds a block, or that wants to check that a block it
-- was given holds the transactions its header names, computes it here.
-- Proofs that one transaction is in a block (the partial trees of BIP 37)
-- are not here: a node gives and checks them (@gettxoutproof@,
-- @verifytxoutproof@).
module Haskoin.Block.Merkle
  ( MerkleRoot,
    buildMerkleRoot,
    computeMerkleRoot,
    hash2,
  )
where

import Control.Monad.ST (ST, runST)
import Data.Vector qualified as V
import Data.Vector.Mutable qualified as MV
import Haskoin.Crypto.Hash
import Haskoin.Transaction.Common

-- | Hash of the block's Merkle root.
type MerkleRoot = Hash256

-- | Computes the root of a Merkle tree from a list of leaf node hashes. Fails
-- for an empty list, since a block has at least its coinbase, and for a
-- mutated tree, in which two sibling nodes are identical (CVE-2012-2459). A
-- block with duplicate transactions is invalid, and its mutated tree has the
-- same root as the valid block it was derived from.
buildMerkleRoot ::
  -- | transaction hashes (leaf nodes)
  [TxHash] ->
  -- | root of the Merkle tree
  Either String MerkleRoot
buildMerkleRoot [] = Left "buildMerkleRoot: a block needs at least one transaction"
buildMerkleRoot (t : ts)
  | mutated = Left "buildMerkleRoot: duplicate transaction hashes (mutated tree)"
  | otherwise = Right root
  where
    (root, mutated) = computeMerkleRoot t.get (map (.get) ts)

-- | The root of a Merkle tree over its leaves, the first one given apart so
-- that there is always one, and whether the tree is mutated: a port of
-- @ComputeMerkleRoot@ of @src\/consensus\/merkle.cpp@ in Bitcoin Core.
-- Like it, it writes each level over the one below in a single array, so it
-- allocates that array and the 32 bytes of each new hash, and nothing for
-- the shape of the tree. A block of 2,000 transactions takes 2,000 hashes,
-- where a tree of nodes would also build a node for each of them, which the
-- root does not need.
--
-- Every level is checked for two equal siblings, as Core does when it is
-- asked for the mutation flag: equal pairs can appear above the leaves. The
-- last node of an odd level, paired with itself, does not count.
computeMerkleRoot :: Hash256 -> [Hash256] -> (Hash256, Bool)
computeMerkleRoot first rest = runST $ do
  level <- V.thaw (V.fromList (first : rest))
  go level (MV.length level) False
  where
    go :: MV.MVector s Hash256 -> Int -> Bool -> ST s (Hash256, Bool)
    go level size !mutated
      | size <= 1 = do
          root <- MV.read level 0
          return (root, mutated)
      | otherwise = do
          dup <- pairUp level size 0 False
          go level ((size + 1) `div` 2) (mutated || dup)
    -- write the parent of the nodes at pos and pos + 1 at pos / 2; the
    -- writes stay behind the reads, so the level above takes the place of
    -- the one below
    pairUp :: MV.MVector s Hash256 -> Int -> Int -> Bool -> ST s Bool
    pairUp level size pos !dup
      | pos >= size = return dup
      | otherwise = do
          left <- MV.read level pos
          right <- if pos + 1 < size then MV.read level (pos + 1) else return left
          let !parent = hash2 left right
              same = pos + 1 < size && left == right
          MV.write level (pos `div` 2) parent
          pairUp level size (pos + 2) (dup || same)

-- | The parent of two nodes of a Merkle tree: two rounds of SHA-256 over
-- the two hashes written one after the other. It is 'doubleSHA256Pair',
-- which allocates nothing but its result.
hash2 :: Hash256 -> Hash256 -> Hash256
hash2 = doubleSHA256Pair
{-# INLINE hash2 #-}
