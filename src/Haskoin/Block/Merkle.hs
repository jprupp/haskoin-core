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
  )
where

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
--
-- Each level is hashed in one call of 'doubleSHA256Pairs', which hashes
-- eight pairs at once on a processor with AVX2 and without the SHA
-- instructions. It allocates the 32 bytes of each new hash and the list of
-- each level, and nothing for the shape of the tree. A block of 2,000
-- transactions takes 2,000 hashes, where a tree of nodes would also build a
-- node for each of them, which the root does not need.
--
-- Every level is checked for two equal siblings, as Core does when it is
-- asked for the mutation flag: equal pairs can appear above the leaves. The
-- last node of an odd level, paired with itself, does not count.
computeMerkleRoot :: Hash256 -> [Hash256] -> (Hash256, Bool)
computeMerkleRoot = go False
  where
    go !mutated root [] = (root, mutated)
    go !mutated a (b : more) =
      let (level, dup) = pairs (a : b : more)
       in case doubleSHA256Pairs level of
            parent : parents -> go (mutated || dup) parent parents
            [] -> error "computeMerkleRoot: no parent for a level of two nodes or more"
    -- the pairs of a level, and whether two siblings are equal
    pairs (a : b : more) =
      let (rest, dup) = pairs more
       in ((a, b) : rest, a == b || dup)
    pairs [a] = ([(a, a)], False)
    pairs [] = ([], False)
