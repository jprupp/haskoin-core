{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Validation.Merkle
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The merkle root of a block as both reference nodes compute it:
-- @ComputeMerkleRoot@ of @consensus\/merkle.cpp@, the same in Bitcoin Core
-- and in Bitcoin Cash Node.
--
-- The library has 'Haskoin.Block.Merkle.buildMerkleRoot', which refuses a
-- mutated tree without its root. The nodes tell a root that does not match
-- from a mutated tree, with two reject strings, so the rules of blocks need
-- both the root and the flag of mutation, which this function gives.
--
-- A level of the tree is a 'NonEmpty' list, so the empty level, on which an
-- earlier version recursed forever, cannot be written. Each level is half
-- the one below it, rounded up, so the climb to the root ends on every list
-- of leaves; a type cannot say that, and a property of the tests
-- (@InvariantSpec@) checks it of 'merkleLevelUp' on arbitrary levels.
module Haskoin.Validation.Merkle
  ( computeMerkleRoot,
    merkleLevelUp,
  )
where

import Data.List.NonEmpty (NonEmpty (..), nonEmpty)
import Haskoin.Block.Merkle (hash2)
import Haskoin.Crypto.Hash (Hash256)

-- | @ComputeMerkleRoot@: the root of a merkle tree, and whether some level
-- pairs two equal hashes (which is how a list with a repeated tail can have
-- the root of a shorter one, CVE-2012-2459). The last hash of a level of
-- odd length is paired with itself, and that pair does not count. The root
-- of no leaf is zero, as in the node.
computeMerkleRoot :: [Hash256] -> (Hash256, Bool)
computeMerkleRoot leaves = case nonEmpty leaves of
  Nothing -> ("0000000000000000000000000000000000000000000000000000000000000000", False)
  Just level -> climb level False

-- | From a level to the root. A level of two hashes or more goes up to one
-- of half its length, rounded up, which is shorter, so the climb ends.
climb :: NonEmpty Hash256 -> Bool -> (Hash256, Bool)
climb level !mutated = case level of
  root :| [] -> (root, mutated)
  _ -> let (up, dup) = merkleLevelUp level in climb up (mutated || dup)

-- | One level of the tree up: the hashes of the pairs, the last of an odd
-- level with itself, and whether a pair is of two equal hashes (the last
-- with itself is not). The level above has half the length of this one,
-- rounded up; neither can be empty, which the type says.
merkleLevelUp :: NonEmpty Hash256 -> (NonEmpty Hash256, Bool)
merkleLevelUp (a :| rest) = case rest of
  [] -> (hash2 a a :| [], False)
  b : more -> let (up, dup) = pairs more in (hash2 a b :| up, dup || a == b)
  where
    pairs (x : y : zs) = let (up, dup) = pairs zs in (hash2 x y : up, dup || x == y)
    pairs [x] = ([hash2 x x], False)
    pairs [] = ([], False)
