{-# LANGUAGE CPP #-}
{-# LANGUAGE OverloadedStrings #-}
#ifdef LIQUID
{-# OPTIONS_GHC -fplugin=LiquidHaskell #-}
#endif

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
-- Liquid Haskell checks this module (see
-- @doc\/validation\/liquid-haskell.md@): each level of the tree is at most
-- half the one below it, rounded up, and not empty, so the climb to the root
-- ends, on every list of leaves. An earlier version recursed on the empty
-- level forever, a case its callers never reached; here that case cannot be
-- written.
module Haskoin.Validation.Merkle
  ( computeMerkleRoot,
  )
where

import Haskoin.Block.Merkle (hash2)
import Haskoin.Crypto.Hash (Hash256)

-- | @ComputeMerkleRoot@: the root of a merkle tree, and whether some level
-- pairs two equal hashes (which is how a list with a repeated tail can have
-- the root of a shorter one, CVE-2012-2459). The last hash of a level of
-- odd length is paired with itself, and that pair does not count. The root
-- of no leaf is zero, as in the node.
computeMerkleRoot :: [Hash256] -> (Hash256, Bool)
computeMerkleRoot leaves = case leaves of
  [] -> ("0000000000000000000000000000000000000000000000000000000000000000", False)
  _ : _ -> climb leaves False

-- | From a level that is not empty to the root. The level shrinks on each
-- step, which Liquid Haskell checks with its length as the measure.
{-@ climb :: {xs : [Hash256] | len xs > 0} -> Bool -> (Hash256, Bool) / [len xs] @-}
climb :: [Hash256] -> Bool -> (Hash256, Bool)
climb level mutated = mutated `seq` case level of
  [root] -> (root, mutated)
  _ -> case levelUp level of
    (up, dup) -> climb up (mutated || dup)

-- | One level up: the hashes of the pairs, the last of an odd level with
-- itself, and whether a pair is of two equal hashes (the last with itself
-- is not).
{-@ levelUp :: xs : [Hash256]
            -> ({v : [Hash256] | (len xs == 0 && len v == 0)
                                 || (len xs > 0 && len v > 0 && 2 * len v <= len xs + 1)}, Bool) @-}
levelUp :: [Hash256] -> ([Hash256], Bool)
levelUp hashes = case hashes of
  a : b : rest -> case levelUp rest of
    (up, dup) -> (hash2 a b : up, dup || a == b)
  [a] -> ([hash2 a a], False)
  [] -> ([], False)
