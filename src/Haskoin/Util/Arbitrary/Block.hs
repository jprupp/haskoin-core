{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- |
-- Module      : Haskoin.Util.Arbitrary.Block
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- QuickCheck generators of blocks, block headers and block hashes. A block
-- holds transactions of the kind its network allows.
module Haskoin.Util.Arbitrary.Block where

import Haskoin.Block
import Haskoin.Network.Constants (KnownNetwork (..))
import Haskoin.Network.Data
import Haskoin.Transaction.Common (Tx, txHash)
import Haskoin.Util.Arbitrary.Crypto
import Haskoin.Util.Arbitrary.Transaction
import Test.QuickCheck

-- | Block of arbitrary transactions. The header has the Merkle root of the
-- transactions when there are some. On a network without SegWit the
-- transactions have no witness, as a block of that network has none.
arbitraryBlock :: forall n. (KnownNetwork n) => Gen (Block n)
arbitraryBlock = do
  h <- arbitraryBlockHeader
  c <- choose (0, 10)
  txs <- vectorOf c (arbitraryNetworkTx)
  let header = case buildMerkleRoot (map txHash txs) of
        Right root -> (h :: BlockHeader) {merkle = root}
        Left _ -> h
  return $ Block header txs

-- | Arbitrary transaction of the kind a block of the network holds: with or
-- without a witness where the network has SegWit, without one elsewhere.
arbitraryNetworkTx :: forall n. (KnownNetwork n) => Gen (Tx n)
arbitraryNetworkTx
  | (network :: Network n).segWit = arbitraryTx
  | otherwise = arbitraryLegacyTx

-- | Block header with random hash.
arbitraryBlockHeader :: Gen BlockHeader
arbitraryBlockHeader =
  BlockHeader
    <$> arbitrary
    <*> arbitraryBlockHash
    <*> arbitraryHash256
    <*> arbitrary
    <*> arbitrary
    <*> arbitrary

-- | Arbitrary block hash.
arbitraryBlockHash :: Gen BlockHash
arbitraryBlockHash = BlockHash <$> arbitraryHash256
