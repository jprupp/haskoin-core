{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeOperators #-}

-- |
-- Module      : Haskoin.Util.Arbitrary.Address
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- QuickCheck generators of addresses, for each kind and for each network.
module Haskoin.Util.Arbitrary.Address where

import qualified Data.ByteString as B
import Data.Proxy (Proxy (..))
import Haskoin.Address
import Haskoin.Network.Constants (KnownNetwork, onChain)
import Haskoin.Network.Data
import Haskoin.Util.Arbitrary.Crypto
import Test.QuickCheck

-- | Arbitrary address of a Bitcoin Cash network: pay-to-public-key-hash,
-- pay-to-script-hash with either hash size, a token-aware address, or any
-- other CashAddr kind.
arbitraryBitcoinCashAddress :: (ChainOf n ~ 'BitcoinCash) => Gen (Address n)
arbitraryBitcoinCashAddress =
  oneof
    [ arbitraryPubKeyAddress,
      arbitraryScriptAddress,
      arbitraryScript32Address,
      arbitraryTokenAddress,
      arbitraryCashAddress
    ]

-- | Arbitrary address of a Bitcoin network, including pay-to-witness and
-- Taproot.
arbitraryBitcoinAddress :: (ChainOf n ~ 'Bitcoin) => Gen (Address n)
arbitraryBitcoinAddress =
  oneof
    [ arbitraryPubKeyAddress,
      arbitraryScriptAddress,
      arbitraryWitnessPubKeyAddress,
      arbitraryWitnessScriptAddress,
      arbitraryTaprootAddress,
      arbitraryWitnessAddress
    ]

-- | Arbitrary address that the network of its type can have: one of
-- 'arbitraryBitcoinCashAddress' on a network of Bitcoin Cash, and one of
-- 'arbitraryBitcoinAddress' on one of Bitcoin.
arbitraryAddress :: forall n. (KnownNetwork n) => Gen (Address n)
arbitraryAddress = onChain (Proxy :: Proxy n) arbitraryBitcoinAddress arbitraryBitcoinCashAddress

-- | Arbitrary pay-to-public-key-hash address.
arbitraryPubKeyAddress :: Gen (Address n)
arbitraryPubKeyAddress = pubKeyAddress <$> arbitraryHash160

-- | Arbitrary pay-to-script-hash address.
arbitraryScriptAddress :: Gen (Address n)
arbitraryScriptAddress = scriptAddress <$> arbitraryHash160

-- | Arbitrary pay-to-witness public key hash
arbitraryWitnessPubKeyAddress :: (ChainOf n ~ 'Bitcoin) => Gen (Address n)
arbitraryWitnessPubKeyAddress = witnessPubKeyAddress <$> arbitraryHash160

-- | Arbitrary pay-to-witness script hash
arbitraryWitnessScriptAddress :: (ChainOf n ~ 'Bitcoin) => Gen (Address n)
arbitraryWitnessScriptAddress = witnessScriptAddress <$> arbitraryHash256

-- | Arbitrary SegWit address of a version from 1 to 16 and a program of 2 to
-- 40 bytes, any that BIP 141 allows for those versions, mostly of no known
-- meaning, to test that unknown versions pass through.
arbitraryWitnessAddress :: (ChainOf n ~ 'Bitcoin) => Gen (Address n)
arbitraryWitnessAddress = do
  ver <- choose (1, 16)
  len <- choose (2, 40)
  ws <- vectorOf len arbitrary
  let bs = B.pack ws
  -- the version and the length drawn are always valid: a refusal is a bug
  -- of the generator or of 'witnessAddress', and must not be hidden by an
  -- address of another kind
  maybe (error ("arbitraryWitnessAddress: no address of version " <> show ver)) return (witnessAddress ver bs)

-- | Arbitrary Taproot address: witness version 1 with a 32-byte program.
-- 'arbitraryWitnessAddress' almost never draws that combination.
arbitraryTaprootAddress :: (ChainOf n ~ 'Bitcoin) => Gen (Address n)
arbitraryTaprootAddress = do
  bs <- B.pack <$> vectorOf 32 arbitrary
  maybe (error "arbitraryTaprootAddress: no address of version 1 for 32 bytes") return (witnessAddress 1 bs)

-- | Arbitrary pay-to-script-hash address with a 32-byte hash, the P2SH32 of
-- Bitcoin Cash.
arbitraryScript32Address :: (ChainOf n ~ 'BitcoinCash) => Gen (Address n)
arbitraryScript32Address = script32Address <$> arbitraryHash256

-- | Arbitrary token-aware CashAddr that can be paid: type 2 with a 20-byte
-- hash, or type 3 with a 20-byte or a 32-byte hash.
arbitraryTokenAddress :: (ChainOf n ~ 'BitcoinCash) => Gen (Address n)
arbitraryTokenAddress = do
  (ver, len) <- elements [(2, 20), (3, 20), (3, 32)]
  bs <- B.pack <$> vectorOf len arbitrary
  maybe (error ("arbitraryTokenAddress: no address of type " <> show ver)) return (cashAddress ver bs)

-- | Arbitrary CashAddr of any type from 0 to 15 and any hash length that the
-- CashAddr spec allows, from 20 to 64 bytes, to test the encoding beyond the
-- types in use.
arbitraryCashAddress :: (ChainOf n ~ 'BitcoinCash) => Gen (Address n)
arbitraryCashAddress = do
  ver <- choose (0, 15)
  lbs <- elements [20, 24, 28, 32, 40, 48, 56, 64]
  ws <- vectorOf lbs arbitrary
  let bs = B.pack ws
  maybe (error ("arbitraryCashAddress: no address of type " <> show ver)) return (cashAddress ver bs)
