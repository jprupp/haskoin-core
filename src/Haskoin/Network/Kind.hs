{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeOperators #-}

-- |
-- Module      : Haskoin.Network.Kind
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The kinds that index the values of the library by network: 'Net', the
-- nine networks that the library knows, and 'ChainFamily', the chain that
-- each of them belongs to ('ChainOf').
--
-- A value whose bytes or text mean something on one network only, such as an
-- address or a transaction, carries its network in its type
-- (@Address n@, @Tx n@). The
-- chain follows from the network, so a function that exists on one chain
-- only asks for it with a constraint, @'ChainOf' n ~ ''Bitcoin'@.
module Haskoin.Network.Kind
  ( Net (..),
    ChainFamily (..),
    ChainOf,
  )
where

import Control.DeepSeq (NFData)
import GHC.Generics (Generic)

-- | The chain that a network belongs to, and so the reference node whose
-- rules it follows: Bitcoin Core for 'Bitcoin', Bitcoin Cash Node for
-- 'BitcoinCash'. Promoted, it is the kind of 'ChainOf'.
--
-- The name says a family of networks (a main network and its test
-- networks), and leaves @Chain@ to the programs that build on this
-- library, where it names a chain of headers or of blocks (haskoin-store):
-- it imports "Haskoin" whole without hiding anything.
data ChainFamily
  = -- | Bitcoin (BTC) and its test networks
    Bitcoin
  | -- | Bitcoin Cash (BCH) and its test networks
    BitcoinCash
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | The networks that the library knows. Promoted, it is the kind of the
-- index of t'Haskoin.Network.Data.Network', addresses and transactions; the
-- value of each is in "Haskoin.Network.Constants".
data Net
  = -- | Bitcoin
    Btc
  | -- | Bitcoin testnet3 (deprecated)
    BtcTest
  | -- | Bitcoin testnet4
    BtcTest4
  | -- | Bitcoin regtest
    BtcRegTest
  | -- | Bitcoin Cash
    Bch
  | -- | Bitcoin Cash testnet4
    BchTest4
  | -- | Bitcoin Cash chipnet
    BchChip
  | -- | Bitcoin Cash testnet3
    BchTest3
  | -- | Bitcoin Cash regtest
    BchRegTest
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | The chain of a network.
type family ChainOf (n :: Net) :: ChainFamily where
  ChainOf 'Btc = 'Bitcoin
  ChainOf 'BtcTest = 'Bitcoin
  ChainOf 'BtcTest4 = 'Bitcoin
  ChainOf 'BtcRegTest = 'Bitcoin
  ChainOf 'Bch = 'BitcoinCash
  ChainOf 'BchTest4 = 'BitcoinCash
  ChainOf 'BchChip = 'BitcoinCash
  ChainOf 'BchTest3 = 'BitcoinCash
  ChainOf 'BchRegTest = 'BitcoinCash
