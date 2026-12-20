{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE KindSignatures #-}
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
--
-- 'KnownChain' gives the chain of a network to code that reads or writes
-- bytes before the network records exist: the readers of a transaction
-- ask for it to know whether the network has SegWit. It is a superclass of
-- t'Haskoin.Network.Constants.KnownNetwork', so a program with that
-- constraint has it already.
module Haskoin.Network.Kind
  ( Net (..),
    ChainFamily (..),
    ChainOf,
    SChain (..),
    KnownChain (..),
    chainSegWit,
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

-- | The chain as a value whose type is the chain: a match on it tells GHC
-- which chain @c@ is.
data SChain (c :: ChainFamily) where
  SBitcoin :: SChain 'Bitcoin
  SBitcoinCash :: SChain 'BitcoinCash

-- | A network whose chain is known from its index: one instance for each
-- network of 'Net'. The type of 'knownChain' is the chain that 'ChainOf'
-- gives, so an instance cannot name another chain.
class KnownChain (n :: Net) where
  -- | The chain of the network.
  knownChain :: proxy n -> SChain (ChainOf n)

-- | Whether the network has SegWit: every Bitcoin network, no Bitcoin Cash
-- network, as the field @segWit@ of its record says.
chainSegWit :: (KnownChain n) => proxy n -> Bool
chainSegWit p = case knownChain p of
  SBitcoin -> True
  SBitcoinCash -> False
{-# INLINE chainSegWit #-}

instance KnownChain 'Btc where knownChain _ = SBitcoin

instance KnownChain 'BtcTest where knownChain _ = SBitcoin

instance KnownChain 'BtcTest4 where knownChain _ = SBitcoin

instance KnownChain 'BtcRegTest where knownChain _ = SBitcoin

instance KnownChain 'Bch where knownChain _ = SBitcoinCash

instance KnownChain 'BchTest4 where knownChain _ = SBitcoinCash

instance KnownChain 'BchChip where knownChain _ = SBitcoinCash

instance KnownChain 'BchTest3 where knownChain _ = SBitcoinCash

instance KnownChain 'BchRegTest where knownChain _ = SBitcoinCash
