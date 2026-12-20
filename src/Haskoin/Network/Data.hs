{-# LANGUAGE DataKinds #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeOperators #-}

-- |
-- Module      : Haskoin.Network.Data
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The t'Network' record: what sets one network apart from another, such as
-- the prefixes of its addresses and keys, the magic bytes of its block files,
-- its genesis block and whether it has SegWit or a fork id. The record is
-- indexed by the network ('Net'), and so are the values whose meaning
-- depends on it: addresses and transactions. A program that chooses its
-- network at run time does so once, at the top, with
-- 'Haskoin.Network.Constants.withNetwork', and runs polymorphic in it.
--
-- The type decides the network. "Haskoin.Network.Constants" defines the
-- networks that the library knows, one record for each index, and the
-- instance @t'Haskoin.Network.Constants.KnownNetwork' n@ gives it: the one
-- source of everything that the type decides (the name, the prefixes, the
-- magic bytes, the genesis block, the maximum amount, the BIP 44 coin, SegWit,
-- the fork id, the CashAddr and Bech32 prefixes, the chain). A program reads
-- a record and cannot build or change one: the type is exported without its
-- constructor. A function that needs what the type decides asks for the
-- constraint, and takes no record.
-- Its superclass @t'Haskoin.Network.Kind.KnownChain' n@ gives the chain
-- alone, for the modules that the records are built from, such as the
-- reader of transactions, which refuses a witness on Bitcoin Cash.
--
-- The one exception is @fasterBlocksTime@, which a node of a test network
-- takes from a flag: 'setFasterBlocksTime' changes it, on Bitcoin Cash only.
-- The functions that read it ("Haskoin.Network.Ticks", and what calls them)
-- take a t'Network' argument, and only they do: a record that a program has
-- changed reaches them through that argument, and
-- 'Haskoin.Network.Constants.SomeNetwork' keeps it.
--
-- The record holds only what the library and the programs built on it read
-- and write: it has none of the rules of a chain (proof of work,
-- checkpoints, activation heights, message limits), which are the node's.
-- One activation is there all the same, @fasterBlocksTime@: the time
-- between blocks changes what a block is worth ("Haskoin.Network.Ticks"),
-- which a program that only reads the chain still states.
module Haskoin.Network.Data
  ( Network,
    setFasterBlocksTime,
    ChainParams (..),
    Net (..),
    ChainFamily (..),
    ChainOf,
    SChain (..),
    KnownChain (..),
    chainSegWit,
    bitcoinOnly,
    bitcoinCashOnly,
  )
where

import Data.Type.Equality ((:~:) (..))
import Haskoin.Network.Internal
import Haskoin.Network.Kind

-- | Give back the value, for a network of Bitcoin only. A function that
-- asks for @'ChainOf' n ~ ''Bitcoin'@ to keep its callers on Bitcoin, and
-- whose body needs nothing of Bitcoin, wraps its result in this: GHC would
-- else call the constraint redundant (@-Wredundant-constraints@).
bitcoinOnly :: forall n proxy a. (ChainOf n ~ 'Bitcoin) => proxy n -> a -> a
bitcoinOnly _ x = case (Refl :: ChainOf n :~: 'Bitcoin) of Refl -> x

-- | 'bitcoinOnly' for a network of Bitcoin Cash.
bitcoinCashOnly :: forall n proxy a. (ChainOf n ~ 'BitcoinCash) => proxy n -> a -> a
bitcoinCashOnly _ x = case (Refl :: ChainOf n :~: 'BitcoinCash) of Refl -> x
