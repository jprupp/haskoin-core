{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE StandaloneDeriving #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE NoFieldSelectors #-}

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
-- "Haskoin.Network.Constants" defines the networks that the library knows.
-- A program that needs other settings takes one of them and changes its
-- fields with a record update.
--
-- The record holds only what the library and the programs built on it read
-- and write: it has none of the rules of a chain (proof of work,
-- checkpoints, activation heights, message limits), which are the node's.
-- One activation is there all the same, @fasterBlocksTime@: the time
-- between blocks changes what a block is worth ("Haskoin.Network.Ticks"), which a program that only reads the chain
-- still states.
module Haskoin.Network.Data
  ( Network (..),
    ChainParams (..),
    Net (..),
    ChainFamily (..),
    ChainOf,
    onChain,
    bitcoinOnly,
    bitcoinCashOnly,
    getNetworkTx,
    genesisBlock,
  )
where

import Control.DeepSeq
import Data.Bytes.Get (MonadGet)
import Data.Bytes.Serial (deserialize)
import Data.Text (Text)
import Data.Type.Equality ((:~:) (..))
import Data.Word (Word32, Word64, Word8)
import GHC.Generics (Generic)
import GHC.Records (HasField (..))
import Haskoin.Block.Common
import Haskoin.Network.Kind
import Haskoin.Transaction.Common (Tx, parseLegacyTx)

-- | What one chain has and the other has not. Matching on it tells the type
-- checker the chain of the network: in the 'BitcoinParams' branch,
-- @'ChainOf' n ~ ''Bitcoin'@.
data ChainParams (c :: ChainFamily) where
  -- | Bitcoin: the Bech32 prefix of its SegWit addresses. Every Bitcoin
  -- network has SegWit and no fork id.
  BitcoinParams ::
    -- | Bech32 prefix
    !Text ->
    ChainParams 'Bitcoin
  -- | Bitcoin Cash: no SegWit, a fork id for replay protection, the
  -- CashAddr prefix, and the median time past from which its blocks are one
  -- minute apart instead of ten, by the upgrade of Bitcoin Cash of May 2027
  -- (CHIP-2025-03 \"Faster Blocks\"): @upgrade2027ActivationTime@ of
  -- Bitcoin Cash Node. The height at which a chain switched is not a
  -- constant: it follows from the times of its blocks
  -- ('Haskoin.Network.Ticks.fasterBlocksHeight').
  BitcoinCashParams ::
    -- | CashAddr prefix
    !Text ->
    -- | fork id
    !Word32 ->
    -- | faster blocks time
    !Word32 ->
    ChainParams 'BitcoinCash

deriving instance Eq (ChainParams c)

deriving instance Show (ChainParams c)

instance NFData (ChainParams c) where
  rnf (BitcoinParams p) = rnf p
  rnf (BitcoinCashParams p f t) = rnf p `seq` rnf f `seq` rnf t

-- | Network definition.
--
-- The fields that only one chain has are in 'params'. The old names stay as
-- fields to read (@net.segWit@, @net.sigHashForkId@, @net.cashAddrPrefix@,
-- @net.bech32Prefix@, @net.fasterBlocksTime@, @net.chain@), computed from
-- 'params': they cannot disagree with it.
data Network (n :: Net) = Network
  { -- | lowercase alphanumeric and dashes
    name :: !String,
    -- | prefix for Base58 P2PKH addresses
    addrPrefix :: !Word8,
    -- | prefix for Base58 P2SH addresses
    scriptPrefix :: !Word8,
    -- | prefix for WIF private key
    secretPrefix :: !Word8,
    -- | prefix for extended public key
    xPubPrefix :: !Word32,
    -- | prefix for extended private key
    xPrvPrefix :: !Word32,
    -- | the magic bytes of the network, which start each block in the block
    -- files of a node (@blk*.dat@), for a program that reads them
    magic :: !Word32,
    -- | genesis block header
    genesisHeader :: !BlockHeader,
    -- | coinbase transaction of the genesis block
    genesisTx :: !(Tx n),
    -- | maximum amount of satoshi
    maxSatoshi :: !Word64,
    -- | BIP44 derivation path root
    bip44Coin :: !Word32,
    -- | Subsidy halving interval, in blocks of the first target block
    -- time: ten minutes, 600 ticks ("Haskoin.Network.Ticks")
    halvingInterval :: !Word32,
    -- | what only the chain of the network has
    params :: !(ChainParams (ChainOf n))
  }
  deriving (Generic)

deriving instance Eq (Network n)

deriving instance Show (Network n)

instance NFData (Network n)

-- | The chain of the network, whose rules it follows.
instance HasField "chain" (Network n) ChainFamily where
  getField net = case net.params of
    BitcoinParams {} -> Bitcoin
    BitcoinCashParams {} -> BitcoinCash

-- | Segregated witness: every Bitcoin network, no Bitcoin Cash network.
instance HasField "segWit" (Network n) Bool where
  getField net = case net.params of
    BitcoinParams {} -> True
    BitcoinCashParams {} -> False

-- | The fork id for replay protection, on Bitcoin Cash.
instance HasField "sigHashForkId" (Network n) (Maybe Word32) where
  getField net = case net.params of
    BitcoinParams {} -> Nothing
    BitcoinCashParams _ f _ -> Just f

-- | The CashAddr prefix, on Bitcoin Cash.
instance HasField "cashAddrPrefix" (Network n) (Maybe Text) where
  getField net = case net.params of
    BitcoinParams {} -> Nothing
    BitcoinCashParams p _ _ -> Just p

-- | The Bech32 prefix, on Bitcoin.
instance HasField "bech32Prefix" (Network n) (Maybe Text) where
  getField net = case net.params of
    BitcoinParams p -> Just p
    BitcoinCashParams {} -> Nothing

-- | The median time past from which the blocks are one minute apart, on
-- Bitcoin Cash. 'Nothing' on Bitcoin, whose blocks stay ten minutes apart.
instance HasField "fasterBlocksTime" (Network n) (Maybe Word32) where
  getField net = case net.params of
    BitcoinParams {} -> Nothing
    BitcoinCashParams _ _ t -> Just t

-- | Give back the value, for a network of Bitcoin only. A function that
-- asks for @'ChainOf' n ~ ''Bitcoin'@ to keep its callers on Bitcoin, and
-- whose body needs nothing of Bitcoin, wraps its result in this: GHC would
-- else call the constraint redundant (@-Wredundant-constraints@).
bitcoinOnly :: forall n proxy a. (ChainOf n ~ 'Bitcoin) => proxy n -> a -> a
bitcoinOnly _ x = case (Refl :: ChainOf n :~: 'Bitcoin) of Refl -> x

-- | 'bitcoinOnly' for a network of Bitcoin Cash.
bitcoinCashOnly :: forall n proxy a. (ChainOf n ~ 'BitcoinCash) => proxy n -> a -> a
bitcoinCashOnly _ x = case (Refl :: ChainOf n :~: 'BitcoinCash) of Refl -> x

-- | Branch on the chain of a network, with the type of the chain known in
-- each branch: the constructors and functions of one chain only, such as
-- 'Haskoin.Address.p2trAddr', are open in that branch.
onChain ::
  Network n ->
  ((ChainOf n ~ 'Bitcoin) => r) ->
  ((ChainOf n ~ 'BitcoinCash) => r) ->
  r
onChain net onBitcoin onBitcoinCash = case net.params of
  BitcoinParams {} -> onBitcoin
  BitcoinCashParams {} -> onBitcoinCash
{-# INLINE onChain #-}

-- | Read a transaction as the reference node of the network reads it, from
-- its raw bytes (@getrawtransaction@, @decoderawtransaction@, a block). On a
-- network with SegWit this is the extended format of BIP 144, with its
-- marker, flag and witness. On a network without SegWit it is the format
-- without witness only: Bitcoin Cash Node has no witness format, so it reads
-- the marker byte as an input count of zero, and so does this function.
-- Reading only that format there also means that bytes from elsewhere cannot
-- make a program build witness stacks for Bitcoin Cash.
getNetworkTx :: (MonadGet m) => Network n -> m (Tx n)
getNetworkTx net
  | net.segWit = deserialize
  | otherwise = parseLegacyTx
{-# INLINE getNetworkTx #-}

-- | The genesis block of a network: its genesis header and the coinbase
-- transaction that the header commits to.
genesisBlock :: Network n -> Block n
genesisBlock net = Block net.genesisHeader [net.genesisTx]
