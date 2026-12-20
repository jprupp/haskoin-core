{-# LANGUAGE DataKinds #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE StandaloneDeriving #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE UndecidableInstances #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Internal
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The t'Network' record with its constructor and fields, for
-- "Haskoin.Network.Constants", which builds the networks. The module is
-- hidden: "Haskoin.Network.Data" exports the type without its constructor,
-- so that a program cannot build or change a record (see there why).
module Haskoin.Network.Internal
  ( Network (..),
    ChainParams (..),
    setFasterBlocksTime,
  )
where

import Control.DeepSeq
import Data.Text (Text)
import Data.Word (Word32, Word8)
import GHC.Records (HasField (..))
import Haskoin.Block.Common (BlockHeader)
import Haskoin.Network.Kind
import Haskoin.Transaction.Common (Satoshi, Tx)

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

-- | Network definition: what sets one network apart from another.
--
-- Read only. The library builds one value for each network
-- ("Haskoin.Network.Constants"), and a program reads its fields with a dot:
-- @net.name@, @net.addrPrefix@, @net.scriptPrefix@, @net.secretPrefix@,
-- @net.xPubPrefix@, @net.xPrvPrefix@, @net.magic@, @net.genesisHeader@,
-- @net.genesisTx@, @net.maxSatoshi@, @net.bip44Coin@,
-- @net.halvingInterval@ and @net.params@, and the fields computed from
-- @params@ (they cannot disagree with it): @net.chain@, @net.segWit@,
-- @net.sigHashForkId@, @net.cashAddrPrefix@, @net.bech32Prefix@ and
-- @net.fasterBlocksTime@. The one field that a program may change is
-- @fasterBlocksTime@, with 'setFasterBlocksTime'.
data Network (n :: Net) = Network
  { -- | lowercase alphanumeric and dashes
    netName :: !String,
    -- | prefix for Base58 P2PKH addresses
    netAddrPrefix :: !Word8,
    -- | prefix for Base58 P2SH addresses
    netScriptPrefix :: !Word8,
    -- | prefix for WIF private key
    netSecretPrefix :: !Word8,
    -- | prefix for extended public key
    netXPubPrefix :: !Word32,
    -- | prefix for extended private key
    netXPrvPrefix :: !Word32,
    -- | the magic bytes of the network, which start each block in the block
    -- files of a node (@blk*.dat@), for a program that reads them
    netMagic :: !Word32,
    -- | genesis block header
    netGenesisHeader :: !BlockHeader,
    -- | coinbase transaction of the genesis block
    netGenesisTx :: !(Tx n),
    -- | maximum amount of satoshi
    netMaxSatoshi :: !Satoshi,
    -- | BIP44 derivation path root
    netBip44Coin :: !Word32,
    -- | Subsidy halving interval, in blocks of the first target block
    -- time: ten minutes, 600 ticks ("Haskoin.Network.Ticks")
    netHalvingInterval :: !Word32,
    -- | what only the chain of the network has
    netParams :: !(ChainParams (ChainOf n))
  }

deriving instance Eq (Network n)

deriving instance Show (Network n)

instance NFData (Network n) where
  rnf net =
    rnf net.netName `seq`
      rnf net.netGenesisHeader `seq`
        rnf net.netGenesisTx `seq`
          rnf net.netParams

-- | Change the time from which the blocks of a Bitcoin Cash network are one
-- minute apart. It is the only part of a t'Network' that a program may
-- change: the test networks of a node take it from a flag
-- (@-upgrade2027activationtime@ of Bitcoin Cash Node on regtest), and the
-- functions that read it ("Haskoin.Network.Ticks") take the record as an
-- argument for that reason.
setFasterBlocksTime :: (ChainOf n ~ 'BitcoinCash) => Word32 -> Network n -> Network n
setFasterBlocksTime t net = case net.netParams of
  BitcoinCashParams p f _ -> net {netParams = BitcoinCashParams p f t}

-- | lowercase alphanumeric and dashes
instance HasField "name" (Network n) String where
  getField net = net.netName

-- | prefix for Base58 P2PKH addresses
instance HasField "addrPrefix" (Network n) Word8 where
  getField net = net.netAddrPrefix

-- | prefix for Base58 P2SH addresses
instance HasField "scriptPrefix" (Network n) Word8 where
  getField net = net.netScriptPrefix

-- | prefix for WIF private key
instance HasField "secretPrefix" (Network n) Word8 where
  getField net = net.netSecretPrefix

-- | prefix for extended public key
instance HasField "xPubPrefix" (Network n) Word32 where
  getField net = net.netXPubPrefix

-- | prefix for extended private key
instance HasField "xPrvPrefix" (Network n) Word32 where
  getField net = net.netXPrvPrefix

-- | the magic bytes that start each block in the block files of a node
instance HasField "magic" (Network n) Word32 where
  getField net = net.netMagic

-- | genesis block header
instance HasField "genesisHeader" (Network n) BlockHeader where
  getField net = net.netGenesisHeader

-- | coinbase transaction of the genesis block
instance HasField "genesisTx" (Network n) (Tx n) where
  getField net = net.netGenesisTx

-- | maximum amount of satoshi
instance HasField "maxSatoshi" (Network n) Satoshi where
  getField net = net.netMaxSatoshi

-- | BIP44 derivation path root
instance HasField "bip44Coin" (Network n) Word32 where
  getField net = net.netBip44Coin

-- | subsidy halving interval, in blocks of ten minutes
instance HasField "halvingInterval" (Network n) Word32 where
  getField net = net.netHalvingInterval

-- | what only the chain of the network has
instance (c ~ ChainOf n) => HasField "params" (Network n) (ChainParams c) where
  getField net = net.netParams

-- | The chain of the network, whose rules it follows.
instance HasField "chain" (Network n) ChainFamily where
  getField net = case net.netParams of
    BitcoinParams {} -> Bitcoin
    BitcoinCashParams {} -> BitcoinCash

-- | Segregated witness: every Bitcoin network, no Bitcoin Cash network.
instance HasField "segWit" (Network n) Bool where
  getField net = case net.netParams of
    BitcoinParams {} -> True
    BitcoinCashParams {} -> False

-- | The fork id for replay protection, on Bitcoin Cash.
instance HasField "sigHashForkId" (Network n) (Maybe Word32) where
  getField net = case net.netParams of
    BitcoinParams {} -> Nothing
    BitcoinCashParams _ f _ -> Just f

-- | The CashAddr prefix, on Bitcoin Cash.
instance HasField "cashAddrPrefix" (Network n) (Maybe Text) where
  getField net = case net.netParams of
    BitcoinParams {} -> Nothing
    BitcoinCashParams p _ _ -> Just p

-- | The Bech32 prefix, on Bitcoin.
instance HasField "bech32Prefix" (Network n) (Maybe Text) where
  getField net = case net.netParams of
    BitcoinParams p -> Just p
    BitcoinCashParams {} -> Nothing

-- | The median time past from which the blocks are one minute apart, on
-- Bitcoin Cash. 'Nothing' on Bitcoin, whose blocks stay ten minutes apart.
instance HasField "fasterBlocksTime" (Network n) (Maybe Word32) where
  getField net = case net.netParams of
    BitcoinParams {} -> Nothing
    BitcoinCashParams _ _ t -> Just t
