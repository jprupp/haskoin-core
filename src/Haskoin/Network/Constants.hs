{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ExistentialQuantification #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Constants
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Network constants for various networks, including Bitcoin SegWit (BTC), Bitcoin
-- Cash (BCH), and corresponding public test and private regression test networks.
module Haskoin.Network.Constants
  ( -- * Networks in the types
    KnownNetwork (..),
    SomeNetwork (..),
    withNetwork,
    someNetwork,
    networkOf,
    onChain,
    getNetworkTx,
    genesisBlock,

    -- * Constants
    btc,
    btcTest,
    btcTest4,
    btcRegTest,
    bch,
    bchTest3,
    bchTest4,
    bchChip,
    bchRegTest,
    allNets,
    netByName,
  )
where

import Data.Bytes.Get (MonadGet)
import Data.Bytes.Serial (deserialize)
import Data.List (find)
import Data.Text (Text)
import Data.Word (Word32, Word8)
import GHC.Records (HasField (..))
import Haskoin.Block.Common
import Haskoin.Network.Data
import Haskoin.Network.Internal (Network (..))
import Haskoin.Transaction.Common (Satoshi (..), Tx, parseLegacyTx)
import Haskoin.Transaction.Genesis

-- | A network known in the types: its t'Network' record, found from the
-- index alone. One instance for each network of 'Net'. It is the one source
-- of what the type decides: a function that needs what sets a network apart
-- (prefixes, fork id, SegWit) takes the constraint instead of a t'Network'
-- argument, and the instances of a class (JSON) can have it too. Only the
-- functions that read @fasterBlocksTime@, which a program may change
-- ('setFasterBlocksTime'), take the record.
class (KnownChain n) => KnownNetwork (n :: Net) where
  -- | The record of the network, with the @fasterBlocksTime@ of its node
  -- by default.
  network :: Network n

instance KnownNetwork 'Btc where network = btc

instance KnownNetwork 'BtcTest where network = btcTest

instance KnownNetwork 'BtcTest4 where network = btcTest4

instance KnownNetwork 'BtcRegTest where network = btcRegTest

instance KnownNetwork 'Bch where network = bch

instance KnownNetwork 'BchTest4 where network = bchTest4

instance KnownNetwork 'BchChip where network = bchChip

instance KnownNetwork 'BchTest3 where network = bchTest3

instance KnownNetwork 'BchRegTest where network = bchRegTest

-- | The record of the network of a proxy, as the instance has it: with the
-- default @fasterBlocksTime@, even when the proxy is a record whose time a
-- program changed.
networkOf :: forall n proxy. (KnownNetwork n) => proxy n -> Network n
networkOf _ = network

-- | A network chosen at run time, from a flag or a configuration: open it
-- with 'withNetwork', once, at the top of the program. It holds the record,
-- so a @fasterBlocksTime@ changed with 'setFasterBlocksTime' survives.
data SomeNetwork = forall n. (KnownNetwork n) => SomeNetwork (Network n)

instance Show SomeNetwork where
  show (SomeNetwork net) = "SomeNetwork " <> net.name

-- | Two networks are the same when they have the same name.
instance Eq SomeNetwork where
  SomeNetwork a == SomeNetwork b = a.name == b.name

-- | The fields of the record of the network that do not hold its type, read
-- from a network chosen at run time: @net.name@ works on a t'SomeNetwork' as
-- on a t'Network'.
instance HasField "name" SomeNetwork (String) where
  getField (SomeNetwork net) = net.name

instance HasField "chain" SomeNetwork (ChainFamily) where
  getField (SomeNetwork net) = net.chain

instance HasField "magic" SomeNetwork (Word32) where
  getField (SomeNetwork net) = net.magic

instance HasField "addrPrefix" SomeNetwork (Word8) where
  getField (SomeNetwork net) = net.addrPrefix

instance HasField "scriptPrefix" SomeNetwork (Word8) where
  getField (SomeNetwork net) = net.scriptPrefix

instance HasField "secretPrefix" SomeNetwork (Word8) where
  getField (SomeNetwork net) = net.secretPrefix

instance HasField "xPubPrefix" SomeNetwork (Word32) where
  getField (SomeNetwork net) = net.xPubPrefix

instance HasField "xPrvPrefix" SomeNetwork (Word32) where
  getField (SomeNetwork net) = net.xPrvPrefix

instance HasField "maxSatoshi" SomeNetwork Satoshi where
  getField (SomeNetwork net) = net.maxSatoshi

instance HasField "bip44Coin" SomeNetwork (Word32) where
  getField (SomeNetwork net) = net.bip44Coin

instance HasField "halvingInterval" SomeNetwork (Word32) where
  getField (SomeNetwork net) = net.halvingInterval

instance HasField "genesisHeader" SomeNetwork (BlockHeader) where
  getField (SomeNetwork net) = net.genesisHeader

instance HasField "segWit" SomeNetwork (Bool) where
  getField (SomeNetwork net) = net.segWit

instance HasField "sigHashForkId" SomeNetwork (Maybe Word32) where
  getField (SomeNetwork net) = net.sigHashForkId

instance HasField "cashAddrPrefix" SomeNetwork (Maybe Text) where
  getField (SomeNetwork net) = net.cashAddrPrefix

instance HasField "bech32Prefix" SomeNetwork (Maybe Text) where
  getField (SomeNetwork net) = net.bech32Prefix

instance HasField "fasterBlocksTime" SomeNetwork (Maybe Word32) where
  getField (SomeNetwork net) = net.fasterBlocksTime

-- | Forget the network in the type of a network, and keep its record.
someNetwork :: (KnownNetwork n) => Network n -> SomeNetwork
someNetwork = SomeNetwork

-- | Run code polymorphic in the network on a network chosen at run time.
-- The code gets the record that the t'SomeNetwork' holds.
withNetwork :: SomeNetwork -> (forall n. (KnownNetwork n) => Network n -> r) -> r
withNetwork (SomeNetwork net) f = f net

-- | Query known networks by name.
netByName :: String -> Maybe SomeNetwork
netByName str = find (\sn -> sn.name == str) allNets

-- | Branch on the chain of a network, with the type of the chain known in
-- each branch: the constructors and functions of one chain only, such as
-- 'Haskoin.Address.p2trAddr', are open in that branch.
onChain ::
  forall n proxy r.
  (KnownNetwork n) =>
  proxy n ->
  ((ChainOf n ~ 'Bitcoin) => r) ->
  ((ChainOf n ~ 'BitcoinCash) => r) ->
  r
onChain _ onBitcoin onBitcoinCash = case (network :: Network n).params of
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
-- make a program build witness stacks for Bitcoin Cash. It differs from
-- 'deserialize' on one input only: on Bitcoin Cash a zero and a one after
-- the version read here as a transaction with no inputs and one output, as
-- the node reads them, where 'deserialize' refuses them as the marker and
-- flags of a witness.
getNetworkTx :: forall n m. (KnownNetwork n, MonadGet m) => m (Tx n)
getNetworkTx
  | (network :: Network n).segWit = deserialize
  | otherwise = parseLegacyTx
{-# INLINE getNetworkTx #-}

-- | The genesis block of a network: its genesis header and the coinbase
-- transaction that the header commits to.
genesisBlock :: forall n. (KnownNetwork n) => Block n
genesisBlock = Block net.genesisHeader [net.genesisTx]
  where
    net = network :: Network n

-- | Bitcoin SegWit network. Symbol: BTC.
btc :: Network 'Btc
btc =
  Network
    { netName = "btc",
      netAddrPrefix = 0,
      netScriptPrefix = 5,
      netSecretPrefix = 128,
      netXPubPrefix = 0x0488b21e,
      netXPrvPrefix = 0x0488ade4,
      netMagic = 0xf9beb4d9,
      netGenesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1231006505
          0x1d00ffff
          2083236893,
      -- Hash 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
      netGenesisTx = mainnetGenesisTx,
      netMaxSatoshi = Satoshi 2100000000000000,
      netBip44Coin = 0,
      netParams = BitcoinParams "bc",
      netHalvingInterval = 210000
    }

-- | Testnet3 for Bitcoin SegWit network. Deprecated: use 'btcTest4'.
--
-- It stays in 'allNets' and is found by 'netByName'.
btcTest :: Network 'BtcTest
btcTest =
  Network
    { netName = "btctest",
      netAddrPrefix = 111,
      netScriptPrefix = 196,
      netSecretPrefix = 239,
      netXPubPrefix = 0x043587cf,
      netXPrvPrefix = 0x04358394,
      netMagic = 0x0b110907,
      netGenesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1296688602
          486604799
          414098458,
      -- Hash 000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943
      netGenesisTx = mainnetGenesisTx,
      netMaxSatoshi = Satoshi 2100000000000000,
      netBip44Coin = 1,
      netParams = BitcoinParams "tb",
      netHalvingInterval = 210000
    }

-- | Testnet4 for Bitcoin SegWit network (BIP94).
btcTest4 :: Network 'BtcTest4
btcTest4 =
  Network
    { netName = "btctest4",
      netAddrPrefix = 111,
      netScriptPrefix = 196,
      netSecretPrefix = 239,
      netXPubPrefix = 0x043587cf,
      netXPrvPrefix = 0x04358394,
      netMagic = 0x1c163f28,
      netGenesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "4e7b2b9128fe0291db0693af2ae418b767e657cd407e80cb1434221eaea7a07a"
          1714777860
          0x1d00ffff
          393743547,
      -- Hash 00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043
      netGenesisTx = testnet4GenesisTx,
      netMaxSatoshi = Satoshi 2100000000000000,
      netBip44Coin = 1,
      netParams = BitcoinParams "tb",
      netHalvingInterval = 210000
    }

-- | RegTest for Bitcoin SegWit network.
btcRegTest :: Network 'BtcRegTest
btcRegTest =
  Network
    { netName = "btcreg",
      netAddrPrefix = 111,
      netScriptPrefix = 196,
      netSecretPrefix = 239,
      netXPubPrefix = 0x043587cf,
      netXPrvPrefix = 0x04358394,
      netMagic = 0xfabfb5da,
      netGenesisHeader =
        BlockHeader
          -- 0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1296688602
          0x207fffff
          2,
      netGenesisTx = mainnetGenesisTx,
      netMaxSatoshi = Satoshi 2100000000000000,
      netBip44Coin = 1,
      netParams = BitcoinParams "bcrt",
      netHalvingInterval = 150
    }

-- | Bitcoin Cash network. Symbol: BCH.
bch :: Network 'Bch
bch =
  Network
    { netName = "bch",
      netAddrPrefix = 0,
      netScriptPrefix = 5,
      netSecretPrefix = 128,
      netXPubPrefix = 0x0488b21e,
      netXPrvPrefix = 0x0488ade4,
      netMagic = 0xe3e1f3e8,
      netGenesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1231006505
          0x1d00ffff
          2083236893,
      -- Hash 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
      netGenesisTx = mainnetGenesisTx,
      netMaxSatoshi = Satoshi 2100000000000000,
      netBip44Coin = 145,
      netParams = BitcoinCashParams "bitcoincash" 0 1810382400,
      netHalvingInterval = 210000
    }

-- | Testnet4 for Bitcoin Cash network.
bchTest4 :: Network 'BchTest4
bchTest4 =
  Network
    { netName = "bchtest4",
      netAddrPrefix = 111,
      netScriptPrefix = 196,
      netSecretPrefix = 239,
      netXPubPrefix = 0x043587cf,
      netXPrvPrefix = 0x04358394,
      netMagic = 0xe2b7daaf,
      netGenesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1597811185
          0x1d00ffff
          114152193,
      -- Hash 000000001dd410c49a788668ce26751718cc797474d3152a5fc073dd44fd9f7b
      netGenesisTx = mainnetGenesisTx,
      netMaxSatoshi = Satoshi 2100000000000000,
      netBip44Coin = 1,
      netParams = BitcoinCashParams "bchtest" 0 1810382400,
      netHalvingInterval = 210000
    }

-- | Chipnet for Bitcoin Cash network: the test network on which Bitcoin Cash
-- Node (@-chipnet@, chain name @chip@) turns the next upgrade on six months
-- early.
--
-- It began as a fork of testnet4 and shares its genesis block, its network
-- magic and its disk magic, so none of these tells the two apart: the name
-- of the chain that a node gives does. The ports are its own, 48333 for peers
-- and 48332 for RPC. Its @fasterBlocksTime@ is the activation time of Bitcoin
-- Cash Node for chipnet (@upgrade2027ActivationTime@ of
-- @chainparams.cpp@), six months before that of the other networks.
bchChip :: Network 'BchChip
bchChip =
  bchTest4
    { netName = "bchchip",
      netGenesisTx = mainnetGenesisTx,
      netParams = BitcoinCashParams "bchtest" 0 1794744000
    }

-- | Testnet3 for Bitcoin Cash network.
--
-- Bitcoin Cash Node supports testnet3 without a deprecation notice,
-- unlike Bitcoin Core, so this network is not deprecated. 'bchTest4' is the
-- smaller test network, with blocks of 2 MB.
--
-- The value and its @name@, @bchtest3@, carry the number of the testnet, as
-- those of 'bchTest4' do, so that neither looks like the default test network
-- of Bitcoin Cash. The CashAddr prefix is @bchtest@ all the same: Bitcoin
-- Cash Node gives it to every test network.
bchTest3 :: Network 'BchTest3
bchTest3 =
  Network
    { netName = "bchtest3",
      netAddrPrefix = 111,
      netScriptPrefix = 196,
      netSecretPrefix = 239,
      netXPubPrefix = 0x043587cf,
      netXPrvPrefix = 0x04358394,
      netMagic = 0xf4e5f3f4,
      netGenesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1296688602
          486604799
          414098458,
      -- Hash 000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943
      netGenesisTx = mainnetGenesisTx,
      netMaxSatoshi = Satoshi 2100000000000000,
      netBip44Coin = 1,
      netParams = BitcoinCashParams "bchtest" 0 1810382400,
      netHalvingInterval = 210000
    }

-- | RegTest for Bitcoin Cash network.
bchRegTest :: Network 'BchRegTest
bchRegTest =
  Network
    { netName = "bchreg",
      netAddrPrefix = 111,
      netScriptPrefix = 196,
      netSecretPrefix = 239,
      netXPubPrefix = 0x043587cf,
      netXPrvPrefix = 0x04358394,
      netMagic = 0xdab5bffa,
      netGenesisHeader =
        BlockHeader
          -- 0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1296688602
          0x207fffff
          2,
      netGenesisTx = mainnetGenesisTx,
      netMaxSatoshi = Satoshi 2100000000000000,
      netBip44Coin = 1,
      netParams = BitcoinCashParams "bchreg" 0 1810382400,
      netHalvingInterval = 150
    }

{-# DEPRECATED btcTest "Testnet3 is deprecated: use btcTest4" #-}

-- | List of all networks supported by this library, the deprecated 'btcTest'
-- included.
allNets :: [SomeNetwork]
allNets =
  [ SomeNetwork btc,
    SomeNetwork bch,
    SomeNetwork btcTest,
    SomeNetwork btcTest4,
    SomeNetwork bchTest4,
    SomeNetwork bchChip,
    SomeNetwork bchTest3,
    SomeNetwork btcRegTest,
    SomeNetwork bchRegTest
  ]
