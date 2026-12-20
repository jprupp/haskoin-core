{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ExistentialQuantification #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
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

import Data.List (find)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import Data.Word (Word32, Word64, Word8)
import GHC.Records (HasField (..))
import Haskoin.Block.Common
import Haskoin.Network.Data
import Haskoin.Transaction.Genesis

-- | A network known in the types: its t'Network' record, found from the
-- index alone. One instance for each network of 'Net'. A function that
-- needs what sets a network apart (prefixes, fork id) takes the constraint
-- instead of a t'Network' argument, and the instances of a class (JSON) can
-- have it too.
class KnownNetwork (n :: Net) where
  -- | The record of the network.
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

-- | The record of the network of a proxy.
networkOf :: forall n proxy. (KnownNetwork n) => proxy n -> Network n
networkOf _ = network

-- | A network chosen at run time, from a flag or a configuration: open it
-- with 'withNetwork', once, at the top of the program.
data SomeNetwork = forall n. (KnownNetwork n) => SomeNetwork (Proxy n)

instance Show SomeNetwork where
  show (SomeNetwork p) = "SomeNetwork " <> (networkOf p).name

-- | Two networks are the same when they have the same name.
instance Eq SomeNetwork where
  SomeNetwork a == SomeNetwork b = (networkOf a).name == (networkOf b).name

-- | The fields of the record of the network that do not hold its type, read
-- from a network chosen at run time: @net.name@ works on a t'SomeNetwork' as
-- on a t'Network'.
instance HasField "name" SomeNetwork (String) where
  getField (SomeNetwork p) = (networkOf p).name

instance HasField "chain" SomeNetwork (ChainFamily) where
  getField (SomeNetwork p) = (networkOf p).chain

instance HasField "magic" SomeNetwork (Word32) where
  getField (SomeNetwork p) = (networkOf p).magic

instance HasField "addrPrefix" SomeNetwork (Word8) where
  getField (SomeNetwork p) = (networkOf p).addrPrefix

instance HasField "scriptPrefix" SomeNetwork (Word8) where
  getField (SomeNetwork p) = (networkOf p).scriptPrefix

instance HasField "secretPrefix" SomeNetwork (Word8) where
  getField (SomeNetwork p) = (networkOf p).secretPrefix

instance HasField "xPubPrefix" SomeNetwork (Word32) where
  getField (SomeNetwork p) = (networkOf p).xPubPrefix

instance HasField "xPrvPrefix" SomeNetwork (Word32) where
  getField (SomeNetwork p) = (networkOf p).xPrvPrefix

instance HasField "maxSatoshi" SomeNetwork (Word64) where
  getField (SomeNetwork p) = (networkOf p).maxSatoshi

instance HasField "bip44Coin" SomeNetwork (Word32) where
  getField (SomeNetwork p) = (networkOf p).bip44Coin

instance HasField "halvingInterval" SomeNetwork (Word32) where
  getField (SomeNetwork p) = (networkOf p).halvingInterval

instance HasField "genesisHeader" SomeNetwork (BlockHeader) where
  getField (SomeNetwork p) = (networkOf p).genesisHeader

instance HasField "segWit" SomeNetwork (Bool) where
  getField (SomeNetwork p) = (networkOf p).segWit

instance HasField "sigHashForkId" SomeNetwork (Maybe Word32) where
  getField (SomeNetwork p) = (networkOf p).sigHashForkId

instance HasField "cashAddrPrefix" SomeNetwork (Maybe Text) where
  getField (SomeNetwork p) = (networkOf p).cashAddrPrefix

instance HasField "bech32Prefix" SomeNetwork (Maybe Text) where
  getField (SomeNetwork p) = (networkOf p).bech32Prefix

instance HasField "fasterBlocksTime" SomeNetwork (Maybe Word32) where
  getField (SomeNetwork p) = (networkOf p).fasterBlocksTime

-- | Forget the network in the type of a network.
someNetwork :: forall n. (KnownNetwork n) => Network n -> SomeNetwork
someNetwork _ = SomeNetwork (Proxy :: Proxy n)

-- | Run code polymorphic in the network on a network chosen at run time.
withNetwork :: SomeNetwork -> (forall n. (KnownNetwork n) => Proxy n -> r) -> r
withNetwork (SomeNetwork p) f = f p

-- | Query known networks by name.
netByName :: String -> Maybe SomeNetwork
netByName str = find (\(SomeNetwork p) -> (networkOf p).name == str) allNets

-- | Bitcoin SegWit network. Symbol: BTC.
btc :: Network 'Btc
btc =
  Network
    { name = "btc",
      addrPrefix = 0,
      scriptPrefix = 5,
      secretPrefix = 128,
      xPubPrefix = 0x0488b21e,
      xPrvPrefix = 0x0488ade4,
      magic = 0xf9beb4d9,
      genesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1231006505
          0x1d00ffff
          2083236893,
      -- Hash 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
      genesisTx = mainnetGenesisTx,
      maxSatoshi = 2100000000000000,
      bip44Coin = 0,
      params = BitcoinParams "bc",
      halvingInterval = 210000
    }

-- | Testnet3 for Bitcoin SegWit network. Deprecated: use 'btcTest4'.
--
-- It stays in 'allNets' and is found by 'netByName'.
btcTest :: Network 'BtcTest
btcTest =
  Network
    { name = "btctest",
      addrPrefix = 111,
      scriptPrefix = 196,
      secretPrefix = 239,
      xPubPrefix = 0x043587cf,
      xPrvPrefix = 0x04358394,
      magic = 0x0b110907,
      genesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1296688602
          486604799
          414098458,
      -- Hash 000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943
      genesisTx = mainnetGenesisTx,
      maxSatoshi = 2100000000000000,
      bip44Coin = 1,
      params = BitcoinParams "tb",
      halvingInterval = 210000
    }

-- | Testnet4 for Bitcoin SegWit network (BIP94).
btcTest4 :: Network 'BtcTest4
btcTest4 =
  Network
    { name = "btctest4",
      addrPrefix = 111,
      scriptPrefix = 196,
      secretPrefix = 239,
      xPubPrefix = 0x043587cf,
      xPrvPrefix = 0x04358394,
      magic = 0x1c163f28,
      genesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "4e7b2b9128fe0291db0693af2ae418b767e657cd407e80cb1434221eaea7a07a"
          1714777860
          0x1d00ffff
          393743547,
      -- Hash 00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043
      genesisTx = testnet4GenesisTx,
      maxSatoshi = 2100000000000000,
      bip44Coin = 1,
      params = BitcoinParams "tb",
      halvingInterval = 210000
    }

-- | RegTest for Bitcoin SegWit network.
btcRegTest :: Network 'BtcRegTest
btcRegTest =
  Network
    { name = "btcreg",
      addrPrefix = 111,
      scriptPrefix = 196,
      secretPrefix = 239,
      xPubPrefix = 0x043587cf,
      xPrvPrefix = 0x04358394,
      magic = 0xfabfb5da,
      genesisHeader =
        BlockHeader
          -- 0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1296688602
          0x207fffff
          2,
      genesisTx = mainnetGenesisTx,
      maxSatoshi = 2100000000000000,
      bip44Coin = 1,
      params = BitcoinParams "bcrt",
      halvingInterval = 150
    }

-- | Bitcoin Cash network. Symbol: BCH.
bch :: Network 'Bch
bch =
  Network
    { name = "bch",
      addrPrefix = 0,
      scriptPrefix = 5,
      secretPrefix = 128,
      xPubPrefix = 0x0488b21e,
      xPrvPrefix = 0x0488ade4,
      magic = 0xe3e1f3e8,
      genesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1231006505
          0x1d00ffff
          2083236893,
      -- Hash 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
      genesisTx = mainnetGenesisTx,
      maxSatoshi = 2100000000000000,
      bip44Coin = 145,
      params = BitcoinCashParams "bitcoincash" 0 1810382400,
      halvingInterval = 210000
    }

-- | Testnet4 for Bitcoin Cash network.
bchTest4 :: Network 'BchTest4
bchTest4 =
  Network
    { name = "bchtest4",
      addrPrefix = 111,
      scriptPrefix = 196,
      secretPrefix = 239,
      xPubPrefix = 0x043587cf,
      xPrvPrefix = 0x04358394,
      magic = 0xe2b7daaf,
      genesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1597811185
          0x1d00ffff
          114152193,
      -- Hash 000000001dd410c49a788668ce26751718cc797474d3152a5fc073dd44fd9f7b
      genesisTx = mainnetGenesisTx,
      maxSatoshi = 2100000000000000,
      bip44Coin = 1,
      params = BitcoinCashParams "bchtest" 0 1810382400,
      halvingInterval = 210000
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
    { name = "bchchip",
      genesisTx = mainnetGenesisTx,
      params = BitcoinCashParams "bchtest" 0 1794744000
    }

-- | Testnet3 for Bitcoin Cash network.
--
-- Bitcoin Cash Node supports testnet3 without a deprecation notice,
-- unlike Bitcoin Core, so this network is not deprecated. 'bchTest4' is the
-- smaller test network, with blocks of 2 MB.
--
-- The value and its 'name', @bchtest3@, carry the number of the testnet, as
-- those of 'bchTest4' do, so that neither looks like the default test network
-- of Bitcoin Cash. The CashAddr prefix is @bchtest@ all the same: Bitcoin
-- Cash Node gives it to every test network.
bchTest3 :: Network 'BchTest3
bchTest3 =
  Network
    { name = "bchtest3",
      addrPrefix = 111,
      scriptPrefix = 196,
      secretPrefix = 239,
      xPubPrefix = 0x043587cf,
      xPrvPrefix = 0x04358394,
      magic = 0xf4e5f3f4,
      genesisHeader =
        BlockHeader
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1296688602
          486604799
          414098458,
      -- Hash 000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943
      genesisTx = mainnetGenesisTx,
      maxSatoshi = 2100000000000000,
      bip44Coin = 1,
      params = BitcoinCashParams "bchtest" 0 1810382400,
      halvingInterval = 210000
    }

-- | RegTest for Bitcoin Cash network.
bchRegTest :: Network 'BchRegTest
bchRegTest =
  Network
    { name = "bchreg",
      addrPrefix = 111,
      scriptPrefix = 196,
      secretPrefix = 239,
      xPubPrefix = 0x043587cf,
      xPrvPrefix = 0x04358394,
      magic = 0xdab5bffa,
      genesisHeader =
        BlockHeader
          -- 0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206
          0x01
          "0000000000000000000000000000000000000000000000000000000000000000"
          "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
          1296688602
          0x207fffff
          2,
      genesisTx = mainnetGenesisTx,
      maxSatoshi = 2100000000000000,
      bip44Coin = 1,
      params = BitcoinCashParams "bchreg" 0 1810382400,
      halvingInterval = 150
    }

{-# DEPRECATED btcTest "Testnet3 is deprecated: use btcTest4" #-}

-- | List of all networks supported by this library, the deprecated 'btcTest'
-- included.
allNets :: [SomeNetwork]
allNets =
  [ SomeNetwork (Proxy @'Btc),
    SomeNetwork (Proxy @'Bch),
    SomeNetwork (Proxy @'BtcTest),
    SomeNetwork (Proxy @'BtcTest4),
    SomeNetwork (Proxy @'BchTest4),
    SomeNetwork (Proxy @'BchChip),
    SomeNetwork (Proxy @'BchTest3),
    SomeNetwork (Proxy @'BtcRegTest),
    SomeNetwork (Proxy @'BchRegTest)
  ]
