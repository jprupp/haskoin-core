{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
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
  ( -- * Constants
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

import Data.List
import Haskoin.Block.Common
import Haskoin.Network.Data
import Haskoin.Transaction

-- | Query known networks by name.
netByName :: String -> Maybe Network
netByName str = find ((== str) . (.name)) allNets

-- | Bitcoin SegWit network. Symbol: BTC.
btc :: Network
btc =
  Network
    { name = "btc",
      chain = Bitcoin,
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
      defaultPort = 8333,
      bip44Coin = 0,
      sigHashForkId = Nothing,
      segWit = True,
      cashAddrPrefix = Nothing,
      bech32Prefix = Just "bc",
      halvingInterval = 210000,
      fasterBlocksTime = Nothing
    }

-- | Testnet3 for Bitcoin SegWit network. Deprecated: use 'btcTest4'.
--
-- Bitcoin Core has deprecated testnet3 in favour of testnet4, whose BIP94
-- rules stop the storms of minimum-difficulty blocks that made testnet3 hard
-- to use. This value stays, still in 'allNets' and found by 'netByName', so
-- that code reading old testnet3 data keeps working, and will be removed in a
-- later major version.
btcTest :: Network
btcTest =
  Network
    { name = "btctest",
      chain = Bitcoin,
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
      defaultPort = 18333,
      bip44Coin = 1,
      sigHashForkId = Nothing,
      segWit = True,
      cashAddrPrefix = Nothing,
      bech32Prefix = Just "tb",
      halvingInterval = 210000,
      fasterBlocksTime = Nothing
    }

-- | Testnet4 for Bitcoin SegWit network (BIP94).
btcTest4 :: Network
btcTest4 =
  Network
    { name = "btctest4",
      chain = Bitcoin,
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
      defaultPort = 48333,
      bip44Coin = 1,
      sigHashForkId = Nothing,
      segWit = True,
      cashAddrPrefix = Nothing,
      bech32Prefix = Just "tb",
      halvingInterval = 210000,
      fasterBlocksTime = Nothing
    }

-- | RegTest for Bitcoin SegWit network.
btcRegTest :: Network
btcRegTest =
  Network
    { name = "btcreg",
      chain = Bitcoin,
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
      defaultPort = 18444,
      bip44Coin = 1,
      sigHashForkId = Nothing,
      segWit = True,
      cashAddrPrefix = Nothing,
      bech32Prefix = Just "bcrt",
      halvingInterval = 150,
      fasterBlocksTime = Nothing
    }

-- | Bitcoin Cash network. Symbol: BCH.
bch :: Network
bch =
  Network
    { name = "bch",
      chain = BitcoinCash,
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
      defaultPort = 8333,
      bip44Coin = 145,
      sigHashForkId = Just 0,
      segWit = False,
      cashAddrPrefix = Just "bitcoincash",
      bech32Prefix = Nothing,
      halvingInterval = 210000,
      fasterBlocksTime = Just 1810382400
    }

-- | Testnet4 for Bitcoin Cash network.
bchTest4 :: Network
bchTest4 =
  Network
    { name = "bchtest4",
      chain = BitcoinCash,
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
      defaultPort = 28333,
      bip44Coin = 1,
      sigHashForkId = Just 0,
      segWit = False,
      cashAddrPrefix = Just "bchtest",
      bech32Prefix = Nothing,
      halvingInterval = 210000,
      fasterBlocksTime = Just 1810382400
    }

-- | Chipnet for Bitcoin Cash network: the test network on which Bitcoin Cash
-- Node (@-chipnet@, chain name @chip@) turns the next upgrade on six months
-- early, on 15 November 2026 12:00 UTC for the upgrade of May 2027.
--
-- It began as a fork of testnet4 and shares its genesis block, its network
-- magic and its disk magic, so none of these tells the two apart: the name
-- of the chain that a node gives does. The ports are its own, 48333 for peers
-- and 48332 for RPC. Its 'fasterBlocksTime' is the activation time of Bitcoin
-- Cash Node 29.2.0 for chipnet (@upgrade2027ActivationTime@ of
-- @chainparams.cpp@), six months before that of the other networks.
bchChip :: Network
bchChip =
  bchTest4
    { name = "bchchip",
      defaultPort = 48333,
      fasterBlocksTime = Just 1794744000
    }

-- | Testnet3 for Bitcoin Cash network.
--
-- Bitcoin Cash Node 29.2.0 supports testnet3 without a deprecation notice,
-- unlike Bitcoin Core, so this network is not deprecated. 'bchTest4' is the
-- smaller test network, with blocks of 2 MB.
--
-- The value and its 'name', @bchtest3@, carry the number of the testnet, as
-- those of 'bchTest4' do, so that neither looks like the default test network
-- of Bitcoin Cash. They were @bchTest@ and @bchtest@ before 3.0.0. The
-- CashAddr prefix stays @bchtest@: Bitcoin Cash Node gives it to every test
-- network.
bchTest3 :: Network
bchTest3 =
  Network
    { name = "bchtest3",
      chain = BitcoinCash,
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
      defaultPort = 18333,
      bip44Coin = 1,
      sigHashForkId = Just 0,
      segWit = False,
      cashAddrPrefix = Just "bchtest",
      bech32Prefix = Nothing,
      halvingInterval = 210000,
      fasterBlocksTime = Just 1810382400
    }

-- | RegTest for Bitcoin Cash network.
bchRegTest :: Network
bchRegTest =
  Network
    { name = "bchreg",
      chain = BitcoinCash,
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
      defaultPort = 18444,
      bip44Coin = 1,
      sigHashForkId = Just 0,
      segWit = False,
      cashAddrPrefix = Just "bchreg",
      bech32Prefix = Nothing,
      halvingInterval = 150,
      fasterBlocksTime = Just 1810382400
    }

{-# DEPRECATED btcTest "Testnet3 is deprecated: use btcTest4" #-}

-- | List of all networks supported by this library, the deprecated 'btcTest'
-- included.
allNets :: [Network]
allNets = [btc, bch, btcTest, btcTest4, bchTest4, bchChip, bchTest3, btcRegTest, bchRegTest]
