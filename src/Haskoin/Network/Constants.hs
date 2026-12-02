{-# LANGUAGE CPP #-}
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
    bchRegTest,
    allNets,
    netByName,
  )
where

import Data.List
import Data.String
import Haskoin.Block
import Haskoin.Network.Data
import Haskoin.Transaction

-- | Version of Haskoin Core package.
versionString :: (IsString a) => a

#ifdef CURRENT_PACKAGE_VERSION
versionString = CURRENT_PACKAGE_VERSION
#else
versionString = "Unavailable"
#endif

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
      maxBlockSize = 1000000,
      maxMessageSize = 4000000,
      maxProtocolMessageSize = 4000000,
      maxCompactBlockIndex = 0xffff,
      maxSatoshi = 2100000000000000,
      userAgent =
        "/haskoin-btc:" <> versionString <> "/",
      defaultPort = 8333,
      minDiffBlocks = False,
      powNoRetarget = False,
      bip94 = False,
      powLimit =
        0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
      bip34Height = 227931,
      bip34Hash = Just "000000000000024b89b42a942fe0d9fea3bb44ab7bd1b19115dd6a759c0808b8",
      bip65Height = 388381,
      bip66Height = 363725,
      targetTimespan = 14 * 24 * 60 * 60,
      minimumChainWork = 0x0145ec036acc5ba740052af1a0,
      targetSpacing = 10 * 60,
      -- the first block where Taproot was enforced (BIP 341: the miner
      -- confirmation window after its lock-in; 709632 in the release notes of
      -- Bitcoin Core 0.21.1). Hash from mempool.space and blockstream.info,
      -- which agree.
      anchor =
        ( 709632,
          "0000000000000000000687bca986194dc2c1f949318629b44bb54ec0a94d8244"
        ),
      -- every rule of today from the anchor
      lateRules = Nothing,
      -- from scripts/utxo-commitments.sh btc: the parent of the anchor,
      -- every 50000 blocks, and the assumeutxo snapshots of Bitcoin Core,
      -- up to 1000 below the tip (978467)
      -- Read on 2026-12-01 from the synced mainnet node of the owner (Bitcoin Core 32.1,
      -- -coinstatsindex=1), one node only, and pasted unchanged.
      -- The value at 978,277 (not in this list), the end height of the bootstrap
      -- of haskoin-store, was reproduced independently by that bootstrap from
      -- the block files of the node: a second check of the machinery, not of
      -- these heights.
      utxoCommitments =
        [ ( 709631,
            "000000000000000000013712fc242ee6dd28476d0e9c931c75f83e6974c6bccc",
            "851d0019120dd7932c5b6917ffbe1ec62d6b16fd69e25ffc828523650c1a777b"
          ),
          ( 750000,
            "0000000000000000000592a974b1b9f087cb77628bb4a097d5c2c11b3476a58e",
            "ee94f06373ad38e366d04622e319f39eefc296d966275f76d2d94607647c5371"
          ),
          ( 800000,
            "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054",
            "3e22f8ceab4ef25240bc7ae186d7dbc955ca13159759bacb0e3c878c7a62d730"
          ),
          ( 840000,
            "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5",
            "ba56574e1b9a9f64ff9091b1baec407b35c9c34634c923e60467bc5e4265a637"
          ),
          ( 850000,
            "00000000000000000002a0b5db2a7f8d9087464c2586b546be7bce8eb53b8187",
            "6629a3afc015c0722598a386fdc658c77b768f6990baaa0719b4cbbc467e58fe"
          ),
          ( 880000,
            "000000000000000000010b17283c3c400507969a9c2afd1dcf2082ec5cca2880",
            "57e57037855a126bbeafc788ae78b3c0cf35dbc027a1b552f25f9a23291fb097"
          ),
          ( 900000,
            "000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a",
            "4cd4f4c121ce6ea215bfb5a01df6144466d1f429e139ac6ad49ed1a2b8c41b50"
          ),
          ( 910000,
            "0000000000000000000108970acb9522ffd516eae17acddcb1bd16469194a821",
            "bc2245fe34929609e212c355581a88fbb376383560bcc1bfa5e5ebed9c441f90"
          ),
          ( 935000,
            "0000000000000000000147034958af1652b2b91bba607beacc5e72a56f0fb5ee",
            "1ea5b8ebafcd8929fbedc23b180333a9a1610e2f13b88daedafa53af0fea3b35"
          ),
          ( 950000,
            "000000000000000000010b93c9ea1c29fea277383f0f7d1f26de8b5802e885ff",
            "0f6ca7d32462593fbe1ccabe4c2a2ecabb0ebb0f1653734eb367904b36de43a0"
          ),
          ( 965000,
            "00000000000000000001595977e6000ce56129f5c9b4073e31ccc30b90b97da9",
            "470693633245ed8224580c7ccc8676a279336abd83a71b02f8345d1cb3861b77"
          )
        ],
      -- Bitcoin Core 32.1 has no checkpoints: its minimum chain work and the
      -- low-work headers sync protect the sync instead.
      checkpoints = [],
      seeds =
        [ "dnsseed.bluematt.me", -- Matt Corallo
          "seed.bitcoin.jonasschnelli.ch", -- Jonas Schnelli
          "seed.btc.petertodd.net", -- Peter Todd
          "seed.bitcoin.sprovoost.nl", -- Sjors Provoost
          "dnsseed.emzy.de", -- Stephan Oeste
          "seed.bitcoin.wiz.biz", -- Jason Maurice
          "seed.mainnet.achownodes.xyz" -- Ava Chow
        ],
      bip44Coin = 0,
      sigHashForkId = Nothing,
      edaHeight = Nothing,
      daaHeight = Nothing,
      asertActivationTime = Nothing,
      asertHalfLife = 0,
      asertAnchorBlock = Nothing,
      segWit = True,
      cashAddrPrefix = Nothing,
      bech32Prefix = Just "bc",
      halvingInterval = 210000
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
      maxBlockSize = 1000000,
      maxMessageSize = 4000000,
      maxProtocolMessageSize = 4000000,
      maxCompactBlockIndex = 0xffff,
      maxSatoshi = 2100000000000000,
      userAgent = "/haskoin-btc-test:" <> versionString <> "/",
      defaultPort = 18333,
      minDiffBlocks = True,
      powNoRetarget = False,
      bip94 = False,
      powLimit =
        0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
      bip34Height = 21111,
      bip34Hash = Just "0000000023b3a96d3484e5abb3755c413e7d41500f8e2a5c3f0dd01299cd8ef8",
      bip65Height = 581885,
      bip66Height = 330776,
      targetTimespan = 14 * 24 * 60 * 60,
      minimumChainWork = 0x17f49f702147f10c0eb6,
      targetSpacing = 10 * 60,
      -- the first block where Taproot was enforced: MinBIP9WarningHeight of
      -- Bitcoin Core 32.1 (2013984) is that height plus the miner confirmation
      -- window of 2016 blocks. Hash from mempool.space and blockstream.info,
      -- which agree.
      anchor =
        ( 2011968,
          "000000000000eb906ab072652b86b05a1afeb95df53ed5c5a63aa3574e1f1b33"
        ),
      -- every rule of today from the anchor
      lateRules = Nothing,
      -- TO BE FILLED: the commitments to the coin set pinned for this
      -- network, none yet. Produce them with scripts/utxo-commitments.sh
      -- btctest against a node with -coinstatsindex=1, check them against a
      -- second node, and paste the list here (doc/validation/README.md,
      -- "Pinned commitments"). Never write a value by hand.
      utxoCommitments = [],
      -- Bitcoin Core 32.1 has no checkpoints: its minimum chain work and the
      -- low-work headers sync protect the sync instead.
      checkpoints = [],
      seeds =
        [ "testnet-seed.bitcoin.jonasschnelli.ch", -- Jonas Schnelli
          "seed.tbtc.petertodd.net", -- Peter Todd
          "testnet-seed.bluematt.me", -- Matt Corallo
          "seed.testnet.achownodes.xyz" -- Ava Chow
        ],
      bip44Coin = 1,
      sigHashForkId = Nothing,
      edaHeight = Nothing,
      daaHeight = Nothing,
      asertActivationTime = Nothing,
      asertHalfLife = 0,
      asertAnchorBlock = Nothing,
      segWit = True,
      cashAddrPrefix = Nothing,
      bech32Prefix = Just "tb",
      halvingInterval = 210000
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
      maxBlockSize = 1000000,
      maxMessageSize = 4000000,
      maxProtocolMessageSize = 4000000,
      maxCompactBlockIndex = 0xffff,
      maxSatoshi = 2100000000000000,
      userAgent = "/haskoin-btc-test4:" <> versionString <> "/",
      defaultPort = 48333,
      minDiffBlocks = True,
      powNoRetarget = False,
      bip94 = True,
      powLimit =
        0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
      bip34Height = 1,
      -- Bitcoin Core pins no block here: BIP34Hash is uint256{} on testnet4
      bip34Hash = Nothing,
      bip65Height = 1,
      bip66Height = 1,
      targetTimespan = 14 * 24 * 60 * 60,
      minimumChainWork = 0x0e346a558455ade8eca9,
      targetSpacing = 10 * 60,
      -- every rule from block 1 (Bitcoin Core 32.1: BIP34Height, BIP65Height,
      -- BIP66Height, CSVHeight and SegwitHeight 1, Taproot always active)
      anchor =
        ( 0,
          "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
        ),
      -- every rule of today from the anchor
      lateRules = Nothing,
      -- from scripts/utxo-commitments.sh btctest4: the parent of the anchor,
      -- every 50000 blocks, and the assumeutxo snapshots of Bitcoin Core,
      -- up to 1000 below the tip (164254)
      -- (read from one node, Jean-Pierre's, on 2026-12-01; on 2026-12-02 the
      -- tool haskoin-node-files computed each one above height 0 again from
      -- the node's block and undo files, and every one was equal)
      utxoCommitments =
        [ ( 0,
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
            "dd5ad2a105c2d29495f577245c357409002329b9f4d6182c0af3dc2f462555c8"
          ),
          ( 50000,
            "00000000e2c8c94ba126169a88997233f07a9769e2b009fb10cad0e893eff2cb",
            "7e9033cc638e537217624743ab4e416838f4dc6ed76b5fbfdc4e2f6a32b32552"
          ),
          ( 90000,
            "0000000002ebe8bcda020e0dd6ccfbdfac531d2f6a81457191b99fc2df2dbe3b",
            "e20b540e1e35d1de50be89cbb507531862aa22457ebd631dada83c9ffb1bf321"
          ),
          ( 100000,
            "0000000000524911745ab6eee9348bca9843c2c2b1b27eada246e3dc2f80b6b1",
            "f6cddfcb25fb2c1433627d189d3bc9d10d768b6cddbc97079b40148e2b7d9b58"
          ),
          ( 120000,
            "000000000bd2317e51b3c5794981c35ba894ce27d3e772d5c39ecd9cbce01dc8",
            "7f52ee6be3bc3051b03c8894bf606fd8d97072adda7e35cb4d8087fefc90cd46"
          ),
          ( 150000,
            "0000000000d9877342754dea8ec1eb24631517d38e3443c370465ee53a8b7434",
            "2e53f7e0c0b8f672c5c22a0b3124472533dbaa93d8796259b07924a9a734c06b"
          )
        ],
      checkpoints = [],
      seeds =
        [ "seed.testnet4.bitcoin.sprovoost.nl", -- Sjors Provoost
          "seed.testnet4.wiz.biz" -- Jason Maurice
        ],
      bip44Coin = 1,
      sigHashForkId = Nothing,
      edaHeight = Nothing,
      daaHeight = Nothing,
      asertActivationTime = Nothing,
      asertHalfLife = 0,
      asertAnchorBlock = Nothing,
      segWit = True,
      cashAddrPrefix = Nothing,
      bech32Prefix = Just "tb",
      halvingInterval = 210000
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
      maxBlockSize = 1000000,
      maxMessageSize = 4000000,
      maxProtocolMessageSize = 4000000,
      maxCompactBlockIndex = 0xffff,
      maxSatoshi = 2100000000000000,
      userAgent = "/haskoin-btc-regtest:" <> versionString <> "/",
      defaultPort = 18444,
      minDiffBlocks = True,
      powNoRetarget = True,
      bip94 = False,
      powLimit =
        0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
      bip34Height = 1,
      bip34Hash = Nothing,
      bip65Height = 1,
      bip66Height = 1,
      -- one day, as in Bitcoin Core (kernel/chainparams.cpp, CRegTestParams)
      targetTimespan = 24 * 60 * 60,
      minimumChainWork = 0,
      targetSpacing = 10 * 60,
      -- every rule from block 1 (Bitcoin Core 32.1 activates them all at
      -- height 0 or 1 on regtest)
      anchor =
        ( 0,
          "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
        ),
      -- every rule of today from the anchor
      lateRules = Nothing,
      -- a regtest chain is made by its user: nothing to pin
      utxoCommitments = [],
      checkpoints = [],
      -- the placeholder of Bitcoin Core, which never resolves
      seeds = ["dummySeed.invalid"],
      bip44Coin = 1,
      sigHashForkId = Nothing,
      edaHeight = Nothing,
      daaHeight = Nothing,
      asertActivationTime = Nothing,
      asertHalfLife = 0,
      asertAnchorBlock = Nothing,
      segWit = True,
      cashAddrPrefix = Nothing,
      bech32Prefix = Just "bcrt",
      halvingInterval = 150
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
      maxBlockSize = 32000000,
      maxMessageSize = 64000000,
      maxProtocolMessageSize = 2097152,
      maxCompactBlockIndex = 0xffffffff,
      maxSatoshi = 2100000000000000,
      userAgent = "/haskoin-bch:" <> versionString <> "/",
      defaultPort = 8333,
      minDiffBlocks = False,
      powNoRetarget = False,
      bip94 = False,
      powLimit =
        0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
      bip34Height = 227931,
      bip34Hash = Just "000000000000024b89b42a942fe0d9fea3bb44ab7bd1b19115dd6a759c0808b8",
      bip65Height = 388381,
      bip66Height = 363725,
      targetTimespan = 14 * 24 * 60 * 60,
      minimumChainWork = 0x030fd678912166474fe93f14,
      targetSpacing = 10 * 60,
      -- the first block under upgrade 12 (May 2026): upgrade12Height + 1 of
      -- Bitcoin Cash Node 29.2.0, whose checkpoints hold this hash
      anchor =
        ( 951145,
          "000000000000000000f64dbed68370486f945097ba90b17e30d7bf5c43df7a60"
        ),
      -- every rule of today from the anchor
      lateRules = Nothing,
      -- from scripts/utxo-commitments.sh bch: the parent of the anchor,
      -- every 50000 blocks, and the assumeutxo snapshots of Bitcoin Core,
      -- up to 1000 below the tip (979944)
      -- Read on 2026-12-01 from the synced mainnet node of the owner (Bitcoin Cash Node 29.2.0,
      -- -coinstatsindex=1), one node only, and pasted unchanged.
      utxoCommitments =
        [ ( 951144,
            "0000000000000000009647b105551f1776362ef92f08aa0312311ff0e9fdad3f",
            "e64a9de6805ffe632e522a3675613caed7b1275231c5947b6ab76e04346fd70d"
          )
        ],
      -- mapCheckpoints of Bitcoin Cash Node 29.2.0, src/chainparams.cpp
      checkpoints =
        [ ( 11111,
            "0000000069e244f73d78e8fd29ba2fd2ed618bd6fa2ee92559f542fdb26e7c1d"
          ),
          ( 33333,
            "000000002dd5588a74784eaa7ab0507a18ad16a236e7b1ce69f00d7ddfb5d0a6"
          ),
          ( 74000,
            "0000000000573993a3c9e41ce34471c079dcf5f52a0e824a81e7f953b8661a20"
          ),
          ( 105000,
            "00000000000291ce28027faea320c8d2b054b2e0fe44a773f3eefb151d6bdc97"
          ),
          ( 134444,
            "00000000000005b12ffd4cd315cd34ffd4a594f430ac814c91184a0d42d2b0fe"
          ),
          ( 168000,
            "000000000000099e61ea72015e79632f216fe6cb33d7899acb35b75c8303b763"
          ),
          ( 193000,
            "000000000000059f452a5f7340de6682a977387c17010ff6e6c3bd83ca8b1317"
          ),
          ( 210000,
            "000000000000048b95347e83192f69cf0366076336c639f9b7228e9ba171342e"
          ),
          ( 216116,
            "00000000000001b4f4b433e81ee46494af945cf96014816a4e2370f11b23df4e"
          ),
          ( 225430,
            "00000000000001c108384350f74090433e7fcf79a606b8e797f065b130575932"
          ),
          ( 250000,
            "000000000000003887df1f29024b06fc2200b55f8af8f35453d7be294df2d214"
          ),
          ( 279000,
            "0000000000000001ae8c72a0b0c301f67e3afca10e819efa9041e458e9bd7e40"
          ),
          ( 295000,
            "00000000000000004d9b4ef50f0f9d686fd69db2e03af35a100370c64632a983"
          ),
          ( 478559,
            "000000000000000000651ef99cb9fcbe0dadde1d424bd9f15ff20136191a5eec"
          ),
          ( 504032,
            "00000000000000000343e9875012f2062554c8752929892c82a0c0743ac7dcfd"
          ),
          ( 530359,
            "0000000000000000011ada8bd08f46074f44a8f155396f43e38acf9501c49103"
          ),
          ( 556767,
            "0000000000000000004626ff6e3b936941d341c5932ece4357eeccac44e6d56c"
          ),
          ( 582680,
            "000000000000000001b4b8e36aec7d4f9671a47872cb9a74dc16ca398c7dcc18"
          ),
          ( 609136,
            "000000000000000000b48bb207faac5ac655c313e41ac909322eaa694f5bc5b1"
          ),
          ( 635259,
            "00000000000000000033dfef1fc2d6a5d5520b078c55193a9bf498c5b27530f7"
          ),
          ( 661648,
            "0000000000000000029e471c41818d24b8b74c911071c4ef0b4a0509f9b5a8ce"
          ),
          ( 682900,
            "0000000000000000018b0a60a00ca53b69b213a8515e5eedbf8a207f0355fe42"
          ),
          ( 699484,
            "0000000000000000030192242425926218184a609a63efee615b7586d7f3972b"
          ),
          ( 714881,
            "000000000000000004cd628ee64c058183e780bc31143ff00680ea8af51fa0ff"
          ),
          ( 740238,
            "000000000000000002afc6fbd302f01f8cf4533f4b45207abc61d9f4297bf969"
          ),
          ( 741245,
            "000000000000000001c46d1d0f35df726bfb3e84cdc396d9edd9e2f8414191cd"
          ),
          ( 768220,
            "0000000000000000012f9d67fc9304253bdf204b65782816cbbc64913398e25b"
          ),
          ( 773784,
            "0000000000000000045cc0dbdd5cbbb86f7f63596e699ac5a11b2d41c65c6993"
          ),
          ( 792773,
            "000000000000000002fc0cdadaef1857bbd2936d37ea94f80ba3db4a5e8353e8"
          ),
          ( 845891,
            "0000000000000000017012058e7b67032926f1f20f96d1a2cd66abff9aaf8244"
          ),
          ( 853417,
            "000000000000000001c97a4c91c7a85d5f56a7ecd119f21abffdc6987a1be792"
          ),
          ( 873239,
            "000000000000000000e28c75f4b398b3ac410755d18ef9314b770c3d08cb130e"
          ),
          ( 878660,
            "000000000000000000c166d5661c13195722ae6fbee90f0ab2407ae60b71c2e6"
          ),
          ( 898374,
            "00000000000000000157a0a3dcdc80f1acd809648d238c1e893b26247091b3b4"
          ),
          ( 901000,
            "000000000000000001eda4b93cfe9bc790906f2358fc5643ff335da5e7bbae5d"
          ),
          ( 932228,
            "0000000000000000005a48a20e13f038be389952014373478b6a6a90d40e4680"
          ),
          ( 951145,
            "000000000000000000f64dbed68370486f945097ba90b17e30d7bf5c43df7a60"
          ),
          ( 960710,
            "00000000000000000275ee55c04aa109347c9ee0b5bb4617837df3044f7e1be5"
          ),
          ( 970892,
            "000000000000000000e76270e57f4ebbd2b282db46a1695984935126c0a68cd8"
          )
        ],
      seeds =
        [ "seed.flowee.cash", -- Flowee
          "seed-bch.bitcoinforks.org", -- Bitcoin Forks
          "btccash-seeder.bitcoinunlimited.info", -- Bitcoin Unlimited
          "seed.bchd.cash", -- BCHD
          "seed.bch.loping.net", -- Loping.net
          "bchseed.c3-soft.com", -- C3 Soft
          "bch.bitjson.com" -- Jason Dreyzehner
        ],
      bip44Coin = 145,
      sigHashForkId = Just 0,
      edaHeight = Just 478559,
      daaHeight = Just 504032,
      asertActivationTime = Just 1605441600,
      asertHalfLife = 2 * 24 * 60 * 60,
      -- Block 661647, as asertAnchorParams of Bitcoin Cash Node.
      asertAnchorBlock =
        Just (661647, "00000000000000000083ed4b7a780d59e3983513215518ad75654bb02deee62f"),
      segWit = False,
      cashAddrPrefix = Just "bitcoincash",
      bech32Prefix = Nothing,
      halvingInterval = 210000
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
      maxBlockSize = 2000000,
      maxMessageSize = 4000000,
      maxProtocolMessageSize = 2097152,
      maxCompactBlockIndex = 0xffffffff,
      maxSatoshi = 2100000000000000,
      userAgent = "/haskoin-bch-test4:" <> versionString <> "/",
      defaultPort = 28333,
      minDiffBlocks = True,
      powNoRetarget = False,
      bip94 = False,
      powLimit =
        0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
      bip34Height = 2,
      bip34Hash = Just "00000000b0c65b1e03baace7d5c093db0d6aac224df01484985ffd5e86a1a20c",
      bip65Height = 3,
      bip66Height = 4,
      targetTimespan = 14 * 24 * 60 * 60,
      minimumChainWork = 0xbd5a1b5bda45b5da,
      targetSpacing = 10 * 60,
      -- the first block under upgrade 12: upgrade12Height + 1 of Bitcoin
      -- Cash Node 29.2.0, whose checkpoints hold this hash
      anchor =
        ( 305848,
          "00000000601bf68f9927154cf55557b1c08245b4d415658d1cbcd1eb4502dabc"
        ),
      -- every rule of today from the anchor
      lateRules = Nothing,
      -- from scripts/utxo-commitments.sh bchtest4: the parent of the anchor,
      -- every 50000 blocks, and the assumeutxo snapshots of Bitcoin Core,
      -- up to 1000 below the tip (334737)
      -- (read from one node, Jean-Pierre's, on 2026-12-01; on 2026-12-02 the
      -- tool haskoin-node-files computed each one above height 0 again from
      -- the node's block and undo files, and every one was equal)
      utxoCommitments =
        [ ( 305847,
            "00000000c45de7decceacab29002b82e454841dccf0a71db13b0572081d3cc8c",
            "26d3a745eaea83dc6f009c52e2adeeb6061403faccec84d86d9b5f9eff4b9fe2"
          )
        ],
      -- mapCheckpoints of Bitcoin Cash Node 29.2.0, src/chainparams.cpp
      checkpoints =
        [ ( 5000,
            "000000009f092d074574a216faec682040a853c4f079c33dfd2c3ef1fd8108c4"
          ),
          ( 16845,
            "00000000fb325b8f34fe80c96a5f708a08699a68bbab82dba4474d86bd743077"
          ),
          ( 38000,
            "000000000015197537e59f339e3b1bbf81a66f691bd3d7aa08560fc7bf5113fb"
          ),
          ( 54700,
            "00000000009af4379d87f17d0f172ee4769b48839a5a3a3e81d69da4322518b8"
          ),
          ( 68117,
            "0000000000a2c2fc11a3b72adbd10a3f02a1f8745da55a85321523043639829a"
          ),
          ( 95465,
            "00000000a77206a2265cabc47cc2c34706ba1c5e5a5743ac6681b83d43c91a01"
          ),
          ( 115252,
            "00000000ae25e85d9e22cd6c8d72c2f5d4b0222289d801b7f633aeae3f8c6367"
          ),
          ( 121428,
            "00000000002cf277337c504f7ce708cce851d5d20cad2936fedf3be95a9ca5eb"
          ),
          ( 128070,
            "00000000044f34642fa3d91e34678737cc10a821a4696f50c187091c3df480c2"
          ),
          ( 148044,
            "0000000008d96c4423ac92aa200af82819339435251736b08babde1ecaf8a5b6"
          ),
          ( 200741,
            "0000000007d8ccbb767c269551dd81c520463066bec8654a18f4106aa53dc816"
          ),
          ( 206379,
            "000000001d44ca6c351af579f81703c0a175d1d4554db70ae7b7f7df2919eaf9"
          ),
          ( 226116,
            "000000008416a726dd957835add86d7166ef331b74f2f2ca38928dcd56484f8e"
          ),
          ( 232000,
            "0000000018ef632fc8a77dd4ff6a6e29ad2c7af405af63247c6f28a051b1b817"
          ),
          ( 253319,
            "00000000004605937a919cf6f636b68e8137b5cb0226ddbc9e00f386ef02999b"
          ),
          ( 277407,
            "00000000fd6af07e5c4618de0cc36796f9470620eb4610584d9011b9f41d3400"
          ),
          ( 305848,
            "00000000601bf68f9927154cf55557b1c08245b4d415658d1cbcd1eb4502dabc"
          ),
          ( 313651,
            "000000005c58d20403191a778c51206eca7552629c1e390313e786d2c388d0fb"
          ),
          ( 325709,
            "00000000000097a6ca206aa88b45a2158eea1a9ab8a49aed8f4b193d558e74b4"
          )
        ],
      seeds =
        [ "testnet4-seed-bch.toom.im", -- Jonathan Toomim
          "seed.tbch4.loping.net", -- Loping.net
          "testnet4-seed.flowee.cash", -- Flowee
          "testnet4.bitjson.com" -- Jason Dreyzehner
        ],
      bip44Coin = 1,
      sigHashForkId = Just 0,
      edaHeight = Just 7,
      daaHeight = Just 3001,
      asertActivationTime = Just 1605441600,
      asertHalfLife = 60 * 60,
      -- Block 16844, as asertAnchorParams of Bitcoin Cash Node.
      asertAnchorBlock =
        Just (16844, "00000000602570ee2b66c1d3f75d404c234f8aacdcc784da97e65838a2daf0fc"),
      segWit = False,
      cashAddrPrefix = Just "bchtest",
      bech32Prefix = Nothing,
      halvingInterval = 210000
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
      maxBlockSize = 32000000,
      maxMessageSize = 64000000,
      maxProtocolMessageSize = 2097152,
      maxCompactBlockIndex = 0xffffffff,
      maxSatoshi = 2100000000000000,
      userAgent = "/haskoin-bch-test:" <> versionString <> "/",
      defaultPort = 18333,
      minDiffBlocks = True,
      powNoRetarget = False,
      bip94 = False,
      powLimit =
        0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
      bip34Height = 21111,
      bip34Hash = Just "0000000023b3a96d3484e5abb3755c413e7d41500f8e2a5c3f0dd01299cd8ef8",
      bip65Height = 581885,
      bip66Height = 330776,
      targetTimespan = 14 * 24 * 60 * 60,
      minimumChainWork = 0x011fdbbe582349040762,
      targetSpacing = 10 * 60,
      -- the first block under upgrade 12: upgrade12Height + 1 of Bitcoin
      -- Cash Node 29.2.0, whose checkpoints hold this hash
      anchor =
        ( 1710483,
          "00000000078fe0c74ffa0c5221081c34774aa7d17a3c14c36f952f829463f120"
        ),
      -- every rule of today from the anchor
      lateRules = Nothing,
      -- TO BE FILLED: the commitments to the coin set pinned for this
      -- network, none yet. Produce them with scripts/utxo-commitments.sh
      -- bchtest3 against a node with -coinstatsindex=1, check them against a
      -- second node, and paste the list here (doc/validation/README.md,
      -- "Pinned commitments"). Never write a value by hand.
      utxoCommitments = [],
      -- mapCheckpoints of Bitcoin Cash Node 29.2.0, src/chainparams.cpp
      checkpoints =
        [ ( 546,
            "000000002a936ca763904c3c35fce2f3556c559c0214345d31b1bcebf76acb70"
          ),
          ( 1155876,
            "00000000000e38fef93ed9582a7df43815d5c2ba9fd37ef70c9a0ea4a285b8f5"
          ),
          ( 1188698,
            "0000000000051b450faa75bb8e1ea30bc18c4b9736e765d2794259a53bc83f99"
          ),
          ( 1303885,
            "00000000000000479138892ef0e4fa478ccc938fb94df862ef5bde7e8dee23d3"
          ),
          ( 1341712,
            "00000000fffc44ea2e202bd905a9fbbb9491ef9e9d5a9eed4039079229afa35b"
          ),
          ( 1500206,
            "000000000000360769353e933530c40d3f00565a4e7731ff56027e23fa74a8ef"
          ),
          ( 1526155,
            "0000000057fa336560212f0ff351ca6b2008c6c48032bc305e5b4663e837953f"
          ),
          ( 1532821,
            "00000000000000e2e476a806171758c75e6fd4c28d1435a56701df87874ddd2f"
          ),
          ( 1552788,
            "000000007bc92323648b95ea8401a2247e977b653b13adb9e40748ce06b30a5e"
          ),
          ( 1582896,
            "000000000000088ef4d908ed35dc511b97fe4df78d5e37ab1e1aea4084d19506"
          ),
          ( 1605521,
            "000000000000007d4c561056e9bcb3ab7591d024b18fff4bc27cca4d51d4780e"
          ),
          ( 1610899,
            "00000000e2f5dde96179ea278285118ad69e5d94b9269fef63c604b3d551a5d0"
          ),
          ( 1630783,
            "000000002e0058b88b1857bbf2ca3edaaade318e54bbb9226ca53b3ae5528f90"
          ),
          ( 1636000,
            "0000000000001af6a0fb0ec4f079858b6add6d070381f94157be80fdb4809c65"
          ),
          ( 1658050,
            "0000000015d90bbd6deeb63cf86dc1f794d76c697d2ea86a42158c8003da8c5e"
          ),
          ( 1689348,
            "000000001935f758281aa60414a1218dcd09b4dc6b7ad0be2a3cddbcd38ff265"
          ),
          ( 1710483,
            "00000000078fe0c74ffa0c5221081c34774aa7d17a3c14c36f952f829463f120"
          ),
          ( 1718198,
            "00000000fb70d93bc600b9189f2bb13383b0e44d96a4547615b3c194680e6308"
          ),
          ( 1730264,
            "000000000001ce982fa29717a4ed233b0e5a7a8b9936a17fdeeccc5c1d0af795"
          )
        ],
      seeds =
        [ "testnet-seed.bchd.cash", -- BCHD
          "seed.tbch.loping.net", -- Loping.net
          "testnet-seed.bitcoinunlimited.info" -- Bitcoin Unlimited
        ],
      bip44Coin = 1,
      sigHashForkId = Just 0,
      edaHeight = Just 1155876,
      daaHeight = Just 1188698,
      asertActivationTime = Just 1605441600,
      asertHalfLife = 60 * 60,
      asertAnchorBlock = Nothing,
      segWit = False,
      cashAddrPrefix = Just "bchtest",
      bech32Prefix = Nothing,
      halvingInterval = 210000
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
      maxBlockSize = 32000000,
      maxMessageSize = 64000000,
      maxProtocolMessageSize = 2097152,
      maxCompactBlockIndex = 0xffffffff,
      maxSatoshi = 2100000000000000,
      userAgent = "/haskoin-bch-regtest:" <> versionString <> "/",
      defaultPort = 18444,
      minDiffBlocks = True,
      powNoRetarget = True,
      bip94 = False,
      powLimit =
        0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
      bip34Height = 100000000,
      bip34Hash = Nothing,
      bip65Height = 1351,
      bip66Height = 1251,
      targetTimespan = 14 * 24 * 60 * 60,
      minimumChainWork = 0,
      targetSpacing = 10 * 60,
      -- upgrade12Height is 0 in Bitcoin Cash Node 29.2.0, so block 1 is the
      -- first under upgrade 12; the rules the node starts later on regtest
      -- are in lateRules
      anchor =
        ( 0,
          "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
        ),
      -- the heights of CRegTestParams of Bitcoin Cash Node 29.2.0
      -- (src/chainparams.cpp): CSVHeight, BIP65Height, BIP66Height and
      -- BIP34Height; BIP34Hash is zero, so ConnectBlock checks BIP 30 on
      -- every block
      lateRules =
        Just
          LateRules
            { csvHeight = 576,
              cltvHeight = 1351,
              derSigHeight = 1251,
              coinbaseHeight = 100000000,
              bip30 = True
            },
      -- a regtest chain is made by its user: nothing to pin
      utxoCommitments = [],
      -- mapCheckpoints of Bitcoin Cash Node 29.2.0, src/chainparams.cpp
      checkpoints =
        [ ( 0,
            "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
          )
        ],
      -- Bitcoin Cash Node has no seeds on regtest.
      seeds = [],
      bip44Coin = 1,
      sigHashForkId = Just 0,
      -- uahfHeight and daaHeight are 0 in Bitcoin Cash Node, so both rules
      -- apply from block 1. No-retargeting comes first on regtest, so they
      -- change no difficulty.
      edaHeight = Just 1,
      daaHeight = Just 1,
      asertActivationTime = Just 1605441600,
      asertHalfLife = 2 * 24 * 60 * 60,
      asertAnchorBlock = Nothing,
      segWit = False,
      cashAddrPrefix = Just "bchreg",
      bech32Prefix = Nothing,
      halvingInterval = 150
    }

{-# DEPRECATED btcTest "Testnet3 is deprecated: use btcTest4" #-}

-- | List of all networks supported by this library, the deprecated 'btcTest'
-- included.
allNets :: [Network]
allNets = [btc, bch, btcTest, btcTest4, bchTest4, bchTest3, btcRegTest, bchRegTest]
