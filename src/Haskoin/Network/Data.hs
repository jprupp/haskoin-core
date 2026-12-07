{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Data
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The t'Network' record: what sets one chain apart from another, such as the
-- prefixes of its addresses and keys, the magic bytes of its block files, its
-- genesis block and whether it has SegWit or a fork id. The functions of the
-- library that depend on the chain take a t'Network' as an argument, rather
-- than a type for each chain, so that one program can serve several chains
-- and choose one at run time.
--
-- "Haskoin.Network.Constants" defines the networks that the library knows.
-- A program that needs other settings takes one of them and changes its
-- fields with a record update.
--
-- The record holds only what the library and the programs built on it read
-- and write: it has none of the rules of a chain (proof of work,
-- checkpoints, activation heights, message limits), which are the node's.
-- One activation is there all the same, 'fasterBlocksTime': the time
-- between blocks changes what a block is worth ('computeSubsidy',
-- "Haskoin.Network.Ticks"), which a program that only reads the chain
-- still states.
module Haskoin.Network.Data
  ( Network (..),
    ChainFamily (..),
    getNetworkTx,
    genesisBlock,
    computeSubsidy,
  )
where

import Control.DeepSeq
import Data.Bits (shiftR)
import Data.Bytes.Get (MonadGet)
import Data.Bytes.Serial (deserialize)
import Data.Text (Text)
import Data.Word (Word32, Word64, Word8)
import GHC.Generics (Generic)
import Haskoin.Block.Common
import Haskoin.Transaction.Common (Tx, parseLegacyTx)

-- | The chain that a network belongs to, and so the reference node whose
-- rules it follows: Bitcoin Core for 'Bitcoin', Bitcoin Cash Node for
-- 'BitcoinCash'. Code that has to choose between the rules of the two chains
-- asks 'chain' of the t'Network'. Before this field it guessed from
-- 'sigHashForkId', which a network made by hand could set either way.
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

-- | Network definition.
data Network = Network
  { -- | lowercase alphanumeric and dashes
    name :: !String,
    -- | the chain of the network, whose rules it follows
    chain :: !ChainFamily,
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
    -- files of a node and each message between its peers
    magic :: !Word32,
    -- | genesis block header
    genesisHeader :: !BlockHeader,
    -- | coinbase transaction of the genesis block
    genesisTx :: !Tx,
    -- | maximum amount of satoshi
    maxSatoshi :: !Word64,
    -- | default port of the peer-to-peer connections of a node
    defaultPort :: !Int,
    -- | BIP44 derivation path root
    bip44Coin :: !Word32,
    -- | fork id for replay protection
    sigHashForkId :: !(Maybe Word32),
    -- | segregated witness active
    segWit :: !Bool,
    -- | CashAddr prefix (for Bitcoin Cash)
    cashAddrPrefix :: !(Maybe Text),
    -- | Bech32 prefix (for SegWit network)
    bech32Prefix :: !(Maybe Text),
    -- | Subsidy halving interval, in blocks of the first target block
    -- time: ten minutes, 600 ticks ("Haskoin.Network.Ticks")
    halvingInterval :: !Word32,
    -- | the median time past from which the blocks of the chain are one
    -- minute apart instead of ten, by the upgrade of Bitcoin Cash of May
    -- 2027 (CHIP-2025-03 \"Faster Blocks\"): @upgrade2027ActivationTime@
    -- of Bitcoin Cash Node. 'Nothing' on Bitcoin, whose blocks stay ten
    -- minutes apart. The height at which a chain switched is not a
    -- constant: it follows from the times of its blocks
    -- ('Haskoin.Network.Ticks.fasterBlocksHeight').
    fasterBlocksTime :: !(Maybe Word32)
  }
  deriving (Eq, Show, Read, Generic, NFData)

-- | Read a transaction as the reference node of the network reads it, from
-- its raw bytes (@getrawtransaction@, @decoderawtransaction@, a block). On a
-- network with SegWit this is the extended format of BIP 144, with its
-- marker, flag and witness. On a network without SegWit it is the old format
-- only: Bitcoin Cash Node has no witness format, so it reads the marker byte
-- as an input count of zero, and so does this function. Reading the old
-- format there also means that bytes from elsewhere cannot make a program
-- build witness stacks for Bitcoin Cash.
getNetworkTx :: (MonadGet m) => Network -> m Tx
getNetworkTx net
  | net.segWit = deserialize
  | otherwise = parseLegacyTx
{-# INLINE getNetworkTx #-}

-- | The genesis block of a network: its genesis header and the coinbase
-- transaction that the header commits to.
genesisBlock :: Network -> Block
genesisBlock net = Block net.genesisHeader [net.genesisTx]

-- | The subsidy of the block at a height, in satoshi: 50 coins, halved every
-- 'halvingInterval' blocks, and nothing after 64 halvings, as
-- @GetBlockSubsidy@ of Bitcoin Core computes it. A block may pay its miner
-- this and the fees of its transactions.
--
-- It counts blocks of ten minutes, and is right for every block of
-- Bitcoin, and for every block of Bitcoin Cash up to the one that
-- activates its one-minute blocks (May 2027, 'fasterBlocksTime'). A block
-- after that one is worth a tenth of what this says:
-- 'Haskoin.Network.Ticks.blockSubsidy' is right for both, given the height
-- of that block. It is kept, unchanged, for the callers that only have the
-- height.
computeSubsidy :: Network -> BlockHeight -> Word64
computeSubsidy net height =
  let halvings = height `div` net.halvingInterval
      ini = 50 * 100 * 1000 * 1000
   in if halvings >= 64
        then 0
        else ini `shiftR` fromIntegral halvings
