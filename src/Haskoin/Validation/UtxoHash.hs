{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.UtxoHash
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- A commitment to a set of unspent outputs: 32 bytes that sum up the whole
-- set, kept up to date block by block, and equal to what the node of the
-- chain prints for the same set.
--
-- = What it is for
--
-- Validation in this library takes the coins from the caller
-- ("Haskoin.Validation.Common"), and below the anchor of a network blocks
-- are not validated in full (@doc\/validation\/README.md@). A caller that
-- loads a set of coins from elsewhere (a snapshot, another program, a
-- backup) needs to know that it is the right set, and a caller that
-- connects blocks wants to check its own set now and then. The library
-- pins the commitment of the set at the anchor and at some later heights;
-- this module computes it, so that a set can be compared with the pinned
-- value.
--
-- = Why a multiset hash
--
-- The set of a node holds tens of millions of coins. A hash of the whole
-- set in order (the @hash_serialized_3@ of the nodes) must read all of it
-- again for every new value. A multiset hash ("Haskoin.Crypto.MuHash",
-- "Haskoin.Crypto.EcMultiset") is updated in place: connecting a block
-- adds the coins it makes and removes those it spends, at the cost of the
-- block alone, and gives the hash of the whole set after it. Neither node
-- enforces such a commitment, but each computes one in its index of coin
-- statistics (@-coinstatsindex@), so a value here can be checked against a
-- real node:
--
-- * on Bitcoin, MuHash3072, as @gettxoutsetinfo muhash@ of Bitcoin Core;
-- * on Bitcoin Cash, the EC multiset hash, as @gettxoutsetinfo ecmh@ of
--   Bitcoin Cash Node. That node also has @muhash_testing@, the hash of
--   Bitcoin Core over its own set: 'emptyUtxoHashOf' 'UtxoMuHash' gives it.
--
-- = Which coins
--
-- The coins are those of the set of the node, each written as the node
-- writes it for its hash ('utxoHashBytes'):
--
-- * an output that no script can spend (@OP_RETURN@ first, or a script
--   over 10,000 bytes) is never a coin: the block functions of each chain
--   leave it out already;
-- * the genesis block adds nothing: its coinbase is not in the set;
-- * the coinbases of blocks 91722 and 91812 of the main chain, which later
--   coinbases repeated (BIP 30), are left out, as the index of the node
--   leaves them out (@IsBIP30Unspendable@). The repeats, in blocks 91842
--   and 91880, replaced them in the set of the node; the block functions
--   of the library report the repeats as new coins and not the replaced
--   ones as spent, so leaving out the first ones gives the set of the node.
--
-- The hash after a block is that of the set after connecting that block,
-- as @gettxoutsetinfo@ prints it for that block.
--
-- = What the commitment proves, and what it does not
--
-- Two sets with the same commitment are the same set, unless someone can
-- break the hash. The commitment says nothing about where the set came
-- from: a pinned value proves that a set is the one that whoever pinned it
-- computed it from, at that block. It is a convention of this library, not
-- a rule of either chain: no block commits to it, and a node does not
-- check it.
module Haskoin.Validation.UtxoHash
  ( -- * The state
    UtxoHash,
    UtxoHashKind (..),
    utxoHashKind,
    emptyUtxoHash,
    emptyUtxoHashOf,
    kindOf,

    -- * Coins
    addCoin,
    removeCoin,
    utxoHashBytes,

    -- * Blocks
    connectCoins,
    disconnectCoins,
    connectBitcoinBlock,
    disconnectBitcoinBlock,
    connectBitcoinCashBlock,
    disconnectBitcoinCashBlock,
    isBip30Unspendable,

    -- * The commitment
    UtxoCommitment (..),
    utxoCommitment,
    commitmentToHex,
    hexToCommitment,
  )
where

import Control.DeepSeq (NFData (..))
import Data.Binary (Binary (..))
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Bytes.Get (getWord8, runGetS)
import Data.Bytes.Put (putWord32le, putWord8, runPutS)
import Data.Bytes.Serial (Serial (..))
import Data.Maybe (isJust)
import Data.Serialize (Serialize (..))
import Data.Text (Text)
import Haskoin.Block.Common (BlockHash, BlockHeight, hexToBlockHash)
import Haskoin.Crypto.EcMultiset (EcMultiset, emptyEcMultiset)
import Haskoin.Crypto.EcMultiset qualified as Ecmh
import Haskoin.Crypto.Hash (Hash256 (..))
import Haskoin.Crypto.MuHash (MuHash, emptyMuHash)
import Haskoin.Crypto.MuHash qualified as MuHash
import Haskoin.Network.Common (putVarInt, putVarIntBytes)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common (OutPoint (..), TxOut (..))
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCashNode.Block qualified as Bchn
import Haskoin.Validation.BitcoinCore.Block qualified as Core
import Haskoin.Validation.Common (Utxo (..))

-- | Which multiset hash a commitment uses.
data UtxoHashKind
  = -- | MuHash3072, @gettxoutsetinfo muhash@ of Bitcoin Core and
    -- @gettxoutsetinfo muhash_testing@ of Bitcoin Cash Node
    UtxoMuHash
  | -- | the EC multiset hash, @gettxoutsetinfo ecmh@ of Bitcoin Cash Node
    UtxoEcmh
  deriving (Eq, Ord, Show, Read, Enum, Bounded)

-- | The running hash of a set of coins. It changes with each coin added or
-- removed, and 'utxoCommitment' gives the 32 bytes of the set at any time.
--
-- 'Serial' writes one byte for the kind (0 for MuHash3072, 1 for the EC
-- multiset hash) and then the state as the node stores it: 768 bytes for
-- MuHash3072, 33 for the EC multiset hash. The byte of the kind is a
-- convention of this library.
data UtxoHash
  = MuHashState !MuHash
  | EcmhState !EcMultiset
  deriving (Eq, Show)

instance NFData UtxoHash where
  rnf (MuHashState m) = rnf m
  rnf (EcmhState m) = rnf m

instance Serial UtxoHash where
  serialize (MuHashState m) = putWord8 0 >> serialize m
  serialize (EcmhState m) = putWord8 1 >> serialize m
  deserialize = getWord8 >>= kind
    where
      kind 0 = MuHashState <$> deserialize
      kind 1 = EcmhState <$> deserialize
      kind _ = fail "not the kind of a hash of coins"

instance Binary UtxoHash where
  put = serialize
  get = deserialize

instance Serialize UtxoHash where
  put = serialize
  get = deserialize

-- | The kind of the node of a network: the EC multiset hash on Bitcoin
-- Cash, MuHash3072 on Bitcoin.
--
-- The chain is told by 'sigHashForkId' for now, which only Bitcoin Cash
-- networks set. This is the one place that tells.
utxoHashKind :: Network -> UtxoHashKind
utxoHashKind net = if isJust net.sigHashForkId then UtxoEcmh else UtxoMuHash

-- | The hash of an empty set of coins, of the kind of the node of the
-- network ('utxoHashKind').
emptyUtxoHash :: Network -> UtxoHash
emptyUtxoHash = emptyUtxoHashOf . utxoHashKind

-- | The hash of an empty set of coins, of a kind.
emptyUtxoHashOf :: UtxoHashKind -> UtxoHash
emptyUtxoHashOf UtxoMuHash = MuHashState emptyMuHash
emptyUtxoHashOf UtxoEcmh = EcmhState emptyEcMultiset

-- | The kind of a hash.
kindOf :: UtxoHash -> UtxoHashKind
kindOf (MuHashState _) = UtxoMuHash
kindOf (EcmhState _) = UtxoEcmh

-- | Add a coin to the set.
addCoin :: OutPoint -> Utxo -> UtxoHash -> UtxoHash
addCoin op coin (MuHashState m) = MuHashState (MuHash.insert (utxoHashBytes UtxoMuHash op coin) m)
addCoin op coin (EcmhState m) = EcmhState (Ecmh.insert (utxoHashBytes UtxoEcmh op coin) m)

-- | Remove a coin from the set. The coin must be the one in the set, its
-- height and whether it is of a coinbase included, as the block functions
-- of each chain report it in their coins spent.
removeCoin :: OutPoint -> Utxo -> UtxoHash -> UtxoHash
removeCoin op coin (MuHashState m) = MuHashState (MuHash.remove (utxoHashBytes UtxoMuHash op coin) m)
removeCoin op coin (EcmhState m) = EcmhState (Ecmh.remove (utxoHashBytes UtxoEcmh op coin) m)

-- | The bytes of a coin that the hash takes, as the node writes them.
--
-- * MuHash3072 (@TxOutSer@ of @kernel\/coinstats.cpp@ of Bitcoin Core,
--   @basicUTXOSer@ of @coinstats.cpp@ of Bitcoin Cash Node): the outpoint
--   (32 bytes of the transaction id and 4 of the index), the height
--   shifted left by one with the bit of the coinbase, in 4 bytes, and the
--   output (8 bytes of value, the script with its length).
-- * The EC multiset hash (@UTXOSerBase@ of @utxosync\/primitives.h@ of
--   Bitcoin Cash Node): the transaction id, the index in a compact size,
--   the height and coinbase bit in 4 bytes, the value in a compact size,
--   and the script with its length.
--
-- On Bitcoin Cash the script of an output holds its token prefix, as the
-- node serializes it, so tokens need nothing more. All numbers are
-- little-endian.
utxoHashBytes :: UtxoHashKind -> OutPoint -> Utxo -> ByteString
utxoHashBytes kind op coin = runPutS $ case kind of
  UtxoMuHash -> do
    serialize op
    putWord32le code
    serialize coin.output
  UtxoEcmh -> do
    serialize op.hash
    putVarInt op.index
    putWord32le code
    putVarInt coin.output.value
    putVarIntBytes coin.output.script
  where
    code = (coin.height `shiftL` 1) .|. (if coin.coinbase then 1 else 0)

-- | Connect a block: remove the coins it spends, add those it makes. The
-- block is named by its height and hash, for the special cases of the
-- node: the genesis block (height 0) changes nothing, and the coinbases of
-- 'isBip30Unspendable' blocks are not added.
connectCoins :: BlockHeight -> BlockHash -> [(OutPoint, Utxo)] -> [(OutPoint, Utxo)] -> UtxoHash -> UtxoHash
connectCoins height hash spent created h0
  | height == 0 = h0
  | otherwise = foldl' add (foldl' (\h (op, c) -> removeCoin op c h) h0 spent) (kept height hash created)
  where
    add h (op, c) = addCoin op c h

-- | Undo 'connectCoins' of the same block: remove the coins it made, put
-- back those it spent.
disconnectCoins :: BlockHeight -> BlockHash -> [(OutPoint, Utxo)] -> [(OutPoint, Utxo)] -> UtxoHash -> UtxoHash
disconnectCoins height hash spent created h0
  | height == 0 = h0
  | otherwise = foldl' add (foldl' (\h (op, c) -> removeCoin op c h) h0 (kept height hash created)) spent
  where
    add h (op, c) = addCoin op c h

-- | The coins made by a block that are in the set of the node.
kept :: BlockHeight -> BlockHash -> [(OutPoint, Utxo)] -> [(OutPoint, Utxo)]
kept height hash created
  | isBip30Unspendable height hash = filter (\(_, c) -> not c.coinbase) created
  | otherwise = created

-- | 'connectCoins' with the coins of a Bitcoin block, from
-- 'Haskoin.Validation.BitcoinCore.Block.validateBlock' or
-- 'Haskoin.Validation.BitcoinCore.Block.applyBlock'.
connectBitcoinBlock :: BlockHeight -> BlockHash -> Core.BlockCoins -> UtxoHash -> UtxoHash
connectBitcoinBlock height hash coins = connectCoins height hash coins.spent coins.created

-- | 'disconnectCoins' with the coins of a Bitcoin block.
disconnectBitcoinBlock :: BlockHeight -> BlockHash -> Core.BlockCoins -> UtxoHash -> UtxoHash
disconnectBitcoinBlock height hash coins = disconnectCoins height hash coins.spent coins.created

-- | 'connectCoins' with the coins of a Bitcoin Cash block, from
-- 'Haskoin.Validation.BitcoinCashNode.Block.validateBlock' or
-- 'Haskoin.Validation.BitcoinCashNode.Block.applyBlockBelowAnchor'.
connectBitcoinCashBlock :: BlockHeight -> BlockHash -> Bchn.BlockChanges -> UtxoHash -> UtxoHash
connectBitcoinCashBlock height hash changes = connectCoins height hash changes.spent changes.created

-- | 'disconnectCoins' with the coins of a Bitcoin Cash block.
disconnectBitcoinCashBlock :: BlockHeight -> BlockHash -> Bchn.BlockChanges -> UtxoHash -> UtxoHash
disconnectBitcoinCashBlock height hash changes = disconnectCoins height hash changes.spent changes.created

-- | The two blocks of the main chain whose coinbases later coinbases
-- repeated, and which are therefore not in the set of the node
-- (@IsBIP30Unspendable@ of @validation.cpp@ of both nodes): 91722 and
-- 91812. Bitcoin Cash shares them.
isBip30Unspendable :: BlockHeight -> BlockHash -> Bool
isBip30Unspendable height hash =
  (height == 91722 && is "00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e")
    || (height == 91812 && is "00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f")
  where
    is t = Just hash == hexToBlockHash t

-- | The 32 bytes that sum up a set of coins. 'Show', 'commitmentToHex'
-- and 'hexToCommitment' write them as the node prints them: the bytes of
-- the digest reversed, in hexadecimal, as block hashes are printed. The
-- field holds the digest in its own order.
newtype UtxoCommitment = UtxoCommitment {get :: Hash256}
  deriving (Eq, Ord)

instance Show UtxoCommitment where
  showsPrec _ = shows . commitmentToHex

instance NFData UtxoCommitment where
  rnf (UtxoCommitment h) = rnf h

-- | The commitment of the set: the digest of the multiset hash
-- ('Haskoin.Crypto.MuHash.finalize',
-- 'Haskoin.Crypto.EcMultiset.finalize'). Computing it from a MuHash3072
-- costs a modular inverse: under 20 µs on the release build.
utxoCommitment :: UtxoHash -> UtxoCommitment
utxoCommitment (MuHashState m) = UtxoCommitment (MuHash.finalize m)
utxoCommitment (EcmhState m) = UtxoCommitment (Ecmh.finalize m)

-- | The commitment as @gettxoutsetinfo@ prints it (@muhash@, @ecmh@,
-- @muhash_testing@).
commitmentToHex :: UtxoCommitment -> Text
commitmentToHex (UtxoCommitment h) = encodeHex (B.reverse (fromShort h.get))

-- | Read the hex of 'commitmentToHex'.
hexToCommitment :: Text -> Maybe UtxoCommitment
hexToCommitment t = do
  bytes <- decodeHex t
  if B.length bytes == 32
    then either (const Nothing) (Just . UtxoCommitment) (runGetS deserialize (B.reverse bytes))
    else Nothing
