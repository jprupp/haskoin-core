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
-- pins the commitment of the set at the parent of the anchor and at some
-- later heights ('Haskoin.Network.Data.utxoCommitments'); this module
-- computes it, and "Haskoin.Validation" compares it with the pinned values.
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
--   leave it out of the t'CoinChanges' already;
-- * the genesis block adds nothing: its coinbase is not in the set;
-- * the coinbases of blocks 91722 and 91812 of the main chain are left out
--   ('isBip30Unspendable'), as the index of the node leaves them out
--   (@IsBIP30Unspendable@ of @CoinStatsIndex::CustomAppend@).
--
-- == The repeated coinbases of BIP 30, and t'CoinChanges'
--
-- This is the one place that says how the two fit. The coinbases of blocks
-- 91842 and 91880 repeat, byte for byte, those of 91812 and 91722. The
-- t'CoinChanges' of 91722 and 91812 hold their coinbase coin in 'created',
-- as of any block; those of 91842 and 91880 hold the repeat in 'created'
-- and nothing in 'spent': the repeat overwrites the earlier coin, which
-- the nodes lost for good. The hash never adds the coinbases of 91722 and
-- 91812 ('connectCoins' leaves them out), so when 91842 and 91880 add
-- theirs, each outpoint is in the hash once, as in the set of the node,
-- and undoing 91842 or 91880 removes it and brings nothing back, as
-- undoing the t'CoinChanges' does. Between 91722 and 91880 a set held by a
-- caller (a t'Haskoin.Validation.UtxoMap.UtxoMap') holds a coin that the
-- hash leaves out, so a hash of that whole set differs from the running
-- one there; from block 91880 up the two agree, at every height a network
-- pins.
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
-- check it. "Haskoin.Validation" checks the values that a network pins
-- ('Haskoin.Network.Data.utxoCommitments'), during the processing of blocks
-- and for a snapshot.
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
    isBip30Unspendable,

    -- * A whole set
    hashCoins,
    unionUtxoHash,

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
import Data.Bytes.Get (getWord8)
import Data.Bytes.Put (putWord32le, putWord8, runPutS)
import Data.Bytes.Serial (Serial (..))
import Data.Serialize (Serialize (..))
import Haskoin.Block.Common (BlockHash, BlockHeight, hexToBlockHash)
import Haskoin.Crypto.EcMultiset (EcMultiset, emptyEcMultiset)
import Haskoin.Crypto.EcMultiset qualified as Ecmh
import Haskoin.Crypto.MuHash (MuHash, emptyMuHash)
import Haskoin.Crypto.MuHash qualified as MuHash
import Haskoin.Network.Common (putVarInt, putVarIntBytes)
import Haskoin.Network.Data (Chain (..), Network (..), UtxoCommitment (..), commitmentToHex, hexToCommitment)
import Haskoin.Transaction.Common (OutPoint (..), TxOut (..))
import Haskoin.Validation.Common (CoinChanges (..), Utxo (..))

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

-- | The kind of the node of the 'chain' of a network: the EC multiset hash
-- on Bitcoin Cash, MuHash3072 on Bitcoin. The values that a network pins
-- ('Haskoin.Network.Data.utxoCommitments') are of this kind.
utxoHashKind :: Network -> UtxoHashKind
utxoHashKind net = case net.chain of
  Bitcoin -> UtxoMuHash
  BitcoinCash -> UtxoEcmh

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

-- | Connect a block: remove the coins it spends, add those it makes, as
-- the t'CoinChanges' that "Haskoin.Validation" (or the block functions of
-- either chain) gives for it. The block is named by its height and hash,
-- for the special cases of the node: the genesis block (height 0) changes
-- nothing, and the coinbases of 'isBip30Unspendable' blocks are not added
-- (see the module header for the repeated coinbases).
connectCoins :: BlockHeight -> BlockHash -> CoinChanges -> UtxoHash -> UtxoHash
connectCoins height hash changes h0
  | height == 0 = h0
  | otherwise = foldl' add (foldl' remove h0 changes.spent) (kept height hash changes.created)

-- | Undo 'connectCoins' of the same block: remove the coins it made, put
-- back those it spent.
disconnectCoins :: BlockHeight -> BlockHash -> CoinChanges -> UtxoHash -> UtxoHash
disconnectCoins height hash changes h0
  | height == 0 = h0
  | otherwise = foldl' add (foldl' remove h0 (kept height hash changes.created)) changes.spent

add :: UtxoHash -> (OutPoint, Utxo) -> UtxoHash
add h (op, c) = addCoin op c h

remove :: UtxoHash -> (OutPoint, Utxo) -> UtxoHash
remove h (op, c) = removeCoin op c h

-- | The coins made by a block that are in the set of the node.
kept :: BlockHeight -> BlockHash -> [(OutPoint, Utxo)] -> [(OutPoint, Utxo)]
kept height hash created
  | isBip30Unspendable height hash = filter (\(_, c) -> not c.coinbase) created
  | otherwise = created

-- | The hash of a whole set of coins, of the kind of the network: what a
-- caller computes for a snapshot it loaded, to compare it with a pinned
-- value. The order of the coins does not matter, and the fold is strict,
-- so a caller can stream the coins from a file or a database (any
-- 'Foldable', or 'addCoin' in its own loop) without holding them. Each
-- coin must be in the set once.
--
-- On the main networks between blocks 91722 and 91880 this differs from
-- the running hash of the same set (see the module header); at every other
-- height the two agree.
hashCoins :: (Foldable f) => Network -> f (OutPoint, Utxo) -> UtxoHash
hashCoins net = foldl' add (emptyUtxoHash net)

-- | The hash of two multisets together: the coins of both, less the coins
-- that either removed. Since the hash ignores order, the coins of a large
-- set can be hashed in parts, on several cores, and the parts put
-- together; and the changes of many blocks ('connectCoins' from
-- @'emptyUtxoHash' net@) can be hashed apart and combined in any order.
-- 'Nothing' for two hashes of different kinds.
unionUtxoHash :: UtxoHash -> UtxoHash -> Maybe UtxoHash
unionUtxoHash (MuHashState a) (MuHashState b) = Just (MuHashState (a <> b))
unionUtxoHash (EcmhState a) (EcmhState b) = Just (EcmhState (a <> b))
unionUtxoHash _ _ = Nothing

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

-- | The commitment of the set: the digest of the multiset hash
-- ('Haskoin.Crypto.MuHash.finalize',
-- 'Haskoin.Crypto.EcMultiset.finalize'). Computing it from a MuHash3072
-- costs a modular inverse: under 20 µs on the release build.
utxoCommitment :: UtxoHash -> UtxoCommitment
utxoCommitment (MuHashState m) = UtxoCommitment (MuHash.finalize m)
utxoCommitment (EcmhState m) = UtxoCommitment (Ecmh.finalize m)
