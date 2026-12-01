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
    addRawCoin,
    removeRawCoin,
    rawCoinHashBytes,

    -- * Blocks
    connectCoins,
    disconnectCoins,
    isBip30Unspendable,

    -- * A whole set
    hashCoins,
    unionUtxoHash,

    -- * Changes that combine
    UtxoDelta (..),
    utxoDelta,
    deltaUtxoHash,
    applyDelta,

    -- * The commitment
    UtxoCommitment (..),
    utxoCommitment,
    commitmentToHex,
    hexToCommitment,
  )
where

import Control.DeepSeq (NFData (..))
import Data.Binary (Binary (..))
import Control.Monad (forM_)
import Data.Bits (shiftL, shiftR, (.|.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short.Internal qualified as Short
import Data.Bytes.Get (getWord8)
import Data.Bytes.Put (putWord8)
import Data.Bytes.Serial (Serial (..))
import Data.Serialize (Serialize (..))
import Haskoin.Block.Common (BlockHash, BlockHeight, hexToBlockHash)
import Haskoin.Crypto.EcMultiset (EcMultiset, emptyEcMultiset)
import Haskoin.Crypto.EcMultiset qualified as Ecmh
import Haskoin.Crypto.MuHash (MuHash, emptyMuHash)
import Haskoin.Crypto.MuHash qualified as MuHash
import Haskoin.Network.Data (ChainFamily (..), Network (..), UtxoCommitment (..), commitmentToHex, hexToCommitment)
import Data.Word (Word64, Word8)
import Foreign.Ptr (Ptr, plusPtr)
import Foreign.Storable (pokeByteOff)
import Haskoin.Crypto.Hash (Hash256 (..))
import Haskoin.Transaction.Common (OutPoint (..), TxHash (..), TxOut (..))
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
utxoHashBytes kind op coin =
  rawCoinHashBytes kind op coin.output.value coin.output.script coin.height coin.coinbase

-- | 'utxoHashBytes' from the parts of a coin: its outpoint, its amount, the
-- bytes of its script (on Bitcoin Cash with its token prefix, as the node
-- stores it), its height and whether a coinbase made it. A loader that
-- hashes coins straight from the records of a file needs no t'TxOut' nor
-- t'Utxo' for each.
rawCoinHashBytes :: UtxoHashKind -> OutPoint -> Word64 -> ByteString -> BlockHeight -> Bool -> ByteString
rawCoinHashBytes kind op value script height coinbase = case kind of
  UtxoMuHash ->
    exactBytes (48 + compactSize len + len) $ \p -> do
      copyTxid p
      pokeLE p 32 4 (fromIntegral op.index)
      pokeLE p 36 4 (fromIntegral code)
      pokeLE p 40 8 value
      pokeScript p 48
  UtxoEcmh ->
    exactBytes (32 + compactSize index + 4 + compactSize value + compactSize len + len) $ \p -> do
      copyTxid p
      a <- pokeCompact p 32 index
      pokeLE p a 4 (fromIntegral code)
      b <- pokeCompact p (a + 4) value
      pokeScript p b
  where
    code = (height `shiftL` 1) .|. (if coinbase then 1 else 0)
    len = fromIntegral (B.length script) :: Word64
    index = fromIntegral op.index :: Word64
    copyTxid p = Short.copyToPtr op.hash.get.get 0 p 32
    pokeScript p at = do
      c <- pokeCompact p at len
      BA.copyByteArrayToPtr script (p `plusPtr` c)

-- | Bytes of an exact length, written by an action on a pointer to them.
--
-- The hashes of the coin set write tens of millions of coins, a few dozen
-- bytes each. @runPutS@ starts a builder whose first buffer of about 4 kB
-- GHC allocates as a large object, under the global lock of its storage
-- manager: with every core hashing coins, the cores queue on that lock,
-- and a coin costs 4 kB of allocation for 60 bytes of output. Here a coin
-- costs one allocation of its own size.
exactBytes :: Word64 -> (Ptr Word8 -> IO ()) -> ByteString
exactBytes n = BA.allocAndFreeze (fromIntegral n)

-- | The length of a number in a compact size (@WriteCompactSize@ of the
-- nodes, 'Haskoin.Network.Common.putVarInt').
compactSize :: Word64 -> Word64
compactSize x
  | x < 0xfd = 1
  | x <= 0xffff = 3
  | x <= 0xffffffff = 5
  | otherwise = 9

-- | Write a number in a compact size at an offset, and give the offset
-- after it.
pokeCompact :: Ptr Word8 -> Int -> Word64 -> IO Int
pokeCompact p at x
  | x < 0xfd = pokeLE p at 1 x >> return (at + 1)
  | x <= 0xffff = pokeByteOff p at (0xfd :: Word8) >> pokeLE p (at + 1) 2 x >> return (at + 3)
  | x <= 0xffffffff = pokeByteOff p at (0xfe :: Word8) >> pokeLE p (at + 1) 4 x >> return (at + 5)
  | otherwise = pokeByteOff p at (0xff :: Word8) >> pokeLE p (at + 1) 8 x >> return (at + 9)

-- | Write the low bytes of a number, little-endian, at an offset.
pokeLE :: Ptr Word8 -> Int -> Int -> Word64 -> IO ()
pokeLE p at count x =
  forM_ [0 .. count - 1] $ \i ->
    pokeByteOff p (at + i) (fromIntegral (x `shiftR` (8 * i)) :: Word8)

-- | 'addCoin' from the parts of a coin ('rawCoinHashBytes'): the same
-- value, without a t'Utxo'.
addRawCoin :: OutPoint -> Word64 -> ByteString -> BlockHeight -> Bool -> UtxoHash -> UtxoHash
addRawCoin op value script height coinbase h = case h of
  MuHashState m -> MuHashState (MuHash.insert (rawCoinHashBytes UtxoMuHash op value script height coinbase) m)
  EcmhState m -> EcmhState (Ecmh.insert (rawCoinHashBytes UtxoEcmh op value script height coinbase) m)

-- | 'removeCoin' from the parts of a coin.
removeRawCoin :: OutPoint -> Word64 -> ByteString -> BlockHeight -> Bool -> UtxoHash -> UtxoHash
removeRawCoin op value script height coinbase h = case h of
  MuHashState m -> MuHashState (MuHash.remove (rawCoinHashBytes UtxoMuHash op value script height coinbase) m)
  EcmhState m -> EcmhState (Ecmh.remove (rawCoinHashBytes UtxoEcmh op value script height coinbase) m)

-- | Connect a block: remove the coins it spends, add those it makes, as
-- the t'CoinChanges' that "Haskoin.Validation" (or the block functions of
-- either chain) gives for it. The block is named by its height and hash,
-- for the special cases of the node: the genesis block (height 0) changes
-- nothing, and the coinbases of 'isBip30Unspendable' blocks are not added
-- (see the module header for the repeated coinbases).
connectCoins :: BlockHeight -> BlockHash -> CoinChanges -> UtxoHash -> UtxoHash
connectCoins height hash changes h0
  | height == 0 = h0
  | otherwise = changeCoins (kept height hash changes.created) changes.spent h0

-- | Undo 'connectCoins' of the same block: remove the coins it made, put
-- back those it spent.
disconnectCoins :: BlockHeight -> BlockHash -> CoinChanges -> UtxoHash -> UtxoHash
disconnectCoins height hash changes h0
  | height == 0 = h0
  | otherwise = changeCoins changes.spent (kept height hash changes.created) h0

-- | Add the first coins and remove the second, each hash in one call for
-- the whole list: the EC multiset hash adds the points of all of them at
-- once ('Ecmh.changeItems'), which saves an inversion on the curve for
-- each coin; MuHash3072 multiplies the numbers of all the coins added into
-- the numerator, and of all those removed into the denominator, in its
-- kernel ('MuHash.insertMany', 'MuHash.removeMany'), which allocates each
-- once for every 256 coins.
changeCoins :: [(OutPoint, Utxo)] -> [(OutPoint, Utxo)] -> UtxoHash -> UtxoHash
changeCoins added removed h = case h of
  MuHashState m -> MuHashState (MuHash.insertMany (map (bytes UtxoMuHash) added) (removeAll m))
  EcmhState m -> EcmhState (m <> Ecmh.changeItems (map (bytes UtxoEcmh) added) (map (bytes UtxoEcmh) removed))
  where
    bytes kind (op, c) = utxoHashBytes kind op c
    removeAll = MuHash.removeMany (map (bytes UtxoMuHash) removed)

add :: UtxoHash -> (OutPoint, Utxo) -> UtxoHash
add h (op, c) = addCoin op c h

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

-- | A change to a coin set that combines with others in any order: the
-- coins added and removed by a block, a range of blocks, or a part of a
-- set hashed on another core. It is a 'Monoid', which 'UtxoHash' cannot be
-- without a kind of its own for the empty change, and so that combining
-- the hashes of two kinds gives a value that can never be taken for a
-- hash:
--
-- * 'NoChange' is the empty change, of no kind, and the unit;
-- * 'Changed' holds the hash of a change of one kind;
-- * 'MixedKinds' is what two changes of different kinds give: it absorbs
--   everything, and 'applyDelta' and 'deltaUtxoHash' refuse it.
--
-- The hashes of a MuHash3072 and of an EC multiset ignore order and
-- combine, so @'utxoDelta' net (block a) <> 'utxoDelta' net (block b)@ is
-- the change of both blocks, in either order: the hash of the coin set
-- after a range of blocks is that before them with the change of each
-- block applied, whatever order the blocks were hashed in, on any number
-- of cores.
data UtxoDelta
  = NoChange
  | Changed !UtxoHash
  | MixedKinds
  deriving (Eq, Show)

instance Semigroup UtxoDelta where
  NoChange <> b = b
  a <> NoChange = a
  Changed a <> Changed b = maybe MixedKinds Changed (unionUtxoHash a b)
  _ <> _ = MixedKinds

instance Monoid UtxoDelta where
  mempty = NoChange

instance NFData UtxoDelta where
  rnf (Changed h) = rnf h
  rnf d = d `seq` ()

-- | The change of a block to the set, of the kind of the network: the
-- coins it makes added and those it spends removed, with the special cases
-- of 'connectCoins' (nothing for the genesis block, the coinbases of
-- 'isBip30Unspendable' blocks left out).
utxoDelta :: Network -> BlockHeight -> BlockHash -> CoinChanges -> UtxoDelta
utxoDelta net height hash changes
  | height == 0 = NoChange
  | otherwise = Changed (connectCoins height hash changes (emptyUtxoHash net))

-- | The hash of a change on its own, as of a set that starts empty, of the
-- kind of the network ('NoChange' gives the empty set). 'Nothing' for
-- 'MixedKinds' and for a change of the other kind.
deltaUtxoHash :: Network -> UtxoDelta -> Maybe UtxoHash
deltaUtxoHash net d = applyDelta d (emptyUtxoHash net)

-- | Apply a change to a hash. 'Nothing' for 'MixedKinds' and for a change
-- of another kind than the hash.
applyDelta :: UtxoDelta -> UtxoHash -> Maybe UtxoHash
applyDelta d h = case d of
  NoChange -> Just h
  Changed c -> unionUtxoHash h c
  MixedKinds -> Nothing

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
