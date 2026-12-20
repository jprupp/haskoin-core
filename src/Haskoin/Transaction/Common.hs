{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE DerivingVia #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE RoleAnnotations #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Transaction.Common
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Code related to transactions parsing and serialization.
module Haskoin.Transaction.Common
  ( -- * Transactions
    Tx (..),
    TxIn (..),
    TxOut (..),
    OutPoint (..),
    TxHash (..),
    WTxHash (..),
    WitnessData,
    WitnessStack,
    WitnessStackItem,
    txHash,
    txWitnessHash,
    txWeight,
    txVirtualSize,
    hexToTxHash,
    txHashToHex,
    hexToWTxHash,
    wtxHashToHex,
    nosigTxHash,
    hasWitness,
    decodeTx,
    decodeLegacyTx,
    encodeTx,
    parseLegacyTx,
    nullOutPoint,

    -- * Amounts
    Satoshi (..),

    -- * Lock times and sequences
    LockTime (..),
    LockTimeView (..),
    lockTimeView,
    lockTimeThreshold,
    noLockTime,
    lockAtHeight,
    lockAtTime,
    Sequence (..),
    RelativeLockView (..),
    relativeLockView,
    finalSequence,
    relativeBlocks,
    relativeTime,
  )
where

import Control.DeepSeq
import Control.Monad (guard, liftM2, mzero, replicateM, unless, when, (<=<))
import Data.Aeson as A
import Data.Aeson.Encoding qualified as E
import Data.Bifunctor (first)
import Data.Binary (Binary (..))
import Data.Bits (setBit, testBit)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Lazy qualified as BL
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Either (isLeft)
import Data.Hashable (Hashable (..))
import Data.Maybe (fromMaybe)
import Data.Monoid (Sum (..))
import Data.Proxy (Proxy (..))
import Data.Serialize (Serialize (..))
import Data.String (IsString, fromString)
import Data.String.Conversions (cs)
import Data.Text (Text)
import Data.Word (Word16, Word32, Word64, Word8)
import GHC.Generics (Generic)
import Haskoin.Crypto.Hash
import Haskoin.Network.Common
import Haskoin.Network.Kind (KnownChain, Net, chainSegWit)
import Haskoin.Util.Direct (decodeDirect, encodeDirect, getDirect, putDirect, sizeDirect)
import Haskoin.Util.Helpers
import Text.Read as R

-- | The transaction id of 'txHash': the hash of a transaction without its
-- witness, which outpoints, blocks and the API use to name a transaction.
-- Shown in hex with the bytes reversed, as block explorers and Bitcoin Core
-- show it. The witness transaction id is a t'WTxHash', so the two cannot be
-- mixed up.
newtype TxHash = TxHash {get :: Hash256}
  deriving (Eq, Ord, Generic)
  deriving newtype (Hashable, NFData)

instance Serial TxHash where
  serialize (TxHash h) = serialize h
  {-# INLINE serialize #-}
  deserialize = TxHash <$> deserialize
  {-# INLINE deserialize #-}

instance Serialize TxHash where
  put = serialize
  get = deserialize

instance Binary TxHash where
  put = serialize
  get = deserialize

instance Show TxHash where
  showsPrec _ = shows . txHashToHex

instance Read TxHash where
  readPrec = do
    R.String str <- R.lexP
    maybe R.pfail return $ hexToTxHash $ cs str

instance IsString TxHash where
  fromString s =
    let e = error "Could not read transaction hash from hex string"
     in fromMaybe e $ hexToTxHash $ cs s

instance FromJSON TxHash where
  parseJSON =
    withText "txid" $
      maybe mzero return . hexToTxHash

instance ToJSON TxHash where
  toJSON = A.String . txHashToHex
  toEncoding (TxHash h) = hexEncodingReversed h.get

-- | The witness transaction id of BIP 141, from 'txWitnessHash': the hash of
-- a transaction with its witness. It has its own type because it names the
-- same transaction as its t'TxHash' but is a different value whenever the
-- transaction has a witness: a lookup by the wrong one finds nothing, and
-- the compiler now refuses it. Its binary, JSON and text forms are those of
-- t'TxHash': 32 bytes, and hex with the bytes reversed, as @wtxid@ is shown
-- by Bitcoin Core. Where both are the same hash (a transaction without
-- witness), compare their fields @get@.
newtype WTxHash = WTxHash {get :: Hash256}
  deriving (Eq, Ord, Generic)
  deriving newtype (Hashable, NFData)

instance Serial WTxHash where
  serialize (WTxHash h) = serialize h
  {-# INLINE serialize #-}
  deserialize = WTxHash <$> deserialize
  {-# INLINE deserialize #-}

instance Serialize WTxHash where
  put = serialize
  get = deserialize

instance Binary WTxHash where
  put = serialize
  get = deserialize

instance Show WTxHash where
  showsPrec _ = shows . wtxHashToHex

instance Read WTxHash where
  readPrec = do
    R.String str <- R.lexP
    maybe R.pfail return $ hexToWTxHash $ cs str

instance IsString WTxHash where
  fromString s =
    let e = error "Could not read witness transaction hash from hex string"
     in fromMaybe e $ hexToWTxHash $ cs s

instance FromJSON WTxHash where
  parseJSON =
    withText "wtxid" $
      maybe mzero return . hexToWTxHash

instance ToJSON WTxHash where
  toJSON = A.String . wtxHashToHex
  toEncoding (WTxHash h) = hexEncodingReversed h.get

-- | Convert a witness transaction id to hex, reversing bytes, as
-- 'txHashToHex' does.
wtxHashToHex :: WTxHash -> Text
wtxHashToHex (WTxHash h) = encodeHexReversed h.get

-- | Read a witness transaction id from hex, reversing bytes, as
-- 'hexToTxHash' does: exactly 32 bytes.
hexToWTxHash :: Text -> Maybe WTxHash
hexToWTxHash hex = (\(TxHash h) -> WTxHash h) <$> hexToTxHash hex

-- | Hash of the transaction with every input script and the whole witness
-- removed, so that it is the same before and after signing, whether the
-- signatures go in the input scripts or in the witness.
nosigTxHash :: Tx n -> TxHash
nosigTxHash Tx {..} =
  TxHash (doubleSHA256 (encodeDirect (putTx tx)))
  where
    tx = Tx {inputs = map clr inputs, witness = [], ..}
    clr (TxIn o _ s) = TxIn o B.empty s

-- | Convert transaction hash to hex form, reversing bytes.
txHashToHex :: TxHash -> Text
txHashToHex (TxHash h) = encodeHexReversed h.get

-- | Convert transaction hash from hex, reversing bytes. The hex must be
-- exactly 32 bytes long, as @uint256::FromHex@ requires in Bitcoin Core.
hexToTxHash :: Text -> Maybe TxHash
hexToTxHash hex = do
  bs <- B.reverse <$> decodeHex hex
  guard (B.length bs == 32)
  h <- either (const Nothing) Just (runGetS deserialize bs)
  return $ TxHash h

-- | Witness data for SegWit transactions: one witness stack per input.
type WitnessData = [WitnessStack]

-- | Witness stack for SegWit transactions.
type WitnessStack = [WitnessStackItem]

-- | Witness stack item for SegWit transactions.
type WitnessStackItem = ByteString

-- | An amount of the coin of the chain, in satoshi (10^-8 of a coin): the
-- value of an output, a fee, a balance. A type of its own so that an
-- amount cannot be passed where a CashToken amount, a height, a time or a
-- count is wanted, nor the other way round.
--
-- The raw number is the field @get@, which the serializers write as it is;
-- 'Show', 'Read' and the JSON forms are the bare number. Amounts compare
-- with 'Ord' and add with '<>' (and 'mconcat' sums a list, 'mempty' is
-- zero). The sum wraps around past 2^64 - 1 like a 'Word64': no amount on
-- a chain comes near it, as no network has more than @maxSatoshi@, but a
-- sum of untrusted values can. There is no 'Num': a product of amounts, or
-- an amount times an amount, means nothing, and a difference that could
-- fall below zero is written out with @get@ where it is taken.
newtype Satoshi = Satoshi {get :: Word64}
  deriving (Eq, Ord, Generic)
  deriving newtype (Hashable, NFData, ToJSON, FromJSON)
  deriving (Semigroup, Monoid) via (Sum Word64)

instance Show Satoshi where
  showsPrec d a = showsPrec d a.get

instance Read Satoshi where
  readPrec = Satoshi <$> readPrec

-- | The lock time of a transaction (@nLockTime@): the four bytes that hold
-- either a block height or a Unix time, told apart by their value. A value
-- below 'lockTimeThreshold' is a height, any other is a time, and 0 is no
-- lock at all. Bitcoin Core takes a transaction locked to a height for the
-- blocks above that height, and one locked to a time for the blocks whose
-- median time past is later than that time. The lock holds only while some
-- input has a sequence other than 'finalSequence'.
--
-- The raw number is the field @get@, which the serializers and the
-- signature hashes write as it is. Read what it means with 'lockTimeView',
-- and build one with 'lockAtHeight' or 'lockAtTime'. There is no 'Ord': a
-- height and a time are not comparable, so a comparison goes through the
-- view, which tells them apart. 'Show', 'Read' and the JSON forms are the
-- bare number.
newtype LockTime = LockTime {get :: Word32}
  deriving (Eq, Generic)
  deriving newtype (Hashable, NFData, ToJSON, FromJSON)

instance Show LockTime where
  showsPrec d l = showsPrec d l.get

instance Read LockTime where
  readPrec = LockTime <$> readPrec

-- | What a t'LockTime' means, from 'lockTimeView'
data LockTimeView
  = -- | 0: the transaction is not locked
    LockNone
  | -- | a block height, from 1 to 499 999 999: the transaction may be in
    -- a block above it
    LockHeight !Word32
  | -- | a Unix time, from 500 000 000 on: the transaction may be in a
    -- block whose median time past is later
    LockUnixTime !Word32
  deriving (Eq, Show, Read, Generic, NFData)

-- | The least lock time that is a Unix time, 500 000 000; a lock time
-- below it is a block height (@LOCKTIME_THRESHOLD@ in Bitcoin Core)
lockTimeThreshold :: Word32
lockTimeThreshold = 500000000

-- | What a lock time means: none, a height or a time. Every value of the
-- four bytes is one of them.
lockTimeView :: LockTime -> LockTimeView
lockTimeView (LockTime w)
  | w == 0 = LockNone
  | w < lockTimeThreshold = LockHeight w
  | otherwise = LockUnixTime w

-- | The lock time 0: the transaction is not locked
noLockTime :: LockTime
noLockTime = LockTime 0

-- | The lock time of a block height, from 1 to 499 999 999. Nothing for 0,
-- which is 'noLockTime', and for a value that would be a time.
lockAtHeight :: Word32 -> Maybe LockTime
lockAtHeight h
  | h > 0 && h < lockTimeThreshold = Just (LockTime h)
  | otherwise = Nothing

-- | The lock time of a Unix time, from 500 000 000 on. Nothing for an
-- earlier time, which would be a height.
lockAtTime :: Word32 -> Maybe LockTime
lockAtTime t
  | t >= lockTimeThreshold = Just (LockTime t)
  | otherwise = Nothing

-- | The sequence of a transaction input (@nSequence@). Its four bytes mean
-- several things at once:
--
-- * 'finalSequence', @0xffffffff@, makes the input final: when every input
--   is final, the lock time of the transaction does not hold.
-- * a sequence below @0xfffffffe@ signals that the transaction may be
--   replaced in the mempool (BIP 125).
-- * in a transaction of version 2 or more, a sequence whose bit 31 is clear
--   is a relative lock (BIP 68): the input may be mined only that many
--   blocks, or that many units of 512 seconds (bit 22 set), after the
--   output it spends. 'relativeLockView' reads it.
--
-- The raw number is the field @get@, which the serializers and the
-- signature hashes write as it is. There is no 'Ord', since the relative
-- locks in blocks and in time are not comparable: compare them through
-- 'relativeLockView'. 'Show', 'Read' and the JSON forms are the bare number.
newtype Sequence = Sequence {get :: Word32}
  deriving (Eq, Generic)
  deriving newtype (Hashable, NFData, ToJSON, FromJSON)

instance Show Sequence where
  showsPrec d s = showsPrec d s.get

instance Read Sequence where
  readPrec = Sequence <$> readPrec

-- | The relative lock of a sequence (BIP 68), from 'relativeLockView'
data RelativeLockView
  = -- | bit 31 set: no relative lock
    NoRelativeLock
  | -- | the input may be mined this many blocks after the output it spends
    RelativeBlocks !Word16
  | -- | the input may be mined this many units of 512 seconds after the
    -- output it spends, counted in median time past
    RelativeTime !Word16
  deriving (Eq, Show, Read, Generic, NFData)

-- | The sequence @0xffffffff@: the input is final, has no relative lock
-- and does not signal replacement
finalSequence :: Sequence
finalSequence = Sequence 0xffffffff

-- | The relative lock that a sequence asks for, as BIP 68 reads it: none
-- when bit 31 is set; otherwise the low 16 bits, as a time when bit 22 is
-- set and as blocks when it is clear. The other bits mean nothing here.
-- Only a transaction of version 2 or more has relative locks, which this
-- does not check, since it reads the input alone.
relativeLockView :: Sequence -> RelativeLockView
relativeLockView (Sequence w)
  | testBit w 31 = NoRelativeLock
  | testBit w 22 = RelativeTime (fromIntegral w)
  | otherwise = RelativeBlocks (fromIntegral w)

-- | The sequence of a relative lock of this many blocks (BIP 68)
relativeBlocks :: Word16 -> Sequence
relativeBlocks n = Sequence (fromIntegral n)

-- | The sequence of a relative lock of this many units of 512 seconds
-- (BIP 68)
relativeTime :: Word16 -> Sequence
relativeTime n = Sequence (setBit (fromIntegral n) 22)

-- | Data type representing a transaction.
--
-- __Equality.__ The witness is a list beside the inputs, so one transaction
-- can be written in several ways: with no list or with a list of empty
-- stacks, with or without the empty stacks of its last inputs, with or
-- without stacks beyond its inputs. All of them are written as the same
-- bytes and have the same ids, and 'Eq', 'Ord' and 'Hashable' take them for
-- one transaction: two values are equal when they have the same version,
-- inputs, outputs and lock time, and the same witness stack for each input.
-- @CTransaction::Equals@ of Bitcoin Core compares the same fields, and
-- there each input holds its own stack. So a transaction is equal to itself
-- after it is written and read, and a 'Data.Set.Set' or a
-- 'Data.HashMap.Strict.HashMap' counts it once. 'Show' and the field
-- 'witness' still give the list as it was built.
--
-- __Network.__ The index @n@ is the network of the transaction
-- (@Net@): what it spends and pays, and how it is signed, depend on it.
-- It is nominal, so 'Data.Coerce.coerce' cannot move a transaction to
-- another network. It is also a phantom: no field holds the network. A
-- record update keeps whatever index its result is given, and the decoders
-- ('Serial', 'Serialize', 'decodeTx', 'FromJSON', 'IsString',
-- 'Haskoin.Transaction.Psbt.decodePsbt',
-- 'Haskoin.Transaction.Builder.buildTx') give the network that the caller's
-- type asks for. So a program fixes the network with a type signature where
-- it reads the bytes.
--
-- __Witness.__ Only a network with SegWit has a witness. On a Bitcoin Cash
-- network every decoder refuses one: the bytes of the extended format of
-- BIP 144 and a JSON object whose @witnessdata@ holds an item fail to read,
-- and the bytes of a transaction without a witness read as before, the same
-- as on Bitcoin. A transaction with a witness can still be built by hand
-- for Bitcoin Cash: 'serialize' then writes the extended format, which no
-- decoder of that network reads back, and Bitcoin Cash Node does not either.
-- The signers of the library never put a witness on a Bitcoin Cash
-- transaction.
type role Tx nominal

data Tx (n :: Net) = Tx
  { -- | transaction data format version
    version :: !Word32,
    -- | list of transaction inputs
    inputs :: ![TxIn],
    -- | list of transaction outputs
    outputs :: ![TxOut],
    -- | witness data for the transaction: one stack per input, or empty
    -- when no input has a witness. A transaction whose stacks are all empty
    -- has no witness: it is serialized without the witness marker, as
    -- Bitcoin Core serializes it, and reads back with an empty list here.
    -- An input that the list leaves out has an empty stack, and a stack
    -- beyond the inputs is not part of the transaction.
    witness :: !WitnessData,
    -- | earliest mining height or time
    locktime :: !LockTime
  }
  deriving (Show, Read, Generic, NFData)

instance Eq (Tx n) where
  a == b = txContent a == txContent b

-- | The order of the fields: version, inputs, outputs, witness, lock time.
instance Ord (Tx n) where
  compare a b = compare (txContent a) (txContent b)

instance Hashable (Tx n) where
  hashWithSalt salt = hashWithSalt salt . txContent

-- | What makes a transaction, whatever the way its witness list is
-- written: the fields in their order, with the witness of 'witnessStacks'
txContent :: Tx n -> (Word32, [TxIn], [TxOut], WitnessData, Word32)
txContent tx = (tx.version, tx.inputs, tx.outputs, witnessStacks tx, tx.locktime.get)

-- | The witness as it is written: one stack for each input, or no stack
-- when no input has a witness. Every way to write the witness list of one
-- transaction gives the same stacks.
witnessStacks :: Tx n -> WitnessData
witnessStacks tx
  | hasWitness tx = take (length tx.inputs) (tx.witness ++ repeat [])
  | otherwise = []

-- | Compute transaction hash: the transaction id, which leaves the witness
-- out.
txHash :: Tx n -> TxHash
txHash tx = TxHash (doubleSHA256 (encodeDirect (putLegacyTx tx)))

-- | The witness transaction id of BIP 141: the hash of the transaction with
-- its witness, as @GetWitnessHash@ gives it in Bitcoin Core. When the
-- transaction has no witness, its field @get@ is that of 'txHash'.
txWitnessHash :: Tx n -> WTxHash
txWitnessHash tx = WTxHash (doubleSHA256 (encodeDirect (putTx tx)))

-- | The weight of the transaction in weight units, as BIP 141 defines it:
-- three times the size without the witness, plus the size with it. The
-- sizes are counted, and the transaction is not written to get them.
txWeight :: Tx n -> Int
txWeight tx = 3 * sizeDirect (putLegacyTx tx) + sizeDirect (putTx tx)

-- | The virtual size of the transaction in virtual bytes, as BIP 141
-- defines it: the weight divided by four, rounded up. Fees are charged by
-- virtual byte.
--
-- Bitcoin Core charges a transaction that is dense in signature operations
-- for 5 virtual bytes per operation when that is more than this size
-- (@GetVirtualTransactionSize@ in @policy\/policy.cpp@). This function does
-- not count signature operations.
txVirtualSize :: Tx n -> Int
txVirtualSize tx = (txWeight tx + 3) `div` 4

-- | Whether any input of the transaction has a witness, as @HasWitness@
-- tells in Bitcoin Core. A transaction whose stacks are all empty has
-- none. Only the stacks of the inputs count: the witness list has one
-- stack per input, and a stack beyond the inputs belongs to no input and
-- is not written.
hasWitness :: Tx n -> Bool
hasWitness tx = any (not . null) (take (length tx.inputs) tx.witness)

-- | Read a transaction from bytes that hold the transaction and nothing
-- else, as @DecodeHexTx@ requires in Bitcoin Core. 'deserialize' reads a
-- transaction from the front of a longer input, as a block needs it to,
-- and so it does not notice bytes that follow. Use this function for a
-- transaction that arrives on its own.
--
-- __A transaction with no inputs.__ The bytes are read as Bitcoin Core
-- reads a transaction in a block or its mempool: a zero after the version
-- is the marker of BIP 144, and not an input count. So this
-- function and 'deserialize' do not read back a transaction with no inputs
-- that has outputs, which 'serialize' writes: with one output the answer
-- is 'Left', or in rare cases another transaction, and with more a 'Left'.
-- Such a transaction is not valid, but a program may hand one to a funder,
-- as with @fundrawtransaction@ of Bitcoin Core. Read it with
-- 'decodeLegacyTx'. This function does not try both formats, as the
-- decoding tools of Bitcoin Core do: some bytes are a whole transaction in
-- both, and the choice between the two would then be a guess. When bytes
-- with that zero are not a transaction, the error says that they were
-- read in the extended format.
--
-- On a network without SegWit the bytes are read in the format without
-- the marker, as Bitcoin Cash Node reads them, but a zero and a one after
-- the version, the marker and flags of a witness, fail the read. They are
-- also a transaction with no inputs and one output, which Bitcoin Cash Node
-- reads: read that with 'decodeLegacyTx', as on Bitcoin. A zero followed by
-- any other byte is a transaction with no inputs, and reads as one.
decodeTx :: forall n. (KnownChain n) => ByteString -> Either String (Tx n)
decodeTx bytes = first extended (wholeTx deserialize bytes)
  where
    extended reason
      | chainSegWit (Proxy @n) && zeroAfterVersion && notRead =
          "Read in the extended format of BIP 144, since the byte after the version is zero \
          \(decodeLegacyTx reads a transaction with no inputs): "
            <> reason
      | otherwise = reason
    zeroAfterVersion = B.take 1 (B.drop 4 bytes) == B.singleton 0x00
    -- Bytes left over after a transaction are another fault
    notRead = isLeft (decodeDirect deserialize bytes :: Either String (Tx n))

-- | Read a transaction in the format without the marker, flags and
-- witness of BIP 144, from bytes that hold the transaction and nothing
-- else. It reads what 'decodeTx' does not: a transaction with no inputs.
-- It does not read a transaction with a witness. Use it where the bytes
-- are known to be in that format: a transaction that waits for its
-- inputs, the unsigned transaction of a PSBT, a transaction of a network
-- without SegWit. 'parseLegacyTx' is the same reader for the front of a
-- longer input.
decodeLegacyTx :: ByteString -> Either String (Tx n)
decodeLegacyTx bytes = wholeTx parseLegacyTx bytes

-- | The bytes of a transaction, as 'serialize' writes them: the extended
-- format of BIP 144 when an input has a witness, the format without it
-- otherwise. The bytes are the same on every network, so this function
-- does not ask for the network, as 'serialize' does through its instance:
-- use it where a program writes a transaction whose network it does not
-- know.
encodeTx :: Tx n -> ByteString
encodeTx tx = encodeDirect (putTx tx)

-- | Run a reader of a transaction on bytes that must hold the transaction
-- and nothing else. It is inlined with both arguments, as 'decodeDirect'
-- is, so that the reader is compiled for the monad that reads the bytes
-- where they are: write a caller with its bytes, and not point-free.
wholeTx :: forall n. (forall m. (MonadGet m) => m (Tx n)) -> ByteString -> Either String (Tx n)
wholeTx reader bytes = decodeDirect whole bytes
  where
    whole :: (MonadGet m) => m (Tx n)
    whole = do
      tx <- reader
      done <- isEmpty
      unless done $ fail "Trailing bytes after transaction"
      return tx
{-# INLINE wholeTx #-}

-- | A transaction from its hex. The hex must hold the transaction and
-- nothing else, as @DecodeHexTx@ requires in Bitcoin Core.
instance (KnownChain n) => IsString (Tx n) where
  fromString =
    fromMaybe e . (eitherToMaybe . decodeTx <=< decodeHex) . cs
    where
      e = error "Could not read transaction from hex string"

-- | The bytes of the network: the extended format of BIP 144 on a network
-- with SegWit, the format without it elsewhere ('decodeTx').
instance (KnownChain n) => Serial (Tx n) where
  deserialize
    | chainSegWit (Proxy @n) = parseSegWitTx
    | otherwise = parseCashTx
  {-# INLINEABLE deserialize #-}
  serialize = putTx
  {-# INLINEABLE serialize #-}

instance (KnownChain n) => Binary (Tx n) where
  put = serialize
  get = deserialize

-- | Through cereal a transaction is written and read on a buffer directly,
-- with the functions of "Haskoin.Util.Direct", and not through the builder
-- and the continuations of cereal. The bytes and the errors are those of
-- the 'Serial' instance.
instance (KnownChain n) => Serialize (Tx n) where
  put tx = putDirect (serialize tx)
  get = getDirect deserialize

-- | A transaction as Bitcoin Core reads it: in the extended format of
-- BIP 144 when the byte after the version is zero.
parseSegWitTx :: (MonadGet m) => m (Tx n)
parseSegWitTx = do
  flags <- lookAhead witnessFlags
  case flags of
    Nothing -> parseLegacyTx
    Just 0x00 -> parseLegacyTx
    Just 0x01 -> parseWitnessTx
    Just other -> fail $ "Unknown transaction optional data: flags " ++ show other
{-# INLINEABLE parseSegWitTx #-}

-- | A transaction of a network without SegWit: the format without the
-- marker, as Bitcoin Cash Node reads it, except that the marker and flags
-- of a witness fail the read instead of reading as a transaction with no
-- inputs and one output.
parseCashTx :: (MonadGet m) => m (Tx n)
parseCashTx = do
  flags <- lookAhead witnessFlags
  when (flags == Just 0x01) $
    fail
      "Witness marker and flags after the version, on a network without SegWit \
      \(decodeLegacyTx reads a transaction with no inputs and one output)"
  parseLegacyTx
{-# INLINEABLE parseCashTx #-}

-- | The bytes of 'serialize', which are the same on every network: the
-- extended format of BIP 144 when an input has a witness, the format
-- without it otherwise.
putTx :: (MonadPut m) => Tx n -> m ()
putTx tx
  | hasWitness tx = putWitnessTx tx
  | otherwise = putLegacyTx tx
{-# INLINEABLE putTx #-}

putInOut :: (MonadPut m) => Tx n -> m ()
putInOut tx = do
  putVarIntList serialize tx.inputs
  putVarIntList serialize tx.outputs
{-# INLINEABLE putInOut #-}

-- | Non-SegWit transaction serializer.
putLegacyTx :: (MonadPut m) => Tx n -> m ()
putLegacyTx tx = do
  putWord32le tx.version
  putInOut tx
  putWord32le tx.locktime.get
{-# INLINEABLE putLegacyTx #-}

-- | Witness transaction serializer. One stack is written per input: an
-- input without a stack gets an empty one, and stacks beyond the inputs
-- are not written.
putWitnessTx :: (MonadPut m) => Tx n -> m ()
putWitnessTx tx = do
  putWord32le tx.version
  putWord8 0x00
  putWord8 0x01
  putInOut tx
  putWitnessData $ take n (tx.witness ++ repeat [])
  putWord32le tx.locktime.get
  where
    n = length tx.inputs
{-# INLINEABLE putWitnessTx #-}

-- | The flags byte of the extended format of BIP 144, when the transaction
-- has one: the byte after an input count of zero, as @UnserializeTransaction@
-- reads it in Bitcoin Core. A transaction whose input count is not zero has
-- no flags. Only the flags 0x01, the witness, and 0x00, which Bitcoin Core
-- reads as a transaction with no inputs and no outputs, are known; any other
-- value fails the parse there with "Unknown transaction optional data".
witnessFlags :: (MonadGet m) => m (Maybe Word8)
witnessFlags = do
  _ <- getWord32le
  marker <- getWord8
  if marker == 0x00
    then Just <$> getWord8
    else return Nothing
{-# INLINEABLE witnessFlags #-}

-- | Non-SegWit transaction deserializer: the format without the
-- marker, flags and witness of BIP 144. Use it where the bytes are known
-- to be in that format, as the unsigned transaction of a PSBT is. There a
-- transaction with no inputs reads as such, whereas 'deserialize' reads
-- the byte after an empty input list as the flags of BIP 144, as Bitcoin
-- Core does when it allows a witness. Every count is bounded by
-- 'maxListSize', as @ReadCompactSize@ bounds it in Bitcoin Core.
-- 'decodeLegacyTx' runs it on bytes that hold a transaction and nothing
-- else.
parseLegacyTx :: (MonadGet m) => m (Tx n)
parseLegacyTx = do
  version <- getWord32le
  inputs <- getVarIntList deserialize
  outputs <- getVarIntList deserialize
  locktime <- LockTime <$> getWord32le
  return Tx {witness = [], ..}
{-# INLINEABLE parseLegacyTx #-}

-- | Witness transaction deserializer. A transaction with the witness marker
-- must have a witness: one whose stacks are all empty fails, as it does in
-- Bitcoin Core ("Superfluous witness record").
parseWitnessTx :: (MonadGet m) => m (Tx n)
parseWitnessTx = do
  version <- getWord32le
  m <- getWord8
  f <- getWord8
  unless (m == 0x00 && f == 0x01) $ fail "Not a witness transaction"
  inputs <- getVarIntList deserialize
  outputs <- getVarIntList deserialize
  witness <- parseWitnessData $ length inputs
  unless (any (not . null) witness) $
    fail "Superfluous witness record"
  locktime <- LockTime <$> getWord32le
  return Tx {..}
{-# INLINEABLE parseWitnessTx #-}

-- | Witness data deserializer. Requires count of inputs.
parseWitnessData :: (MonadGet m) => Int -> m WitnessData
parseWitnessData n = replicateM n (getVarIntList getVarIntBytes)
{-# INLINEABLE parseWitnessData #-}

-- | Witness data serializer.
putWitnessData :: (MonadPut m) => WitnessData -> m ()
putWitnessData = mapM_ (putVarIntList putVarIntBytes)
{-# INLINEABLE putWitnessData #-}

-- | The witness of the JSON form has one stack per input, or none at all:
-- a stack without an input would not be part of the transaction. On a
-- network without SegWit no stack may hold an item.
instance (KnownChain n) => FromJSON (Tx n) where
  parseJSON = withObject "Tx" $ \o -> do
    version <- o .: "version"
    inputs <- o .: "inputs"
    outputs <- o .: "outputs"
    witness <- mapM (mapM f) =<< o .: "witnessdata"
    locktime <- o .: "locktime"
    unless (null witness || length witness == length inputs) $
      fail "The witness data must have one stack per input, or none"
    unless (chainSegWit (Proxy @n) || all null witness) $
      fail "Witness data on a network without SegWit"
    return Tx {..}
    where
      f = maybe mzero return . decodeHex

-- | The witness is written as the bytes have it: one stack per input, or
-- none when no input has a witness. So 'FromJSON' reads back what this
-- writes, for any witness list.
instance ToJSON (Tx n) where
  toJSON tx =
    object
      [ "version" .= tx.version,
        "inputs" .= tx.inputs,
        "outputs" .= tx.outputs,
        "witnessdata" .= fmap (fmap encodeHex) (witnessStacks tx),
        "locktime" .= tx.locktime
      ]
  toEncoding tx =
    pairs $
      mconcat
        [ "version" `E.pair` E.word32 tx.version,
          "inputs" `E.pair` E.list toEncoding tx.inputs,
          "outputs" `E.pair` E.list toEncoding tx.outputs,
          "witnessdata" `E.pair` E.list (E.list f) (witnessStacks tx),
          "locktime" `E.pair` E.word32 tx.locktime.get
        ]
    where
      f = hexEncoding . BL.fromStrict

-- | Data type representing a transaction input.
data TxIn = TxIn
  { -- | output being spent
    outpoint :: !OutPoint,
    -- | signatures and redeem script
    script :: !ByteString,
    -- | the sequence: finality, replacement and relative lock (BIP 68)
    sequence :: !Sequence
  }
  deriving (Eq, Show, Read, Generic, Hashable, NFData)

-- | The order of the fields: outpoint, script, then the raw sequence. It
-- is an order for containers, not one of the relative locks.
instance Ord TxIn where
  compare a b = compare (a.outpoint, a.script, a.sequence.get) (b.outpoint, b.script, b.sequence.get)

instance Serial TxIn where
  deserialize =
    TxIn <$> deserialize <*> getVarIntBytes <*> (Sequence <$> getWord32le)
  {-# INLINEABLE deserialize #-}

  serialize (TxIn o s q) = do
    serialize o
    putVarIntBytes s
    putWord32le q.get
  {-# INLINEABLE serialize #-}

instance Binary TxIn where
  get = deserialize
  put = serialize

instance Serialize TxIn where
  get = getDirect deserialize
  put x = putDirect (serialize x)

instance FromJSON TxIn where
  parseJSON =
    withObject "TxIn" $ \o ->
      TxIn
        <$> o .: "prevoutput"
        <*> (maybe mzero return . decodeHex =<< o .: "inputscript")
        <*> o .: "sequence"

instance ToJSON TxIn where
  toJSON (TxIn o s q) =
    object
      [ "prevoutput" .= o,
        "inputscript" .= encodeHex s,
        "sequence" .= q
      ]
  toEncoding (TxIn o s q) =
    pairs $
      mconcat
        [ "prevoutput" `E.pair` toEncoding o,
          "inputscript" `E.pair` hexEncoding (BL.fromStrict s),
          "sequence" `E.pair` E.word32 q.get
        ]

-- | Data type representing a transaction output.
data TxOut = TxOut
  { -- | value of the output, in satoshi
    value :: !Satoshi,
    -- | pubkey script
    script :: !ByteString
  }
  deriving (Eq, Show, Read, Ord, Generic, Hashable, NFData)

instance Serial TxOut where
  deserialize = TxOut <$> (Satoshi <$> getWord64le) <*> getVarIntBytes
  {-# INLINEABLE deserialize #-}

  serialize (TxOut o s) = do
    putWord64le o.get
    putVarIntBytes s
  {-# INLINEABLE serialize #-}

instance Binary TxOut where
  put = serialize
  get = deserialize

-- | Read on a buffer directly, like a transaction. Written through the
-- builder of cereal, as a value of two or three fields needs no buffer of
-- its own.
instance Serialize TxOut where
  put = serialize
  get = getDirect deserialize

instance FromJSON TxOut where
  parseJSON =
    withObject "TxOut" $ \o -> do
      value <- o .: "value"
      t <- o .: "outputscript"
      script <- maybe mzero return (decodeHex t)
      return TxOut {..}

instance ToJSON TxOut where
  toJSON (TxOut o s) =
    object ["value" .= o, "outputscript" .= encodeHex s]
  toEncoding (TxOut o s) =
    pairs $
      mconcat
        [ "value" `E.pair` E.word64 o.get,
          "outputscript" `E.pair` hexEncoding (BL.fromStrict s)
        ]

-- | The t'OutPoint' refers to a transaction output being spent.
data OutPoint = OutPoint
  { -- | hash of previous transaction
    hash :: !TxHash,
    -- | position of output in previous transaction
    index :: !Word32
  }
  deriving (Show, Read, Eq, Ord, Generic, Hashable, NFData)

instance Serial OutPoint where
  deserialize = do
    (h, i) <- liftM2 (,) deserialize getWord32le
    return $ OutPoint h i
  {-# INLINEABLE deserialize #-}
  serialize (OutPoint h i) = serialize h >> putWord32le i
  {-# INLINEABLE serialize #-}

instance Binary OutPoint where
  put = serialize
  get = deserialize

-- | Read on a buffer directly, and written through the builder of cereal,
-- like a t'TxOut'.
instance Serialize OutPoint where
  put = serialize
  get = getDirect deserialize

instance FromJSON OutPoint where
  parseJSON =
    withObject "OutPoint" $ \o ->
      OutPoint <$> o .: "txid" <*> o .: "index"

instance ToJSON OutPoint where
  toJSON (OutPoint h i) = object ["txid" .= h, "index" .= i]
  toEncoding (OutPoint h i) =
    pairs $
      mconcat
        [ "txid" `E.pair` toEncoding h,
          "index" `E.pair` E.word32 i
        ]

-- | Outpoint used in coinbase transactions.
nullOutPoint :: OutPoint
nullOutPoint =
  OutPoint
    { hash = "0000000000000000000000000000000000000000000000000000000000000000",
      index = maxBound
    }
