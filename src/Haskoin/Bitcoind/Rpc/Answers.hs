{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Bitcoind.Rpc.Answers
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The answers of the methods of the RPC that "Haskoin.Bitcoind.Rpc" calls,
-- as types, and their readers from the JSON of the node.
--
-- = What is kept
--
-- A record keeps the fields that a program that follows a node needs, and
-- that both nodes give, or that one gives and the type says so. The rest of
-- an answer is left out: a field that is not read cannot break a reader
-- when a release of a node changes it. A program that needs more calls the
-- method with 'Haskoin.Bitcoind.Rpc.Methods.rawMethod' and reads the 'Value'.
--
-- = Where the nodes differ
--
-- Each difference below was seen in the answers of Bitcoin Core 32.1 and
-- Bitcoin Cash Node 29.2.0 on regtest, which the tests of this module read
-- (@data\/bitcoind\/@):
--
-- * @warnings@ of @getblockchaininfo@ is a list of texts in Bitcoin Core
--   and one text, empty when there is none, in Bitcoin Cash Node
--   ('Warnings').
-- * The size of a transaction of the mempool is its virtual size
--   (@vsize@) in Bitcoin Core, which weighs the witness less, and its size
--   in bytes (@size@) in Bitcoin Cash Node, which has no witness
--   ('EntrySize'). @testmempoolaccept@ of Bitcoin Cash Node gives both,
--   equal; Bitcoin Core never gives @size@.
-- * @reject-reason@ of @testmempoolaccept@ starts with the code of the
--   rejection in Bitcoin Cash Node (@16: mandatory-script-verify-flag-failed …@)
--   and not in Bitcoin Core; the reason is kept as the node gives it.
-- * @getzmqnotifications@ gives the high-water mark of each socket in
--   Bitcoin Core only.
--
-- Amounts are given by the nodes in coins, as decimal numbers with eight
-- places, and are read here into satoshis exactly: an amount that is not a
-- whole number of satoshis is an error, never rounded.
module Haskoin.Bitcoind.Rpc.Answers
  ( -- * Chain
    ChainInfo (..),
    Warnings (..),
    HeaderInfo (..),

    -- * Mempool
    MempoolSnapshot (..),
    MempoolEntry (..),
    EntrySize (..),
    Verdict (..),

    -- * Node
    NetworkInfo (..),
    NodeKind (..),
    nodeKindOf,
    RpcInfo (..),
    ActiveCommand (..),
    ZmqNotification (..),

    -- * Coins
    CoinSetHash (..),
    coinSetHashName,
    CoinSetInfo (..),

    -- * Readers
    readChainInfo,
    readHeaderInfo,
    readMempoolSnapshot,
    readMempoolEntry,
    readVerdict,
    readNetworkInfo,
    readRpcInfo,
    readZmqNotifications,
    readCoinSetInfo,
    readBlockHash,
    readTxHash,
    readTxHashes,
    readSatoshis,
  )
where

import Data.Aeson (Object, Value (..), (.:), (.:?))
import Data.Aeson.Key qualified as Key
import Data.Aeson.Types (Parser, parseEither, withArray, withObject, withText)
import Data.Bifunctor (first)
import Data.Foldable (toList)
import Data.Scientific (Scientific, toBoundedInteger)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Block.Common (BlockHash, BlockHeight, hexToBlockHash)
import Haskoin.Transaction.Common (TxHash, hexToTxHash)

-- | What @getblockchaininfo@ says of the chain of the node.
data ChainInfo = ChainInfo
  { -- | the name of the chain: @main@, @test@, @regtest@…
    chain :: !Text,
    -- | the height of the best block that the node has validated
    blocks :: !BlockHeight,
    -- | the height of the best header that it knows
    headers :: !BlockHeight,
    bestBlockHash :: !BlockHash,
    -- | the median time of the past of the best block, in seconds
    medianTime :: !Word64,
    -- | the node's estimate of the share of the chain that it has checked,
    -- from 0 to 1
    verificationProgress :: !Double,
    -- | whether the node is still catching up with the network
    initialBlockDownload :: !Bool,
    -- | the work of the best chain, in hexadecimal, as the node gives it
    chainWork :: !Text,
    pruned :: !Bool,
    warnings :: !Warnings
  }
  deriving (Eq, Show)

-- | The warnings of a node: a list in Bitcoin Core, a text in Bitcoin Cash
-- Node, which is empty when there is none.
data Warnings
  = CoreWarnings ![Text]
  | BchnWarnings !Text
  deriving (Eq, Show)

-- | What @getblockheader@ with @verbose@ says of a block: where it is in
-- the chain of the node.
data HeaderInfo = HeaderInfo
  { hash :: !BlockHash,
    -- | the confirmations of the block: -1 when it is not in the best chain
    confirmations :: !Int,
    height :: !BlockHeight,
    -- | the block before, which the genesis block has not
    previous :: !(Maybe BlockHash),
    -- | the block after it in the best chain, if any
    next :: !(Maybe BlockHash),
    time :: !Word64,
    medianTime :: !Word64,
    -- | the number of transactions of the block
    transactions :: !Word32,
    -- | the work of the chain up to it, in hexadecimal
    chainWork :: !Text
  }
  deriving (Eq, Show)

-- | The mempool as Bitcoin Core lists it with @getrawmempool false true@:
-- the ids, and the sequence of the mempool that the next change will
-- have. A message of the ZeroMQ topic @sequence@ whose mempool sequence is
-- below it is in the list already. Bitcoin Core only.
data MempoolSnapshot = MempoolSnapshot
  { txids :: ![TxHash],
    mempoolSequence :: !Word64
  }
  deriving (Eq, Show)

-- | What @getmempoolentry@ says of a transaction of the mempool.
data MempoolEntry = MempoolEntry
  { size :: !EntrySize,
    -- | the fee that it pays, in satoshis (@fees.base@)
    fee :: !Word64,
    -- | when it entered the mempool, in seconds since 1970
    time :: !Word64,
    -- | the transactions of the mempool that it spends
    depends :: ![TxHash],
    -- | the transactions of the mempool that spend it
    spentBy :: ![TxHash]
  }
  deriving (Eq, Show)

-- | The size of a transaction as a node counts it for its mempool.
data EntrySize
  = -- | Bitcoin Core: the virtual size, in virtual bytes (@vsize@)
    VirtualSize !Word32
  | -- | Bitcoin Cash Node: the size in bytes (@size@)
    ByteSize !Word32
  deriving (Eq, Show)

-- | Whether a node would take a transaction into its mempool
-- (@testmempoolaccept@).
data Verdict
  = -- | it would, with its size and its fee in satoshis
    Accepted
      { txid :: !TxHash,
        size :: !EntrySize,
        fee :: !Word64
      }
  | -- | it would not, with the reason as the node gives it, and the
    -- details that both nodes add (absent in older releases)
    Rejected
      { txid :: !TxHash,
        reason :: !Text,
        details :: !(Maybe Text)
      }
  deriving (Eq, Show)

-- | What @getnetworkinfo@ says of the node.
data NetworkInfo = NetworkInfo
  { -- | the release, as a number: 320100 for Bitcoin Core 32.1.0,
    -- 29020000 for Bitcoin Cash Node 29.2.0
    version :: !Int,
    -- | the user agent, as @\/Satoshi:32.1.0\/@
    subversion :: !Text,
    protocolVersion :: !Int,
    -- | its peers
    connections :: !Int,
    -- | whether its peer-to-peer network is on
    networkActive :: !Bool,
    -- | the least fee rate that it relays, in satoshis for 1000 bytes
    relayFee :: !Word64
  }
  deriving (Eq, Show)

-- | The two nodes that the clients know.
data NodeKind
  = BitcoinCore
  | BitcoinCashNode
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | Which node answers, from its user agent, or 'Nothing' for another one.
nodeKindOf :: NetworkInfo -> Maybe NodeKind
nodeKindOf info
  | "/Satoshi:" `T.isPrefixOf` info.subversion = Just BitcoinCore
  | "/Bitcoin Cash Node:" `T.isPrefixOf` info.subversion = Just BitcoinCashNode
  | otherwise = Nothing

-- | What @getrpcinfo@ says of the RPC of the node.
data RpcInfo = RpcInfo
  { activeCommands :: ![ActiveCommand],
    -- | the path of the log of the node, in its own file system
    logPath :: !Text
  }
  deriving (Eq, Show)

-- | A call that the node runs: its method, and for how long, in
-- microseconds.
data ActiveCommand = ActiveCommand
  { method :: !Text,
    duration :: !Word64
  }
  deriving (Eq, Show)

-- | A socket where the node publishes over ZeroMQ
-- (@getzmqnotifications@).
data ZmqNotification = ZmqNotification
  { -- | what is published, as @pubhashtx@: the topic after @pub@
    kind :: !Text,
    -- | where, as the node writes it: @tcp:\/\/…@ or @ipc:\/\/…@ (Bitcoin
    -- Core shows an address given as @unix:@ as @ipc:\/\/@); read it with
    -- 'Haskoin.Bitcoind.Zmq.parseZmqAddress'
    address :: !Text,
    -- | how many messages may wait for a slow subscriber before the node
    -- drops them: Bitcoin Core only
    highWaterMark :: !(Maybe Int)
  }
  deriving (Eq, Show)

-- | The hash of the coin set that @gettxoutsetinfo@ is asked for. The
-- nodes differ: each has the legacy hash and none, Bitcoin Core has
-- MuHash3072, and Bitcoin Cash Node has the EC multiset hash.
data CoinSetHash
  = -- | @hash_serialized_3@, on both
    HashSerialized3
  | -- | @muhash@: Bitcoin Core only
    CoreMuHash
  | -- | @ecmh@: Bitcoin Cash Node only
    BchnEcmh
  | -- | @none@, on both: no hash, which is quick
    NoCoinSetHash
  deriving (Eq, Show, Enum, Bounded)

-- | The name of a hash of the coin set as the node takes it, which is also
-- the field of the answer that holds it.
coinSetHashName :: CoinSetHash -> Text
coinSetHashName = \case
  HashSerialized3 -> "hash_serialized_3"
  CoreMuHash -> "muhash"
  BchnEcmh -> "ecmh"
  NoCoinSetHash -> "none"

-- | What @gettxoutsetinfo@ says of the coin set.
data CoinSetInfo = CoinSetInfo
  { height :: !BlockHeight,
    bestBlock :: !BlockHash,
    -- | the number of unspent outputs
    outputs :: !Word64,
    -- | their value, in satoshis
    totalAmount :: !Word64,
    -- | the hash asked for, in hexadecimal, or 'Nothing' for
    -- 'NoCoinSetHash'
    hash :: !(Maybe Text)
  }
  deriving (Eq, Show)

-- | Run a parser of aeson, and give its error as text.
run :: (Value -> Parser a) -> Value -> Either Text a
run p = first T.pack . parseEither p

-- | The answer of @getblockchaininfo@.
readChainInfo :: Value -> Either Text ChainInfo
readChainInfo = run $ withObject "getblockchaininfo" $ \o -> do
  chain <- o .: "chain"
  blocks <- o .: "blocks"
  headers <- o .: "headers"
  bestBlockHash <- o .: "bestblockhash" >>= blockHash
  medianTime <- o .: "mediantime"
  verificationProgress <- o .: "verificationprogress"
  initialBlockDownload <- o .: "initialblockdownload"
  chainWork <- o .: "chainwork"
  pruned <- o .: "pruned"
  warnings <-
    o .: "warnings" >>= \case
      String t -> return (BchnWarnings t)
      v@(Array _) -> CoreWarnings <$> listOf (withText "warning" return) v
      _ -> fail "warnings are neither a text nor a list"
  return ChainInfo {..}

-- | The answer of @getblockheader@ with @verbose@ true.
readHeaderInfo :: Value -> Either Text HeaderInfo
readHeaderInfo = run $ withObject "getblockheader" $ \o -> do
  hash <- o .: "hash" >>= blockHash
  confirmations <- o .: "confirmations"
  height <- o .: "height"
  previous <- o .:? "previousblockhash" >>= traverse blockHash
  next <- o .:? "nextblockhash" >>= traverse blockHash
  time <- o .: "time"
  medianTime <- o .: "mediantime"
  transactions <- o .: "nTx"
  chainWork <- o .: "chainwork"
  return HeaderInfo {..}

-- | The answer of @getrawmempool false true@ (Bitcoin Core).
readMempoolSnapshot :: Value -> Either Text MempoolSnapshot
readMempoolSnapshot = run $ withObject "getrawmempool" $ \o -> do
  txids <- o .: "txids" >>= listOf txHash
  mempoolSequence <- o .: "mempool_sequence"
  return MempoolSnapshot {..}

-- | The answer of @getmempoolentry@.
readMempoolEntry :: Value -> Either Text MempoolEntry
readMempoolEntry = run $ withObject "getmempoolentry" $ \o -> do
  size <- entrySize o
  fee <- o .: "fees" >>= withObject "fees" (\f -> f .: "base" >>= satoshis)
  time <- o .: "time"
  depends <- o .: "depends" >>= listOf txHash
  spentBy <- o .: "spentby" >>= listOf txHash
  return MempoolEntry {..}

-- | The size of a transaction of the mempool: @size@ in Bitcoin Cash Node,
-- which @testmempoolaccept@ of Bitcoin Cash Node also gives as @vsize@,
-- with the same value; @vsize@ alone in Bitcoin Core.
entrySize :: Object -> Parser EntrySize
entrySize o = do
  bytes <- o .:? "size"
  virtual <- o .:? "vsize"
  case (bytes, virtual) of
    (Just b, _) -> return (ByteSize b)
    (Nothing, Just v) -> return (VirtualSize v)
    (Nothing, Nothing) -> fail "neither size nor vsize"

-- | The answer of @testmempoolaccept@ for one transaction.
readVerdict :: Value -> Either Text Verdict
readVerdict = run $ withArray "testmempoolaccept" $ \a -> case toList a of
  [v] -> flip (withObject "verdict") v $ \o -> do
    txid <- o .: "txid" >>= txHash
    allowed <- o .:? "allowed"
    case allowed of
      Just True -> do
        size <- entrySize o
        fee <- o .: "fees" >>= withObject "fees" (\f -> f .: "base" >>= satoshis)
        return Accepted {..}
      Just False -> do
        reason <- o .: "reject-reason"
        details <- o .:? "reject-details"
        return Rejected {..}
      -- a transaction that Bitcoin Core did not judge alone
      Nothing -> do
        reason <- o .: "package-error"
        return Rejected {txid, reason, details = Nothing}
  other -> fail ("the node judged " <> show (length other) <> " transactions, not one")

-- | The answer of @getnetworkinfo@.
readNetworkInfo :: Value -> Either Text NetworkInfo
readNetworkInfo = run $ withObject "getnetworkinfo" $ \o -> do
  version <- o .: "version"
  subversion <- o .: "subversion"
  protocolVersion <- o .: "protocolversion"
  connections <- o .: "connections"
  networkActive <- o .: "networkactive"
  relayFee <- o .: "relayfee" >>= satoshis
  return NetworkInfo {..}

-- | The answer of @getrpcinfo@.
readRpcInfo :: Value -> Either Text RpcInfo
readRpcInfo = run $ withObject "getrpcinfo" $ \o -> do
  activeCommands <- o .: "active_commands" >>= listOf command
  logPath <- o .: "logpath"
  return RpcInfo {..}
  where
    command = withObject "command" $ \c -> do
      method <- c .: "method"
      duration <- c .: "duration"
      return ActiveCommand {..}

-- | The answer of @getzmqnotifications@.
readZmqNotifications :: Value -> Either Text [ZmqNotification]
readZmqNotifications = run $ listOf $ withObject "notification" $ \o -> do
  type' <- o .: "type"
  kind <- maybe (fail ("a type that does not start with pub: " <> T.unpack type')) return (T.stripPrefix "pub" type')
  address <- o .: "address"
  highWaterMark <- o .:? "hwm"
  return ZmqNotification {..}

-- | The answer of @gettxoutsetinfo@, for the hash that was asked.
readCoinSetInfo :: CoinSetHash -> Value -> Either Text CoinSetInfo
readCoinSetInfo kind = run $ withObject "gettxoutsetinfo" $ \o -> do
  height <- o .: "height"
  bestBlock <- o .: "bestblock" >>= blockHash
  outputs <- o .: "txouts"
  totalAmount <- o .: "total_amount" >>= satoshis
  hash <- case kind of
    NoCoinSetHash -> return Nothing
    _ -> Just <$> o .: Key.fromText (coinSetHashName kind)
  return CoinSetInfo {..}

-- | A hash of a block, as the node writes it.
readBlockHash :: Value -> Either Text BlockHash
readBlockHash = run blockHash

-- | An id of a transaction, as the node writes it.
readTxHash :: Value -> Either Text TxHash
readTxHash = run txHash

-- | A list of ids of transactions, as @getrawmempool@ gives it.
readTxHashes :: Value -> Either Text [TxHash]
readTxHashes = run (listOf txHash)

-- | An amount in coins, as a decimal number, in satoshis.
readSatoshis :: Value -> Either Text Word64
readSatoshis = run satoshis

blockHash :: Value -> Parser BlockHash
blockHash = withText "block hash" $ \t ->
  maybe (fail ("not a block hash: " <> T.unpack (T.take 80 t))) return (hexToBlockHash t)

txHash :: Value -> Parser TxHash
txHash = withText "transaction id" $ \t ->
  maybe (fail ("not a transaction id: " <> T.unpack (T.take 80 t))) return (hexToTxHash t)

satoshis :: Value -> Parser Word64
satoshis = \case
  Number coins -> maybe (fail ("not a whole number of satoshis: " <> show coins)) return (inSatoshis coins)
  _ -> fail "an amount that is not a number"
  where
    inSatoshis :: Scientific -> Maybe Word64
    inSatoshis coins = toBoundedInteger (coins * 100000000)

listOf :: (Value -> Parser a) -> Value -> Parser [a]
listOf p = withArray "list" (mapM p . toList)
