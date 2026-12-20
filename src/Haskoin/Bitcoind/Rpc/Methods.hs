{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- |
-- Module      : Haskoin.Bitcoind.Rpc.Methods
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The methods of the RPC that a program which follows a node calls, one
-- typed value for each: its arguments, and the reader of its result. A
-- method is run alone with 'Haskoin.Bitcoind.Rpc.call', or with others in
-- one request with 'Haskoin.Bitcoind.Rpc.Protocol.one' and
-- 'Haskoin.Bitcoind.Rpc.runBatch'.
--
-- Every method here is called on both pinned nodes by the tests. A method
-- or an argument that exists on one node only says so in its name and its
-- documentation: 'getRawMempoolSequence' is Bitcoin Core's, and the
-- arguments of 'FeeCheck' and 'CoinSetHash' are each one node's. Called on the other node, such a method gives the
-- node's own error ('Haskoin.Bitcoind.Rpc.Protocol.RpcNodeError'), never a
-- wrong result.
--
-- Raw data comes as bytes, decoded by this library: a block as the bytes
-- of the node ('getBlockRaw', since a program that keeps blocks keeps
-- them as they are, and a block of Bitcoin Cash can be large), a header and
-- a transaction as values. A transaction is read by the rules of the
-- network: with its witness on Bitcoin, without one on Bitcoin Cash
-- ('Haskoin.Network.Constants.getNetworkTx').
module Haskoin.Bitcoind.Rpc.Methods
  ( -- * Chain
    getBlockchainInfo,
    getBestBlockHash,
    getBlockCount,
    getBlockHash,
    getBlockHeader,
    getBlockHeaderInfo,
    getBlockRaw,
    getTxOutSetInfo,

    -- * Mempool
    getRawMempool,
    getRawMempoolSequence,
    getMempoolEntry,
    getRawTransaction,
    sendRawTransaction,
    FeeCheck (..),
    sendRawTransactionWith,
    testMempoolAccept,

    -- * The node
    getNetworkInfo,
    getRpcInfo,
    getZmqNotifications,
    uptime,
    stop,

    -- * Any method
    rawMethod,
  )
where

import Data.Aeson (Value (..))
import Data.Aeson qualified as A
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Scientific (Scientific, toBoundedInteger)
import Data.Serialize (decode)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64)
import Haskoin.Bitcoind.Rpc.Answers
import Haskoin.Bitcoind.Rpc.Protocol (Method, method)
import Haskoin.Block.Common (BlockHash, BlockHeader, BlockHeight, blockHashToHex)
import Haskoin.Network.Constants (KnownNetwork (..))
import Haskoin.Network.Data (Network)
import Haskoin.Transaction.Common (Tx, TxHash, decodeLegacyTx, decodeTx, txHashToHex)
import Haskoin.Util.Helpers (decodeHex, encodeHex)

-- | @getblockchaininfo@: the state of the chain of the node.
getBlockchainInfo :: Method ChainInfo
getBlockchainInfo = method "getblockchaininfo" [] readChainInfo

-- | @getbestblockhash@: the best block of the node.
getBestBlockHash :: Method BlockHash
getBestBlockHash = method "getbestblockhash" [] readBlockHash

-- | @getblockcount@: the height of the best block of the node.
getBlockCount :: Method BlockHeight
getBlockCount = method "getblockcount" [] readHeight

-- | @getblockhash@: the block at a height of the best chain. A height
-- above the best block is the node's error -8.
getBlockHash :: BlockHeight -> Method BlockHash
getBlockHash h = method "getblockhash" [A.toJSON h] readBlockHash

-- | @getblockheader@ with @verbose@ false: the header of a block, whether
-- or not it is in the best chain.
getBlockHeader :: BlockHash -> Method BlockHeader
getBlockHeader h = method "getblockheader" [hashArg h, Bool False] $ \v -> do
  bytes <- readHex v
  if B.length bytes == 80
    then either (Left . T.pack) Right (decode bytes)
    else Left ("a header of " <> T.pack (show (B.length bytes)) <> " bytes")

-- | @getblockheader@ with @verbose@ true: where a block is in the chain of
-- the node.
getBlockHeaderInfo :: BlockHash -> Method HeaderInfo
getBlockHeaderInfo h = method "getblockheader" [hashArg h, Bool True] readHeaderInfo

-- | @getblock@ at verbosity 0: the bytes of a block, as the node keeps
-- them.
getBlockRaw :: BlockHash -> Method ByteString
getBlockRaw h = method "getblock" [hashArg h, Number 0] readHex

-- | @gettxoutsetinfo@: the coin set at the best block, with a hash of it.
-- The kinds of hash differ between the nodes ('CoinSetHash'). It reads
-- the whole coin set unless the node keeps @-coinstatsindex@, which takes
-- minutes on mainnet.
getTxOutSetInfo :: CoinSetHash -> Method CoinSetInfo
getTxOutSetInfo kind = method "gettxoutsetinfo" [String (coinSetHashName kind)] (readCoinSetInfo kind)

-- | @getrawmempool@: the ids of the mempool.
getRawMempool :: Method [TxHash]
getRawMempool = method "getrawmempool" [] readTxHashes

-- | @getrawmempool false true@: the ids of the mempool and the sequence of
-- the mempool at which they were listed, which places the list among the
-- messages of the ZeroMQ topic @sequence@. __Bitcoin Core only__: Bitcoin
-- Cash Node takes one argument and answers this with its error -1.
getRawMempoolSequence :: Method MempoolSnapshot
getRawMempoolSequence = method "getrawmempool" [Bool False, Bool True] readMempoolSnapshot

-- | @getmempoolentry@: a transaction of the mempool. One that is not
-- there is the node's error -5.
getMempoolEntry :: TxHash -> Method MempoolEntry
getMempoolEntry h = method "getmempoolentry" [txArg h] readMempoolEntry

-- | @getrawtransaction@ at verbosity 0: a transaction of the mempool, or
-- of a block when the node keeps @-txindex@, read by the rules of the
-- network. One that the node does not have is its error -5.
getRawTransaction :: forall n. (KnownNetwork n) => TxHash -> Method (Tx n)
getRawTransaction h = method "getrawtransaction" [txArg h] $ \v -> do
  bytes <- readHex v
  either (Left . T.pack) Right (txDecoder bytes)
  where
    txDecoder bytes
      | (network :: Network n).segWit = decodeTx bytes
      | otherwise = decodeLegacyTx bytes

-- | @sendrawtransaction@ with the node's own check of the fee: the
-- transaction goes into the mempool of the node, which relays it, and its
-- id comes back. Both nodes answer a transaction that their mempool has
-- already with its id, as for a new one. A transaction that the node
-- refuses is its error -26 (or -25 for missing inputs), with the reason.
sendRawTransaction :: Tx n -> Method TxHash
sendRawTransaction tx = method "sendrawtransaction" [txHexArg tx] readTxHash

-- | The check of the fee of 'sendRawTransactionWith', whose argument
-- differs between the nodes.
data FeeCheck
  = -- | Bitcoin Core: refuse a fee rate above this many coins for 1000
    -- virtual bytes (@maxfeerate@, 0.10 by default; 0 takes any)
    CoreMaxFeeRate !Scientific
  | -- | Bitcoin Cash Node: whether to take a fee that the node finds too
    -- high (@allowhighfees@, false by default)
    BchnAllowHighFees !Bool
  deriving (Eq, Show)

-- | @sendrawtransaction@ with a check of the fee of one node: given to the
-- other node, the argument is the error -3 of a wrong type.
sendRawTransactionWith :: FeeCheck -> Tx n -> Method TxHash
sendRawTransactionWith check tx = method "sendrawtransaction" [txHexArg tx, arg] readTxHash
  where
    arg = case check of
      CoreMaxFeeRate rate -> Number rate
      BchnAllowHighFees allow -> Bool allow

-- | @testmempoolaccept@ for one transaction: whether the node would take
-- it, and why not. Bitcoin Cash Node takes exactly one transaction, and
-- Bitcoin Core up to 25 as a package, so one is what both take.
testMempoolAccept :: Tx n -> Method Verdict
testMempoolAccept tx = method "testmempoolaccept" [Array (pure (txHexArg tx))] readVerdict

-- | @getnetworkinfo@: the release of the node and the state of its
-- network.
getNetworkInfo :: Method NetworkInfo
getNetworkInfo = method "getnetworkinfo" [] readNetworkInfo

-- | @getrpcinfo@: the calls that the node runs now.
getRpcInfo :: Method RpcInfo
getRpcInfo = method "getrpcinfo" [] readRpcInfo

-- | @getzmqnotifications@: where the node publishes over ZeroMQ, so that
-- a program finds its sockets without a second setting. Empty when the
-- node publishes nothing, or when it could not bind an address: Bitcoin
-- Cash Node logs @zmq: Error: Failed to bind address@ for an address that
-- it cannot use, such as @unix:…@, and starts without the socket.
getZmqNotifications :: Method [ZmqNotification]
getZmqNotifications = method "getzmqnotifications" [] readZmqNotifications

-- | @uptime@: how many seconds the node has run.
uptime :: Method Word64
uptime = method "uptime" [] $ \case
  Number n | Just s <- toBoundedInteger n -> Right s
  _ -> Left "not a number of seconds"

-- | @stop@: ask the node to stop. It answers before it stops, with a text
-- such as @Bitcoin Core stopping@.
stop :: Method Text
stop = method "stop" [] $ \case
  String t -> Right t
  _ -> Left "not a text"

-- | Any method, and its result as the node gave it: for what the methods
-- above do not cover.
rawMethod :: Text -> [Value] -> Method Value
rawMethod name params = method name params Right

readHeight :: Value -> Either Text BlockHeight
readHeight = \case
  Number n | Just h <- toBoundedInteger n -> Right h
  _ -> Left "not a height"

readHex :: Value -> Either Text ByteString
readHex = \case
  String t -> maybe (Left "not hexadecimal") Right (decodeHex t)
  _ -> Left "not a text of hexadecimal"

hashArg :: BlockHash -> Value
hashArg = String . blockHashToHex

txArg :: TxHash -> Value
txArg = String . txHashToHex

txHexArg :: Tx n -> Value
txHexArg tx = String (encodeHex (runPutS (serialize tx)))
