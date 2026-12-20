{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Bitcoind.Zmq
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- A subscriber of what a full node publishes over ZeroMQ: each block that
-- becomes its tip and each transaction that it takes, as it happens.
--
-- = What it is for
--
-- The RPC of a node ("Haskoin.Bitcoind.Rpc") answers, and announces
-- nothing. A program that follows a node hears of a change here and then
-- reads what it needs over the RPC, so that it is never late by more than
-- the time of a message, and never asks the node on a clock.
--
-- = What the nodes publish
--
-- Each option @-zmqpubTOPIC=ADDRESS@ of the node publishes one topic:
--
-- > topic      body                                   node
-- > hashblock  the hash of a block that became tip    both
-- > hashtx     the id of a transaction                both
-- > rawblock   the bytes of such a block              both
-- > rawtx      the bytes of such a transaction        both
-- > sequence   each change of the tip and mempool     Bitcoin Core only
-- > hashds     the id of a transaction double-spent   Bitcoin Cash Node only
-- > rawds      the bytes of such a transaction        Bitcoin Cash Node only
--
-- A transaction is published when it enters the mempool, and again when a
-- block that holds it becomes the tip. A double spend (@hashds@, @rawds@)
-- is the transaction of the mempool that a double-spend proof was made
-- against, published when the proof is taken (@TransactionDoubleSpent@ in
-- Bitcoin Cash Node). @getzmqnotifications@ says where a node publishes
-- what ('Haskoin.Bitcoind.Rpc.Methods.getZmqNotifications').
--
-- Both nodes publish on TCP and on a Unix socket, but they write the
-- address of a Unix socket differently: Bitcoin Core takes @unix:PATH@ and
-- refuses @ipc:\/\/PATH@; Bitcoin Cash Node takes @ipc:\/\/PATH@, and with
-- @unix:PATH@ logs that it cannot bind and runs without the socket. Both
-- were tried; 'nodeZmqOption' writes the address for each.
-- @getzmqnotifications@ of Bitcoin Core shows a @unix:@ address as
-- @ipc:\/\/@. Bitcoin Cash Node keeps one address for each topic, the
-- last given; Bitcoin Core publishes a topic on each address given.
--
-- = What the counter can and cannot tell
--
-- Every message carries the number of messages of its topic that the node
-- published before it, since the node started, on that address. When a
-- number is not the one after the last heard on the connection, messages
-- were lost: the node drops what a slow subscriber does not read, a
-- thousand messages behind by default (@-zmqpub…hwm@). The client says so
-- with each message ('Continuity'). The counter says how many were lost,
-- never which, so the only cure is to read again over the RPC what the
-- topic would have said.
--
-- The counter cannot tell what was published before the first message of
-- a connection: a subscriber hears nothing of the past. So every
-- connection starts with 'Subscribed', after which a program reads the
-- state of the node whole. One window remains that no counter shows: the
-- node takes the subscription a moment after the client sent it, and a
-- message published in that moment is not sent; it is lost only if the
-- reading of the RPC that follows 'Subscribed' reached the node before
-- the subscription did, which the order of the two makes rare, on the
-- same machine a matter of microseconds.
--
-- = Connections, and no timer
--
-- 'zmqConnect' makes one connection and says how it ended ('ZmqEnd');
-- 'zmqFollow' makes them again for as long as the caller says, reporting
-- each end as an event ('Ended'). The client waits on nothing but the
-- socket: it has no timer, no delay and no retry of its own. When to
-- connect again is the caller's choice, made in the action that it gives,
-- on an event of its own, as the RPC answering again. Messages are
-- delivered as they arrive, with no gathering delay; a caller that wants
-- to gather does so on what it receives.
--
-- A node that stops closes its sockets, and the connection ends at once
-- ('ClosedByNode'). A node on another machine that vanishes without
-- closing is found by the kernel's keepalive probes, with the kernel's
-- timing, as Bitcoin Core sets them on its own side
-- ("Haskoin.Bitcoind.Endpoint").
--
-- = Why our own code and not libzmq
--
-- ZeroMQ has a library in C, and Haskell packages that bind it: a library
-- of the system that every user of haskoin-core would have to install, for
-- a subscriber that needs a greeting, one command, a subscription for each
-- topic and frames to read ("Haskoin.Bitcoind.Zmq.Wire", some two hundred
-- lines). Written here, on the sockets of the package @network@, it builds
-- everywhere that the library builds, uses the same connections as the RPC
-- client, and says exactly what happened to a connection, where libzmq
-- connects again by itself and hides that it did: a program that does
-- not know that it was cut off does not know to read the node again.
--
-- Nothing is authenticated or encrypted: whoever reaches the socket hears
-- it, and whoever answers on it is believed. It is for a node of the
-- operator, on the same machine or a network that the operator trusts.
module Haskoin.Bitcoind.Zmq
  ( -- * Where a node publishes
    parseZmqAddress,
    reachableAddress,
    nodeZmqOption,

    -- * Topics
    Topic (..),
    topicName,
    allTopics,

    -- * Events
    ZmqEvent (..),
    Message (..),
    Continuity (..),
    continuity,
    Notice (..),
    decodeNotice,
    SequenceChange (..),
    decodeSequence,
    ZmqEnd (..),
    describeZmqEnd,

    -- * Subscribing
    zmqConnect,
    zmqFollow,
  )
where

import Control.Exception (IOException, bracket, try)
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Persist (Persist)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeLatin1)
import Data.Word (Word32, Word64)
import Haskoin.Bitcoind.Endpoint (Endpoint (..), connectEndpoint, describeEndpoint, receiveExactly)
import Haskoin.Bitcoind.Rpc.Answers (NodeKind (..))
import Haskoin.Bitcoind.Zmq.Wire
import Haskoin.Block.Common (BlockHash)
import Haskoin.Network.Constants (KnownNetwork (..))
import Haskoin.Network.Data (Network)
import Haskoin.Transaction.Common (Tx, TxHash, decodeLegacyTx, decodeTx)
import Haskoin.Util.Marshal (decodeSerial)
import Network.Socket (Socket, close)
import Network.Socket.ByteString (sendAll)
import Text.Read (readMaybe)

-- | An address of ZeroMQ as the nodes write it, in their options or in
-- @getzmqnotifications@: @tcp:\/\/HOST:PORT@ (an IPv6 host in brackets),
-- @ipc:\/\/PATH@, or @unix:PATH@ as Bitcoin Core takes it.
parseZmqAddress :: Text -> Either Text Endpoint
parseZmqAddress text
  | Just rest <- T.stripPrefix "tcp://" text = tcp rest
  | Just path <- T.stripPrefix "ipc://" text, not (T.null path) = Right (UnixEndpoint (T.unpack path))
  | Just path <- T.stripPrefix "unix:" text, not (T.null path) = Right (UnixEndpoint (T.unpack path))
  | otherwise = Left ("not an address of ZeroMQ, such as tcp://127.0.0.1:28332 or ipc:///run/zmq.sock: " <> text)
  where
    tcp rest = case T.breakOnEnd ":" rest of
      (hostColon, port)
        | Just n <- readMaybe (T.unpack port),
          n > 0,
          n < (65536 :: Int),
          Just host <- T.stripSuffix ":" hostColon,
          not (T.null host) ->
            Right (TcpEndpoint (T.unpack (unbracket host)) n)
      _ -> Left ("no host and port in the address of ZeroMQ: " <> text)
    unbracket h = maybe h id (T.stripPrefix "[" h >>= T.stripSuffix "]")

-- | The address to connect to for an address that a node binds: one bound
-- on every address of its machine (@*@, @0.0.0.0@, @::@) is reached on the
-- loopback address. Other addresses are unchanged.
reachableAddress :: Endpoint -> Endpoint
reachableAddress = \case
  TcpEndpoint host port
    | host `elem` ["*", "0.0.0.0"] -> TcpEndpoint "127.0.0.1" port
    | host == "::" -> TcpEndpoint "::1" port
  e -> e

-- | An address as a node takes it in @-zmqpubTOPIC=@: a Unix socket is
-- @unix:PATH@ for Bitcoin Core and @ipc:\/\/PATH@ for Bitcoin Cash Node,
-- each refusing the other's form.
nodeZmqOption :: NodeKind -> Endpoint -> Text
nodeZmqOption kind = \case
  TcpEndpoint host port
    | ':' `elem` host -> "tcp://[" <> T.pack host <> "]:" <> T.pack (show port)
    | otherwise -> "tcp://" <> T.pack host <> ":" <> T.pack (show port)
  UnixEndpoint path -> case kind of
    BitcoinCore -> "unix:" <> T.pack path
    BitcoinCashNode -> "ipc://" <> T.pack path

-- | A topic that a node publishes.
data Topic
  = HashBlock
  | HashTx
  | RawBlock
  | RawTx
  | -- | Bitcoin Core only
    Sequence
  | -- | Bitcoin Cash Node only
    HashDs
  | -- | Bitcoin Cash Node only
    RawDs
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | The name of a topic on the wire, which is also the end of the option
-- that publishes it (@-zmqpubhashtx@).
topicName :: Topic -> ByteString
topicName = \case
  HashBlock -> "hashblock"
  HashTx -> "hashtx"
  RawBlock -> "rawblock"
  RawTx -> "rawtx"
  Sequence -> "sequence"
  HashDs -> "hashds"
  RawDs -> "rawds"

-- | The topics that a node publishes.
allTopics :: NodeKind -> [Topic]
allTopics = \case
  BitcoinCore -> [HashBlock, HashTx, RawBlock, RawTx, Sequence]
  BitcoinCashNode -> [HashBlock, HashTx, RawBlock, RawTx, HashDs, RawDs]

-- | What a subscriber hears.
data ZmqEvent n
  = -- | the connection is made and the subscriptions sent: what the node
    -- published before was not heard, and the state of the node is to be
    -- read whole
    Subscribed
  | -- | a message of the node
    Received !(Message n)
  | -- | the connection ended ('zmqFollow' only)
    Ended !ZmqEnd
  deriving (Eq, Show)

-- | A message of the node, read.
data Message n = Message
  { -- | its topic, as the node sent it
    topic :: !ByteString,
    -- | the number of messages of the topic before it
    counter :: !Word32,
    -- | whether messages of the topic were lost before it
    continuity :: !Continuity,
    -- | what it says, or why that cannot be read; a message that cannot be
    -- read is still counted
    notice :: !(Either Text (Notice n))
  }
  deriving (Eq, Show)

-- | Whether a message follows the last one of its topic on the
-- connection.
data Continuity
  = -- | the first of its topic on the connection: nothing is known of
    -- what came before ('Subscribed' said so)
    FirstOfTopic
  | -- | the one after the last: nothing was lost
    Follows
  | -- | so many messages of the topic were lost before it, counted
    -- modulo 2^32
    Skipped !Word32
  deriving (Eq, Show)

-- | The continuity of a message, given the counter of the last message of
-- its topic on the connection, if any. The counter wraps from the largest
-- 'Word32' to 0.
continuity :: Maybe Word32 -> Word32 -> Continuity
continuity before n = case before of
  Nothing -> FirstOfTopic
  Just p
    | n == p + 1 -> Follows
    | otherwise -> Skipped (n - p - 1)

-- | What a message says.
data Notice n
  = -- | @hashblock@
    BlockHashNotice !BlockHash
  | -- | @hashtx@
    TxHashNotice !TxHash
  | -- | @rawblock@: the bytes of the block, as the node keeps them
    RawBlockNotice !ByteString
  | -- | @rawtx@
    RawTxNotice !(Tx n)
  | -- | @sequence@ (Bitcoin Core)
    SequenceNotice !SequenceChange
  | -- | @hashds@ (Bitcoin Cash Node): the transaction of the mempool that
    -- is double-spent
    DoubleSpendHashNotice !TxHash
  | -- | @rawds@ (Bitcoin Cash Node)
    DoubleSpendTxNotice !(Tx n)
  deriving (Eq, Show)

-- | A change of the topic @sequence@ of Bitcoin Core: a hash of 32 bytes in
-- the order in which people write it, a letter, and for a transaction the
-- sequence of the mempool, eight bytes, least significant first.
--
-- The sequence of the mempool counts every change of the mempool, those
-- that blocks make too, which have no message, so a gap in it says
-- nothing. A change below the sequence of 'Haskoin.Bitcoind.Rpc.Methods.getRawMempoolSequence'
-- is in its list already. The transactions that a block confirms leave
-- the mempool with no message.
data SequenceChange
  = -- | @C@: a block joined the best chain
    BlockConnected !BlockHash
  | -- | @D@: a block left it
    BlockDisconnected !BlockHash
  | -- | @A@: a transaction entered the mempool, at this sequence
    TxAdded !TxHash !Word64
  | -- | @R@: a transaction left it, not for a block, at this sequence
    TxRemoved !TxHash !Word64
  deriving (Eq, Show)

-- | The change of the body of a message of @sequence@, or why it is none.
decodeSequence :: ByteString -> Either Text SequenceChange
decodeSequence body = case (B.length body, B.unpack (B.take 1 (B.drop 32 body))) of
  (33, [0x43]) -> BlockConnected <$> written (B.take 32 body)
  (33, [0x44]) -> BlockDisconnected <$> written (B.take 32 body)
  (41, [0x41]) -> TxAdded <$> written (B.take 32 body) <*> pure mempoolSequence
  (41, [0x52]) -> TxRemoved <$> written (B.take 32 body) <*> pure mempoolSequence
  (size, _) -> Left ("a message of " <> T.pack (show size) <> " bytes that is not one of the topic sequence")
  where
    mempoolSequence = B.foldr (\w acc -> acc `shiftL` 8 .|. fromIntegral w) 0 (B.drop 33 body)

-- | What a message of a topic says, read by the rules of a network (a
-- transaction with its witness on Bitcoin, without one on Bitcoin Cash).
decodeNotice :: forall n. (KnownNetwork n) => ByteString -> ByteString -> Either Text (Notice n)
decodeNotice t body = case t of
  "hashblock" -> BlockHashNotice <$> written body
  "hashtx" -> TxHashNotice <$> written body
  "rawblock" -> Right (RawBlockNotice body)
  "rawtx" -> RawTxNotice <$> transaction
  "sequence" -> SequenceNotice <$> decodeSequence body
  "hashds" -> DoubleSpendHashNotice <$> written body
  "rawds" -> DoubleSpendTxNotice <$> transaction
  _ -> Left ("a topic that is not known: " <> decodeLatin1 (B.take 40 t))
  where
    transaction =
      either (Left . T.pack) Right $
        if (network :: Network n).segWit then decodeTx body else decodeLegacyTx body

-- | A hash of 32 bytes in the order in which people write it, the reverse
-- of its bytes in a block.
written :: (Persist a) => ByteString -> Either Text a
written bytes
  | B.length bytes == 32 = either (Left . T.pack) Right (decodeSerial (B.reverse bytes))
  | otherwise = Left ("a hash of " <> T.pack (show (B.length bytes)) <> " bytes")

-- | How a connection ended.
data ZmqEnd
  = -- | no connection could be made, with why
    CouldNotConnect !Text
  | -- | the node closed the connection, as it does when it stops
    ClosedByNode
  | -- | the other end does not speak as a publisher of a node, with why
    ProtocolError !Text
  | -- | the connection failed, with the error of the system, as when the
    -- kernel's keepalive probes found the other end gone
    ConnectionFailed !Text
  deriving (Eq, Show)

-- | An end as a person reads it in a log.
describeZmqEnd :: ZmqEnd -> Text
describeZmqEnd = \case
  CouldNotConnect why -> "cannot connect to the ZeroMQ socket of the node: " <> why
  ClosedByNode -> "the node closed the ZeroMQ connection"
  ProtocolError why -> "the ZeroMQ socket does not speak as a node: " <> why
  ConnectionFailed why -> "the ZeroMQ connection failed: " <> why

-- | Connect to where a node publishes, subscribe to topics, and give each
-- event to an action, in order: 'Subscribed' once, then each message. It
-- returns when the connection ends, with how it ended, and throws only
-- what the action throws or what another thread throws to stop it. The
-- transactions of the messages are read by the rules of the network.
--
-- The action runs on the thread that reads the socket: while it runs,
-- nothing is read, and the node keeps up to its high-water mark of
-- messages before it drops them, which the counter then shows. An action
-- that takes long hands the event to another thread.
zmqConnect :: forall n. (KnownNetwork n) => Endpoint -> [Topic] -> (ZmqEvent n -> IO ()) -> IO ZmqEnd
zmqConnect address topics deliver =
  bracket (try (connectEndpoint address)) (either (const (return ())) close) $ \case
    Left e -> return (CouldNotConnect (T.pack (describeEndpoint address) <> ": " <> ioText e))
    Right sock ->
      try (session sock) >>= \case
        Left e -> return (ConnectionFailed (ioText e))
        Right end -> return end
  where
    session sock = do
      sendAll sock greeting
      receiveExactly sock 64 >>= \case
        Nothing -> return ClosedByNode
        Just theirs -> case checkGreeting theirs of
          Left why -> return (ProtocolError why)
          Right () -> do
            sendAll sock readyCommand
            readFrame sock >>= \case
              Left end -> return end
              Right f -> case readyOf f of
                Left why -> return (ProtocolError why)
                Right () -> do
                  mapM_ (sendAll sock . subscription . topicName) topics
                  deliver Subscribed
                  listen sock Map.empty
    listen sock counters =
      readMessage sock >>= \case
        Left end -> return end
        Right parts -> case nodeMessage parts of
          Left why -> return (ProtocolError why)
          Right m -> do
            let before = Map.lookup m.topic counters
            deliver
              ( Received
                  Message
                    { topic = m.topic,
                      counter = m.counter,
                      continuity = continuity before m.counter,
                      notice = decodeNotice @n m.topic m.body
                    }
              )
            listen sock (Map.insert m.topic m.counter counters :: Map ByteString Word32)

-- | Whether a frame is the @READY@ of a publisher. The command @ERROR@
-- has a reason of one short string after its name, not properties.
readyOf :: Frame -> Either Text ()
readyOf f
  | not f.command = Left "the socket sent a message before READY"
  | Just reason <- B.stripPrefix errorName f.body =
      Left ("the socket refused: " <> decodeLatin1 (B.drop 1 (B.take 256 reason)))
  | otherwise = do
      c <- decodeCommand f.body
      case c.name of
        "READY" -> case lookup "Socket-Type" c.properties of
          Just t | t `elem` ["PUB", "XPUB"] -> Right ()
          Just t -> Left ("the socket is of the type " <> decodeLatin1 t <> ", not a publisher")
          Nothing -> Left "READY without a type of socket"
        other -> Left ("the socket answered " <> decodeLatin1 (B.take 40 other))

-- | The start of the body of the command @ERROR@: its name with its
-- length.
errorName :: ByteString
errorName = "\x05\&ERROR"

-- | The next frame, or how the connection ended.
readFrame :: Socket -> IO (Either ZmqEnd Frame)
readFrame sock =
  receiveExactly sock 1 >>= \case
    Nothing -> return (Left ClosedByNode)
    Just flags -> case frameHead (B.head flags) of
      Left why -> return (Left (ProtocolError why))
      Right h ->
        receiveExactly sock h.sizeBytes >>= \case
          Nothing -> return (Left ClosedByNode)
          Just sizeBytes -> do
            let size = B.foldl' (\acc w -> acc `shiftL` 8 .|. fromIntegral w) (0 :: Word64) sizeBytes
            if size > fromIntegral (maxBound :: Int)
              then return (Left (ProtocolError ("a frame of " <> T.pack (show size) <> " bytes")))
              else
                receiveExactly sock (fromIntegral size) >>= \case
                  Nothing -> return (Left ClosedByNode)
                  Just body -> return (Right Frame {command = h.command, more = h.more, body})

-- | The frames of the next message, leaving out commands between them
-- (none that a node sends now), or how the connection ended. A command
-- @ERROR@ ends it.
readMessage :: Socket -> IO (Either ZmqEnd [ByteString])
readMessage sock = go []
  where
    go parts =
      readFrame sock >>= \case
        Left end -> return (Left end)
        Right f
          | f.command ->
              if errorName `B.isPrefixOf` f.body
                then return (Left (ProtocolError "the socket sent ERROR"))
                else go parts
          | f.more -> go (f.body : parts)
          | otherwise -> return (Right (reverse (f.body : parts)))

-- | Connect, and connect again, for as long as an action says: each
-- connection as 'zmqConnect' makes it, with its end given to the action of
-- events as 'Ended' and then to the action that decides, which says
-- whether to connect again. It returns the last end.
--
-- The deciding action is where the caller waits before a new connection,
-- on an event of its own: the node answering its RPC again, or a stop
-- asked by the operator. It is not given a delay here; one that says
-- 'True' at once makes the next connection at once.
zmqFollow ::
  forall n.
  (KnownNetwork n) =>
  Endpoint ->
  [Topic] ->
  (ZmqEnd -> IO Bool) ->
  (ZmqEvent n -> IO ()) ->
  IO ZmqEnd
zmqFollow address topics again deliver = loop
  where
    loop = do
      end <- zmqConnect @n address topics deliver
      deliver (Ended end)
      more <- again end
      if more then loop else return end

ioText :: IOException -> Text
ioText = T.pack . show
