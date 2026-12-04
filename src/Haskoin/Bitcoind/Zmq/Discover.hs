{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Bitcoind.Zmq.Discover
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Where a node publishes the ZeroMQ topics that a program needs, asked of
-- the node itself, or what to add to its configuration when it does not
-- publish them.
--
-- = Why ask the node
--
-- A program that follows a node needs its RPC and its ZeroMQ sockets. The
-- RPC can be found from the files ("Haskoin.Bitcoind.Local"); the sockets
-- could be read from @zmqpub…@ options too, but the node knows better:
-- @getzmqnotifications@ lists what it really publishes, after its command
-- line, its files and its failures to bind (Bitcoin Cash Node starts
-- without a socket that it cannot bind, and lists nothing for it). So the
-- user sets nothing twice, and a program never waits on a socket that does
-- not exist.
--
-- = What is needed is the caller's
--
-- The library does not decide which topics a program needs: Haskoin Store
-- needs @hashblock@ and the mempool's topics, another program others. The
-- caller gives its list ('Topic'), and gets either a socket for each, or
-- the topics that are missing with a text for the user that says exactly
-- what to add ('zmqAdvice'), in the syntax of that node: Core takes a Unix
-- socket as @unix:PATH@ and refuses @ipc:\/\/@, Bitcoin Cash Node takes
-- @ipc:\/\/PATH@ and fails to bind @unix:@ ("Haskoin.Bitcoind.Zmq",
-- 'nodeZmqOption'). A topic that the node has no option for at all
-- (@sequence@ on Bitcoin Cash Node, @hashds@ and @rawds@ on Core) is said
-- to be so, and no line is written for it, since the node would not start
-- with it.
--
-- = Which socket
--
-- Core publishes a topic on every address given for it, and lists each;
-- Bitcoin Cash Node keeps one address a topic. The first that the node
-- lists is taken. An address bound to every interface (@0.0.0.0@, @*@,
-- @[::]@) is reached on the loopback, since a program that finds its node
-- through this module runs on the same machine ('reachableAddress'); an
-- address of a Unix socket, @ipc:\/\/PATH@ as both nodes list it, is that
-- path. The high-water mark (@hwm@, Core only) is not used: it is how many
-- messages the node keeps for a slow subscriber before it drops some, 0
-- meaning no limit; the client sees a drop in the counters of the
-- messages, whatever the mark ("Haskoin.Bitcoind.Zmq", 'continuity').
module Haskoin.Bitcoind.Zmq.Discover
  ( ZmqDiscovery (..),
    MissingTopics (..),
    discoverZmq,
    zmqSockets,
    zmqAdvice,
    describeZmqDiscovery,
  )
where

import Data.List (nub, (\\))
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (listToMaybe, mapMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeLatin1)
import Haskoin.Bitcoind.Config (nodeName)
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.Rpc
import Haskoin.Bitcoind.Zmq (Topic (..), allTopics, nodeZmqOption, parseZmqAddress, reachableAddress, topicName)

-- | Why the sockets of a node cannot be given.
data ZmqDiscovery
  = -- | the RPC failed
    ZmqRpcFailed !RpcError
  | -- | the node is neither of the two, by its @subversion@: the syntax of
    -- its options is not known
    ZmqUnknownNode !Text
  | -- | the node lists an address of a needed topic that cannot be read
    ZmqBadAddress !Topic !Text
  | -- | needed topics that the node does not publish
    ZmqMissing !MissingTopics
  deriving (Eq, Show)

-- | The needed topics that a node does not publish, and what to do.
data MissingTopics = MissingTopics
  { node :: !NodeKind,
    -- | topics that the node could publish and does not
    missing :: ![Topic],
    -- | topics that the node has no option for
    unsupported :: ![Topic],
    -- | the text for the user ('zmqAdvice')
    advice :: !Text
  }
  deriving (Eq, Show)

-- | The socket of each needed topic, as a client on the same machine
-- reaches it, asked of the node in one request (@getnetworkinfo@, for
-- which node it is, and @getzmqnotifications@); or why not, with the text
-- for the user when topics are missing. The path of the node's
-- configuration file goes into that text when it is known
-- ('Haskoin.Bitcoind.Local.configFile').
discoverZmq :: RpcConfig -> Maybe FilePath -> [Topic] -> IO (Either ZmqDiscovery (Map Topic Endpoint))
discoverZmq cfg confPath needed =
  runBatch cfg ((,) <$> one getNetworkInfo <*> one getZmqNotifications) >>= \case
    Left e -> return (Left (ZmqRpcFailed e))
    Right (Left e, _) -> return (Left (ZmqRpcFailed e))
    Right (_, Left e) -> return (Left (ZmqRpcFailed e))
    Right (Right info, Right notes) -> return $ case nodeKindOf info of
      Nothing -> Left (ZmqUnknownNode info.subversion)
      Just kind -> zmqSockets kind confPath notes needed

-- | 'discoverZmq' on what the node answered: pure.
zmqSockets :: NodeKind -> Maybe FilePath -> [ZmqNotification] -> [Topic] -> Either ZmqDiscovery (Map Topic Endpoint)
zmqSockets kind confPath notes needed =
  case (missing, unsupported) of
    ([], []) -> Map.fromList <$> mapM socketOf wanted
    _ -> Left (ZmqMissing MissingTopics {node = kind, missing, unsupported, advice})
  where
    wanted = nub needed
    unsupported = filter (`notElem` allTopics kind) wanted
    published = mapMaybe (\n -> (,) n <$> topicOf n.kind) notes
    missing = (wanted \\ unsupported) \\ map snd published
    advice = zmqAdvice kind confPath notes missing unsupported
    socketOf t = case listToMaybe [n.address | (n, t') <- published, t' == t] of
      Nothing -> Left (ZmqMissing MissingTopics {node = kind, missing = [t], unsupported = [], advice})
      Just a -> case parseZmqAddress a of
        Right e -> Right (t, reachableAddress e)
        Left _ -> Left (ZmqBadAddress t a)

-- | The topic of a name of @getzmqnotifications@, after its @pub@.
topicOf :: Text -> Maybe Topic
topicOf n = listToMaybe [t | t <- [minBound .. maxBound], decodeLatin1 (topicName t) == n]

-- | The text that tells the user what to add for missing topics, in the
-- syntax of the node: one line @zmqpubTOPIC=ADDRESS@ for each topic that
-- the node can publish, on the address where it already publishes another
-- topic, written as that node takes it, or else on
-- @tcp:\/\/127.0.0.1:28332@; and a sentence for each topic that it cannot
-- publish. The lines go above any section, where they apply to every
-- network, since no @zmqpub…@ option is network-only. Pure, so that its
-- every letter is tested.
zmqAdvice :: NodeKind -> Maybe FilePath -> [ZmqNotification] -> [Topic] -> [Topic] -> Text
zmqAdvice kind confPath notes missing unsupported =
  T.unlines (missingPart <> gap <> unsupportedPart)
  where
    name = nodeName kind
    gap = [T.empty | not (null missingPart), not (null unsupportedPart)]
    topics ts = listing [decodeLatin1 (topicName t) | t <- ts]
    address =
      case [nodeZmqOption kind e | n <- notes, Right e <- [parseZmqAddress n.address]] of
        a : _ -> a
        [] -> "tcp://127.0.0.1:28332"
    file = case confPath of
      Just p -> "its configuration file " <> T.pack p
      Nothing -> "its configuration file (bitcoin.conf in its data directory)"
    missingPart
      | null missing = []
      | otherwise =
          [ name <> " does not publish the ZeroMQ " <> plural missing "topic" <> " " <> topics missing <> ".",
            "Add " <> plural missing "this line" <> " to " <> file <> ", above any [section] line, and restart it:",
            ""
          ]
            <> ["zmqpub" <> decodeLatin1 (topicName t) <> "=" <> address | t <- missing]
    unsupportedPart
      | null unsupported = []
      | otherwise =
          [ name
              <> " cannot publish the ZeroMQ "
              <> plural unsupported "topic"
              <> " "
              <> topics unsupported
              <> ": it has no option for "
              <> (if length unsupported == 1 then "it" else "them")
              <> "."
          ]
    plural ts w
      | length ts == 1 = w
      | w == "this line" = "these lines"
      | otherwise = w <> "s"
    listing = \case
      [] -> ""
      [a] -> a
      xs -> T.intercalate ", " (init xs) <> " and " <> last xs

-- | A failure as a person reads it in a log; for missing topics, the text
-- for the user.
describeZmqDiscovery :: ZmqDiscovery -> Text
describeZmqDiscovery = \case
  ZmqRpcFailed e -> describeRpcError e
  ZmqUnknownNode s -> "the node is neither Bitcoin Core nor Bitcoin Cash Node: " <> s
  ZmqBadAddress t a ->
    "the node publishes " <> decodeLatin1 (topicName t) <> " on an address that cannot be read: " <> a
  ZmqMissing m -> m.advice
