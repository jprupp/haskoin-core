{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Differential tests of the protocol machines of "Haskoin.Network.Protocol"
-- against the nodes they model, running in Podman: the same inputs go to
-- the machine and, over a raw connection ("PeerWire"), to a regtest node,
-- and what each sends back is compared.
--
-- = The method
--
-- A t'Scenario' is a list of t'Step's: a message to send, raw bytes (with
-- the 'Input' that the machine gets for them), mock time to add, an answer
-- to the node's last @ping@, or something done at the node by RPC (with the
-- 'Notification' that the machine gets for it). Each step goes to both
-- sides:
--
-- * the machine gets the input, then a 'Tick', as the node runs
--   @SendMessages@ for the peer after each message;
-- * the node gets the bytes, and the test collects what comes back.
--
-- Once the machine says that the handshake is done, each step ends with a
-- barrier: a @ping@ of a nonce of the test goes to both, and the node's
-- answer is awaited. The node handles the messages of a peer in order, and
-- runs @SendMessages@ after each one, so everything the node sends for the
-- step comes before the @pong@. Before the handshake the node drops a
-- @ping@ (and Bitcoin Cash Node charges for one before @version@), so the
-- test waits instead until the connection has been quiet for a while.
--
-- What is compared, step by step, is a projection of each message
-- ('project'): its command and the fields that are deterministic, such as
-- the version, the services and the height of a @version@, the hashes of a
-- @headers@, the nonce of a @pong@. Random fields (nonces, the fee rate of a
-- @feefilter@, which both nodes round at random) are left out. A closed
-- connection is the word @CLOSE@ at the end of its step. A scenario can
-- leave out commands that the node sends at random times.
--
-- The scores of misbehaviour are compared at the end, from the debug log of
-- the node (@-debug=net@): Bitcoin Core logs each @Misbehaving@ call, and
-- the machine disconnects the peer for it; Bitcoin Cash Node logs each
-- score with its old and new total, which the machine emits as
-- 'Misbehave'.
--
-- = Time
--
-- The node runs on mock time (@setmocktime@), which the test keeps and the
-- machine gets as 'now'. A step of t'Advance' moves both clocks; the node's
-- timers then run in its next loop, within a fraction of a second.
--
-- This module is part of the test suite only, not of the library.
module ProtocolDiff
  ( -- * Targets
    Target (..),
    NodeOps (..),
    newTarget,
    mineBlocks,
    chainEnv,

    -- * Scenarios
    Scenario (..),
    Direction (..),
    Step (..),
    scenario,
    Outcome (..),
    runScenario,
    project,
    peerVersion,
    nowSeconds,
  )
where

import Control.Concurrent (threadDelay)
import Control.Exception (IOException, bracket, try)
import Control.Monad (forM, forM_, unless, when)
import Data.Aeson (Value (..))
import Data.Aeson qualified as A
import Data.Aeson.KeyMap qualified as KM
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Serial (deserialize)
import Data.IORef (IORef, modifyIORef', newIORef, readIORef, writeIORef)
import Data.Int (Int64)
import Data.List (isInfixOf, isSuffixOf)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, mapMaybe)
import Data.Scientific (toBoundedInteger)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Vector qualified as V
import Data.Word (Word64)
import Haskoin.Block
import Haskoin.Network
import Haskoin.Network.Protocol
import Haskoin.Network.Protocol.BitcoinCashNode qualified as BCHN
import Haskoin.Network.Protocol.BitcoinCore qualified as Core
import Haskoin.Transaction (txHash, txHashToHex)
import Haskoin.Util (decodeHex, encodeHex)
import System.Timeout (timeout)
import Test.Podman (Address)
import PeerWire

-- | What the test does at a node: the calls it makes and where it reaches
-- it. The helpers "BitcoinCore" and "BitcoinCashNode" give these for their
-- nodes.
data NodeOps = NodeOps
  { -- | a call to the RPC of the node
    call :: Text -> [Value] -> IO Value,
    -- | the address of its peer-to-peer port
    peerAt :: Address,
    -- | a port that the node can connect to: the socket where the test
    -- then meets the connection, and the address for the node
    listenOn :: Int -> IO (Address, String),
    -- | the lines of its debug log that contain a text
    logWith :: String -> IO [String],
    -- | make the node connect to an address, as a connection of a type of
    -- its RPC (@addconnection@ of Bitcoin Core, @addnode onetry@ of
    -- Bitcoin Cash Node)
    connectOut :: String -> Text -> IO ()
  }

-- | A node and the machine that models it, with what the test keeps about
-- both: the mock time, the chain as the machine sees it, the next peer id
-- of the node and the next nonce of a barrier.
data Target n = Target
  { name :: String,
    network :: Network,
    machine :: Machine n,
    -- | the permissions that the node gives the test, as configured
    permissions :: Permissions n,
    ops :: NodeOps,
    -- | the environment of the machine for the chain of the node
    chain :: IORef (Env n),
    -- | the mock time of the node, in seconds
    clock :: IORef Int64,
    -- | the id that the node gives the next connection
    nextPeer :: IORef Int,
    nonces :: IORef Word64,
    -- | the listener for the connections the node opens, and its address
    listener :: IORef (Maybe (Address, String))
  }

-- | A target for a node that has just started, with no peer: its clock is
-- set to the time of this machine, rounded to the second.
newTarget :: String -> Network -> Machine n -> Permissions n -> NodeOps -> Int64 -> IO (Target n)
newTarget n net m ps o t = do
  _ <- o.call "setmocktime" [A.toJSON t]
  let gi = genesisInfo net
      e0 = defaultEnv gi (Block net.genesisHeader [net.genesisTx]) (seconds t)
  Target n net m ps o
    <$> newIORef e0
    <*> newIORef t
    <*> newIORef 0
    <*> newIORef 0x7e570000
    <*> newIORef Nothing

-- | The time of this machine, in seconds: where the mock time of a node
-- starts.
nowSeconds :: IO Int64
nowSeconds = floor <$> getPOSIXTime

-- | Mine blocks at the node, to an address that nobody holds, at its mock
-- time: the chain leaves initial block download, and the machine's
-- environment is built again from the chain of the node ('chainEnv').
mineBlocks :: Target n -> Int -> Text -> IO ()
mineBlocks tg n addr = do
  _ <- tg.ops.call "generatetoaddress" [A.toJSON n, String addr]
  e <- readIORef tg.chain
  e' <- chainEnv tg.network tg.ops e
  writeIORef tg.chain e'

-- | The environment of a machine for the active chain of a node, read by
-- RPC: every block with its data, the tip, the best header and the
-- locators. The node is out of initial block download once its tip is
-- recent.
chainEnv :: Network -> NodeOps -> Env n -> IO (Env n)
chainEnv net o e = do
  height <- intOf <$> o.call "getblockcount" []
  blocks <- forM [0 .. height] $ \h -> do
    String hash <- o.call "getblockhash" [A.toJSON h]
    String hex <- o.call "getblock" [String hash, A.toJSON (0 :: Int)]
    case decodeHex hex >>= either (const Nothing) Just . runGetS deserialize of
      Just b -> return (b :: Block)
      Nothing -> fail ("No block at height " <> show h)
  let infos = zipWith3 info [0 ..] blocks (scanl1 (+) (map (headerWork . (.header)) blocks))
      info :: BlockHeight -> Block -> Integer -> BlockInfo
      info h b w =
        BlockInfo
          { hash = headerHash b.header,
            height = h,
            status = HaveData,
            inActiveChain = True,
            work = w,
            time = b.header.timestamp
          }
      byHash = Map.fromList [(i.hash, (i, b)) | (i, b) <- zip infos blocks]
      byHeight = Map.fromList [(i.height, i) | i <- infos]
      tipInfo = last infos
      locator h = case Map.lookup h byHash of
        Nothing -> [h]
        Just (i, _) -> [x.hash | hh <- locatorHeights (fromIntegral i.height), Just x <- [Map.lookup (fromIntegral hh) byHeight]]
  _ <- return net
  return
    e
      { tip = tipInfo,
        bestHeader = tipInfo,
        initialBlockDownload = height == 0,
        lookupBlock = fmap fst . (`Map.lookup` byHash),
        blockAtHeight = (`Map.lookup` byHeight),
        headerOf = fmap ((.header) . snd) . (`Map.lookup` byHash),
        blockData = fmap snd . (`Map.lookup` byHash),
        locatorFrom = locator
      }
  where
    intOf = \case
      Number x -> fromMaybe 0 (toBoundedInteger x) :: Int
      _ -> 0

-- | The heights of a block locator from a height (@LocatorEntries@ of
-- Bitcoin Core, @GetLocator@ of Bitcoin Cash Node): ten steps of one, then
-- steps that double, and the genesis block.
locatorHeights :: Int -> [Int]
locatorHeights = go 1 0
  where
    go :: Int -> Int -> Int -> [Int]
    go stride count h
      | h <= 0 = [0]
      | otherwise =
          let stride' = if count + 1 > 10 then stride * 2 else stride
           in h : go stride' (count + 1) (max 0 (h - stride))

genesisInfo :: Network -> BlockInfo
genesisInfo net =
  BlockInfo
    { hash = headerHash net.genesisHeader,
      height = 0,
      status = HaveData,
      inActiveChain = True,
      work = headerWork net.genesisHeader,
      time = net.genesisHeader.timestamp
    }

-- | Who opened the connection.
data Direction n
  = -- | the test connects to the node
    In
  | -- | the node connects to the test: the type of the connection for the
    -- machine, and its name for the RPC
    Out !(ConnectionType n) !Text

-- | One thing that happens to both sides.
data Step n
  = -- | send a message
    Msg !Message
  | -- | send a message made at the mock time of the node, in seconds
    MsgAt !(Int64 -> Message)
  | -- | send bytes; the machine gets the input
    Raw !ByteString !(Input n)
  | -- | add seconds to the mock time
    Advance !Int64
  | -- | answer the last @ping@ of the node with its nonce
    AnswerPing
  | -- | do something at the node; the machine gets the notification
    AtNode !(Target n -> IO ()) !(Notification n)

-- | A scenario: what is done, and what of it is compared.
data Scenario n = Scenario
  { title :: String,
    direction :: Direction n,
    steps :: [Step n],
    -- | commands that are not compared, sent at random times
    ignored :: [Text],
    -- | answers of the environment that the scenario needs, such as a
    -- verdict on headers
    envWith :: Env n -> Env n
  }

-- | A scenario of the test connecting to the node, that compares
-- everything.
scenario :: String -> [Step n] -> Scenario n
scenario t ss = Scenario t In ss [] id

-- | What a side did: for each step, what it sent and whether it closed the
-- connection, and the scores it gave the peer.
data Outcome = Outcome
  { transcript :: [[Text]],
    scores :: [Int]
  }
  deriving (Eq, Show)

-- | The @version@ of the test: protocol 70016, the services given, the
-- time of the node, relay on, and a nonce of the test.
peerVersion :: Word64 -> Int64 -> Version
peerVersion svc t =
  Version
    { version = 70016,
      services = svc,
      timestamp = t,
      addrRecv = zeroAddr,
      addrSend = zeroAddr,
      nonce = 0x1234567,
      userAgent = VarString "/haskoin-diff:0.1/",
      startHeight = 0,
      relay = True
    }
  where
    zeroAddr = NetworkAddress 0 (inet6HostAddress 0 (0, 0, 0, 0))

-- | Run a scenario on both sides: the outcome of the node, then that of
-- the machine.
runScenario :: Target n -> Scenario n -> IO (Outcome, Outcome)
runScenario tg sc = do
  t0 <- readIORef tg.clock
  base <- readIORef tg.chain
  peerId <- readIORef tg.nextPeer
  writeIORef tg.nextPeer (peerId + 1)
  let envAt t = sc.envWith base {now = seconds t}
      ct = case sc.direction of
        In -> Inbound
        Out c _ -> c
      setup =
        Setup
          { connectionType = ct,
            permissions = case sc.direction of
              In -> tg.permissions
              Out _ _ -> mempty,
            peerNetwork = AddrIPv4,
            peerIsLocal = True,
            transport = TransportV1,
            openedAt = seconds t0,
            seed = 99
          }
      conn0 = start tg.machine setup
  bracket (open sc.direction) closeWire $ \w -> do
    -- the first pass of the node over the new connection
    first <- receiveQuiet w 500
    let (conn1, es1) = step (envAt t0) conn0 Tick
    lastNodePing <- newIORef (nodePing first)
    lastMachinePing <- newIORef (machinePing es1)
    machineConn <- newIORef conn1
    nodeRows <- newIORef [describeAll first]
    machineRows <- newIORef [machineRow es1]
    machineScores <- newIORef (scoresOf es1)
    forM_ sc.steps $ \s -> do
      c <- readIORef machineConn
      unless (closedConn c) $ do
        t <- readIORef tg.clock
        -- the machine
        input <- case s of
          Msg m -> return [Receive m]
          MsgAt f -> return [Receive (f t)]
          Raw _ i -> return [i]
          Advance _ -> return []
          AnswerPing -> maybe [] (\n -> [Receive (MPong (Pong n))]) <$> readIORef lastMachinePing
          AtNode _ n -> return [Notify n]
        t' <- case s of
          Advance n -> do
            writeIORef tg.clock (t + n)
            _ <- tg.ops.call "setmocktime" [A.toJSON (t + n)]
            return (t + n)
          _ -> return t
        let e = envAt t'
            (c1, es) = feed e c (input <> [Tick])
        -- the node
        case s of
          Msg m -> sendMessage w m
          MsgAt f -> sendMessage w (f t)
          Raw bs _ -> sendBytes w bs
          AnswerPing -> readIORef lastNodePing >>= mapM_ (sendMessage w . MPong . Pong)
          AtNode act _ -> act tg
          Advance _ -> threadDelay 300000
        -- the barrier, once the machine has finished the handshake
        (c2, esB, got) <-
          if handshakeDone c1 && not (closedConn c1)
            then do
              k <- readIORef tg.nonces
              writeIORef tg.nonces (k + 1)
              sendMessage w (MPing (Ping k))
              (got, _) <- receiveUntil w 5000 (== Got (MPong (Pong k)))
              let (c2, esB) = feed e c1 [Receive (MPing (Ping k)), Tick]
                  strip = filter (/= Got (MPong (Pong k)))
              return (c2, filter (not . isPong k) esB, strip got)
            else do
              got <- receiveQuiet w 400
              return (c1, [], got)
        writeIORef machineConn c2
        let allEs = es <> esB
        forM_ (nodePing got) (writeIORef lastNodePing . Just)
        forM_ (machinePing allEs) (writeIORef lastMachinePing . Just)
        modifyIORef' nodeRows (describeAll got :)
        modifyIORef' machineRows (machineRow allEs :)
        modifyIORef' machineScores (<> scoresOf allEs)
    nodeT <- reverse <$> readIORef nodeRows
    machineT <- reverse <$> readIORef machineRows
    ms <- readIORef machineScores
    ns <- nodeScores tg peerId
    let keep = filter (`notElem` sc.ignored) . map T.strip
        cut = filter (not . T.null)
        projectRows = map (cut . keep)
    return (Outcome (projectRows nodeT) ns, Outcome (projectRows machineT) ms)
  where
    open In = connectWire tg.network tg.ops.peerAt
    open (Out _ kind) = do
      (meet, addr) <- listenerOf tg
      waitGone tg addr
      tg.ops.connectOut addr kind
      r <- timeout 10000000 (meetAt meet)
      case r of
        Just w -> return w
        Nothing -> do
          ls <- tg.ops.logWith addr
          fail (unlines (("The node did not connect to " <> addr) : ls))
    -- the socket of the meeting is there once the node has connected
    meetAt a =
      try @IOException (connectWire tg.network a) >>= \case
        Right w -> return w
        Left _ -> threadDelay 50000 >> meetAt a
    feed e c = foldl (\(c', acc) i -> let (c'', es) = step e c' i in (c'', acc <> es)) (c, [])
    isPong k (Effect (Send (MPong (Pong n))) _) = n == k
    isPong _ _ = False

-- | The listener of a target, made once.
listenerOf :: Target n -> IO (Address, String)
listenerOf tg =
  readIORef tg.listener >>= \case
    Just l -> return l
    Nothing -> do
      l <- tg.ops.listenOn 19000
      writeIORef tg.listener (Just l)
      return l

-- | Wait until the node has no connection to an address, so that it opens
-- a new one: a node does not connect twice to one address.
waitGone :: Target n -> String -> IO ()
waitGone tg addr = go (100 :: Int)
  where
    go n = do
      peers <- tg.ops.call "getpeerinfo" []
      let addrs = case peers of
            Array v -> [a | Object o <- V.toList v, Just (String a) <- [KM.lookup "addr" o]]
            _ -> []
      when (T.pack addr `elem` addrs && n > 0) $ threadDelay 100000 >> go (n - 1)

-- | The scores that the node logged for a peer: each score of Bitcoin
-- Cash Node, from the old and new totals of its log line, and 1 for each
-- @Misbehaving@ call of Bitcoin Core.
nodeScores :: Target n -> Int -> IO [Int]
nodeScores tg peerId = do
  ls <- tg.ops.logWith "Misbehaving"
  return (mapMaybe score ls)
  where
    p = "peer=" <> show peerId
    -- Bitcoin Core: "Misbehaving: peer=N: reason"
    -- Bitcoin Cash Node: "Misbehaving: name peer=N (old -> new) reason: ..."
    score l
      | (p <> ":") `isInfixOf` l || p `isSuffixOf` l = Just 1
      | otherwise = case T.breakOn (T.pack (p <> " (")) (T.pack l) of
          (_, r) | not (T.null r) ->
            case T.words (T.map (\ch -> if ch == '(' || ch == ')' then ' ' else ch) r) of
              _ : a : "->" : b : _ -> (-) <$> readInt b <*> readInt a
              _ -> Nothing
          _ -> Nothing
    readInt t = case reads (T.unpack t) of
      [(x, "")] -> Just (x :: Int)
      _ -> Nothing

-- | The row of the machine for a step: what it sent, then @CLOSE@ if it
-- closed the connection.
machineRow :: [Effect n] -> [Text]
machineRow es = map project (machineSent es) <> ["CLOSE" | any isDisconnect es]
  where
    isDisconnect (Effect (Disconnect _) _) = True
    isDisconnect _ = False

machineSent :: [Effect n] -> [Message]
machineSent es = [m | Effect (Send m) _ <- es]

-- | The scores in the effects: each 'Misbehave' of Bitcoin Cash Node, and
-- 1 for a disconnection for misbehaviour by Bitcoin Core.
scoresOf :: [Effect n] -> [Int]
scoresOf = mapMaybe $ \case
  Effect (Misbehave n) _ -> Just n
  Effect (Disconnect Misbehaviour) _ -> Just 1
  _ -> Nothing

describeAll :: [Incoming] -> [Text]
describeAll = map $ \case
  Got m -> project m
  Unparsed c p -> T.pack (show c) <> "? " <> T.pack (show (B.length p))
  Closed -> "CLOSE"

-- | The nonce of the last @ping@ that the node sent, if any.
nodePing :: [Incoming] -> Maybe Word64
nodePing is = lastOf [p.nonce | Got (MPing p) <- is]

-- | The nonce of the last @ping@ that the machine sent, if any.
machinePing :: [Effect n] -> Maybe Word64
machinePing es = lastOf [p.nonce | MPing p <- machineSent es]

lastOf :: [a] -> Maybe a
lastOf = foldl (\_ x -> Just x) Nothing

handshakeDone :: Connection n -> Bool
handshakeDone (CoreConnection _ s) = Core.handshakeComplete s
handshakeDone (BchnConnection _ s) = BCHN.handshakeComplete s

closedConn :: Connection n -> Bool
closedConn (CoreConnection _ s) = Core.isDisconnected s
closedConn (BchnConnection _ s) = BCHN.isClosing s

-- | A message as the tests compare it: its command, and the fields that do
-- not depend on chance.
project :: Message -> Text
project = \case
  MVersion v ->
    T.unwords
      [ "version",
        tshow v.version,
        "services=" <> tshow v.services,
        "time=" <> tshow v.timestamp,
        "height=" <> tshow v.startHeight,
        "relay=" <> tshow v.relay,
        "agent=" <> T.pack (show v.userAgent.get)
      ]
  MVerAck -> "verack"
  MSendAddrV2 -> "sendaddrv2"
  MWtxidRelay -> "wtxidrelay"
  MSendHeaders -> "sendheaders"
  MGetAddr -> "getaddr"
  MMempool -> "mempool"
  MFilterClear -> "filterclear"
  MSendCompact s -> "sendcmpct " <> tshow s.announce <> " " <> tshow s.version
  MPing _ -> "ping"
  MPong p -> "pong " <> tshow p.nonce
  MFeeFilter _ -> "feefilter"
  MGetHeaders g -> "getheaders " <> T.unwords (map short g.locator) <> " stop=" <> short g.stop
  MGetBlocks g -> "getblocks " <> T.unwords (map short g.locator) <> " stop=" <> short g.stop
  MHeaders h -> "headers " <> T.unwords (map (short . headerHash . fst) h.list)
  MInv i -> "inv " <> T.unwords (map vec i.list)
  MGetData i -> "getdata " <> T.unwords (map vec i.list)
  MNotFound i -> "notfound " <> T.unwords (map vec i.list)
  MBlock b -> "block " <> short (headerHash b.header)
  MTx tx -> "tx " <> T.take 8 (txHashToHex (txHash tx))
  MCompactBlock c -> "cmpctblock " <> short (headerHash c.header)
  MBlockTxn t -> "blocktxn " <> short t.hash <> " " <> tshow (length t.transactions)
  MGetBlockTxn t -> "getblocktxn " <> short t.hash <> " " <> tshow t.indexes
  MMerkleBlock m -> "merkleblock " <> short (headerHash m.header)
  MAddr a -> "addr " <> tshow (length a.list)
  MAddrV2 a -> "addrv2 " <> tshow (length a.list)
  MReject r -> "reject " <> tshow r.message <> " " <> tshow r.code <> " " <> T.pack (show r.reason.get)
  MOther c p -> T.pack (show c) <> " " <> encodeHex (B.take 16 p)
  m -> T.pack (show (msgType m))
  where
    short h = T.take 8 (blockHashToHex h)
    vec :: InvVector -> Text
    vec v = tshow v.invType <> ":" <> T.take 8 (blockHashToHex (BlockHash v.invHash))

tshow :: (Show a) => a -> Text
tshow = T.pack . show
