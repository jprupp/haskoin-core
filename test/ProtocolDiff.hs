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
    InfoField (..),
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
    selfConnection,
    project,
    peerVersion,
    nowSeconds,
  )
where

import Control.Concurrent (threadDelay)
import Control.Exception (IOException, bracket, try)
import Control.Monad (foldM, forM, forM_, unless, when)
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
    -- | the tips of the chain of the node when it was last read
    tipsSeen :: IORef (Maybe Value),
    -- | the blocks and headers read so far, by the call that read them
    answers :: IORef (Map.Map (Text, String) Value),
    -- | the listener for the connections the node opens, and its address
    listener :: IORef (Maybe (Address, String)),
    -- | the fields of @getpeerinfo@ to compare with the machine's state
    info :: [InfoField n]
  }

-- | A field of @getpeerinfo@ and its counterpart in the machine.
data InfoField n = InfoField
  { key :: Text,
    fromNode :: KM.KeyMap Value -> Value,
    fromMachine :: Connection n -> Value
  }

-- | A target for a node that has just started, with no peer: its clock is
-- set to the time of this machine, rounded to the second.
newTarget :: String -> Network -> Machine n -> Permissions n -> NodeOps -> [InfoField n] -> Int64 -> IO (Target n)
newTarget n net m ps o fields t = do
  _ <- o.call "setmocktime" [A.toJSON t]
  let gi = genesisInfo net
      e0 = defaultEnv gi (Block net.genesisHeader [net.genesisTx]) (seconds t)
  Target n net m ps o
    <$> newIORef e0
    <*> newIORef t
    <*> newIORef 0
    <*> newIORef 0x7e570000
    <*> newIORef Nothing
    <*> newIORef Map.empty
    <*> newIORef Nothing
    <*> pure fields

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
  refreshChain tg

-- | Read the chain of the node again ('chainEnv') if its tips changed
-- since the last time: reading every block takes a call each.
refreshChain :: Target n -> IO ()
refreshChain tg = do
  tips <- tg.ops.call "getchaintips" []
  seen <- readIORef tg.tipsSeen
  when (seen /= Just tips) $ do
    readIORef tg.chain >>= chainEnv tg.ops cached >>= writeIORef tg.chain
    writeIORef tg.tipsSeen (Just tips)
  where
    -- blocks and headers do not change: each is read once
    cached method params = do
      let k = (method, show params)
      m <- readIORef tg.answers
      case Map.lookup k m of
        Just v -> return v
        Nothing -> do
          v <- tg.ops.call method params
          modifyIORef' tg.answers (Map.insert k v)
          return v

-- | The environment of a machine for the chain of a node, read by RPC:
-- every block of the active chain with its data, the headers of the other
-- tips that the node knows (such as headers that a test sent, whose blocks
-- it never got), the tip, the best header (the tip of most work, which
-- may be a header only) and the locators. The node is out of initial
-- block download once its tip is recent.
chainEnv :: NodeOps -> (Text -> [Value] -> IO Value) -> Env n -> IO (Env n)
chainEnv o cached e = do
  height <- intOf <$> o.call "getblockcount" []
  blocks <- forM [0 .. height] $ \h -> do
    String hash <- o.call "getblockhash" [A.toJSON h]
    String hex <- cached "getblock" [String hash, A.toJSON (0 :: Int)]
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
      active = Map.fromList [(i.hash, (i, b.header, Just b)) | (i, b) <- zip infos blocks]
  tips <- o.call "getchaintips" []
  let others =
        [ String th
        | Array v <- [tips],
          Object t <- V.toList v,
          Just (String st) <- [KM.lookup "status" t],
          st `elem` ["headers-only", "valid-headers", "valid-fork"],
          Just (String th) <- [KM.lookup "hash" t]
        ]
  known <- foldM (sideChain cached) active others
  let byHash = known
      byHeight = Map.fromList [(i.height, i) | i <- infos]
      tipInfo = last infos
      -- on a tie of work the node keeps the header it saw first, and the
      -- tests send their headers before the node mines blocks of the same
      -- height: a header off the active chain wins a tie
      better :: BlockInfo -> BlockInfo -> Bool
      better i x = i.work > x.work || (i.work == x.work && not i.inActiveChain)
      best = foldl (\x (i, _, _) -> if better i x then i else x) tipInfo (Map.elems byHash)
      ancestors h = case Map.lookup h byHash of
        Nothing -> []
        Just (i, hdr, _) -> i : (if i.height == 0 then [] else ancestors hdr.prev)
      -- the entries at or below a block of the locator of a height
      -- ('locatorHeights'); a block that the node does not know has none,
      -- and a locator of the block alone would look right
      locatorBelow' h top = case ancestors h of
        [] -> error ("chainEnv: no locator of the unknown block " <> show h)
        as@(i : _) ->
          let at' = Map.fromList [(x.height, x.hash) | x <- as]
           in [x | hh <- locatorHeights top, hh <= i.height, Just x <- [Map.lookup hh at']]
      locator h = case Map.lookup h byHash of
        Just (i, _, _) -> locatorBelow' h i.height
        Nothing -> error ("chainEnv: no locator of the unknown block " <> show h)
  return
    e
      { tip = tipInfo,
        bestHeader = best,
        initialBlockDownload = height == 0,
        lookupBlock = fmap (\(i, _, _) -> i) . (`Map.lookup` byHash),
        blockAtHeight = (`Map.lookup` byHeight),
        headerOf = fmap (\(_, h, _) -> h) . (`Map.lookup` byHash),
        blockData = \h -> case Map.lookup h byHash of
          Just (_, _, b) -> b
          Nothing -> Nothing,
        locatorFrom = locator,
        locatorBelow = locatorBelow',
        ancestorOf = \h n -> case [x | x <- ancestors h, x.height == n] of
          x : _ -> x
          [] -> error ("chainEnv: no ancestor at height " <> show n <> " of block " <> show h),
        -- the last block the node validated is its tip, as long as the
        -- tests send no block that it accepts
        recentBlock = Just (last blocks),
        -- no compact block: the machines make their own from the block
        compactBlockOf = const Nothing
      }
  where
    intOf = \case
      Number x -> fromMaybe 0 (toBoundedInteger x) :: Int
      _ -> 0

-- | Add the headers of a tip that is not active, back to the first one
-- already known.
sideChain ::
  (Text -> [Value] -> IO Value) ->
  Map.Map BlockHash (BlockInfo, BlockHeader, Maybe Block) ->
  Value ->
  IO (Map.Map BlockHash (BlockInfo, BlockHeader, Maybe Block))
sideChain cached known hashV = do
  String hex <- cached "getblockheader" [hashV, Bool False]
  case decodeHex hex >>= either (const Nothing) Just . runGetS deserialize of
    Nothing -> return known
    Just hdr
      | Map.member (headerHash hdr) known -> return known
      | otherwise -> do
          known' <- sideChain cached known (String (blockHashToHex hdr.prev))
          case Map.lookup hdr.prev known' of
            Nothing -> return known'
            Just (p, _, _) ->
              let i =
                    BlockInfo
                      { hash = headerHash hdr,
                        height = p.height + 1,
                        status = HeaderOnly,
                        inActiveChain = False,
                        work = p.work + headerWork hdr,
                        time = hdr.timestamp
                      }
               in return (Map.insert i.hash (i, hdr, Nothing) known')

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
  | -- | send a message made from the environment of the step: the time
    -- of the node and its chain
    MsgE !(Env n -> Message)
  | -- | send bytes made from the environment of the step
    RawE !(Env n -> (ByteString, Input n))
  | -- | send a message; the machine gets it, then these inputs from the
    -- rest of the node, such as the decision of its transaction download
    -- to ask the peer for what it announced
    MsgAnd !Message ![Input n]
  | -- | send bytes; the machine gets the input
    Raw !ByteString !(Input n)
  | -- | add seconds to the mock time
    Advance !Int64
  | -- | let seconds pass on the wall clock too, and add them to the mock
    -- time: for the timers of Bitcoin Cash Node that read the wall clock
    Sleep !Int64
  | -- | answer the last @ping@ of the node with its nonce
    AnswerPing
  | -- | do something at the node, which gives the inputs of the machine
    -- for it, such as the notification of a new tip
    AtNode !(Target n -> IO [Input n])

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
    scores :: [Int],
    -- | the fields of @getpeerinfo@ that the target compares, at the end,
    -- if the connection is open
    info :: [(Text, Value)]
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
  refreshChain tg
  peerId <- readIORef tg.nextPeer
  writeIORef tg.nextPeer (peerId + 1)
  let envAt t = (\b -> sc.envWith b {now = seconds t}) <$> readIORef tg.chain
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
    e0 <- envAt t0
    let (conn1, es1) = step e0 conn0 Tick
    lastNodePing <- newIORef (nodePing first)
    lastMachinePing <- newIORef (machinePing es1)
    machineConn <- newIORef conn1
    nodeRows <- newIORef [describeAll first]
    machineRows <- newIORef [machineRow es1]
    machineScores <- newIORef (scoresOf tg.machine es1)
    forM_ sc.steps $ \s -> do
      c <- readIORef machineConn
      unless (closedConn c) $ do
        t <- readIORef tg.clock
        t' <- case s of
          Advance n -> do
            writeIORef tg.clock (t + n)
            _ <- tg.ops.call "setmocktime" [A.toJSON (t + n)]
            return (t + n)
          Sleep n -> do
            threadDelay (fromIntegral n * 1000000)
            writeIORef tg.clock (t + n)
            _ <- tg.ops.call "setmocktime" [A.toJSON (t + n)]
            return (t + n)
          _ -> return t
        refreshChain tg
        e <- envAt t'
        -- the machine
        input <- case s of
          Msg m -> return [Receive m]
          MsgE f -> return [Receive (f e)]
          MsgAnd m is -> return (Receive m : is)
          Raw _ i -> return [i]
          RawE f -> return [snd (f e)]
          Advance _ -> return []
          Sleep _ -> return []
          AnswerPing -> maybe [] (\n -> [Receive (MPong (Pong n))]) <$> readIORef lastMachinePing
          AtNode act -> act tg
        -- an action at the node can change the chain
        refreshChain tg
        e' <- envAt t'
        let (c1, esIn) = feed e' c input
        -- the node
        case s of
          Msg m -> sendMessage w m
          MsgE f -> sendMessage w (f e)
          MsgAnd m _ -> sendMessage w m
          RawE f -> sendBytes w (fst (f e))
          Raw bs _ -> sendBytes w bs
          AnswerPing -> readIORef lastNodePing >>= mapM_ (sendMessage w . MPong . Pong)
          -- the node acts on what the RPC changed in its next loop
          AtNode _ -> threadDelay 300000
          Advance _ -> threadDelay 300000
          Sleep _ -> threadDelay 300000
        -- the barrier, once the machine has finished the handshake. The
        -- pass of SendMessages that follows the message (the 'Tick') sees
        -- the chain as the node left it after the message, such as headers
        -- it accepted: the machine runs it once the node is done.
        let barrier = handshakeDone c1 && not (closedConn c1)
        k <- readIORef tg.nonces
        writeIORef tg.nonces (k + 1)
        -- whether the machine answers a ping: the ping alone, as a pass of
        -- SendMessages here would see the environment from before the node
        -- took the message, without the headers that the machine just
        -- learned, which the machine must find in it (an error otherwise)
        let answers = any (isPong k) (snd (feed e' c1 [Receive (MPing (Ping k))]))
        got <-
          if barrier && answers
            then do
              sendMessage w (MPing (Ping k))
              filter (/= Got (MPong (Pong k))) . fst <$> receiveUntil w 5000 (== Got (MPong (Pong k)))
            else do
              -- before the handshake, or for a peer of version 60000 or
              -- less, which gets no pong: wait until the node is quiet,
              -- and a pong of the node shows
              when barrier $ sendMessage w (MPing (Ping k))
              receiveQuiet w 400
        refreshChain tg
        e'' <- envAt t'
        let (c1', esT) = feed e'' c1 [Tick]
            (c2, esB)
              | barrier = feed e'' c1' [Receive (MPing (Ping k)), Tick]
              | otherwise = (c1', [])
            es = esIn <> esT
        writeIORef machineConn c2
        let allEs = es <> filter (not . isPong k) esB
        forM_ (nodePing got) (writeIORef lastNodePing . Just)
        forM_ (machinePing allEs) (writeIORef lastMachinePing . Just)
        modifyIORef' nodeRows (describeAll got :)
        modifyIORef' machineRows (machineRow allEs :)
        modifyIORef' machineScores (<> scoresOf tg.machine allEs)
    nodeT <- reverse <$> readIORef nodeRows
    machineT <- reverse <$> readIORef machineRows
    ms <- readIORef machineScores
    ns <- nodeScores tg peerId
    cEnd <- readIORef machineConn
    nodeClosed <- (== Just Closed) <$> receive w 0
    (ni, mi) <-
      if closedConn cEnd || nodeClosed
        then return ([], [])
        else do
          o <- peerObject tg peerId
          return
            ( [(f.key, f.fromNode o) | f <- tg.info],
              [(f.key, f.fromMachine cEnd) | f <- tg.info]
            )
    -- the fee filter goes out again at random times, with a value rounded
    -- at random: once the clock moves it is not compared
    let moved = not (null ([() | Advance _ <- sc.steps] <> [() | Sleep _ <- sc.steps]))
        ignoredAll = sc.ignored <> ["feefilter" | moved]
        keep = filter (\x -> take 1 (T.words x) `notElem` map pure ignoredAll) . map T.strip
        cut = filter (not . T.null)
        projectRows = map (cut . keep)
    return (Outcome (projectRows nodeT) ns ni, Outcome (projectRows machineT) ms mi)
  where
    open In = connectWire tg.network tg.ops.peerAt
    open (Out _ kind) = openOut tg kind
    feed e c = foldl (\(c', acc) i -> let (c'', es) = step e c' i in (c'', acc <> es)) (c, [])
    isPong k (Effect (Send (MPong (Pong n))) _) = n == k
    isPong _ _ = False

-- | Make the node open a connection of a kind to the test, and meet it.
openOut :: Target n -> Text -> IO Wire
openOut tg kind = do
  (meet, addr) <- listenerOf tg
  waitGone tg addr
  tg.ops.connectOut addr kind
  r <- timeout 10000000 (meetAt meet)
  case r of
    Just w -> return w
    Nothing -> do
      ls <- tg.ops.logWith addr
      fail (unlines (("The node did not connect to " <> addr) : ls))
  where
    -- the socket of the meeting is there once the node has connected
    meetAt a =
      try @IOException (connectWire tg.network a) >>= \case
        Right w -> return w
        Left _ -> threadDelay 50000 >> meetAt a

-- | The node connected to itself: it opens a connection of a kind to the
-- test, and the test sends the nonce of that connection's @version@ in
-- the @version@ of a connection into the node, as the node would if the
-- address it connected to were its own. Whether the node, and the machine
-- (whose 'ownNonce' knows the nonce), close the inbound connection.
selfConnection :: Target n -> Word64 -> Text -> IO (Bool, Bool)
selfConnection tg svc kind = do
  t <- readIORef tg.clock
  modifyIORef' tg.nextPeer (+ 2)
  bracket (openOut tg kind) closeWire $ \out -> do
    first <- receiveQuiet out 500
    case [v.nonce | Got (MVersion v) <- first] of
      [] -> fail "The node sent no version"
      n : _ -> bracket (connectWire tg.network tg.ops.peerAt) closeWire $ \w -> do
        let v = case peerVersion svc t of Version a b c d e' _ g h i -> Version a b c d e' n g h i
        sendMessage w (MVersion v)
        got <- receiveQuiet w 1000
        base <- readIORef tg.chain
        let e = base {now = seconds t, ownNonce = (== n)}
            setup =
              Setup
                { connectionType = Inbound,
                  permissions = tg.permissions,
                  peerNetwork = AddrIPv4,
                  peerIsLocal = True,
                  transport = TransportV1,
                  openedAt = seconds t,
                  seed = 5
                }
            (c, _) = step e (start tg.machine setup) (Receive (MVersion v))
        return (Closed `elem` got, closedConn c)

-- | The object of @getpeerinfo@ of a peer, by its id: a failure if the
-- node has no such peer, which means that the count of peers of the test
-- went wrong.
peerObject :: Target n -> Int -> IO (KM.KeyMap Value)
peerObject tg peerId = do
  peers <- tg.ops.call "getpeerinfo" []
  case [o | Array v <- [peers], Object o <- V.toList v, KM.lookup "id" o == Just (A.toJSON peerId)] of
    o : _ -> return o
    [] -> fail ("The node has no peer " <> show peerId <> ": " <> show peers)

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
-- 1 for a disconnection for misbehaviour by Bitcoin Core, which has no
-- score, or for its warning that it does not punish a peer.
scoresOf :: Machine n -> [Effect n] -> [Int]
scoresOf m = mapMaybe $ \case
  Effect (Misbehave n) _ -> Just n
  Effect (Disconnect Misbehaviour) _ | BitcoinCore _ <- m -> Just 1
  Effect Ignore c | BitcoinCore _ <- m, "Not punishing" `T.isPrefixOf` c.reason -> Just 1
  _ -> Nothing

describeAll :: [Incoming] -> [Text]
describeAll = map $ \case
  Got m -> project m
  Unparsed c p -> T.strip (T.pack (show c) <> " " <> encodeHex (B.take 16 p))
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
  MOther c p -> T.strip (T.pack (show c) <> " " <> encodeHex (B.take 16 p))
  m -> T.pack (show (msgType m))
  where
    short h = T.take 8 (blockHashToHex h)
    vec :: InvVector -> Text
    vec v = tshow v.invType <> ":" <> T.take 8 (blockHashToHex (BlockHash v.invHash))

tshow :: (Show a) => a -> Text
tshow = T.pack . show
