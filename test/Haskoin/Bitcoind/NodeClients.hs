{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- | The examples of the clients of a node against a running node, in two
-- lists. 'nodeClientsSpec' runs on both Bitcoin Core and Bitcoin Cash
-- Node: each of its examples checks something that differs between the
-- nodes and that the clients have code for (the shape of an answer, a
-- method or an option of one node, a topic of ZeroMQ, the address of a
-- Unix socket). 'sameOnEveryNodeSpec' runs on Bitcoin Core alone: what the
-- clients do the same way whatever the node (HTTP over TCP, batches, the
-- cost of a call, @stop@), which the recorded answers of both nodes in
-- "Haskoin.Bitcoind.RpcSpec" already check without a node. A second node
-- there would only show again that the same code runs. The table of what
-- differs between the nodes, and which example keeps each difference, is
-- in the README, under the tests.
--
-- The node of a spec is one node for all its examples ("Nodes"), which run
-- in any order: no example changes what another reads, but for the
-- transactions and blocks that they add. @stop@ is called on a second node
-- that the example starts, so that the first one runs on.
module Haskoin.Bitcoind.NodeClients
  ( NodeUnderTest (..),
    zmqOptions,
    nodeClientsSpec,
    sameOnEveryNodeSpec,
  )
where

import Control.Concurrent (forkIO, killThread)
import Control.Concurrent.Chan (Chan, newChan, readChan, writeChan)
import Control.Exception (bracket)
import Control.Monad (forM_, replicateM_, unless, void)
import Data.Aeson (Value (..), object, (.=))
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.ByteString qualified as B
import Data.Serialize (decode)
import Data.Text (Text)
import Data.Text qualified as T
import GHC.Clock (getMonotonicTime)
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.Rpc
import Haskoin.Bitcoind.Zmq
import Haskoin.Block.Common (BlockHash, headerHash, hexToBlockHash)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common (Tx, decodeLegacyTx, decodeTx, hexToTxHash, txHash)
import Haskoin.Util.Helpers (decodeHex)
import Nodes (Node (..), Where (..), rpcConfig, rpcConfigUnix)
import System.Timeout (timeout)
import Test.Address (Address (..))
import Test.Hspec

-- | A node of a spec, as the shared examples see it.
data NodeUnderTest = NodeUnderTest
  { kind :: !NodeKind,
    net :: !Network,
    -- | a call of the helpers of the tests, which fails on an error
    helper :: Text -> [Value] -> IO Value,
    -- | the node
    node :: !Node,
    -- | run an action with a second node of the same kind, which the action
    -- may stop
    another :: (Node -> IO ()) -> IO ()
  }

-- | The options of the node that publish: the hashes, and Bitcoin Core's
-- @sequence@ or Bitcoin Cash Node's double spends, on TCP; the raw data on
-- the Unix socket, written as the node takes it ("Nodes" says where each
-- is).
zmqOptions :: NodeKind -> Where -> [String]
zmqOptions k w =
  [ "-zmqpubhashtx=" <> w.tcp,
    "-zmqpubhashblock=" <> w.tcp,
    "-zmqpubrawtx=" <> unixAddress,
    "-zmqpubrawblock=" <> unixAddress
  ]
    <> case k of
      BitcoinCore -> ["-zmqpubsequence=" <> w.tcp]
      BitcoinCashNode -> ["-zmqpubhashds=" <> w.tcp, "-zmqpubrawds=" <> w.tcp]
  where
    unixAddress = T.unpack (nodeZmqOption k (UnixEndpoint w.socketPath))

-- | An endpoint of the clients for an address of podman-test.
endpointFor :: Address -> Haskoin.Bitcoind.Endpoint.Endpoint
endpointFor = \case
  UnixSocket path -> UnixEndpoint path
  TcpPort host port -> TcpEndpoint host port

-- | The examples of every node, for a node that has mined 101 blocks to its
-- wallet: each checks what differs between the nodes.
nodeClientsSpec :: SpecWith NodeUnderTest
nodeClientsSpec = do
  -- the warnings of getblockchaininfo are a list on Core, a text on
  -- Bitcoin Cash Node
  it "reads the chain, with the warnings as its node writes them" $ \n -> do
    info <- ok n (call (rpcOf n) getBlockchainInfo)
    (info.chain, info.warnings) `shouldBe` ("regtest", noWarnings n.kind)
    info.blocks `shouldSatisfy` (>= 101)
  it "reads the coin set with the hashes of its node, and the node refuses the others" $ \n -> do
    legacy <- ok n (call (rpcOf n) (getTxOutSetInfo HashSerialized3))
    fmap T.length legacy.hash `shouldBe` Just 64
    let (own, other) = case n.kind of
          BitcoinCore -> (CoreMuHash, BchnEcmh)
          BitcoinCashNode -> (BchnEcmh, CoreMuHash)
    mine <- ok n (call (rpcOf n) (getTxOutSetInfo own))
    fmap T.length mine.hash `shouldBe` Just 64
    call (rpcOf n) (getTxOutSetInfo other) >>= (`shouldSatisfy` nodeError (-8))
  it "tests, sends and reads back a transaction of the mempool" $ \n -> do
    let rpc = rpcOf n
    tx <- walletTx n
    accepted <- ok n (call rpc (testMempoolAccept tx))
    case accepted of
      Accepted {txid, size} -> do
        txid `shouldBe` txHash tx
        size `shouldSatisfy` sizeOf n.kind
      Rejected {reason} -> expectationFailure ("rejected: " <> T.unpack reason)
    call rpc (sendRawTransaction tx) `shouldReturn` Right (txHash tx)
    pool <- ok n (call rpc getRawMempool)
    pool `shouldSatisfy` elem (txHash tx)
    back <- ok n (call rpc (getRawTransaction n.net (txHash tx)))
    txHash back `shouldBe` txHash tx
    entry <- ok n (call rpc (getMempoolEntry (txHash tx)))
    entry.size `shouldSatisfy` sizeOf n.kind
    entry.fee `shouldSatisfy` (> 0)
    again <- ok n (call rpc (testMempoolAccept tx))
    case again of
      Rejected {reason} -> reason `shouldSatisfy` T.isSuffixOf "txn-already-in-mempool"
      Accepted {} -> expectationFailure "accepted twice"
    let (own, other) = case n.kind of
          BitcoinCore -> (CoreMaxFeeRate 0, BchnAllowHighFees False)
          BitcoinCashNode -> (BchnAllowHighFees False, CoreMaxFeeRate 0)
    call rpc (sendRawTransactionWith own tx) `shouldReturn` Right (txHash tx)
    call rpc (sendRawTransactionWith other tx) >>= (`shouldSatisfy` anyNodeError)
    call rpc (getMempoolEntry (txHash (n.net.genesisTx))) >>= (`shouldSatisfy` nodeError (-5))
  it "lists the mempool with its sequence on Bitcoin Core only" $ \n -> do
    tx <- walletTx n
    _ <- ok n (call (rpcOf n) (sendRawTransaction tx))
    r <- call (rpcOf n) getRawMempoolSequence
    case n.kind of
      BitcoinCore -> fmap (elem (txHash tx) . (.txids)) r `shouldBe` Right True
      BitcoinCashNode -> r `shouldSatisfy` nodeError (-1)
  it "reads the node, its calls, its sockets and its uptime" $ \n -> do
    let rpc = rpcOf n
    info <- ok n (call rpc getNetworkInfo)
    nodeKindOf info `shouldBe` Just n.kind
    calls <- ok n (call rpc getRpcInfo)
    map (.method) calls.activeCommands `shouldSatisfy` elem "getrpcinfo"
    sockets <- ok n (call rpc getZmqNotifications)
    [(s.kind, s.address) | s <- sockets, s.kind `elem` ["hashtx", "rawtx"]]
      `shouldBe` [("hashtx", T.pack n.node.seen.tcp), ("rawtx", "ipc://" <> T.pack n.node.seen.socketPath)]
    all (\s -> (s.highWaterMark == Just 1000) == (n.kind == BitcoinCore)) sockets `shouldBe` True
    void (ok n (call rpc uptime))
  it "hears a transaction and a block over TCP and over the node's Unix socket" $ \n -> do
    let extra = case n.kind of
          BitcoinCore -> [Sequence]
          BitcoinCashNode -> [HashDs, RawDs]
    withListener n n.node.zmqTcp ([HashTx, HashBlock] <> extra) $ \tcp ->
      withListener n (UnixSocket n.node.zmqSocket) [RawTx, RawBlock] $ \unix -> do
        awaitEvent tcp (== Subscribed) `shouldReturn` True
        awaitEvent unix (== Subscribed) `shouldReturn` True
        -- the node takes the subscriptions a moment after they are sent:
        -- mine until both connections hear a block, so that they are in
        -- force (the window that the module header of the client names)
        heard <- untilHeard n tcp unix (20 :: Int)
        heard `shouldBe` True
        address <- n.helper "getnewaddress" []
        sent <- n.helper "sendtoaddress" [address, Number 1] >>= textHash hexToTxHash
        mined <- n.helper "generatetoaddress" [Number 1, address] >>= firstBlock
        let sequenceAdded = \case
              SequenceNotice (TxAdded h _) -> h == sent
              _ -> False
            onTcp =
              [notice (== TxHashNotice sent), notice (== BlockHashNotice mined)]
                <> [notice sequenceAdded | n.kind == BitcoinCore]
            onUnix =
              [ notice (\case RawTxNotice t -> txHash t == sent; _ -> False),
                notice (rawBlockOf mined)
              ]
        awaitAll tcp onTcp `shouldReturn` True
        awaitAll unix onUnix `shouldReturn` True
  where
    sizeOf = \case
      BitcoinCore -> \case VirtualSize s -> s > 0; ByteSize _ -> False
      BitcoinCashNode -> \case ByteSize s -> s > 0; VirtualSize _ -> False
    notice p = \case
      Received m -> either (const False) p m.notice
      _ -> False
    rawBlockOf h = \case
      RawBlockNotice raw -> fmap headerHash (decode (B.take 80 raw)) == Right h
      _ -> False
    noWarnings = \case
      BitcoinCore -> CoreWarnings []
      BitcoinCashNode -> BchnWarnings ""

-- | The examples of what the clients do the same way on every node, run on
-- Bitcoin Core alone, for a node that has mined 101 blocks to its wallet.
-- The refusal of
-- wrong credentials by a real node is the example of
-- "Haskoin.Bitcoind.LocalNodes" with the home @wrongpass@.
sameOnEveryNodeSpec :: SpecWith NodeUnderTest
sameOnEveryNodeSpec = do
  it "reads the best block in one batch, by height, header and bytes, and a missing block apart" $ \n -> do
    (count, best) <- ok n (runBatch (rpcOf n) ((,) <$> one getBlockCount <*> one getBestBlockHash))
    tip <- either (fail . show) return best
    height <- either (fail . show) return count
    (byHeight, header, info, raw, missing) <-
      ok n . runBatch (rpcOf n) $
        (,,,,)
          <$> one (getBlockHash height)
          <*> one (getBlockHeader tip)
          <*> one (getBlockHeaderInfo tip)
          <*> one (getBlockRaw tip)
          <*> one (getBlockHash 99999)
    byHeight `shouldBe` Right tip
    fmap headerHash header `shouldBe` Right tip
    fmap (\i -> (i.height, i.confirmations, i.next)) info `shouldBe` Right (height, 1, Nothing)
    fmap (fmap headerHash . decode . B.take 80) raw `shouldBe` Right (Right tip)
    missing `shouldSatisfy` nodeError (-8)
  it "makes 200 calls in a few seconds over the Unix socket and over TCP" $ \n -> do
    -- A node that closes the connection late (Bitcoin Core, up to 50 ms
    -- after its answer) costs each call that wait if the end of the
    -- connection ends the answer: see costLimit. Bitcoin Cash Node closes
    -- at once, so only Core shows the fault. The calls over TCP are also
    -- the example of the clients over TCP against a real node.
    forM_ [("the Unix socket", rpcOf n), ("TCP", rpcTcpOf n)] $ \(way, rpc) -> do
      start <- getMonotonicTime
      done <- timeout (30 * 1000000) (replicateM_ callCount (ok n (call rpc getBlockCount)))
      end <- getMonotonicTime
      let took = end - start
      unless (done == Just () && took < costLimit) $
        expectationFailure
          (show callCount <> " calls over " <> way <> " took " <> show took <> " s, more than " <> show costLimit)
  it "stops a node, which answers before it goes" $ \(n :: NodeUnderTest) ->
    -- a second node, ready once it has said so: stopping the node of the
    -- other examples would end them
    n.another $ \second -> do
      said <- call (rpcConfigUnix second) stop
      said `shouldSatisfy` either (const False) ("stopping" `T.isSuffixOf`)

-- | The calls of the test of the cost of a call, and the seconds that they
-- may take. The answer read to the end of the connection (HTTP/1.0) cost
-- 50.4 to 50.7 ms a call on Bitcoin Core, 10 s for 200, four times the
-- limit; read by its Content-Length, a call took 0.22 ms over TCP and
-- 0.46 ms through a relay of a Unix socket on both nodes, 0.1 s for 200, a
-- twenty-fifth.
callCount :: Int
callCount = 200

costLimit :: Double
costLimit = 2.5

-- | The RPC of the node over its Unix socket (through the relay of
-- "Nodes"), with its password: where the examples call it.
rpcOf :: NodeUnderTest -> RpcConfig
rpcOf n = rpcConfigUnix n.node

-- | The RPC of the node over TCP.
rpcTcpOf :: NodeUnderTest -> RpcConfig
rpcTcpOf n = rpcConfig n.node

-- | A result, or a failure of the test.
ok :: NodeUnderTest -> IO (Either RpcError a) -> IO a
ok _ action = action >>= either (\e -> fail (T.unpack (describeRpcError e))) return

nodeError :: Int -> Either RpcError a -> Bool
nodeError code = \case
  Left (RpcNodeError c _) -> c == code
  _ -> False

anyNodeError :: Either RpcError a -> Bool
anyNodeError = \case
  Left (RpcNodeError _ _) -> True
  _ -> False

-- | A transaction that the wallet of the node signs and does not send.
walletTx :: NodeUnderTest -> IO Tx
walletTx n = do
  address <- n.helper "getnewaddress" []
  raw <- n.helper "createrawtransaction" [Array mempty, object [Key.fromText (asText address) .= Number 1]]
  funded <- n.helper "fundrawtransaction" [raw] >>= field "hex"
  signed <- n.helper "signrawtransactionwithwallet" [funded] >>= field "hex"
  bytes <- maybe (fail "hex") return (decodeHex (asText signed))
  either fail return (if n.net.segWit then decodeTx bytes else decodeLegacyTx bytes)
  where
    asText = \case
      String t -> t
      _ -> ""
    field k = \case
      Object o | Just v <- KeyMap.lookup k o -> return v
      other -> fail ("no " <> show k <> " in " <> take 200 (show other))

textHash :: (Text -> Maybe a) -> Value -> IO a
textHash parse = \case
  String t | Just h <- parse t -> return h
  other -> fail ("not a hash: " <> show other)

firstBlock :: Value -> IO BlockHash
firstBlock = \case
  Array a | [String t] <- foldr (:) [] a, Just h <- hexToBlockHash t -> return h
  other -> fail ("not one block: " <> take 200 (show other))

-- | Run the ZeroMQ client on a thread, its events in a channel, for an
-- action.
withListener :: NodeUnderTest -> Address -> [Topic] -> (Chan ZmqEvent -> IO a) -> IO a
withListener n address topics act = do
  events <- newChan
  bracket
    (forkIO (zmqConnect n.net (endpointFor address) topics (writeChan events) >>= writeChan events . Ended))
    killThread
    (const (act events))

-- | Whether an event that holds comes within ten seconds, reading the
-- events before it, of which none may show a lost message.
awaitEvent :: Chan ZmqEvent -> (ZmqEvent -> Bool) -> IO Bool
awaitEvent events p = maybe False (const True) <$> timeout 10000000 go
  where
    go = do
      e <- readChan events
      case e of
        Ended end -> fail ("the connection ended: " <> show end)
        Received Message {topic, continuity = Skipped k} -> fail (show k <> " messages lost of " <> show topic)
        _ -> unless (p e) go

-- | Whether events that hold each test come within ten seconds, in any
-- order, of which none may show a lost message.
awaitAll :: Chan ZmqEvent -> [ZmqEvent -> Bool] -> IO Bool
awaitAll events tests = maybe False (const True) <$> timeout 10000000 (go tests)
  where
    go [] = return ()
    go left = do
      e <- readChan events
      case e of
        Ended end -> fail ("the connection ended: " <> show end)
        Received Message {topic, continuity = Skipped k} -> fail (show k <> " messages lost of " <> show topic)
        _ -> go (filter (\t -> not (t e)) left)

-- | Mine blocks until both connections hear one within a second of it.
untilHeard :: NodeUnderTest -> Chan ZmqEvent -> Chan ZmqEvent -> Int -> IO Bool
untilHeard n tcp unix tries
  | tries <= 0 = return False
  | otherwise = do
      address <- n.helper "getnewaddress" []
      _ <- n.helper "generatetoaddress" [Number 1, address]
      a <- timeout 1000000 (waitFor tcp isBlockHash)
      b <- timeout 1000000 (waitFor unix isRawBlock)
      case (a, b) of
        (Just (), Just ()) -> return True
        _ -> untilHeard n tcp unix (tries - 1)
  where
    waitFor c p = readChan c >>= \e -> unless (p e) (waitFor c p)
    isBlockHash = \case
      Received Message {notice = Right (BlockHashNotice _)} -> True
      _ -> False
    isRawBlock = \case
      Received Message {notice = Right (RawBlockNotice _)} -> True
      _ -> False
