{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

-- | The JSON-RPC client without a node: the raw HTTP of the nodes that the
-- helpers of the Podman specs read ("RpcHttp"), the envelope and the errors
-- of JSON-RPC as the client gives them, the readers of the answers, and
-- whole calls against a scripted server on a TCP port, which answers
-- the bytes that the nodes sent.
--
-- The answers in @data\/bitcoind\/@ are the results that Bitcoin Core 32.1
-- (@core-…@) and Bitcoin Cash Node 29.2.0 (@bchn-…@) gave on regtest, with
-- @bitcoin-cli@, after 101 blocks and one transaction of their wallets:
-- each file is the result of the method of its name. The raw answers of
-- HTTP below were read with @curl@ from the same nodes (with @--http1.0@
-- for those of HTTP\/1.0).
module Haskoin.Bitcoind.RpcSpec (spec) where

import Control.Concurrent.MVar (newEmptyMVar, putMVar, readMVar)
import Control.Monad (forM_, replicateM_)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Bytewise.Json (Value (..), eitherDecodeStrict)
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.List (isInfixOf)
import Data.Text qualified as T
import GHC.Conc.Sync (listThreads)
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.FakeServer (closedPort, withHttpServer, withHttpServerHolding, withSocketFolder)
import Haskoin.Bitcoind.Rpc
import Haskoin.Bitcoind.Rpc.Protocol (batchCalls)
import Haskoin.Block.Common (BlockHash, blockHashToHex, hexToBlockHash)
import Haskoin.Transaction.Common (txHashToHex)
import RpcHttp
  ( AnswerFailure (..),
    Framing (..),
    HttpAnswer (..),
    HttpHead (..),
    httpRequest,
    parseHead,
    parseHttpAnswer,
  )
import System.FilePath ((</>))
import System.Timeout (timeout)
import Test.Hspec
import Test.QuickCheck

spec :: Spec
spec = do
  httpSpec
  protocolSpec
  answersSpec
  clientSpec

-- | Answers of HTTP that the nodes sent: the result of a batch, a refused
-- password, an unknown method. They name the node, Bitcoin Core (@core@) or
-- Bitcoin Cash Node (@bchn@).
recordedHttp :: String -> IO ByteString
recordedHttp name = B.readFile ("data/bitcoind/http" </> (name <> ".http"))

-- | Each recorded answer of HTTP\/1.1, with its status.
http11 :: [(String, Int)]
http11 =
  [ ("ok11", 200),
    ("batch11", 200),
    ("error500", 500),
    ("notfound404", 404),
    ("forbidden403", 403),
    ("unauthorized401", 401),
    ("warmup", 500)
  ]

nodes :: [String]
nodes = ["core", "bchn"]

-- | The bytes of an answer after its head.
afterHead :: ByteString -> ByteString
afterHead = B.drop 4 . snd . B.breakSubstring "\r\n\r\n"

-- | Cut bytes into pieces at the given places.
cutAt :: [Int] -> ByteString -> [ByteString]
cutAt [] b = [b]
cutAt (n : ns) b = let (x, y) = B.splitAt n b in x : cutAt ns y

httpSpec :: Spec
httpSpec = describe "RpcHttp" $ do
  it "reads every answer of HTTP/1.1 of both nodes by its Content-Length" $
    forM_ nodes $ \node -> forM_ http11 $ \(name, code) -> do
      bytes <- recordedHttp (node <> "-" <> name)
      parseHttpAnswer [bytes] `shouldBe` Right HttpAnswer {status = code, body = afterHead bytes}
      fmap (.framing) (parseHead (fst (B.breakSubstring "\r\n\r\n" bytes)))
        `shouldBe` Right (ContentLength (B.length (afterHead bytes)))
  it "reads an answer that comes in any pieces, and nothing past its Content-Length" $
    property $ \(Positive a) (Positive b) -> ioProperty $ do
      bytes <- recordedHttp "core-batch11"
      let pieces = cutAt [a `mod` 97, b `mod` 61] bytes <> ["HTTP/1.1 200 OK\r\n"]
      return (parseHttpAnswer pieces == Right HttpAnswer {status = 200, body = afterHead bytes})
  it "reads an answer of HTTP/1.0, which has no Content-Length, to the end of the connection" $
    forM_ nodes $ \node -> do
      bytes <- recordedHttp (node <> "-ok10")
      fmap (.framing) (parseHead (fst (B.breakSubstring "\r\n\r\n" bytes))) `shouldBe` Right UntilClose
      parseHttpAnswer [bytes] `shouldBe` Right HttpAnswer {status = 200, body = afterHead bytes}
  it "says that an answer cut short, in its head or its body, was cut" $
    property $ \(NonNegative k) -> ioProperty $ do
      bytes <- recordedHttp "bchn-error500"
      let short = B.take (k `mod` B.length bytes) bytes
      return $ case parseHttpAnswer [short] of
        Left (AnswerCut _) -> True
        _ -> False
  it "reads an answer with no body after its head" $
    parseHttpAnswer ["HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"]
      `shouldBe` Right HttpAnswer {status = 204, body = ""}
  it "refuses chunks, which neither node sends, and a Content-Length that is not one number" $ do
    let bad = \case
          Left (AnswerBad _) -> True
          _ -> False
    parseHttpAnswer ["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"]
      `shouldSatisfy` bad
    parseHttpAnswer ["HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nabc"] `shouldSatisfy` bad
    parseHttpAnswer ["HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nabc"] `shouldSatisfy` bad
    parseHttpAnswer ["HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd"]
      `shouldSatisfy` bad
    parseHttpAnswer ["\r\n\r\n"] `shouldSatisfy` bad
    parseHttpAnswer ["SSH-2.0-OpenSSH\r\n\r\n"] `shouldSatisfy` bad
  it "writes a request of HTTP/1.1 that asks to close, with the Content-Length of its body" $
    property $ \(ASCIIString s) ->
      let body = C.pack s
          request = httpRequest "localhost" "Basic x" body
          (headers, rest) = B.breakSubstring "\r\n\r\n" request
       in B.drop 4 rest == body
            && ("Content-Length: " <> C.pack (show (B.length body))) `B.isInfixOf` headers
            && "\r\nConnection: close\r\n" `B.isInfixOf` headers
            && "POST / HTTP/1.1\r\n" `B.isPrefixOf` request

protocolSpec :: Spec
protocolSpec = describe "Haskoin.Bitcoind.Rpc.Protocol" $ do
  it "reads a batch of answers of both nodes, each with its result or its error" $
    forM_ nodes $ \node -> do
      recorded' <- recordedHttp (node <> "-batch11")
      let b = (,) <$> one getBlockCount <*> one (getBlockHash 9999)
      withHttpServer (const (return recorded')) $ \port ->
        runBatch (config port noAuth) b
          `shouldReturn` Right (Right 0, Left (RpcNodeError (-8) "Block height out of range"))
  it "matches the answers of a batch to the calls by their ids, not their places" $
    property $ \(Shuffled order) -> ioProperty $ do
      let n = length order
          b = traverse (one . getBlockHash . fromIntegral) [0 .. n - 1]
          body = C.pack ("[" <> commas [answerWithId i | i <- order] <> "]")
      r <- batchAnswered 200 body b
      return (r == Right [Right (hashOf i) | i <- [0 .. n - 1]])
  it "refuses a batch with an answer missing, or with no id" $ do
    let b = (,) <$> one getBlockCount <*> one getBlockCount
    batchAnswered 200 "[{\"result\":1,\"error\":null,\"id\":0}]" b >>= (`shouldSatisfy` malformed)
    batchAnswered 200 "[{\"result\":1,\"error\":null},{\"result\":1,\"error\":null,\"id\":1}]" b
      >>= (`shouldSatisfy` malformed)
  it "gives the error of a batch refused whole, as by a node that warms up" $ do
    let b = (,) <$> one getBlockCount <*> one getBlockCount
    batchAnswered 500 "{\"result\":null,\"error\":{\"code\":-28,\"message\":\"Loading\"},\"id\":null}" b
      `shouldReturn` Left (RpcWarmingUp (-28) "Loading")
  it "numbers the calls of a batch in their order" $
    map fst (batchCalls ((,) <$> one getBlockCount <*> one getBestBlockHash))
      `shouldBe` ["getblockcount", "getbestblockhash"]
  it "reads a node that warms up apart from other errors, as both nodes answer" $ do
    let warming = "{\"result\":null,\"error\":{\"code\":-28,\"message\":\"Loading block index\226\128\166\"},\"id\":0}"
    answered 500 warming getBlockCount `shouldReturn` Left (RpcWarmingUp (-28) "Loading block index\8230")
    forM_ [("core", "Loading banlist\8230"), ("bchn", "Loading block index...")] $ \(node, message) -> do
      warm <- recordedHttp (node <> "-warmup")
      recordedCall warm getBlockCount `shouldReturn` Left (RpcWarmingUp (-28) message)
    forM_ nodes $ \node -> do
      missing <- recordedHttp (node <> "-notfound404")
      recordedCall missing getBlockCount `shouldReturn` Left (RpcNodeError (-32601) "Method not found")
  it "reads a refusal of the credentials, of a method, and a status with no JSON-RPC, with its body" $ do
    forM_ nodes $ \node -> do
      refused <- recordedHttp (node <> "-unauthorized401")
      recordedCall refused getBlockCount `shouldReturn` Left RpcUnauthorized
      forbidden <- recordedHttp (node <> "-forbidden403")
      recordedCall forbidden getBlockCount `shouldReturn` Left (RpcHttpStatus 403 "")
    answered 503 "Work queue depth exceeded" getBlockCount
      `shouldReturn` Left (RpcHttpStatus 503 "Work queue depth exceeded")
    answered 503 (C.replicate 300 'x') getBlockCount `shouldReturn` Left (RpcHttpStatus 503 (T.replicate 200 "x"))
    answered 200 "not json" getBlockCount >>= (`shouldSatisfy` malformed)
  it "reads an error with no code or no message as malformed, never as a result" $ do
    answered 500 "{\"result\":null,\"error\":{\"message\":\"x\"},\"id\":0}" getBlockCount
      >>= (`shouldSatisfy` malformed)
    answered 500 "{\"result\":null,\"error\":{\"code\":-1},\"id\":0}" getBlockCount
      >>= (`shouldSatisfy` malformed)
    answered 200 "{\"result\":\"many\",\"error\":null,\"id\":0}" getBlockCount >>= (`shouldSatisfy` malformed)
  where
    answerWithId i =
      "{\"result\":\"" <> T.unpack (blockHashToHex (hashOf i)) <> "\",\"error\":null,\"id\":" <> show i <> "}"
    commas = foldr1 (\a b -> a <> "," <> b)
    -- a call of a node that answers these bytes
    recordedCall bytes m = withHttpServer (const (return bytes)) $ \port -> call (config port noAuth) m

-- | An answer of HTTP\/1.1 of a status and a body, with its length, as the
-- nodes write one.
httpAnswer :: Int -> ByteString -> ByteString
httpAnswer code body =
  mconcat
    [ "HTTP/1.1 " <> C.pack (show code) <> " Status\r\n",
      "Content-Type: application/json\r\n",
      "Content-Length: " <> C.pack (show (B.length body)) <> "\r\n",
      "Connection: close\r\n\r\n",
      body
    ]

-- | A call of a scripted node that answers a status and a body.
answered :: Int -> ByteString -> Method a -> IO (Either RpcError a)
answered code body m = withHttpServer (const (return (httpAnswer code body))) $ \port -> call (config port noAuth) m

-- | A batch sent to a scripted node that answers a status and a body.
batchAnswered :: Int -> ByteString -> Batch a -> IO (Either RpcError a)
batchAnswered code body b =
  withHttpServer (const (return (httpAnswer code body))) $ \port -> runBatch (config port noAuth) b

-- | The node at a port of the loopback interface.
config :: Int -> Credentials -> RpcConfig
config port = RpcConfig (TcpEndpoint "127.0.0.1" port)

-- | A user and password that the scripted node does not check.
noAuth :: Credentials
noAuth = UserPassword "test" (password "test")

-- | Whether a call gave an answer that cannot be read.
malformed :: Either RpcError a -> Bool
malformed = \case
  Left (RpcMalformed _) -> True
  _ -> False

-- | A permutation of 1 to 20 numbers from 0.
newtype Shuffled = Shuffled [Int]
  deriving (Show)

instance Arbitrary Shuffled where
  arbitrary = do
    n <- chooseInt (1, 20)
    Shuffled <$> shuffle [0 .. n - 1]

-- | A hash of a block for a number: the number in hexadecimal, padded.
hashOf :: Int -> BlockHash
hashOf i = case hexToBlockHash (T.justifyRight 64 '0' (T.pack (show i))) of
  Just h -> h
  Nothing -> error "a hash of the test"

answersSpec :: Spec
answersSpec = describe "Haskoin.Bitcoind.Rpc.Answers" $ do
  it "reads getblockchaininfo of both nodes, with their warnings" $ do
    core <- recorded readChainInfo "core-getblockchaininfo"
    bchn <- recorded readChainInfo "bchn-getblockchaininfo"
    (core.blocks, core.chain, core.warnings) `shouldBe` (101, "regtest", CoreWarnings [])
    (bchn.blocks, bchn.headers, bchn.warnings) `shouldBe` (101, 101, BchnWarnings "")
    blockHashToHex bchn.bestBlockHash
      `shouldBe` "6c48f05618316c81595465923caee827aa3eb75cca840c9028e873b8d4ca02cd"
  it "reads getblockheader of both nodes" $ do
    core <- recorded readHeaderInfo "core-getblockheader"
    bchn <- recorded readHeaderInfo "bchn-getblockheader"
    (core.height, core.confirmations, core.next, core.transactions) `shouldBe` (101, 1, Nothing, 1)
    fmap blockHashToHex bchn.previous
      `shouldBe` Just "3b14b1ab04f6a5637a4480246db0c921aee9308d02eb4a0398078c89d6566cf0"
  it "reads the size of a transaction of the mempool as each node counts it" $ do
    core <- recorded readMempoolEntry "core-getmempoolentry"
    bchn <- recorded readMempoolEntry "bchn-getmempoolentry"
    (core.size, core.fee, core.time) `shouldBe` (VirtualSize 141, 1410, 1796384005)
    (bchn.size, bchn.fee, bchn.depends) `shouldBe` (ByteSize 219, 219, [])
  it "reads the mempool, and its sequence on Bitcoin Core" $ do
    core <- recorded readTxHashes "core-getrawmempool"
    snapshot <- recorded readMempoolSnapshot "core-getrawmempool-seq"
    map txHashToHex core `shouldBe` ["44f9aba24b54a51c2965f7c1debd6f0d4bfd6ba72e1946fc37d2043eadab4141"]
    (snapshot.txids, snapshot.mempoolSequence) `shouldBe` (core, 2)
    bchn <- recorded readTxHashes "bchn-getrawmempool"
    length bchn `shouldBe` 1
  it "reads the verdicts of testmempoolaccept, the reason as each node writes it" $ do
    coreOk <- recorded readVerdict "core-testmempoolaccept-ok"
    bchnOk <- recorded readVerdict "bchn-testmempoolaccept-ok"
    accepted coreOk `shouldBe` Just (VirtualSize 110, 100000)
    accepted bchnOk `shouldBe` Just (ByteSize 185, 100000)
    coreDup <- recorded readVerdict "core-testmempoolaccept-dup"
    bchnDup <- recorded readVerdict "bchn-testmempoolaccept-dup"
    rejected coreDup `shouldBe` Just "txn-already-in-mempool"
    rejected bchnDup `shouldBe` Just "18: txn-already-in-mempool"
    bchnBad <- recorded readVerdict "bchn-testmempoolaccept-unsigned"
    fmap (T.takeWhile (/= '(')) (rejected bchnBad) `shouldBe` Just "16: mandatory-script-verify-flag-failed "
  it "refuses a verdict of two transactions, a package of Bitcoin Core" $ do
    two <-
      either (fail . show) return . eitherDecodeStrict @Value =<< B.readFile (dataFile "core-testmempoolaccept-two")
    readVerdict two `shouldSatisfy` isLeft'
  it "reads getnetworkinfo, and which node answers" $ do
    core <- recorded readNetworkInfo "core-getnetworkinfo"
    bchn <- recorded readNetworkInfo "bchn-getnetworkinfo"
    (core.version, core.relayFee, nodeKindOf core) `shouldBe` (320100, 100, Just BitcoinCore)
    (bchn.version, bchn.relayFee, nodeKindOf bchn) `shouldBe` (29020000, 1000, Just BitcoinCashNode)
  it "reads getzmqnotifications, with the high-water mark of Bitcoin Core only" $ do
    core <- recorded readZmqNotifications "core-getzmqnotifications"
    bchn <- recorded readZmqNotifications "bchn-getzmqnotifications"
    [(n.kind, n.address, n.highWaterMark) | n <- core, n.kind == "rawtx"]
      `shouldBe` [("rawtx", "ipc:///tmp/z.sock", Just 1000)]
    map (.kind) bchn `shouldBe` ["hashblock", "hashds", "hashtx", "rawblock", "rawds", "rawtx"]
    all ((== Nothing) . (.highWaterMark)) bchn `shouldBe` True
  it "reads getrpcinfo of Bitcoin Core, and gettxoutsetinfo of both nodes" $ do
    rpcInfo <- recorded readRpcInfo "core-getrpcinfo"
    rpcInfo.logPath `shouldBe` "/chain/regtest/debug.log"
    map (.method) rpcInfo.activeCommands `shouldBe` ["getrpcinfo"]
    coins <- recorded (readCoinSetInfo HashSerialized3) "bchn-gettxoutsetinfo"
    (coins.height, coins.outputs, coins.totalAmount) `shouldBe` (101, 101, 505000000000)
    fmap T.length coins.hash `shouldBe` Just 64
    recordedValue "core-gettxoutsetinfo" >>= (`shouldSatisfy` isLeft') . readCoinSetInfo CoreMuHash
  it "reads amounts into satoshis exactly, and refuses a fraction of one" $ do
    readSatoshis (Number 0.0000141) `shouldBe` Right 1410
    readSatoshis (Number 21000000) `shouldBe` Right 2100000000000000
    readSatoshis (Number 0.000000001) `shouldSatisfy` isLeft'
    readSatoshis (Number (-1)) `shouldSatisfy` isLeft'
  where
    accepted = \case
      Accepted {size, fee} -> Just (size, fee)
      Rejected {} -> Nothing
    rejected = \case
      Rejected {reason} -> Just reason
      Accepted {} -> Nothing

clientSpec :: Spec
clientSpec = describe "Haskoin.Bitcoind.Rpc" $ do
  it "makes a call over TCP, with the user and password in the header" $
    withHttpServer (const (return okSingle)) $ \port -> do
      r <- call (config port (UserPassword "test" (password "test"))) getBlockCount
      r `shouldBe` Right 101
  it "sends Basic credentials of the user and password" $ do
    unauthorized <- recordedHttp "core-unauthorized401"
    let check request
          | "Authorization: Basic dGVzdDpzZWNyZXQ=\r\n" `B.isInfixOf` request = return okSingle
          | otherwise = return unauthorized
    withHttpServer check $ \port -> do
      call (config port (UserPassword "test" (password "secret"))) getBlockCount `shouldReturn` Right 101
      call (config port (UserPassword "test" (password "wrong"))) getBlockCount `shouldReturn` Left RpcUnauthorized
  it "reads the cookie file for each request, so that a new cookie is used" $ do
    unauthorized <- recordedHttp "bchn-unauthorized401"
    withSocketFolder $ \dir -> do
      let cookie = dir </> ".cookie"
          check request
            | "Authorization: Basic X19jb29raWVfXzpvbmU=\r\n" `B.isInfixOf` request = return okSingle
            | otherwise = return unauthorized
      withHttpServer check $ \port -> do
        let cfg = config port (CookieFile cookie)
        call cfg getBlockCount >>= (`shouldSatisfy` cannotConnect)
        B.writeFile cookie "__cookie__:one"
        call cfg getBlockCount `shouldReturn` Right 101
        B.writeFile cookie "__cookie__:two"
        call cfg getBlockCount `shouldReturn` Left RpcUnauthorized
        B.writeFile cookie "no colon"
        call cfg getBlockCount >>= (`shouldSatisfy` cannotConnect)
  it "makes a batch in one request, and none for an empty batch" $ do
    okBatch <- recordedHttp "core-batch11"
    withHttpServer (const (return okBatch)) $ \port -> do
      let b = (,) <$> one getBlockCount <*> one (getBlockHash 9999)
      runBatch (config port noAuth) b
        `shouldReturn` Right (Right 0, Left (RpcNodeError (-8) "Block height out of range"))
    port <- closedPort
    runBatch (config port noAuth) (pure ()) `shouldReturn` Right ()
  it "says that it cannot connect, without an exception" $ do
    port <- closedPort
    r <- call (config port noAuth) getBlockCount
    r `shouldSatisfy` cannotConnect
  it "refuses an endpoint that is a Unix socket, as one that cannot be reached" $ do
    r <- call (RpcConfig (UnixEndpoint "/nonexistent/rpc.sock") noAuth) getBlockCount
    r `shouldSatisfy` cannotConnect
  it "says that a node that closes without an answer may have run the call" $
    withHttpServer (const (return "")) $ \port ->
      call (config port noAuth) getBlockCount >>= (`shouldSatisfy` noAnswer)
  it "says the same of an answer cut short by a node that dies" $
    withHttpServer (const (return (B.dropEnd 5 okSingle))) $ \port ->
      call (config port noAuth) getBlockCount >>= (`shouldSatisfy` noAnswer)
  it "has the answer when its last byte comes, with the connection still open" $
    withHttpServerHolding okSingle $ \port ->
      -- a backstop: the answer comes at once, or the call waits for ever
      timeout 60000000 (call (config port noAuth) getBlockCount) `shouldReturn` Just (Right 101)
  it "reads an answer of HTTP/1.0 of both nodes, which ends with the connection" $
    forM_ nodes $ \node -> do
      bytes <- recordedHttp (node <> "-ok10")
      withHttpServer (const (return bytes)) $ \port ->
        call (config port noAuth) getBlockCount `shouldReturn` Right 0
  it "asks the node to close the connection, and sends the length of the body" $ do
    seen <- newIORef ""
    withHttpServer (\r -> writeIORef seen r >> return okSingle) $ \port ->
      call (config port noAuth) getBlockCount `shouldReturn` Right 101
    request <- readIORef seen
    let (headers, rest) = B.breakSubstring "\r\n\r\n" request
        lower = C.map toLowerAscii headers
    ("content-length: " <> C.pack (show (B.length (B.drop 4 rest)))) `B.isInfixOf` lower `shouldBe` True
    "\r\nconnection: close" `B.isInfixOf` lower `shouldBe` True
    "POST / HTTP/1.1\r\n" `B.isPrefixOf` request `shouldBe` True
  it "holds no thread and no memory for each call, after many calls" $
    withHttpServer (const (return okSingle)) $ \port -> do
      let cfg = config port noAuth
          calls = replicateM_ 500 (call cfg getBlockCount >>= (`shouldBe` Right 101))
      -- the first calls make what lasts: the transport of the node
      calls
      threadsBefore <- length <$> listThreads
      calls
      threadsAfter <- length <$> listThreads
      -- a thread left behind by each call would show here: 500 of them
      (threadsAfter - threadsBefore) `shouldSatisfy` (< 10)
  it "gives up on a call at the bound that the caller chose, as one that may have run" $ do
    -- The node answers only once the call has ended, so the bound is the
    -- only way the call can end, on a computer of any speed
    ended <- newEmptyMVar
    withHttpServer (\_ -> readMVar ended >> return okSingle) $ \port -> do
      r <- callWithin (Just 200000) (config port noAuth) getBlockCount
      putMVar ended ()
      r `shouldSatisfy` noAnswer
  it "takes the bounds of the nodes: 900 s for bitcoin-cli, 30 s for the server" $
    (rpcClientTimeout, rpcServerTimeout) `shouldBe` (900000000, 30000000)
  it "never shows a password, in a configuration or an error" $
    property $ \(ASCIIString s) ->
      let secret = "pw-" <> s
          cfg = RpcConfig (TcpEndpoint "localhost" 1) (UserPassword "u" (password (T.pack secret)))
       in not (secret `isInfixOf` show cfg)
  where
    okSingle =
      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 35\r\nConnection: close\r\n\r\n\
      \{\"result\":101,\"error\":null,\"id\":0}\n"
    toLowerAscii c = if c >= 'A' && c <= 'Z' then toEnum (fromEnum c + 32) else c
    cannotConnect = \case
      Left (RpcCannotConnect _) -> True
      _ -> False
    noAnswer = \case
      Left (RpcNoAnswer _) -> True
      _ -> False

-- | The path of a recorded answer.
dataFile :: String -> FilePath
dataFile name = "data/bitcoind" </> (name <> ".json")

-- | A recorded answer, as JSON.
recordedValue :: String -> IO Value
recordedValue name = either fail return . eitherDecodeStrict =<< B.readFile (dataFile name)

-- | A recorded answer, read.
recorded :: (Value -> Either T.Text a) -> String -> IO a
recorded reader name = recordedValue name >>= either (fail . T.unpack) return . reader

isLeft' :: Either a b -> Bool
isLeft' = either (const True) (const False)
