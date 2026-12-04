{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE TypeApplications #-}

-- | The JSON-RPC client without a node: the HTTP that it writes and reads,
-- the envelope and the errors of JSON-RPC, the readers of the answers, and
-- whole calls against a scripted server on a Unix socket.
--
-- The answers in @data\/bitcoind\/@ are the results that Bitcoin Core 32.1
-- (@core-…@) and Bitcoin Cash Node 29.2.0 (@bchn-…@) gave on regtest, with
-- @bitcoin-cli@, after 101 blocks and one transaction of their wallets:
-- each file is the result of the method of its name. The raw answers of
-- HTTP below were read with @curl --http1.0@ from the same nodes.
module Haskoin.Bitcoind.RpcSpec (spec) where

import Data.Aeson (Value (..), eitherDecodeFileStrict')
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.List (isInfixOf)
import Data.Text qualified as T
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.FakeServer (withHttpServer, withSocketFolder)
import Haskoin.Bitcoind.Rpc
import Haskoin.Bitcoind.Rpc.Http (HttpAnswer (..), httpRequest, parseHttpAnswer)
import Haskoin.Bitcoind.Rpc.Protocol (batchCalls, decodeBatch, decodeSingle)
import Haskoin.Block.Common (BlockHash, blockHashToHex, hexToBlockHash)
import Haskoin.Transaction.Common (txHashToHex)
import System.FilePath ((</>))
import Test.Hspec
import Test.QuickCheck

spec :: Spec
spec = do
  httpSpec
  protocolSpec
  answersSpec
  clientSpec

-- | An answer of HTTP of the nodes, as it came.
okBatch, unauthorized, notFound :: ByteString
okBatch =
  "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n\
  \[{\"result\":101,\"error\":null,\"id\":0},\
  \{\"result\":null,\"error\":{\"code\":-8,\"message\":\"Block height out of range\"},\"id\":1}]\n"
unauthorized =
  "HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"jsonrpc\"\r\n\
  \Content-Type: text/html; charset=ISO-8859-1\r\n\r\n"
notFound =
  "HTTP/1.0 404 Not Found\r\nContent-Type: application/json\r\n\r\n\
  \{\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":0}\n"

httpSpec :: Spec
httpSpec = describe "Haskoin.Bitcoind.Rpc.Http" $ do
  it "reads the answers of the nodes, which end with the connection" $ do
    fmap (.status) (parseHttpAnswer okBatch) `shouldBe` Right 200
    parseHttpAnswer unauthorized `shouldBe` Right HttpAnswer {status = 401, body = ""}
    fmap (.status) (parseHttpAnswer notFound) `shouldBe` Right 404
  it "checks a Content-Length when there is one" $ do
    let answer n = "HTTP/1.1 200 OK\r\nContent-Length: " <> C.pack (show n) <> "\r\n\r\nabc"
    parseHttpAnswer (answer (3 :: Int)) `shouldBe` Right HttpAnswer {status = 200, body = "abc"}
    parseHttpAnswer (answer (4 :: Int)) `shouldSatisfy` isLeft'
    parseHttpAnswer "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nabc" `shouldSatisfy` isLeft'
  it "refuses chunks, which a server must not send to HTTP/1.0" $
    parseHttpAnswer "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
      `shouldSatisfy` isLeft'
  it "refuses an answer cut before the end of its headers, or with no status" $ do
    parseHttpAnswer "HTTP/1.0 200 OK\r\nContent-Type: appl" `shouldSatisfy` isLeft'
    parseHttpAnswer "\r\n\r\n" `shouldSatisfy` isLeft'
    parseHttpAnswer "SSH-2.0-OpenSSH\r\n\r\n" `shouldSatisfy` isLeft'
  it "writes a request whose Content-Length is that of its body" $
    property $ \(ASCIIString s) ->
      let body = C.pack s
          request = httpRequest "localhost" "Basic x" body
          (headers, rest) = B.breakSubstring "\r\n\r\n" request
       in B.drop 4 rest == body
            && ("Content-Length: " <> C.pack (show (B.length body))) `B.isInfixOf` headers
            && "POST / HTTP/1.0\r\n" `B.isPrefixOf` request

protocolSpec :: Spec
protocolSpec = describe "Haskoin.Bitcoind.Rpc.Protocol" $ do
  it "reads a batch of answers, each with its result or its error" $ do
    let b = (,) <$> one getBlockCount <*> one (getBlockHash 9999)
    answer <- either (fail . show) return (parseHttpAnswer okBatch)
    decodeBatch b answer.status answer.body
      `shouldBe` Right (Right 101, Left (RpcNodeError (-8) "Block height out of range"))
  it "matches the answers of a batch to the calls by their ids, not their places" $
    property $ \(Shuffled order) ->
      let n = length order
          b = traverse (one . getBlockHash . fromIntegral) [0 .. n - 1]
          body = C.pack ("[" <> commas [answerWithId i | i <- order] <> "]")
       in decodeBatch b 200 body == Right [Right (hashOf i) | i <- [0 .. n - 1]]
  it "refuses a batch with an answer missing, or with no id" $ do
    let b = (,) <$> one getBlockCount <*> one getBlockCount
    decodeBatch b 200 "[{\"result\":1,\"error\":null,\"id\":0}]" `shouldSatisfy` isLeft'
    decodeBatch b 200 "[{\"result\":1,\"error\":null},{\"result\":1,\"error\":null,\"id\":1}]"
      `shouldSatisfy` isLeft'
  it "numbers the calls of a batch in their order" $
    map fst (batchCalls ((,) <$> one getBlockCount <*> one getBestBlockHash))
      `shouldBe` ["getblockcount", "getbestblockhash"]
  it "reads a node that warms up apart from other errors" $ do
    let warming = "{\"result\":null,\"error\":{\"code\":-28,\"message\":\"Loading block index\226\128\166\"},\"id\":0}"
    decodeSingle getBlockCount 500 warming `shouldBe` Left (RpcWarmingUp (-28) "Loading block index\8230")
    missing <- either (fail . show) return (parseHttpAnswer notFound)
    decodeSingle getBlockCount missing.status missing.body
      `shouldBe` Left (RpcNodeError (-32601) "Method not found")
  it "reads a refusal of the credentials, and a status with no JSON-RPC" $ do
    decodeSingle getBlockCount 401 "" `shouldBe` Left RpcUnauthorized
    decodeSingle getBlockCount 503 "Work queue depth exceeded"
      `shouldBe` Left (RpcHttpStatus 503 "Work queue depth exceeded")
    decodeSingle getBlockCount 200 "not json" `shouldSatisfy` isLeft'
  it "reads an error with no code or no message as malformed, never as a result" $ do
    decodeSingle getBlockCount 500 "{\"result\":null,\"error\":{\"message\":\"x\"},\"id\":0}"
      `shouldSatisfy` malformed
    decodeSingle getBlockCount 500 "{\"result\":null,\"error\":{\"code\":-1},\"id\":0}"
      `shouldSatisfy` malformed
    decodeSingle getBlockCount 200 "{\"result\":\"many\",\"error\":null,\"id\":0}" `shouldSatisfy` malformed
  where
    answerWithId i =
      "{\"result\":\"" <> T.unpack (blockHashToHex (hashOf i)) <> "\",\"error\":null,\"id\":" <> show i <> "}"
    commas = foldr1 (\a b -> a <> "," <> b)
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
    two <- either (fail . show) return =<< eitherDecodeFileStrict' @Value (dataFile "core-testmempoolaccept-two")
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
  it "reads getrpcinfo and gettxoutsetinfo of both nodes" $ do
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
  it "makes a call over a Unix socket, with the user and password in the header" $
    withHttpServer (const (return okSingle)) $ \path -> do
      r <- call (config path (UserPassword "test" (password "test"))) getBlockCount
      r `shouldBe` Right 101
  it "sends Basic credentials of the user and password" $ do
    let check request
          | "Authorization: Basic dGVzdDpzZWNyZXQ=\r\n" `B.isInfixOf` request = return okSingle
          | otherwise = return unauthorized
    withHttpServer check $ \path -> do
      call (config path (UserPassword "test" (password "secret"))) getBlockCount `shouldReturn` Right 101
      call (config path (UserPassword "test" (password "wrong"))) getBlockCount `shouldReturn` Left RpcUnauthorized
  it "reads the cookie file for each request, so that a new cookie is used" $
    withSocketFolder $ \dir -> do
      let cookie = dir </> ".cookie"
          check request
            | "Authorization: Basic X19jb29raWVfXzpvbmU=\r\n" `B.isInfixOf` request = return okSingle
            | otherwise = return unauthorized
      withHttpServer check $ \path -> do
        let cfg = config path (CookieFile cookie)
        call cfg getBlockCount >>= (`shouldSatisfy` cannotConnect)
        B.writeFile cookie "__cookie__:one"
        call cfg getBlockCount `shouldReturn` Right 101
        B.writeFile cookie "__cookie__:two"
        call cfg getBlockCount `shouldReturn` Left RpcUnauthorized
        B.writeFile cookie "no colon"
        call cfg getBlockCount >>= (`shouldSatisfy` cannotConnect)
  it "makes a batch in one request, and none for an empty batch" $ do
    withHttpServer (const (return okBatch)) $ \path -> do
      let b = (,) <$> one getBlockCount <*> one (getBlockHash 9999)
      runBatch (config path noAuth) b
        `shouldReturn` Right (Right 101, Left (RpcNodeError (-8) "Block height out of range"))
    runBatch (config "/nonexistent/rpc.sock" noAuth) (pure ()) `shouldReturn` Right ()
  it "says that it cannot connect, without an exception" $ do
    r <- call (config "/nonexistent/rpc.sock" noAuth) getBlockCount
    r `shouldSatisfy` cannotConnect
  it "says that a node that closes without an answer may have run the call" $
    withHttpServer (const (return "")) $ \path ->
      call (config path noAuth) getBlockCount >>= (`shouldSatisfy` noAnswer)
  it "never shows a password, in a configuration or an error" $
    property $ \(ASCIIString s) ->
      let secret = "pw-" <> s
          cfg = RpcConfig (TcpEndpoint "localhost" 1) (UserPassword "u" (password (T.pack secret)))
       in not (secret `isInfixOf` show cfg)
  where
    okSingle = "HTTP/1.0 200 OK\r\n\r\n{\"result\":101,\"error\":null,\"id\":0}\n"
    config path = RpcConfig (UnixEndpoint path)
    noAuth = UserPassword "test" (password "test")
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
recordedValue name = either fail return =<< eitherDecodeFileStrict' (dataFile name)

-- | A recorded answer, read.
recorded :: (Value -> Either T.Text a) -> String -> IO a
recorded reader name = recordedValue name >>= either (fail . T.unpack) return . reader

isLeft' :: Either a b -> Bool
isLeft' = either (const True) (const False)
