{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

-- | A regtest node of Bitcoin Core for the tests that check the library
-- against it: Bitcoin Core makes and checks what the library signs, and
-- the library must combine and finalize what Bitcoin Core does, as Bitcoin
-- Core does.
--
-- The node runs in a rootless Podman container of
-- [podman-test](https://github.com/jprupp/podman-test), for as long as the
-- tests of a group: each group of tests that needs a node gets one of its
-- own, so test processes that run at once never share a node, a port or a
-- folder. Its RPC port is bridged to a Unix socket of its pod, and the pod
-- has no network, so the node can reach no peer and nothing else can reach
-- it.
--
-- Without Podman the tests are pending, and say why. Set @PODMAN_TEST_SKIP@
-- to leave them out on purpose.
--
-- This module is part of the test suite only, not of the library: the
-- library must not depend on podman-test.
module BitcoinCore
  ( -- * Running a node
    Node,
    aroundNode,
    aroundNodeWith,
    aroundNodeEndpoints,
    nodeAddress,
    coreVersion,

    -- * The log of the node
    nodeLog,

    -- * The image
    nodeImage,

    -- * Files of the node
    copyFromNode,
    copyToNode,
    execNode,
    nodeName,

    -- * Calls
    RpcError (..),
    rpc,
    rpcBatch,
    walletRpc,
    at,
    textAt,
  )
where

import Control.Exception (Exception, SomeException, bracket, throwIO, try)
import Control.Lens ((^?))
import Data.Aeson (Value (..), eitherDecodeStrict, encode, object, (.=))
import Data.Aeson.Key qualified as Key
import Data.Aeson.Lens (key)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.ByteString.Lazy qualified as BL
import Data.Foldable (toList)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Network.Socket (close)
import Network.Socket.ByteString (recv, sendAll)
import RpcHttp (HttpAnswer (..), httpRequest, readAnswer)
import Test.Hspec (Spec, SpecWith, around, aroundAll, pendingWith, runIO)
import Test.Podman

-- | A node that runs, the address of its RPC interface, and its pod.
data Node = Node Address Pod

-- | Release of Bitcoin Core in the image.
coreVersion :: String
coreVersion = "32.1"

-- | Run a group of tests with a node of its own, after a setup that gives
-- the tests what they need: the node itself, or what the setup made with
-- it. The node is started before the first test of the group and removed
-- after the last, however they end. Without Podman, each test is pending,
-- and says why. Whether Podman can run is asked once, as the tree of tests
-- is built, which takes a tenth of a second.
--
-- The first run on a machine pulls the image ('image'), a download of a
-- few tens of megabytes; later runs start a node in a few seconds.
aroundNode :: (Node -> IO a) -> SpecWith a -> Spec
aroundNode = aroundNodeWith []

-- | 'aroundNode' with options of the node that replace those of the same
-- name, such as @-par=4@ for a node that checks the scripts of a block on
-- a queue of threads, as a node with several cores does by default.
aroundNodeWith :: [String] -> (Node -> IO a) -> SpecWith a -> Spec
aroundNodeWith options setup tests = do
  usable <- runIO podmanUsable
  case usable of
    Left why -> around (\_ -> pendingWith ("Bitcoin Core needs Podman: " <> why)) tests
    Right () ->
      aroundAll (\test -> withPod (nodePod [] options) $ \p -> setup (Node (address p "rpc") p) >>= test) tests

-- | The lines of the log of the node that contain a text, as @grep -F@
-- finds them in its @debug.log@.
nodeLog :: Node -> String -> IO [String]
nodeLog (Node _ p) text = do
  r <- try @SomeException (exec p "bitcoind" ["grep", "-aF", text, "/chain/regtest/debug.log"])
  return (either (const []) lines r)

-- | The pod of a node: ready once the RPC answers, which Bitcoin Core does
-- only after it has loaded its chain, some seconds after its port opens.
nodePod :: [Endpoint] -> [String] -> PodSpec
nodePod more options =
  (pod "bitcoin-core" [nodeContainer more options])
    { ready = [Accepts "rpc", Probe "Bitcoin Core answers RPC calls" answers],
      readyWithin = 120
    }
  where
    answers p = do
      r <- try @SomeException (rpc (Node (address p "rpc") p) "getblockchaininfo" [])
      return (either (const False) (const True) r)

-- | The container of a node. Its chain is in memory, it talks to no peer,
-- and its caches and mempool are small, as a test needs. The options
-- replace the defaults of the same name.
nodeContainer :: [Endpoint] -> [String] -> ContainerSpec
nodeContainer more options =
  (container "bitcoind" image)
    { entrypoint = Just "/bin/bitcoind",
      options = ["--user", "0:0"],
      memory = Just "1g",
      tmpfs = [("/chain", "512m")],
      command = filter (\o -> optionName o `notElem` map optionName options) defaults <> options,
      endpoints = Bridged "rpc" 18443 : more
    }
  where
    optionName = takeWhile (/= '=')
    defaults =
      [ "-regtest",
        "-datadir=/chain",
        "-printtoconsole",
        "-server",
        "-rpcuser=test",
        "-rpcpassword=test",
        "-rpcbind=0.0.0.0",
        "-rpcallowip=0.0.0.0/0",
        "-listen=0",
        "-txindex=1",
        "-fallbackfee=0.0001",
        "-dbcache=4",
        "-maxmempool=5",
        "-par=1",
        "-rpcthreads=2"
      ]

-- | The image of the node, for a spec that runs the node in a container
-- of its own making ("Haskoin.Bitcoind.LocalNodes").
nodeImage :: Image
nodeImage = image

-- | The image of the node: the test image of Bitcoin Core that haskoin-store
-- builds with Nix and publishes on ghcr.io, pulled by its digest (its
-- @containers\/test-images@ and @scripts\/publish-images@, which also show
-- how to check the image against its source). Its tag is the release
-- 'coreVersion'; the node is @\/bin\/bitcoind@, with busybox's shell and
-- tools, and the containers of these tests run it as root of the
-- container, which is the user of the tests on this machine. To move to a
-- new release, publish it from haskoin-store and copy its reference here.
image :: Image
image =
  Registry
    "ghcr.io/jprupp/haskoin-test-bitcoin-core\
    \@sha256:1b86a08a10af21308d2fba3a2493d63945c45ee93ba569f38feb8397b90e4f30"

-- | The name of the pod of the node, unique while it runs: for folders of
-- this machine that a test fills from the node.
nodeName :: Node -> String
nodeName (Node _ p) = podName p

-- | Copy a file or a folder of the container of the node to a path of
-- this machine. The data directory of the node is in memory (a tmpfs), so
-- it is first copied to the root file system of the container, which
-- @podman cp@ reads in every version.
copyFromNode :: Node -> FilePath -> FilePath -> IO ()
copyFromNode (Node _ p) from to = do
  let staged = "/tmp/copy-out"
  _ <- exec p "bitcoind" ["rm", "-rf", staged]
  _ <- exec p "bitcoind" ["cp", "-r", from, staged]
  _ <- podman ["cp", containerName p "bitcoind" <> ":" <> staged, to]
  return ()

-- | Copy a file of this machine into the container of the node, at a path
-- of its root file system whose folder exists (not its data directory,
-- which is in memory): for a second node that a test starts in the same
-- container with 'execNode'.
copyToNode :: Node -> FilePath -> FilePath -> IO ()
copyToNode (Node _ p) from to = () <$ podman ["cp", from, containerName p "bitcoind" <> ":" <> to]

-- | Run a command in the container of the node, and give what it printed.
-- It fails if the command fails.
execNode :: Node -> [String] -> IO String
execNode (Node _ p) = exec p "bitcoind"

-- | An error that the node gave for a call: the method, and the error.
data RpcError = RpcError !Text !Value
  deriving (Show)

instance Exception RpcError

-- | Call a method of the node, and give its result.
rpc :: Node -> Text -> [Value] -> IO Value
rpc node = call node "/"

-- | Call a method of a wallet of the node, and give its result.
walletRpc :: Node -> Text -> Text -> [Value] -> IO Value
walletRpc node wallet = call node ("/wallet/" <> wallet)

-- | One JSON-RPC call, as one request of HTTP 1.1 with @Connection: close@
-- on a connection of its own, its answer read by 'exchange'. The request is
-- built here, not by 'httpRequest', which posts to the root only: a call of
-- a wallet goes to @\/wallet\/NAME@.
call :: Node -> Text -> Text -> [Value] -> IO Value
call (Node addr _) path method params = do
  body <- exchange addr request
  case eitherDecodeStrict @Value body of
    Left e -> fail ("Bitcoin Core gave no JSON for " <> T.unpack method <> ": " <> e)
    Right v -> case (v ^? key "error", v ^? key "result") of
      (Just Null, Just r) -> return r
      (Just e, _) -> throwIO (RpcError method e)
      _ -> fail ("Bitcoin Core gave no result for " <> T.unpack method)
  where
    payload =
      BL.toStrict . encode $
        object ["jsonrpc" .= ("1.0" :: Text), "id" .= ("test" :: Text), "method" .= method, "params" .= params]
    request =
      mconcat
        [ "POST " <> encodeUtf8 path <> " HTTP/1.1\r\n",
          "Host: localhost\r\n",
          "Connection: close\r\n",
          -- test:test, the user and password of the node
          "Authorization: Basic dGVzdDp0ZXN0\r\n",
          "Content-Type: application/json\r\n",
          "Content-Length: " <> C.pack (show (B.length payload)) <> "\r\n",
          "\r\n",
          payload
        ]

-- | Many calls in one request (a batch of JSON-RPC): the answer of each, in
-- the order of the calls, as its result or its error. The node runs them
-- one after the other, but the cost of a connection and of HTTP is paid
-- once, which is most of the cost of a quick call such as
-- @testmempoolaccept@: the differential fuzzer makes hundreds of calls in
-- one batch.
rpcBatch :: Node -> [(Text, [Value])] -> IO [Either Value Value]
rpcBatch _ [] = return []
rpcBatch (Node addr _) calls = do
  body <- exchange addr request
  case eitherDecodeStrict @Value body of
    Right (Array items) | length items == length calls -> mapM one (toList items)
    Right other -> fail ("Bitcoin Core gave no batch answer: " <> take 300 (show other))
    Left e -> fail ("Bitcoin Core gave no JSON for a batch: " <> e)
  where
    one v = case (v ^? key "error", v ^? key "result") of
      (Just Null, Just r) -> return (Right r)
      (Just e, _) -> return (Left e)
      _ -> fail "Bitcoin Core gave an answer of a batch with no result"
    payload =
      BL.toStrict . encode $
        [ object ["jsonrpc" .= ("1.0" :: Text), "id" .= i, "method" .= m, "params" .= ps]
        | (i, (m, ps)) <- zip [0 :: Int ..] calls
        ]
    -- test:test, the user and password of the node
    request = httpRequest "localhost" "Basic dGVzdDp0ZXN0" payload

-- | Send a request to the node on a connection of its own, and give the body
-- of its answer, read by its @Content-Length@ as the library reads it
-- ("RpcHttp"): the node answers an error with a status
-- that is not 200 and the error in the body, so only the body is kept. An
-- answer cut short or not of HTTP is a failure.
exchange :: Address -> ByteString -> IO ByteString
exchange addr request =
  bracket (connectTo addr) close $ \s -> do
    sendAll s request
    readAnswer (recv s 65536) >>= \case
      Right (HttpAnswer _ body) -> return body
      Left e -> fail ("Bitcoin Core gave no answer: " <> show e)

-- | The field of an object that a call gave, or a failure that names it.
at :: Text -> Value -> IO Value
at k v = maybe (fail ("No field " <> T.unpack k <> " in " <> show v)) return (v ^? key (Key.fromText k))

-- | The text field of an object that a call gave.
textAt :: Text -> Value -> IO Text
textAt k v =
  at k v >>= \case
    String t -> return t
    other -> fail ("The field " <> T.unpack k <> " is not text: " <> show other)

-- | 'aroundNodeWith' for a node with endpoints besides its RPC, such as
-- the sockets where it publishes over ZeroMQ: a 'Native' socket that the
-- node makes in 'socketFolder', or a 'Published' TCP port that the tests
-- reach on @127.0.0.1@ ('nodeAddress').
aroundNodeEndpoints :: [Endpoint] -> [String] -> (Node -> IO a) -> SpecWith a -> Spec
aroundNodeEndpoints more options setup tests = do
  usable <- runIO podmanUsable
  case usable of
    Left why -> around (\_ -> pendingWith ("Bitcoin Core needs Podman: " <> why)) tests
    Right () ->
      aroundAll (\test -> withPod (nodePod more options) $ \p -> setup (Node (address p "rpc") p) >>= test) tests

-- | The address of an endpoint of the pod of a node, by its name: @rpc@,
-- the RPC bridged to a Unix socket, or one of 'aroundNodeEndpoints'.
nodeAddress :: Node -> String -> Address
nodeAddress (Node _ p) = address p
