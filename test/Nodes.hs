{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

-- | The regtest nodes of the tests, Bitcoin Core and Bitcoin Cash Node,
-- which check the library against the nodes themselves: Bitcoin Core makes
-- and checks what the library signs, and the clients of the RPC and ZeroMQ
-- interfaces talk to both.
--
-- [testbed](https://github.com/jprupp/testbed) finds the nodes and runs them.
-- The variables @HASKOIN_TEST_BITCOIND@ and @HASKOIN_TEST_BCHN@ hold the paths
-- of the two programs, and those of 'bitcoinCli' the paths of theirs: the flake
-- of jprupp\/haskoin sets them in its checks and its development shells. Without
-- them, as from Stack, testbed gets the same programs from that flake with
-- Podman.
--
-- Each node has a workspace of testbed, with its chain in it. Its RPC is on a
-- free port of @127.0.0.1@, since neither node serves RPC on a Unix socket. Its
-- user @test@ has a password made at random, which is in a file of the
-- workspace, a folder that only the user can open, and never on a command line
-- nor in a log. A node is ready when it says @Done loading@, which both nodes
-- print once their RPC answers.
--
-- This module is part of the test suite only, not of the library: the
-- library must not depend on testbed.
module Nodes
  ( -- * Running a node
    NodeKind (..),
    Node (..),
    Where (..),
    withNode,
    aroundNode,
    aroundNodeWith,
    aroundNodeWhere,

    -- * The programs, for a test that runs them its own way
    bitcoind,
    bitcoinCli,
    privateLoopback,

    -- * Calls
    RpcError (..),
    rpc,
    walletRpc,
    rpcConfig,
    at,
    textAt,
  )
where

import Control.Exception (Exception, bracket, throwIO)
import Data.ByteArray.Encoding (Base (Base64), convertToBase)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.ByteString.Lazy qualified as BL
import Data.Bytewise.Json (Value (..), eitherDecodeStrict, encode, object, parseMaybe, withObject, (.:), (.=))
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.Rpc (Credentials (..), RpcConfig (..), password)
import Haskoin.Bitcoind.Rpc.Answers (NodeKind (..))
import Haskoin.Util.Helpers (encodeHex)
import Network.Socket
  ( Family (AF_INET),
    SockAddr (SockAddrInet),
    SocketType (Stream),
    close,
    connect,
    defaultProtocol,
    socket,
    tupleToHostAddress,
  )
import Network.Socket.ByteString (recv, sendAll)
import RpcHttp (HttpAnswer (..), readAnswer)
import System.Directory (createDirectory)
import System.Environment (lookupEnv)
import System.FilePath ((</>))
import System.IO (IOMode (ReadMode), withBinaryFile)
import Test.Hspec (Spec, SpecWith, aroundAll)
import Testbed (Program, Ready (..), flake, folder, freePort, inVariable, start, withWorkspace)

-- | A node that runs, as the tests reach it.
data Node = Node
  { kind :: !NodeKind,
    -- | the port of @127.0.0.1@ of its RPC
    rpcPort :: !Int,
    -- | the password of its RPC user @test@, made for this node: never to
    -- be shown
    secret :: !String,
    -- | where it publishes over ZeroMQ, if it was told to
    zmq :: !Where
  }

-- | The places where a node may publish over ZeroMQ, for the options of a test
-- ('aroundNodeWhere').
data Where = Where
  { -- | a port of @127.0.0.1@
    tcpPort :: !Int,
    -- | the path of a Unix socket
    socketPath :: !FilePath
  }
  deriving (Eq, Show)

-- | The node itself: Bitcoin Core 32.1 or Bitcoin Cash Node 29.2.0.
bitcoind :: NodeKind -> Program
bitcoind = \case
  BitcoinCore -> inVariable "HASKOIN_TEST_BITCOIND" (flake (haskoin "bitcoind") "bitcoind")
  BitcoinCashNode -> inVariable "HASKOIN_TEST_BCHN" (flake (haskoin "bitcoin-cash-node") "bitcoind")

-- | The @bitcoin-cli@ of the same release of a node.
bitcoinCli :: NodeKind -> Program
bitcoinCli = \case
  BitcoinCore -> inVariable "HASKOIN_TEST_BITCOIN_CLI" (flake (haskoin "bitcoind") "bitcoin-cli")
  BitcoinCashNode -> inVariable "HASKOIN_TEST_BCHN_CLI" (flake (haskoin "bitcoin-cash-node") "bitcoin-cli")

-- | A package of the flake of jprupp\/haskoin, which has the nodes in its binary
-- cache. For another release of a node, name the commit of its master that has
-- it.
haskoin :: String -> String
haskoin package = "github:jprupp/haskoin/965c62c3b7e1327c584b839f6ebcda009cc8c20f#" <> package

-- | Run a group of tests with a node of its own, after a setup that gives
-- the tests what they need: the node itself, or what the setup made with
-- it. The node is started before the first test of the group and stopped
-- after the last, however they end.
aroundNode :: NodeKind -> (Node -> IO a) -> SpecWith a -> Spec
aroundNode k = aroundNodeWith k []

-- | 'aroundNode' with options of the node that replace the defaults of
-- the same name, or come after them, such as @-par=4@ for a node that
-- checks the scripts of a block on a queue of threads.
aroundNodeWith :: NodeKind -> [String] -> (Node -> IO a) -> SpecWith a -> Spec
aroundNodeWith k options = aroundNodeWhere k (const options)

-- | 'aroundNodeWith' with options that name where the node publishes over
-- ZeroMQ.
aroundNodeWhere :: NodeKind -> (Where -> [String]) -> (Node -> IO a) -> SpecWith a -> Spec
aroundNodeWhere k options setup = aroundAll (\test -> withNode k options (\n -> setup n >>= test))

-- | A node for the action, with options besides the defaults of 'defaults'
-- (replacing those of the same name), which may name where it publishes.
-- It is stopped afterwards.
withNode :: NodeKind -> (Where -> [String]) -> (Node -> IO a) -> IO a
withNode k options go = withWorkspace $ \w -> do
  secret <- newSecret
  rpcPort <- freePort w
  tcpPort <- freePort w
  let chain = folder w </> "chain"
      conf = folder w </> "node.conf"
      zmq = Where {tcpPort, socketPath = folder w </> "zmq"}
      own =
        [ "-datadir=" <> chain,
          "-conf=" <> conf,
          "-rpcbind=127.0.0.1:" <> show rpcPort,
          "-rpcallowip=127.0.0.1",
          "-rpcport=" <> show rpcPort
        ]
  createDirectory chain
  -- both nodes read the user and the password outside a section on every network
  writeFile conf (unlines ["rpcuser=test", "rpcpassword=" <> secret])
  _ <- start w (bitcoind k) (own <> withOptions k (options zmq)) (Prints "Done loading")
  go Node {kind = k, rpcPort, secret, zmq}

-- | The options of every node of the tests: regtest, no peers, small
-- caches and mempool, and its wallet where it has one. The options of a
-- test replace those of the same name, or come after them.
defaults :: NodeKind -> [String]
defaults = \case
  BitcoinCore ->
    common <> ["-txindex=1", "-fallbackfee=0.0001"]
  BitcoinCashNode ->
    common <> ["-disablewallet", "-acceptnonstdtxn=0"]
  where
    common =
      [ "-regtest",
        "-printtoconsole",
        "-server",
        "-listen=0",
        "-dbcache=4",
        "-maxmempool=5",
        "-par=1",
        "-rpcthreads=2"
      ]

-- | The defaults of a node, with options that replace those of the same
-- name or come after them.
withOptions :: NodeKind -> [String] -> [String]
withOptions k options = filter (\o -> name o `notElem` map name options) (defaults k) <> options
  where
    name = takeWhile (/= '=')

-- | Whether the programs of this run have a loopback interface of
-- their own, as in the sandbox of a Nix build, which the check of the
-- flake says by setting @HASKOIN_TEST_PRIVATE_LOOPBACK@: there a test may
-- use a fixed port, such as the default port of a node. Elsewhere the
-- programs share the ports of the machine with every other.
privateLoopback :: IO Bool
privateLoopback = (== Just "1") <$> lookupEnv "HASKOIN_TEST_PRIVATE_LOOPBACK"

-- | A password made at random: 16 bytes of @\/dev\/urandom@ in hex.
newSecret :: IO String
newSecret = withBinaryFile "/dev/urandom" ReadMode $ \h -> T.unpack . encodeHex <$> B.hGet h 16

-------------------------------------------------------------------------------
-- Calls
-------------------------------------------------------------------------------

-- | An error that the node gave for a call: the method, and the error.
data RpcError = RpcError !Text !Value
  deriving (Show)

instance Exception RpcError

-- | The RPC of a node, as the clients of the library take it.
rpcConfig :: Node -> RpcConfig
rpcConfig n =
  RpcConfig
    { endpoint = TcpEndpoint "127.0.0.1" n.rpcPort,
      credentials = UserPassword "test" (password (T.pack n.secret))
    }

-- | Call a method of the node, and give its result.
rpc :: Node -> Text -> [Value] -> IO Value
rpc node = call node "/"

-- | Call a method of a wallet of the node, and give its result.
walletRpc :: Node -> Text -> Text -> [Value] -> IO Value
walletRpc node wallet = call node ("/wallet/" <> wallet)

-- | One JSON-RPC call, as one request of HTTP 1.1 with @Connection: close@
-- on a connection of its own, its answer read by 'exchange'. A call of a
-- wallet goes to @\/wallet\/NAME@.
call :: Node -> Text -> Text -> [Value] -> IO Value
call node path method params = do
  body <- exchange node.rpcPort request
  case eitherDecodeStrict @Value body of
    Left e -> fail (show node.kind <> " gave no JSON for " <> T.unpack method <> ": " <> e)
    Right v -> case (member "error" v, member "result" v) of
      (Just Null, Just r) -> return r
      (Just e, _) -> throwIO (RpcError method e)
      _ -> fail (show node.kind <> " gave no result for " <> T.unpack method)
  where
    payload =
      BL.toStrict . encode $
        object ["jsonrpc" .= ("1.0" :: Text), "id" .= ("test" :: Text), "method" .= method, "params" .= params]
    authorization = "Basic " <> convertToBase Base64 ("test:" <> C.pack node.secret)
    request =
      mconcat
        [ "POST " <> encodeUtf8 path <> " HTTP/1.1\r\n",
          "Host: localhost\r\n",
          "Connection: close\r\n",
          "Authorization: " <> authorization <> "\r\n",
          "Content-Type: application/json\r\n",
          "Content-Length: " <> C.pack (show (B.length payload)) <> "\r\n",
          "\r\n",
          payload
        ]

-- | Send a request to the node on a connection of its own, and give the body
-- of its answer, read by its @Content-Length@ as the library reads it
-- ("RpcHttp"): the node answers an error with a status that is not 200 and
-- the error in the body, so only the body is kept. An answer cut short or
-- not of HTTP is a failure.
exchange :: Int -> ByteString -> IO ByteString
exchange port request =
  bracket (socket AF_INET Stream defaultProtocol) close $ \s -> do
    connect s (SockAddrInet (fromIntegral port) (tupleToHostAddress (127, 0, 0, 1)))
    sendAll s request
    readAnswer (recv s 65536) >>= \case
      Right (HttpAnswer _ body) -> return body
      Left e -> fail ("The node gave no answer: " <> show e)

-- | The field of an object that a call gave, or a failure that names it.
at :: Text -> Value -> IO Value
at k v = maybe (fail ("No field " <> T.unpack k <> " in " <> show v)) return (member k v)

-- | The field of an object, if the value is an object that has it.
member :: Text -> Value -> Maybe Value
member k = parseMaybe (withObject "an object" (.: k))

-- | The text field of an object that a call gave.
textAt :: Text -> Value -> IO Text
textAt k v =
  at k v >>= \case
    String t -> return t
    other -> fail ("The field " <> T.unpack k <> " is not text: " <> show other)
