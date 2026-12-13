{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}

-- | The regtest nodes of the tests, Bitcoin Core and Bitcoin Cash Node,
-- which check the library against the nodes themselves: Bitcoin Core makes
-- and checks what the library signs, and the clients of the RPC and ZeroMQ
-- interfaces talk to both.
--
-- A node runs one of two ways, chosen once for the whole run by
-- [podman-test](https://github.com/jprupp/podman-test)'s "Test.Backend":
--
-- * __Plain processes__, when @HASKOIN_TEST_BITCOIND@ and
--   @HASKOIN_TEST_BCHN@ hold the full paths of the two programs, as the
--   check of the flake (@nix build .#checks.x86_64-linux.default@) and its
--   development shell set them: the node runs in a private folder of its
--   own ("Test.Process"), its RPC on a port of the loopback interface that
--   the system hands out, its ZeroMQ on a Unix socket of the folder and on
--   another free port. Each program must say the release that the tests
--   expect ('release').
--
-- * __Podman__, when neither is set, as from Stack: each node is a pod of
--   its own ("Test.Podman") that runs the program of this package's flake,
--   @packages.SYSTEM.bitcoind@ or @packages.SYSTEM.bitcoin-cash-node@,
--   which Nix fetches once into a volume of Podman from the binary caches
--   that the flake names, and never builds ('BuildsRefused'). Its RPC and
--   its ZeroMQ on TCP are published on ports of @127.0.0.1@ that Podman
--   picks; its ZeroMQ on a Unix socket is a socket of the pod. The pod has
--   no network beyond.
--
-- Some set and some not is an error, and so is neither with no Podman: the
-- tests fail and say why, rather than wait.
--
-- Either way, a relay of the test makes the RPC also available on a Unix
-- socket of a folder open to the user alone ('rpcSocket'), for the tests of
-- the clients over a Unix socket. The RPC user @test@ has a password made at random for the
-- node, which is in a file of configuration open to the user alone, never
-- on a command line nor in a log. A node is ready when it says @Done
-- loading@, which both nodes print once their RPC answers.
--
-- This module is part of the test suite only, not of the library: the
-- library must not depend on podman-test.
module Nodes
  ( -- * Running a node
    NodeKind (..),
    Node (..),
    Where (..),
    withNode,
    aroundNode,
    aroundNodeWith,
    aroundNodeWhere,
    release,

    -- * The programs, for a test that runs them its own way
    Programs (..),
    nodePrograms,
    privateLoopback,
    freePort,

    -- * Calls
    RpcError (..),
    rpc,
    walletRpc,
    rpcConfig,
    rpcConfigUnix,
    at,
    textAt,
  )
where

import Control.Concurrent (forkIO, killThread)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Exception (Exception, SomeException, bracket, catch, evaluate, finally, throwIO)
import Control.Lens ((^?))
import Control.Monad (forM_, forever, unless)
import Crypto.Hash (Digest, SHA256, hash)
import Data.Aeson (Value (..), eitherDecodeStrict, encode, object, (.=))
import Data.Aeson.Key qualified as Key
import Data.Aeson.Lens (key)
import Data.Base64.Types (extractBase64)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Base64 (encodeBase64')
import Data.ByteString.Char8 qualified as C
import Data.ByteString.Lazy qualified as BL
import Data.List (isInfixOf)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.Rpc (Credentials (..), RpcConfig (..), password)
import Haskoin.Bitcoind.Rpc.Answers (NodeKind (..))
import Haskoin.Util.Helpers (encodeHex)
import Network.Socket (Family (AF_INET, AF_UNIX), SockAddr (SockAddrInet, SockAddrUnix), SocketType (Stream), accept, bind, close, defaultProtocol, getSocketName, listen, socket, tupleToHostAddress)
import Network.Socket.ByteString (recv, sendAll)
import RpcHttp (HttpAnswer (..), readAnswer)
import System.Directory (XdgDirectory (XdgCache), createDirectoryIfMissing, doesFileExist, getXdgDirectory, renameFile)
import System.Environment (getEnvironment, lookupEnv)
import System.FilePath (takeDirectory, (</>))
import System.IO (IOMode (ReadMode), hClose, hPutStr, withBinaryFile)
import System.IO.Temp (withSystemTempDirectory)
import System.IO.Unsafe (unsafePerformIO)
import System.Info (arch)
import System.Posix.Files (setFileMode)
import System.Posix.IO (OpenFileFlags (..), OpenMode (WriteOnly), defaultFileFlags, fdToHandle, openFd)
import System.Process (CreateProcess (..), StdStream (..), proc, readCreateProcessWithExitCode)
import Test.Address (Address (..), connectTo)
import Test.Backend (Backend (..), chooseBackend)
import Test.Hspec (Spec, SpecWith, aroundAll)
import Test.Podman
  ( Builds (..),
    ContainerSpec (..),
    Endpoint (..),
    FlakeProgram (..),
    Image (..),
    PodSpec (..),
    Readiness (..),
    address,
    container,
    flakeProgram,
    pod,
    socketInside,
    withPod,
  )
import Test.Podman qualified as P
import Test.Podman.Flake (realise)
import Test.Process
  ( Listen (..),
    Place (..),
    Program (..),
    Ready (..),
    VersionCheck (..),
    inFolder,
    program,
    programPlace,
    versionSays,
    withProgram,
  )

-- | A node that runs, as the tests reach it.
data Node = Node
  { kind :: !NodeKind,
    -- | its RPC, on a TCP port of @127.0.0.1@
    rpcAddress :: !Address,
    -- | its RPC on a Unix socket of a folder open to the user alone, which
    -- a relay of the test makes from the socket to the TCP port, as long as
    -- the node runs: neither node serves RPC on a Unix socket itself
    rpcSocket :: !FilePath,
    -- | the password of its RPC user @test@, made for this node: never to
    -- be shown
    secret :: !String,
    -- | where it publishes over ZeroMQ on TCP, if it was told to
    zmqTcp :: !Address,
    -- | the Unix socket where it publishes over ZeroMQ, if it was told to
    zmqSocket :: !FilePath,
    -- | the same two places, as the node itself names them
    seen :: !Where
  }

-- | The places where a node may publish over ZeroMQ, as the node names
-- them in its options: for the options of a test ('aroundNodeWhere').
data Where = Where
  { -- | a TCP address, @tcp:\/\/HOST:PORT@
    tcp :: !String,
    -- | the path of a Unix socket
    socketPath :: !FilePath
  }
  deriving (Eq, Show)

-- | The release of a node that the tests expect.
release :: NodeKind -> String
release = \case
  BitcoinCore -> "32.1"
  BitcoinCashNode -> "29.2.0"

-- | The variable that holds the full path of a node's @bitcoind@.
variable :: NodeKind -> String
variable = \case
  BitcoinCore -> "HASKOIN_TEST_BITCOIND"
  BitcoinCashNode -> "HASKOIN_TEST_BCHN"

-- | What a node says when asked its version: @v32.1.0@ for 32.1.
versionText :: NodeKind -> String
versionText k = "v" <> threeParts (release k)
  where
    threeParts v = if length (filter (== '.') v) == 1 then v <> ".0" else v

-- | The check of a node's version, as "Test.Process" makes it.
versionCheck :: NodeKind -> VersionCheck
versionCheck k = AskVersion ["--version"] (versionText k)

-- | The way the nodes run, chosen once for the whole run.
chosen :: IO Backend
chosen = evaluate chosenOnce

chosenOnce :: Backend
chosenOnce = unsafePerformIO (chooseBackend (map variable [BitcoinCore, BitcoinCashNode]))
{-# NOINLINE chosenOnce #-}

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
withNode k options go = do
  s <- newSecret
  chosen >>= \case
    Processes paths -> case Map.lookup (variable k) paths of
      Nothing -> fail ("No path for " <> variable k)
      Just path -> do
        zmqPort <- freePort
        let seenFrom place =
              Where
                { tcp = "tcp://127.0.0.1:" <> show zmqPort,
                  socketPath = inFolder place "zmq"
                }
        withProgram (nodeProgram k s path (options . seenFrom)) $ \r -> do
          let place = programPlace r
          withRelay place.address $ \sock -> go
            Node
              { kind = k,
                rpcAddress = place.address,
                rpcSocket = sock,
                secret = s,
                zmqTcp = TcpPort "127.0.0.1" zmqPort,
                zmqSocket = inFolder place "zmq",
                seen = seenFrom place
              }
    Containers -> do
      flake <- flakeFolder
      withSystemTempDirectory "node-secret" $ \dir -> do
        setFileMode dir 0o700
        let conf = dir </> "node.conf"
            inside = Where {tcp = "tcp://0.0.0.0:28332", socketPath = socketInside "zmq"}
        private conf (confText s)
        withPod (nodePod k flake conf (options inside)) $ \p ->
          withRelay (address p "rpc") $ \sock -> go
            Node
              { kind = k,
                rpcAddress = address p "rpc",
                rpcSocket = sock,
                secret = s,
                zmqTcp = address p "zmqtcp",
                zmqSocket = case address p "zmq" of
                  UnixSocket path -> path
                  other -> error ("The socket of ZeroMQ is not a socket: " <> show other),
                seen = inside
              }

-- | A relay from a Unix socket to a TCP address, for the action: the
-- socket is in a folder of its own that only the user may enter, and the
-- relay, with the connections that it serves, ends with the action. Each
-- connection of the socket is a connection of its own to the address, and
-- ends when either side closes.
withRelay :: Address -> (FilePath -> IO a) -> IO a
withRelay target act = withSystemTempDirectory "rpc" $ \dir -> do
  setFileMode dir 0o700
  let path = dir </> "rpc.sock"
  bracket (socket AF_UNIX Stream defaultProtocol) close $ \listener -> do
    bind listener (SockAddrUnix path)
    listen listener 16
    bracket (forkIO (forever (accept listener >>= forkIO . serve . fst))) killThread (const (act path))
  where
    serve client = (relay `finally` close client) `catch` \(_ :: SomeException) -> return ()
      where
        relay = bracket (connectTo target) close $ \upstream -> do
          done <- newEmptyMVar
          let pipe from to = (forward from to `catch` \(_ :: SomeException) -> return ()) `finally` putMVar done ()
          a <- forkIO (pipe client upstream)
          b <- forkIO (pipe upstream client)
          takeMVar done `finally` (killThread a >> killThread b)
    forward from to = do
      bytes <- recv from 65536
      unless (B.null bytes) (sendAll to bytes >> forward from to)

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

-- | The file of configuration of a node, with the password of its user.
-- Both nodes read @rpcuser@ and @rpcpassword@ outside a section on every
-- network.
confText :: String -> String
confText s = unlines ["rpcuser=test", "rpcpassword=" <> s]

-- | A node as a plain process: in its folder, with its file of
-- configuration there, open to the user alone, and its RPC on a port of
-- the loopback that it is given ('ListenOnLoopback'), since neither node
-- serves RPC on a Unix socket. Both say "Unable to bind any endpoint for
-- RPC server" when the port is taken, and are started again on another.
nodeProgram :: NodeKind -> String -> FilePath -> (Place -> [String]) -> Program
nodeProgram k s path options =
  (program name path (versionCheck k))
    { listen = ListenOnLoopback,
      files = const [("node.conf", confText s)],
      arguments = \place -> case place.address of
        TcpPort _ port ->
          [ "-datadir=" <> place.folder,
            "-conf=" <> inFolder place "node.conf",
            "-rpcbind=127.0.0.1:" <> show port,
            "-rpcallowip=127.0.0.1",
            "-rpcport=" <> show port
          ]
            <> withOptions k (options place)
        UnixSocket _ -> error "A node is started on a port of the loopback interface",
      ready = ReadyOnLine "Done loading",
      readyWithin = 120,
      portTaken = isInfixOf "Unable to bind any endpoint for RPC server"
    }
  where
    name = case k of
      BitcoinCore -> "bitcoin-core"
      BitcoinCashNode -> "bitcoin-cash-node"

-- | The pod of a node: its chain in memory, its file of configuration
-- mounted read-only, its RPC and ZeroMQ on TCP published, and its ZeroMQ
-- socket in the folder of the pod's sockets. The node runs as root of the
-- container, which is the user of the tests on this machine, and so reads
-- the file, which is open to that user alone.
nodePod :: NodeKind -> FilePath -> FilePath -> [String] -> PodSpec
nodePod k flake conf options =
  (pod name [c])
    { P.ready = [LogLine "bitcoind" "Done loading"],
      P.readyWithin = 120
    }
  where
    name = case k of
      BitcoinCore -> "bitcoin-core"
      BitcoinCashNode -> "bitcoin-cash-node"
    c =
      (container "bitcoind" (Flake (nodeFlakeProgram k flake)))
        { options = ["--user", "0:0", "--volume", conf <> ":/secret/node.conf:ro,z"],
          memory = Just "1g",
          tmpfs = [("/chain", "512m")],
          command =
            [ "-datadir=/chain",
              "-conf=/secret/node.conf",
              "-rpcbind=0.0.0.0",
              "-rpcallowip=0.0.0.0/0",
              "-rpcport=18443"
            ]
              <> withOptions k options,
          endpoints = [Published "rpc" 18443, Published "zmqtcp" 28332, Native "zmq"]
        }

-- | The program of a node in this package's flake, which Nix may not build:
-- the binary cache of the flake has it.
nodeFlakeProgram :: NodeKind -> FilePath -> FlakeProgram
nodeFlakeProgram k flake = (flakeProgram flake ("packages." <> system <> "." <> attribute) "bin/bitcoind") {builds = BuildsRefused}
  where
    system = arch <> "-linux"
    attribute = case k of
      BitcoinCore -> "bitcoind"
      BitcoinCashNode -> "bitcoin-cash-node"

-- | Where the programs of a node are, for a test that runs @bitcoind@ and
-- @bitcoin-cli@ its own way ("Haskoin.Bitcoind.LocalNodes").
data Programs
  = -- | in this folder of this machine, as plain processes; the program has
    -- said the release that the tests expect
    OnThisMachine !FilePath
  | -- | in this folder of the volume of Nix of podman-test, for a container
    -- of "Test.Podman.Image"'s @flakeBase@ that mounts the volume on @\/nix@
    InVolume !FilePath

-- | The folder of a node's programs, as the nodes run in this run.
nodePrograms :: NodeKind -> IO Programs
nodePrograms k =
  chosen >>= \case
    Processes paths -> case Map.lookup (variable k) paths of
      Nothing -> fail ("No path for " <> variable k)
      Just path -> do
        -- a home of its own: Bitcoin Core makes the folders of its home
        -- even to say its version, and the home of a Nix build is not
        -- there
        (_, out, err) <- withSystemTempDirectory "node-version" $ \home -> do
          inherited <- getEnvironment
          let env' = ("HOME", home) : filter ((/= "HOME") . fst) inherited
          readCreateProcessWithExitCode (proc path ["--version"]) {env = Just env', std_in = NoStream} ""
        unless (versionSays (versionText k) (out <> err)) $
          fail (path <> " is not release " <> release k <> " of " <> show k <> ": " <> take 300 (out <> err))
        return (OnThisMachine (takeDirectory path))
    Containers -> do
      flake <- flakeFolder
      InVolume . takeDirectory <$> realise (nodeFlakeProgram k flake)

-- | Whether the plain processes of this run have a loopback interface of
-- their own, as in the sandbox of a Nix build, which the check of the
-- flake says by setting @HASKOIN_TEST_PRIVATE_LOOPBACK@: there a test may
-- use a fixed port, such as the default port of a node. Elsewhere the
-- processes share the ports of the machine with every other program.
privateLoopback :: IO Bool
privateLoopback = (== Just "1") <$> lookupEnv "HASKOIN_TEST_PRIVATE_LOOPBACK"

-- | A port of the loopback interface that nothing has now: the one that the
-- system gives to a socket bound to port 0. Another program may take it
-- before the node does, which then fails to start: a rare failure, never a
-- wrong result.
freePort :: IO Int
freePort = do
  s <- socket AF_INET Stream defaultProtocol
  a <- (bind s (SockAddrInet 0 (tupleToHostAddress (127, 0, 0, 1))) >> getSocketName s) `finally` close s
  case a of
    SockAddrInet port _ -> return (fromIntegral port)
    other -> fail ("The system gave no port: " <> show other)

-- | The flake of the nodes for Podman: a copy of the files of this
-- package's flake that its nodes need, in a folder of the cache of this
-- user named after their hash, so that the folder that Podman mounts and
-- labels is small, and is made once for each version of the files. The
-- tests run from the folder of the package, as Stack and Cabal run them.
flakeFolder :: IO FilePath
flakeFolder = do
  contents <- mapM (\f -> (,) f <$> B.readFile f) flakeFiles
  let digest = hash (B.concat (concatMap (\(f, b) -> [C.pack f, "\0", b, "\0"]) contents)) :: Digest SHA256
      tag = take 16 (show digest)
  cache <- getXdgDirectory XdgCache "haskoin-core-tests"
  let dir = cache </> ("flake-" <> tag)
  forM_ contents $ \(f, bytes) -> do
    let target = dir </> f
    there <- doesFileExist target
    unless there $ do
      createDirectoryIfMissing True (takeDirectory target)
      -- written whole under another name first: test processes that run
      -- at once may write the same file
      let partial = target <> ".partial-" <> tag
      B.writeFile partial bytes
      renameFile partial target
  return dir

-- | The files of the flake that the nodes need.
flakeFiles :: [FilePath]
flakeFiles = ["flake.nix", "flake.lock", "nix/bitcoind.nix", "nix/bitcoin-cash-node.nix"]

-- | A password made at random: 16 bytes of @\/dev\/urandom@ in hex.
newSecret :: IO String
newSecret = withBinaryFile "/dev/urandom" ReadMode $ \h -> T.unpack . encodeHex <$> B.hGet h 16

-- | Write a file that only the user may read.
private :: FilePath -> String -> IO ()
private path text = do
  fd <- openFd path WriteOnly defaultFileFlags {creat = Just 0o600, trunc = True}
  h <- fdToHandle fd
  (setFileMode path 0o600 >> hPutStr h text) `finally` hClose h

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
    { endpoint = case n.rpcAddress of
        TcpPort host port -> TcpEndpoint host port
        UnixSocket path -> UnixEndpoint path,
      credentials = UserPassword "test" (password (T.pack n.secret))
    }

-- | The RPC of a node on its Unix socket, through the relay.
rpcConfigUnix :: Node -> RpcConfig
rpcConfigUnix n = (rpcConfig n) {endpoint = UnixEndpoint n.rpcSocket}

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
  body <- exchange node.rpcAddress request
  case eitherDecodeStrict @Value body of
    Left e -> fail (show node.kind <> " gave no JSON for " <> T.unpack method <> ": " <> e)
    Right v -> case (v ^? key "error", v ^? key "result") of
      (Just Null, Just r) -> return r
      (Just e, _) -> throwIO (RpcError method e)
      _ -> fail (show node.kind <> " gave no result for " <> T.unpack method)
  where
    payload =
      BL.toStrict . encode $
        object ["jsonrpc" .= ("1.0" :: Text), "id" .= ("test" :: Text), "method" .= method, "params" .= params]
    authorization = "Basic " <> extractBase64 (encodeBase64' ("test:" <> C.pack node.secret))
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
exchange :: Address -> ByteString -> IO ByteString
exchange addr request =
  bracket (connectTo addr) close $ \s -> do
    sendAll s request
    readAnswer (recv s 65536) >>= \case
      Right (HttpAnswer _ body) -> return body
      Left e -> fail ("The node gave no answer: " <> show e)

-- | The field of an object that a call gave, or a failure that names it.
at :: Text -> Value -> IO Value
at k v = maybe (fail ("No field " <> T.unpack k <> " in " <> show v)) return (v ^? key (Key.fromText k))

-- | The text field of an object that a call gave.
textAt :: Text -> Value -> IO Text
textAt k v =
  at k v >>= \case
    String t -> return t
    other -> fail ("The field " <> T.unpack k <> " is not text: " <> show other)
