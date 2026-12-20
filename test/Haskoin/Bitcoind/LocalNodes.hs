{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}

-- | The search for a local node checked against the nodes themselves,
-- shared by the specs of Bitcoin Core and Bitcoin Cash Node: homes made in
-- a temporary folder, each with a @.bitcoin@ that exercises rules of the
-- files, are resolved by "Haskoin.Bitcoind.Local", and then one node is
-- started for each home, with that @HOME@ and no argument but what the
-- resolution says that @bitcoin-cli@ takes. The examples check
-- that the node listens where the resolution says and takes its
-- credentials, that the node's own @bitcoin-cli@ succeeds exactly where
-- the probe finds the node, the outcomes of the probe, and the sockets of
-- ZeroMQ that the nodes list.
--
-- Bitcoin Cash Node gets only the homes and the examples where the nodes
-- read their files differently and "Haskoin.Bitcoind.Local" has a rule
-- for each ('everyNodeHomes'): sections, an included file, a negation, a
-- @rpcconnect@ that it refuses, the defaults and its topics of ZeroMQ.
-- The rest (a @datadir@, a node elsewhere or stopped, wrong credentials,
-- an unreadable cookie, a node of the other chain, the advice of a node
-- that publishes nothing) is the same code on both nodes, so it runs on
-- Bitcoin Core alone.
--
-- The nodes run as "Nodes" runs them. As plain processes (under Nix), each
-- is a program of "Testbed.Process" with its home as @HOME@, started one after
-- the other. In Podman, they share one container of the volume of Nix that
-- holds their programs, whose folder is the temporary folder at the same
-- path, so that the spec costs the start of one pod.
--
-- Each home listens on a port that the system hands out, written into its
-- files, so that runs at once never meet. The home without a file listens
-- on the default port of its node, which is fixed: in Podman it is a port
-- of the pod, and under the check of the flake a port of the sandbox's own
-- loopback ('privateLoopback'); in a development shell, whose processes
-- share the ports of the machine, its node and @bitcoin-cli@ are given
-- another port, and the examples reach it there. Podman publishes only
-- what listens on every address of the container, so there each node is
-- also told to listen on every address (@-rpcbind=0.0.0.0:PORT@), which
-- the resolution, reading only files, never sees.
module Haskoin.Bitcoind.LocalNodes
  ( Flavor (..),
    localNodesSpec,
  )
where

import Control.Exception (Exception, IOException, SomeException, throwIO, try)
import Control.Monad (forM, forM_, replicateM)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.List (isInfixOf, nub)
import Data.Map.Strict qualified as Map
import Data.Text qualified as T
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.Local
import Haskoin.Bitcoind.Rpc
import Haskoin.Bitcoind.Zmq (Topic (..), ZmqEvent (..), allTopics, nodeZmqOption, zmqConnect)
import Haskoin.Bitcoind.Zmq.Discover
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Network.Data (Network)
import Nodes (Programs (..), freePort, nodePrograms, privateLoopback)
import Numeric (readHex)
import System.Directory (createDirectoryIfMissing, doesFileExist, emptyPermissions, setPermissions)
import System.Environment (getEnvironment)
import System.Exit (ExitCode (..))
import System.FilePath ((</>))
import System.IO.Temp (withSystemTempDirectory)
import System.Process (CreateProcess (..), StdStream (..), proc, readCreateProcessWithExitCode)
import Test.Hspec
import Testbed.Address (Address (..))
import Testbed.Container
  ( ContainerSpec (..),
    Image (..),
    Readiness (..),
    address,
    container,
    containerGroup,
    exec,
    withGroup,
  )
import Testbed.Container qualified as P
import Testbed.Container.Flake (nixVolume)
import Testbed.Container.Image (flakeBase)
import Testbed.Process (Listen (..), Process (..), ProcessError (..), Ready (..), VersionCheck (..), process, withProcess)

-- | What differs between the nodes for these examples.
data Flavor n = Flavor
  { kind :: !NodeKind,
    net :: !(Network n),
    -- | the short name of the pod
    groupName :: !String
  }

-- | A home of the examples: its name, the files of its @.bitcoin@ (paths
-- relative to it, with @ROOT@ replaced by the temporary folder), the
-- arguments of its node besides the network, and whether a node is
-- started for it.
data Home = Home
  { name :: !String,
    files :: ![(FilePath, ByteString)],
    extra :: ![String],
    started :: !Bool
  }

-- | The homes of a node: all of them on Bitcoin Core, those of
-- 'everyNodeHomes' on Bitcoin Cash Node.
homes :: NodeKind -> FilePath -> Ports -> [Home]
homes kind root ports = case kind of
  BitcoinCore -> allHomes kind root ports
  BitcoinCashNode -> filter (\h -> h.name `elem` everyNodeHomes) (allHomes kind root ports)

-- | The ports of the homes, by name: that of the RPC of each home as its
-- file says, @override-arg@ for the port of the argument of @override@,
-- and @zmq@ for ZeroMQ on TCP. Each was free when the spec started.
type Ports = Map.Map String Int

-- | The names of 'Ports'.
portNames :: [String]
portNames =
  [ "sections",
    "include",
    "negated",
    "connect",
    "datadir",
    "outside",
    "override",
    "override-arg",
    "wrongpass",
    "locked",
    "stopped",
    "zmq"
  ]

-- | A port of 'Ports', which must be there.
portOf :: Ports -> String -> Int
portOf ports n = case Map.lookup n ports of
  Just p -> p
  Nothing -> error ("No port named " <> n)

-- | Free ports for every name of 'portNames', all different.
freePorts :: IO Ports
freePorts = do
  ps <- replicateM (length portNames) freePort
  if length (nub ps) == length ps then return (Map.fromList (zip portNames ps)) else freePorts

-- | The default port of the RPC of both nodes on regtest.
defaultPort :: Int
defaultPort = 18443

-- | The homes that every node gets: those where the nodes read their
-- files differently, and the resolution with them.
everyNodeHomes :: [String]
everyNodeHomes = ["sections", "include", "negated", "connect", "default"]

-- | Every home, for a node. Each runs its RPC on a port of its own.
allHomes :: NodeKind -> FilePath -> Ports -> [Home]
allHomes kind root ports =
  [ -- a section, an option outside it that main only takes, a user and a
    -- password with odd characters, and every topic of ZeroMQ on TCP
    Home
      "sections"
      [ ( "bitcoin.conf",
          C.unlines $
            [ "# a node of the tests",
              "regtest=1",
              "rpcuser = nobody   # the default section, below the network's",
              "[main]",
              "rpcport=18599",
              "[regtest]",
              "rpcport=" <> port "sections",
              "rpcuser=alice",
              "rpcpassword=p@ss w=rd!\"'$\\"
            ]
              <> ["zmqpub" <> C.pack (topic t) <> "=tcp://127.0.0.1:" <> port "zmq" | t <- allTopics kind]
        )
      ]
      []
      True,
    -- the network and the port chosen in an included file, a relative
    -- cookie file, and one topic on a Unix socket
    Home
      "include"
      [ ("bitcoin.conf", "includeconf=extra.conf\nrpccookiefile=my.cookie\n"),
        ( "extra.conf",
          C.unlines
            [ "regtest=1",
              "[regtest]",
              "rpcport=" <> port "include",
              "zmqpubhashblock=" <> C.pack (T.unpack (nodeZmqOption kind (UnixEndpoint (zmqSocket root))))
            ]
        )
      ]
      []
      True,
    -- a negated password, which both nodes read as the password 0
    Home
      "negated"
      [ ( "bitcoin.conf",
          C.unlines
            [ "regtest=1",
              "rpcuser=bob",
              "rpcpassword=secret",
              "norpcpassword=1",
              "[regtest]",
              "rpcport=" <> port "negated"
            ]
        )
      ]
      []
      True,
    -- the port of rpcconnect, with rpcbind in its section: Core reads it,
    -- Bitcoin Cash Node refuses rpcconnect in its file
    Home
      "connect"
      [ ( "bitcoin.conf",
          C.unlines
            [ "regtest=1",
              "rpcconnect=127.0.0.1:" <> port "connect",
              "[regtest]",
              "rpcbind=127.0.0.1:" <> port "connect",
              "rpcallowip=127.0.0.1"
            ]
        )
      ]
      []
      True,
    -- datadir= and blocksdir=
    Home
      "datadir"
      [ ( "bitcoin.conf",
          C.unlines
            [ "regtest=1",
              "datadir=" <> C.pack (root </> "elsewhere"),
              "blocksdir=" <> C.pack (root </> "blocks"),
              "[regtest]",
              "rpcport=" <> port "datadir"
            ]
        )
      ]
      []
      True,
    -- no file: the defaults, with the argument of the network
    Home "default" [] [] True,
    -- rpcport outside its section, which the node refuses on regtest
    Home "outside" [("bitcoin.conf", "rpcport=" <> port "outside" <> "\n")] [] True,
    -- a node started with another port than its file says
    Home
      "override"
      [("bitcoin.conf", "regtest=1\n[regtest]\nrpcport=" <> port "override" <> "\n")]
      ["-rpcport=" <> show (portOf ports "override-arg")]
      True,
    -- a node started with another password than its file says
    Home
      "wrongpass"
      [("bitcoin.conf", "regtest=1\nrpcuser=u\nrpcpassword=right\n[regtest]\nrpcport=" <> port "wrongpass" <> "\n")]
      ["-rpcpassword=other"]
      True,
    -- a node whose cookie the example makes unreadable
    Home "locked" [("bitcoin.conf", "regtest=1\n[regtest]\nrpcport=" <> port "locked" <> "\n")] [] True,
    -- no node
    Home "stopped" [("bitcoin.conf", "regtest=1\n[regtest]\nrpcport=" <> port "stopped" <> "\n")] [] False
  ]
  where
    port = C.pack . show . portOf ports
    topic t = case t of
      HashBlock -> "hashblock"
      HashTx -> "hashtx"
      RawBlock -> "rawblock"
      RawTx -> "rawtx"
      Sequence -> "sequence"
      HashDs -> "hashds"
      RawDs -> "rawds"

-- | The Unix socket where the home @include@ publishes.
zmqSocket :: FilePath -> FilePath
zmqSocket root = root </> "zmq.sock"

-- | What the examples are given: the temporary folder, the resolution of
-- each home, the flavor, the ports of the homes, and how the examples
-- reach the nodes, wherever they run.
data World n = World
  { root :: !FilePath,
    found :: !(Map.Map String (Either ConfigError LocalNode)),
    flavor :: !(Flavor n),
    ports :: !Ports,
    -- | where the examples reach a port of the RPC that a resolution
    -- names: the port of the pod in Podman, another port for the default
    -- one in a development shell, the port itself otherwise
    reach :: !(Int -> Endpoint),
    -- | run the node's own @bitcoin-cli@ of each home, with that @HOME@ and
    -- these arguments, and say whether it succeeds
    cli :: !([(String, [String])] -> IO (Map.Map String Bool)),
    -- | the ports that something listens on, on IPv4, where the nodes run
    listening :: !(IO [Int])
  }

-- | The environment of a home.
envOf :: FilePath -> String -> Environment
envOf root n = Environment {home = Just (root </> n), workingDirectory = root, platform = Unix}

-- | The examples of a node.
localNodesSpec :: (KnownNetwork n) => Flavor n -> Spec
localNodesSpec flavor =
  aroundAll (withWorld flavor) $ case flavor.kind of
    BitcoinCore -> everyNodeExamples >> sameOnEveryNodeExamples
    BitcoinCashNode -> everyNodeExamples

-- | Make the homes, resolve them, and run their nodes for the examples.
withWorld :: Flavor n -> (World n -> IO ()) -> IO ()
withWorld flavor test = withSystemTempDirectory "haskoin-local" $ \root -> do
  ports <- freePorts
  let hs = homes flavor.kind root ports
      want = NodeNetwork flavor.kind Regtest
  createDirectoryIfMissing True (root </> "logs")
  createDirectoryIfMissing True (root </> "elsewhere")
  createDirectoryIfMissing True (root </> "blocks")
  found <- fmap Map.fromList . forM hs $ \h -> do
    createDirectoryIfMissing True (root </> h.name </> ".bitcoin")
    forM_ h.files $ \(f, bytes) -> B.writeFile (root </> h.name </> ".bitcoin" </> f) bytes
    (,) h.name <$> findLocalNode (envOf root h.name) want
  let running = filter (.started) hs
      -- the port where the node of a home listens
      listensOn :: Home -> Int
      listensOn h
        | h.name == "default" = defaultPort
        | h.name == "override" = portOf ports "override-arg"
        | otherwise = portOf ports h.name
      small = ["-listen=0", "-dbcache=4", "-maxmempool=5", "-par=1", "-rpcthreads=2"]
      world reach cli listening = World {root, found, flavor, ports, reach, cli, listening}
  nodePrograms flavor.kind >>= \case
    OnThisMachine dir -> do
      private <- privateLoopback
      -- the default port is the machine's own outside the sandbox: the
      -- default node and its bitcoin-cli take another
      moved <- if private then return Nothing else Just <$> freePort
      let movedArgs n = case moved of
            Just m | n == "default" -> ["-rpcport=" <> show m]
            _ -> []
          reach p = case moved of
            Just m | p == defaultPort -> TcpEndpoint "127.0.0.1" m
            _ -> TcpEndpoint "127.0.0.1" p
          node h =
            (process ("node-" <> h.name) (dir </> "bitcoind") NoVersionCheck)
              { listen = ListenOnSocket "unused",
                arguments =
                  const (argumentsOf found want h <> h.extra <> movedArgs h.name <> ["-printtoconsole"] <> small),
                environment = const [("HOME", root </> h.name)],
                ready = ReadyOnLine "Done loading",
                readyWithin = 120
              }
          -- one node after the other; a node that refuses its file ends,
          -- and its words are kept where the example reads them
          startAll [] =
            test
              (world reach (cliHere (dir </> "bitcoin-cli") root movedArgs) (listeningOn (readFile "/proc/net/tcp")))
          startAll (h : rest)
            | h.name `elem` refusing flavor.kind = do
                r <- try @ProcessError (withProcess (node h) (const (return ())))
                writeFile (root </> "logs" </> (h.name <> ".err")) $ case r of
                  Left (EndedEarly _ _ ls) -> unlines ls
                  Left e -> show e
                  Right () -> "the node started"
                startAll rest
            | otherwise = withProcess (node h) (const (startAll rest))
      startAll running
    InVolume dir -> do
      let launch :: Home -> String
          launch h =
            unwords $
              ["HOME=" <> root </> h.name, dir </> "bitcoind"]
                <> argumentsOf found want h
                <> h.extra
                -- Podman publishes only what listens on every address
                <> [ "-rpcbind=0.0.0.0:" <> show (listensOn h),
                     "-rpcallowip=0.0.0.0/0",
                     "-printtoconsole=0",
                     "-debuglogfile=" <> logOf root h.name
                   ]
                <> small
                <> ["2>" <> root </> "logs" </> (h.name <> ".err"), "&"]
          script = unwords (map launch running) <> " wait"
          loaded p = do
            let waited = [logOf root h.name | h <- running, h.name `notElem` refusing flavor.kind]
            -- grep -l names each log that has the line, and fails while one
            -- has not
            r <- try @SomeException (exec p "nodes" (["grep", "-l", "init message: Done loading"] <> waited))
            return (either (const False) ((== length waited) . length . lines) r)
          spec' =
            ( containerGroup
                flavor.groupName
                [ (container "nodes" (Registry flakeBase))
                    { entrypoint = Just "sh",
                      command = ["-c", script],
                      memory = Just "2g",
                      options =
                        [ "--user",
                          "0:0",
                          "--volume",
                          nixVolume <> ":/nix:ro",
                          "--volume",
                          root <> ":" <> root <> ":z"
                        ],
                      endpoints = [P.Published ("rpc-" <> h.name) (listensOn h) | h <- running]
                    }
                ]
            )
              { P.ready = [Probe "every node has loaded" loaded],
                P.readyWithin = 120
              }
      withGroup spec' $ \p -> do
        let published = Map.fromList [(listensOn h, address p ("rpc-" <> h.name)) | h <- running]
            reach port = case Map.lookup port published of
              Just (TcpPort host q) -> TcpEndpoint host q
              Just (UnixSocket path) -> UnixEndpoint path
              Nothing -> TcpEndpoint "127.0.0.1" port
            cli homesArgs = do
              let line (n, args) =
                    unwords $
                      ["HOME=" <> root </> n, dir </> "bitcoin-cli"]
                        <> args
                        <> ["getblockcount", ">/dev/null", "2>&1;", "echo", n <> "=$?;"]
              out <- exec p "nodes" ["sh", "-c", unwords (map line homesArgs)]
              return . Map.fromList $ [(n, code == "=0") | l <- lines out, let (n, code) = break (== '=') l]
        test (world reach cli (listeningOn (exec p "nodes" ["cat", "/proc/net/tcp"])))

-- | Run the node's own @bitcoin-cli@ on this machine for each home, with
-- that @HOME@, the arguments given, and those that move the default port.
cliHere :: FilePath -> FilePath -> (String -> [String]) -> [(String, [String])] -> IO (Map.Map String Bool)
cliHere path root moved homesArgs = do
  inherited <- getEnvironment
  fmap Map.fromList . forM homesArgs $ \(n, args) -> do
    let env' = ("HOME", root </> n) : filter ((/= "HOME") . fst) inherited
    (code, _, _) <-
      readCreateProcessWithExitCode
        (proc path (args <> moved n <> ["getblockcount"])) {env = Just env', std_in = NoStream}
        ""
    return (n, code == ExitSuccess)

-- | The ports that something listens on, on IPv4, read from a table of
-- @\/proc\/net\/tcp@.
listeningOn :: IO String -> IO [Int]
listeningOn readTable = do
  out <- readTable
  return
    [ port
    | l <- drop 1 (lines out),
      (_ : local : _ : st : _) <- [words l],
      st == "0A",
      [(port, "")] <- [readHex (drop 1 (dropWhile (/= ':') local))]
    ]

-- | The arguments of the node and of @bitcoin-cli@ of a home: those of its
-- resolution, or the network's when it has none.
argumentsOf :: Map.Map String (Either ConfigError LocalNode) -> NodeNetwork -> Home -> [String]
argumentsOf found want h = case Map.lookup h.name found of
  Just (Right n) -> map T.unpack n.arguments
  _ -> maybe [] (pure . T.unpack) (networkArgument want)

-- | The homes whose node refuses its file and stops.
refusing :: NodeKind -> [String]
refusing = \case
  BitcoinCore -> ["outside"]
  BitcoinCashNode -> ["connect"]

-- | The homes where the node's own @bitcoin-cli@ fails: those whose node
-- refuses its file or runs with other options than its file says, the
-- home without a node, and @include@, whose network and port are in an
-- included file that @bitcoin-cli@ does not read.
cliFails :: NodeKind -> [String]
cliFails kind = refusing kind <> filter (`elem` everyHome) ["override", "wrongpass", "stopped", "include"]
  where
    everyHome = map (.name) (homes kind "" Map.empty)

-- | The homes whose node runs as its file says.
answeringHomes :: NodeKind -> [String]
answeringHomes = \case
  BitcoinCore -> ["sections", "include", "negated", "connect", "datadir", "default"]
  BitcoinCashNode -> ["sections", "include", "negated", "default"]

-- | The log of the node of a home.
logOf :: FilePath -> String -> FilePath
logOf root n = root </> "logs" </> (n <> ".log")

-- | The resolution of a home, which must have succeeded.
nodeOf :: World n -> String -> IO LocalNode
nodeOf w n = case Map.lookup n w.found of
  Just (Right l) -> return l
  other -> fail ("the home " <> n <> " was not resolved: " <> show other)

-- | A node as the tests reach it: its RPC where 'reach' says.
reached :: World n -> LocalNode -> LocalNode
reached w n = case n.rpc.endpoint of
  TcpEndpoint _ p -> n {rpc = n.rpc {endpoint = w.reach p}}
  UnixEndpoint _ -> n

-- | Whether the node's own @bitcoin-cli@ succeeds for each home, with that
-- @HOME@ and the arguments of the resolution.
cliResults :: World n -> IO (Map.Map String Bool)
cliResults w =
  w.cli [(h.name, argumentsOf w.found (NodeNetwork w.flavor.kind Regtest) h) | h <- homes w.flavor.kind w.root w.ports]

-- | Whether the probe finds the node of a home, as its outcome.
answering :: Probe -> Bool
answering = \case
  Answering _ -> True
  _ -> False

data Stop = Stop
  deriving (Show)

instance Exception Stop

-- | The examples of every node: each checks a rule of the files, or a
-- topic of ZeroMQ, that differs between the nodes.
everyNodeExamples :: forall n. (KnownNetwork n) => SpecWith (World n)
everyNodeExamples = do
  it "resolves each home as the node reads it" $ \w -> do
    let k = w.flavor.kind
        endpointOf n = either (const Nothing) (Just . (.rpc.endpoint)) <$> Map.lookup n w.found
        credsOf n = either (const Nothing) (Just . (.rpc.credentials)) <$> Map.lookup n w.found
        home n = w.root </> n </> ".bitcoin"
    endpointOf "sections" `shouldBe` Just (Just (TcpEndpoint "127.0.0.1" (portOf w.ports "sections")))
    credsOf "sections" `shouldBe` Just (Just (UserPassword "alice" (password "p@ss w=rd!\"'$\\")))
    credsOf "include" `shouldBe` Just (Just (CookieFile (home "include" </> "regtest" </> "my.cookie")))
    endpointOf "negated" `shouldBe` Just (Just (TcpEndpoint "127.0.0.1" (portOf w.ports "negated")))
    case k of
      BitcoinCore -> endpointOf "connect" `shouldBe` Just (Just (TcpEndpoint "127.0.0.1" (portOf w.ports "connect")))
      BitcoinCashNode ->
        fmap (either (Just . (.problem)) (const Nothing)) (Map.lookup "connect" w.found)
          `shouldBe` Just (Just (NodeRefusesOption "rpcconnect"))
    credsOf "negated" `shouldBe` Just (Just (UserPassword "bob" (password "0")))
    endpointOf "default" `shouldBe` Just (Just (TcpEndpoint "127.0.0.1" defaultPort))
    d <- nodeOf w "default"
    d.arguments `shouldBe` maybe [] pure (networkArgument (NodeNetwork k Regtest))
    s <- nodeOf w "sections"
    s.arguments `shouldBe` []
  it "reaches each node where the resolution says, with its credentials" $ \w ->
    forM_ (answeringHomes w.flavor.kind) $ \n -> do
      l <- nodeOf w n
      probeLocalNode (reached w l) >>= \case
        Answering f -> do
          (f.kind, f.chain, f.pruned) `shouldBe` (Just w.flavor.kind, "regtest", False)
        other -> expectationFailure (n <> ": " <> show other)
  it "finds with no network given each node that its file alone started, and main where no file is" $ \w -> do
    let k = w.flavor.kind
    forM_ (answeringHomes k) $ \n -> do
      l <- nodeOf w n
      d <- findDefaultNode (envOf w.root n) k
      if null l.arguments
        then do
          d `shouldBe` Right l
          fmap answering (probeLocalNode (reached w l)) `shouldReturn` True
        else case d of
          Right m -> do
            (n, m.network, m.arguments) `shouldBe` (n, NodeNetwork k Main, [])
            probeLocalNode m
              `shouldReturn` NotRunning (NoCookie (w.root </> n </> ".bitcoin" </> ".cookie"))
          Left e -> expectationFailure (n <> ": " <> show e)
  it "sees the node's own bitcoin-cli succeed exactly where the probe finds the node, but for includeconf" $ \w -> do
    cli <- cliResults w
    forM_ (homes w.flavor.kind w.root w.ports) $ \h -> do
      found' <- case Map.lookup h.name w.found of
        Just (Right l)
          | h.name `elem` ["override", "stopped"] -> answering <$> probeLocalNode l
          | otherwise -> answering <$> probeLocalNode (reached w l)
        _ -> return False
      -- bitcoin-cli does not read included files: it misses the node of
      -- include, which the probe finds
      let expected = found' && h.name /= "include"
      (h.name, Map.lookup h.name cli) `shouldBe` (h.name, Just expected)
    [n | (n, False) <- Map.toList cli] `shouldMatchList` cliFails w.flavor.kind
  it "sees the node refuse its file where the resolution does" $ \w ->
    case w.flavor.kind of
      -- the same text on both nodes, for the same rule
      BitcoinCore -> do
        err <- readFile (w.root </> "logs" </> "outside.err")
        err
          `shouldSatisfy` isInfixOf
            "Config setting for -rpcport only applied on regtest network \
            \when in [regtest] section"
      BitcoinCashNode -> do
        refused <- readFile (w.root </> "logs" </> "connect.err")
        refused `shouldSatisfy` ("Invalid configuration value rpcconnect" `isInfixOf`)
  it "finds every topic on TCP, reached on the loopback" $ \w -> do
    l <- nodeOf w "sections"
    let k = w.flavor.kind
    discoverZmq (reached w l).rpc Nothing (allTopics k)
      `shouldReturn` Right (Map.fromList [(t, TcpEndpoint "127.0.0.1" (portOf w.ports "zmq")) | t <- allTopics k])
  it "finds a topic on a Unix socket, which a client connects to, and writes the missing ones" $ \w -> do
    l <- nodeOf w "include"
    let k = w.flavor.kind
        conf = w.root </> "include" </> ".bitcoin" </> "bitcoin.conf"
        rpc' = (reached w l).rpc
        unix = zmqSocket w.root
        other = case k of
          BitcoinCore -> HashDs
          BitcoinCashNode -> Sequence
    discoverZmq rpc' (Just conf) [HashBlock] `shouldReturn` Right (Map.fromList [(HashBlock, UnixEndpoint unix)])
    -- the client connects, greets and subscribes: then the example stops
    heard <- try @Stop . zmqConnect @n (UnixEndpoint unix) [HashBlock] $ \case
      Subscribed -> throwIO Stop
      e -> expectationFailure ("before the subscription: " <> show e)
    either (const True) (const False) heard `shouldBe` True
    discoverZmq rpc' (Just conf) [HashBlock, HashTx, other] >>= \case
      Left (ZmqMissing m) -> do
        (m.missing, m.unsupported) `shouldBe` ([HashTx], [other])
        m.advice
          `shouldBe` T.unlines
            [ nodeName k <> " does not publish the ZeroMQ topic hashtx.",
              "Add this line to its configuration file "
                <> T.pack conf
                <> ", above any [section] line, and restart it:",
              "",
              "zmqpubhashtx=" <> nodeZmqOption k (UnixEndpoint unix),
              "",
              nodeName k <> " cannot publish the ZeroMQ topic " <> topicText other <> ": it has no option for it."
            ]
      r -> expectationFailure (show r)
  where
    topicText = \case
      HashDs -> "hashds"
      Sequence -> "sequence"
      t -> T.pack (show t)

-- | The examples that are the same code on every node, run on Bitcoin Core
-- alone, which has every home.
sameOnEveryNodeExamples :: SpecWith (World n)
sameOnEveryNodeExamples = do
  it "resolves a datadir, and fails on rpcport outside its section" $ \w -> do
    let credsOf n = either (const Nothing) (Just . (.rpc.credentials)) <$> Map.lookup n w.found
    credsOf "datadir" `shouldBe` Just (Just (CookieFile (w.root </> "elsewhere" </> "regtest" </> ".cookie")))
    fmap (either (Just . (.problem)) (const Nothing)) (Map.lookup "outside" w.found)
      `shouldBe` Just (Just (NetworkOnlyOutsideSection "rpcport" "regtest"))
  it "finds the blocks where the resolution says" $ \w ->
    forM_ ["datadir", "default"] $ \n -> do
      l <- nodeOf w n
      doesFileExist (l.blocksDirectory </> "blk00000.dat") `shouldReturn` True
  it "finds nothing at the port of a node that listens elsewhere" $ \w -> do
    ports <- w.listening
    (portOf w.ports "override" `elem` ports, portOf w.ports "override-arg" `elem` ports) `shouldBe` (False, True)
    l <- nodeOf w "override"
    probeLocalNode l >>= \case
      NotRunning (CannotConnect _) -> return ()
      other -> expectationFailure (show other)
  it "finds no node where no cookie is" $ \w -> do
    l <- nodeOf w "stopped"
    probeLocalNode l
      `shouldReturn` NotRunning (NoCookie (w.root </> "stopped" </> ".bitcoin" </> "regtest" </> ".cookie"))
  it "says when the node refuses the credentials" $ \w -> do
    l <- nodeOf w "wrongpass"
    probeLocalNode (reached w l) `shouldReturn` CredentialsRefused
  it "says when the cookie cannot be read" $ \w -> do
    l <- nodeOf w "locked"
    case l.rpc.credentials of
      CookieFile path -> do
        setPermissions path emptyPermissions
        r <- try @IOException (B.readFile path)
        case r of
          Right _ -> pendingWith "this user reads every file"
          Left _ ->
            probeLocalNode (reached w l) >>= \case
              Unreadable p _ -> p `shouldBe` path
              other -> expectationFailure (show other)
      other -> expectationFailure (show other)
  it "says that a node of the other chain answers, or of another network" $ \w -> do
    let other = case w.flavor.kind of
          BitcoinCore -> BitcoinCashNode
          BitcoinCashNode -> BitcoinCore
    fromOther <- findLocalNode (envOf w.root "sections") (NodeNetwork other Regtest)
    case fromOther of
      Left e -> expectationFailure (show e)
      Right l ->
        probeLocalNode (reached w l) >>= \case
          OtherNode f -> (f.kind, f.chain) `shouldBe` (Just w.flavor.kind, "regtest")
          p -> expectationFailure (show p)
    s <- nodeOf w "sections"
    probeLocalNode (reached w s {network = NodeNetwork w.flavor.kind Testnet4}) >>= \case
      OtherNode f -> (f.kind, f.chain) `shouldBe` (Just w.flavor.kind, "regtest")
      p -> expectationFailure (show p)
  it "writes every needed topic for a node that publishes none" $ \w -> do
    l <- nodeOf w "negated"
    let conf = w.root </> "negated" </> ".bitcoin" </> "bitcoin.conf"
    discoverZmq (reached w l).rpc (Just conf) [HashBlock, RawBlock] >>= \case
      Left (ZmqMissing m) ->
        m.advice
          `shouldBe` T.unlines
            [ nodeName w.flavor.kind <> " does not publish the ZeroMQ topics hashblock and rawblock.",
              "Add these lines to its configuration file "
                <> T.pack conf
                <> ", above any [section] line, and restart it:",
              "",
              "zmqpubhashblock=tcp://127.0.0.1:28332",
              "zmqpubrawblock=tcp://127.0.0.1:28332"
            ]
      r -> expectationFailure (show r)
