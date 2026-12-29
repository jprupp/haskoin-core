{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}

-- | The search for a local node checked against the nodes themselves,
-- shared by the specs of Bitcoin Core and Bitcoin Cash Node: homes, each
-- the folder of a workspace of testbed, with a @.bitcoin@ that exercises rules
-- of the files, are resolved by "Haskoin.Bitcoind.Local", and then one node is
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
-- Each home listens on a free port of its own, written into its files, so that
-- runs at once never meet. The home without a file listens on the default port
-- of its node, which is fixed. Under the check of the flake that is a port of
-- the sandbox's own loopback ('privateLoopback'). Elsewhere the port is the
-- machine's own, so its node and @bitcoin-cli@ are given another, and the
-- examples reach the node there.
module Haskoin.Bitcoind.LocalNodes
  ( Flavor (..),
    localNodesSpec,
  )
where

import Control.Exception (Exception, IOException, throwIO, try)
import Control.Monad (forM, forM_)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.List (isInfixOf)
import Data.Map.Strict qualified as Map
import Data.Text qualified as T
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.Local
import Haskoin.Bitcoind.Rpc
import Haskoin.Bitcoind.Zmq (Topic (..), ZmqEvent (..), allTopics, nodeZmqOption, zmqConnect)
import Haskoin.Bitcoind.Zmq.Discover
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Network.Data (Network)
import Nodes (bitcoinCli, bitcoind, privateLoopback)
import Numeric (readHex)
import System.Directory (createDirectory, doesFileExist, emptyPermissions, setPermissions)
import System.Exit (ExitCode (..))
import System.FilePath ((</>))
import Test.Hspec
import Testbed (ProgramError (..), Ready (..), Workspace, folder, freePort, run, start, withWorkspace)

-- | What differs between the nodes for these examples.
data Flavor n = Flavor
  { kind :: !NodeKind,
    net :: !(Network n)
  }

-- | A home of the examples: its name, the files of its @.bitcoin@ (paths
-- relative to it) for the path of the home, the arguments of its node besides
-- the network, and whether a node is started for it.
data Home = Home
  { name :: !String,
    files :: !(FilePath -> [(FilePath, ByteString)]),
    extra :: ![String],
    started :: !Bool
  }

-- | The homes of a node: all of them on Bitcoin Core, those of
-- 'everyNodeHomes' on Bitcoin Cash Node.
homes :: NodeKind -> Ports -> [Home]
homes kind ports = case kind of
  BitcoinCore -> allHomes kind ports
  BitcoinCashNode -> filter (\h -> h.name `elem` everyNodeHomes) (allHomes kind ports)

-- | The ports of the homes, by name: that of the RPC of each home as its
-- file says, @override-arg@ for the port of the argument of @override@,
-- and @zmq@ for ZeroMQ on TCP.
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

-- | The default port of the RPC of both nodes on regtest.
defaultPort :: Int
defaultPort = 18443

-- | The homes that every node gets: those where the nodes read their
-- files differently, and the resolution with them.
everyNodeHomes :: [String]
everyNodeHomes = ["sections", "include", "negated", "connect", "default"]

-- | Every home, for a node. Each runs its RPC on a port of its own.
allHomes :: NodeKind -> Ports -> [Home]
allHomes kind ports =
  [ -- a section, an option outside it that main only takes, a user and a
    -- password with odd characters, and every topic of ZeroMQ on TCP
    Home
      "sections"
      ( const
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
      )
      []
      True,
    -- the network and the port chosen in an included file, a relative
    -- cookie file, and one topic on a Unix socket
    Home
      "include"
      ( \own ->
          [ ("bitcoin.conf", "includeconf=extra.conf\nrpccookiefile=my.cookie\n"),
            ( "extra.conf",
              C.unlines
                [ "regtest=1",
                  "[regtest]",
                  "rpcport=" <> port "include",
                  "zmqpubhashblock=" <> C.pack (T.unpack (nodeZmqOption kind (UnixEndpoint (zmqSocket own))))
                ]
            )
          ]
      )
      []
      True,
    -- a negated password, which both nodes read as the password 0
    Home
      "negated"
      ( const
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
      )
      []
      True,
    -- the port of rpcconnect, with rpcbind in its section: Core reads it,
    -- Bitcoin Cash Node refuses rpcconnect in its file
    Home
      "connect"
      ( const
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
      )
      []
      True,
    -- datadir= and blocksdir=
    Home
      "datadir"
      ( \own ->
          [ ( "bitcoin.conf",
              C.unlines
                [ "regtest=1",
                  "datadir=" <> C.pack (own </> "elsewhere"),
                  "blocksdir=" <> C.pack (own </> "blocks"),
                  "[regtest]",
                  "rpcport=" <> port "datadir"
                ]
            )
          ]
      )
      []
      True,
    -- no file: the defaults, with the argument of the network
    Home "default" (const []) [] True,
    -- rpcport outside its section, which the node refuses on regtest
    Home "outside" (const [("bitcoin.conf", "rpcport=" <> port "outside" <> "\n")]) [] True,
    -- a node started with another port than its file says
    Home
      "override"
      (const [("bitcoin.conf", "regtest=1\n[regtest]\nrpcport=" <> port "override" <> "\n")])
      ["-rpcport=" <> show (portOf ports "override-arg")]
      True,
    -- a node started with another password than its file says
    Home
      "wrongpass"
      ( const
          [ ( "bitcoin.conf",
              "regtest=1\nrpcuser=u\nrpcpassword=right\n[regtest]\nrpcport=" <> port "wrongpass" <> "\n"
            )
          ]
      )
      ["-rpcpassword=other"]
      True,
    -- a node whose cookie the example makes unreadable
    Home "locked" (const [("bitcoin.conf", "regtest=1\n[regtest]\nrpcport=" <> port "locked" <> "\n")]) [] True,
    -- no node
    Home "stopped" (const [("bitcoin.conf", "regtest=1\n[regtest]\nrpcport=" <> port "stopped" <> "\n")]) [] False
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
zmqSocket own = own </> "zmq.sock"

-- | What the examples are given: the workspace of each home, the resolution of
-- each, the flavor, the ports of the homes, and how the examples reach the
-- nodes.
data World n = World
  { spaces :: !(Map.Map String Workspace),
    found :: !(Map.Map String (Either ConfigError LocalNode)),
    -- | what the nodes that refused their files said
    refused :: !(Map.Map String String),
    flavor :: !(Flavor n),
    ports :: !Ports,
    -- | another port for the node of the home without a file, where the
    -- default one is the machine's
    moved :: !(Maybe Int)
  }

-- | The workspace of a home.
spaceOf :: Map.Map String Workspace -> String -> Workspace
spaceOf spaces n = case Map.lookup n spaces of
  Just w -> w
  Nothing -> error ("No home named " <> n)

-- | The path of a home.
homeOf :: World n -> String -> FilePath
homeOf w n = folder (spaceOf w.spaces n)

-- | The environment of a home.
envOf :: FilePath -> Environment
envOf own = Environment {home = Just own, workingDirectory = own, platform = Unix}

-- | The examples of a node.
localNodesSpec :: (KnownNetwork n) => Flavor n -> Spec
localNodesSpec flavor =
  aroundAll (withWorld flavor) $ case flavor.kind of
    BitcoinCore -> everyNodeExamples >> sameOnEveryNodeExamples
    BitcoinCashNode -> everyNodeExamples

-- | Make the homes, resolve them, and run their nodes for the examples.
withWorld :: Flavor n -> (World n -> IO ()) -> IO ()
withWorld flavor test = withSpaces (map (.name) (homes flavor.kind Map.empty)) $ \spaces -> do
  let anyPort = freePort (spaceOf spaces "default")
      want = NodeNetwork flavor.kind Regtest
  ports <- Map.fromList <$> forM portNames (\n -> (,) n <$> anyPort)
  private <- privateLoopback
  moved <- if private then return Nothing else Just <$> anyPort
  let hs = homes flavor.kind ports
  found <- fmap Map.fromList . forM hs $ \h -> do
    let own = folder (spaceOf spaces h.name)
    mapM_ (createDirectory . (own </>)) [".bitcoin", "elsewhere", "blocks"]
    forM_ (h.files own) $ \(f, bytes) -> B.writeFile (own </> ".bitcoin" </> f) bytes
    (,) h.name <$> findLocalNode (envOf own) want
  let node h =
        start
          (spaceOf spaces h.name)
          (bitcoind flavor.kind)
          ( argumentsOf found want h
              <> h.extra
              <> movedArguments moved h.name
              <> ["-printtoconsole", "-listen=0", "-dbcache=4", "-maxmempool=5", "-par=1", "-rpcthreads=2"]
          )
          (Prints "Done loading")
  refused <- fmap Map.unions . forM (filter (.started) hs) $ \h ->
    if h.name `elem` refusing flavor.kind
      then
        try (node h) >>= \case
          Left (ProgramError said) -> return (Map.singleton h.name said)
          Right _ -> fail ("the node of the home " <> h.name <> " started")
      else Map.empty <$ node h
  test World {spaces, found, refused, flavor, ports, moved}

-- | A workspace for each of these names.
withSpaces :: [String] -> (Map.Map String Workspace -> IO a) -> IO a
withSpaces names act = go names Map.empty
  where
    go [] spaces = act spaces
    go (n : rest) spaces = withWorkspace $ \w -> go rest (Map.insert n w spaces)

-- | The argument that moves the port of a home, if it has no file and the default
-- port is the machine's: for its node and its @bitcoin-cli@.
movedArguments :: Maybe Int -> String -> [String]
movedArguments moved n = case moved of
  Just port | n == "default" -> ["-rpcport=" <> show port]
  _ -> []

-- | The ports that something listens on, on IPv4, read from the table of
-- @\/proc\/net\/tcp@.
listening :: IO [Int]
listening = do
  table <- readFile "/proc/net/tcp"
  return
    [ port
    | l <- drop 1 (lines table),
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
    everyHome = map (.name) (homes kind Map.empty)

-- | The homes whose node runs as its file says.
answeringHomes :: NodeKind -> [String]
answeringHomes = \case
  BitcoinCore -> ["sections", "include", "negated", "connect", "datadir", "default"]
  BitcoinCashNode -> ["sections", "include", "negated", "default"]

-- | The resolution of a home, which must have succeeded.
nodeOf :: World n -> String -> IO LocalNode
nodeOf w n = case Map.lookup n w.found of
  Just (Right l) -> return l
  other -> fail ("the home " <> n <> " was not resolved: " <> show other)

-- | A node as the tests reach it: on the other port if its own is 'moved'.
reached :: World n -> LocalNode -> LocalNode
reached w n = case (n.rpc.endpoint, w.moved) of
  (TcpEndpoint host p, Just port) | p == defaultPort -> n {rpc = n.rpc {endpoint = TcpEndpoint host port}}
  _ -> n

-- | Whether the node's own @bitcoin-cli@ succeeds for each home, with that
-- @HOME@ and the arguments of the resolution.
cliResults :: World n -> IO (Map.Map String Bool)
cliResults w = fmap Map.fromList . forM (homes w.flavor.kind w.ports) $ \h -> do
  let arguments = argumentsOf w.found (NodeNetwork w.flavor.kind Regtest) h <> movedArguments w.moved h.name
  (code, _, _) <- run (spaceOf w.spaces h.name) (bitcoinCli w.flavor.kind) (arguments <> ["getblockcount"]) ""
  return (h.name, code == ExitSuccess)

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
        home n = homeOf w n </> ".bitcoin"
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
      d <- findDefaultNode (envOf (homeOf w n)) k
      if null l.arguments
        then do
          d `shouldBe` Right l
          fmap answering (probeLocalNode (reached w l)) `shouldReturn` True
        else case d of
          Right m -> do
            (n, m.network, m.arguments) `shouldBe` (n, NodeNetwork k Main, [])
            probeLocalNode m
              `shouldReturn` NotRunning (NoCookie (homeOf w n </> ".bitcoin" </> ".cookie"))
          Left e -> expectationFailure (n <> ": " <> show e)
  it "sees the node's own bitcoin-cli succeed exactly where the probe finds the node, but for includeconf" $ \w -> do
    cli <- cliResults w
    forM_ (homes w.flavor.kind w.ports) $ \h -> do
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
      BitcoinCore ->
        Map.lookup "outside" w.refused
          `shouldSatisfy` maybe
            False
            ( isInfixOf
                "Config setting for -rpcport only applied on regtest network \
                \when in [regtest] section"
            )
      BitcoinCashNode ->
        Map.lookup "connect" w.refused
          `shouldSatisfy` maybe False ("Invalid configuration value rpcconnect" `isInfixOf`)
  it "finds every topic on TCP, reached on the loopback" $ \w -> do
    l <- nodeOf w "sections"
    let k = w.flavor.kind
    discoverZmq (reached w l).rpc Nothing (allTopics k)
      `shouldReturn` Right (Map.fromList [(t, TcpEndpoint "127.0.0.1" (portOf w.ports "zmq")) | t <- allTopics k])
  it "finds a topic on a Unix socket, which a client connects to, and writes the missing ones" $ \w -> do
    l <- nodeOf w "include"
    let k = w.flavor.kind
        conf = homeOf w "include" </> ".bitcoin" </> "bitcoin.conf"
        rpc' = (reached w l).rpc
        unix = zmqSocket (homeOf w "include")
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
        cookie = homeOf w "datadir" </> "elsewhere" </> "regtest" </> ".cookie"
    credsOf "datadir" `shouldBe` Just (Just (CookieFile cookie))
    fmap (either (Just . (.problem)) (const Nothing)) (Map.lookup "outside" w.found)
      `shouldBe` Just (Just (NetworkOnlyOutsideSection "rpcport" "regtest"))
  it "finds the blocks where the resolution says" $ \w ->
    forM_ ["datadir", "default"] $ \n -> do
      l <- nodeOf w n
      doesFileExist (l.blocksDirectory </> "blk00000.dat") `shouldReturn` True
  it "finds nothing at the port of a node that listens elsewhere" $ \w -> do
    ports <- listening
    (portOf w.ports "override" `elem` ports, portOf w.ports "override-arg" `elem` ports) `shouldBe` (False, True)
    l <- nodeOf w "override"
    probeLocalNode l >>= \case
      NotRunning (CannotConnect _) -> return ()
      other -> expectationFailure (show other)
  it "finds no node where no cookie is" $ \w -> do
    l <- nodeOf w "stopped"
    probeLocalNode l
      `shouldReturn` NotRunning (NoCookie (homeOf w "stopped" </> ".bitcoin" </> "regtest" </> ".cookie"))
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
    fromOther <- findLocalNode (envOf (homeOf w "sections")) (NodeNetwork other Regtest)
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
    let conf = homeOf w "negated" </> ".bitcoin" </> "bitcoin.conf"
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
