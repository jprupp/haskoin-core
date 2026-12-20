{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

-- | Finding a local node without a node: the reader of @bitcoin.conf@ on
-- written examples of each of its rules, for both nodes; the search in a
-- home made in a temporary folder; the probe where no node can answer; and
-- the sockets of ZeroMQ and the text for the user, to the letter. The
-- specs of the nodes in Podman check that the nodes read the files so
-- ("Haskoin.Bitcoind.LocalNodes").
module Haskoin.Bitcoind.LocalSpec (spec) where

import Control.Exception (IOException, bracket_, try)
import Control.Monad (forM_)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Map.Strict qualified as Map
import Data.Text qualified as T
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.FakeServer (closedPort)
import Haskoin.Bitcoind.Local
import Haskoin.Bitcoind.Rpc
import Haskoin.Bitcoind.Zmq (Topic (..))
import Haskoin.Bitcoind.Zmq.Discover
import Haskoin.Network.Constants (bch, bchChip, btcRegTest, btcTest4)
import System.Directory
  ( createDirectoryIfMissing,
    emptyPermissions,
    getPermissions,
    readable,
    setPermissions,
  )
import System.FilePath ((</>))
import System.IO.Temp (withSystemTempDirectory)
import Test.Hspec

spec :: Spec
spec = describe "Haskoin.Bitcoind.Local" $ do
  readerSpec
  lookupSpec
  valuesSpec
  findSpec
  defaultSpec
  probeSpec
  zmqSpec

both :: [NodeKind]
both = [BitcoinCore, BitcoinCashNode]

-- | The entries of a file, or a failure of the test.
entries :: NodeKind -> ByteString -> IO [Entry]
entries kind bytes = either (fail . show) return (readConfig kind "bitcoin.conf" bytes)

-- | The problem and line of a file that is refused.
refusal :: NodeKind -> ByteString -> Either [Entry] (Maybe Int, ConfigProblem)
refusal kind bytes = either (\e -> Right (e.line, e.problem)) Left (readConfig kind "bitcoin.conf" bytes)

-- | The text that holds for an option of a file, on a network.
valueOf :: NodeKind -> ByteString -> Maybe ByteString -> Bool -> ByteString -> IO (Maybe ByteString)
valueOf kind bytes net networkOnly name = do
  es <- entries kind bytes
  return (optionText <$> lookupOption (Options kind es) net networkOnly name)

readerSpec :: Spec
readerSpec = describe "the reader of bitcoin.conf" $ do
  it "cuts comments, trims each side of a name and value, and keeps every = after the first" $
    forM_ both $ \k -> do
      es <- entries k "  rpcuser = alice  # the user\n\n\t# a comment\r\nrpcconnect=a=b \r\n"
      [(e.name, e.value, e.origin.line) | e <- es]
        `shouldBe` [("rpcuser", SetTo "alice", 1), ("rpcconnect", SetTo "a=b", 4)]
  it "names an option of a section, or one with a dot, by the part before the first dot" $
    forM_ both $ \k -> do
      es <- entries k "regtest.rpcport=1\n[test]\nrpcport=2\nmain.rpcport=3\n"
      [(e.section, e.name) | e <- es]
        `shouldBe` [(Just "regtest", "rpcport"), (Just "test", "rpcport"), (Just "test", "main.rpcport")]
  it "refuses a leading dash and a line that is not an option, on their lines" $
    forM_ both $ \k -> do
      refusal k "rpcuser=a\n\n-rpcport=1\n" `shouldBe` Right (Just 3, LeadingDash "-rpcport=1")
      refusal k "norpcport\n" `shouldBe` Right (Just 1, NotAnOption "norpcport")
  it "says how to write a negation when a line without = starts with no" $
    describeConfigError (ConfigError "f" (Just 2) (NotAnOption "norpcport"))
      `shouldBe` "f:2: not an option, which is written name=value: norpcport (a negated option is written norpcport=1)"
  it "refuses a # in any line that names rpcpassword, and nowhere else" $
    forM_ both $ \k -> do
      refusal k "rpcpassword=ab#cd\n" `shouldBe` Right (Just 1, HashInPassword)
      refusal k "[regtest]\nrpcpassword=x # c\n" `shouldBe` Right (Just 2, HashInPassword)
      fmap (map (.value)) (either (const Nothing) Just (readConfig k "f" "rpcuser=a#b\n"))
        `shouldBe` Just [SetTo "a"]
  it "refuses conf= in Core, where Bitcoin Cash Node keeps it as an option that it never reads" $ do
    refusal BitcoinCore "conf=other.conf\n" `shouldBe` Right (Just 1, ConfInFile)
    refusal BitcoinCore "noconf=1\n" `shouldBe` Right (Just 1, ConfInFile)
    fmap (map (.name)) (either (const Nothing) Just (readConfig BitcoinCashNode "f" "conf=x\n"))
      `shouldBe` Just ["conf"]
  it "refuses the negations that each bitcoin-cli refuses" $ do
    refusal BitcoinCore "nodatadir=1\n" `shouldBe` Right (Just 1, NegationRefused "datadir")
    refusal BitcoinCore "[regtest]\nnocolor=1\n" `shouldBe` Right (Just 2, NegationRefused "color")
    fmap (map (.value)) (either (const Nothing) Just (readConfig BitcoinCashNode "f" "nodatadir=1\n"))
      `shouldBe` Just [Negated]
    forM_ both $ \k -> refusal k "norpcwaittimeout=1\n" `shouldBe` Right (Just 1, NegationRefused "rpcwaittimeout")
  it "reads nofoo= and nofoo=1 as a negation, and nofoo=0 as foo=1" $
    forM_ both $ \k -> do
      es <- entries k "norpcuser=\nnorpcuser=1\nnorpcuser=0\nnorpcuser=abc\n"
      map (.value) es `shouldBe` [Negated, Negated, SetTo "1", SetTo "1"]
  it "reads true and false as InterpretBool, which differs past 32 bits" $ do
    forM_ both $ \k -> do
      map (interpretBool k) ["", "1", "0", "-0", "+-1", "abc", "1abc", "-1", "007"]
        `shouldBe` [True, True, False, False, False, False, True, True, True]
    interpretBool BitcoinCore "4294967296" `shouldBe` True
    interpretBool BitcoinCashNode "4294967296" `shouldBe` False
    interpretBool BitcoinCashNode "-99999999999999999999" `shouldBe` False
    interpretBool BitcoinCore "-99999999999999999999" `shouldBe` True

lookupSpec :: Spec
lookupSpec = describe "which value holds" $ do
  it "takes the first value of a file, not the last" $
    forM_ both $
      \k -> valueOf k "rpcuser=a\nrpcuser=b\n" (Just "main") False "rpcuser" `shouldReturn` Just "a"
  it "takes the first value after the last negation, and 0 when a negation is last" $
    forM_ both $ \k -> do
      valueOf k "rpcuser=a\nnorpcuser=1\nrpcuser=b\nrpcuser=c\n" (Just "main") False "rpcuser"
        `shouldReturn` Just "b"
      valueOf k "rpcuser=a\nnorpcuser=1\n" (Just "main") False "rpcuser" `shouldReturn` Just "0"
  it "takes the network's section first, then the default section" $
    forM_ both $ \k -> do
      let file = "rpcuser=a\n[regtest]\nrpcuser=b\n"
      valueOf k file (Just "regtest") False "rpcuser" `shouldReturn` Just "b"
      valueOf k file (Just "main") False "rpcuser" `shouldReturn` Just "a"
      valueOf k "[regtest]\nnorpcuser=1\nrpcuser=a\n" (Just "regtest") False "rpcuser" `shouldReturn` Just "a"
  it "takes a network-only option outside its section on main only, unless negated there" $
    forM_ both $ \k -> do
      valueOf k "rpcport=1\n" (Just "regtest") True "rpcport" `shouldReturn` Nothing
      valueOf k "rpcport=1\n" (Just "main") True "rpcport" `shouldReturn` Just "1"
      valueOf k "rpcport=1\n[regtest]\nrpcport=2\n" (Just "regtest") True "rpcport" `shouldReturn` Just "2"
      valueOf k "norpcport=1\n" (Just "regtest") True "rpcport" `shouldReturn` Just "0"
  it "reads the section [] as the default section in Core, and not at all in Bitcoin Cash Node" $ do
    valueOf BitcoinCore "[]\nrpcuser=a\n" (Just "regtest") False "rpcuser" `shouldReturn` Just "a"
    valueOf BitcoinCashNode "[]\nrpcuser=a\n" (Just "regtest") False "rpcuser" `shouldReturn` Nothing
  it "says which network-only option the node refuses outside its section" $
    forM_ both $ \k -> do
      es <- entries k "rpcbind=127.0.0.1\nport=1\n[regtest]\nport=2\n"
      fmap (\e -> (e.name, e.origin.line)) (unsuitableOption (Options k es) "regtest") `shouldBe` Just ("rpcbind", 1)
      unsuitableOption (Options k es) "main" `shouldBe` Nothing
      es' <- entries k "norpcbind=1\nport=1\n[regtest]\nport=2\n"
      unsuitableOption (Options k es') "regtest" `shouldBe` Nothing
  it "chooses the network by the last value of the default section, and refuses two" $
    forM_ both $ \k -> do
      let chosen file args = do
            es <- entries k file
            return (either (\e -> Left (e.line, e.problem)) Right (selectedChain (Options k es) args "f"))
      chosen "regtest=1\n" [] `shouldReturn` Right "regtest"
      chosen "regtest=1\nregtest=0\n" [] `shouldReturn` Right "main"
      chosen "[test]\nregtest=1\n" [] `shouldReturn` Right "main"
      chosen "regtest=1\ntestnet=1\n" [] >>= \case
        Left (_, ChainConflict names) -> names `shouldMatchList` ["regtest", "testnet"]
        other -> expectationFailure (show other)
  it "takes Core's chain=, and its argument over the file's" $ do
    let chosen file args = do
          es <- entries BitcoinCore file
          return (either (const Nothing) Just (selectedChain (Options BitcoinCore es) args "f"))
    chosen "chain=testnet4\n" [] `shouldReturn` Just "testnet4"
    chosen "chain=main\n" ["-chain=regtest"] `shouldReturn` Just "regtest"
    chosen "regtest=1\n" ["-chain=regtest"] `shouldReturn` Nothing
    chosen "testnet=1\n" [] `shouldReturn` Just "test"
  it "takes Bitcoin Cash Node's names of networks" $ do
    let chosen file = do
          es <- entries BitcoinCashNode file
          return (either (const Nothing) Just (selectedChain (Options BitcoinCashNode es) [] "f"))
    chosen "testnet4=1\n" `shouldReturn` Just "test4"
    chosen "chipnet=1\n" `shouldReturn` Just "chip"
    chosen "scalenet=1\n" `shouldReturn` Just "scale"

valuesSpec :: Spec
valuesSpec = describe "the values of the options" $ do
  it "splits rpcconnect as SplitHostPort does" $
    forM_ both $ \k -> do
      splitHostPort k "127.0.0.1" `shouldBe` Just ("127.0.0.1", Nothing)
      splitHostPort k "127.0.0.1:18443" `shouldBe` Just ("127.0.0.1", Just 18443)
      splitHostPort k "[::1]:5" `shouldBe` Just ("::1", Just 5)
      splitHostPort k "::1" `shouldBe` Just ("::1", Nothing)
      splitHostPort k "[::1]" `shouldBe` Just ("::1", Nothing)
  it "refuses a bad port of rpcconnect in Core, and keeps it in the host in Bitcoin Cash Node" $ do
    splitHostPort BitcoinCore "host:abc" `shouldBe` Nothing
    splitHostPort BitcoinCore "host:0" `shouldBe` Nothing
    splitHostPort BitcoinCore "host:+5" `shouldBe` Nothing
    splitHostPort BitcoinCashNode "host:abc" `shouldBe` Just ("host:abc", Nothing)
    splitHostPort BitcoinCashNode "host:+5" `shouldBe` Just ("host", Just 5)
  it "reads rpcport strictly in Core, and as strtoll cut to 16 bits in Bitcoin Cash Node" $ do
    map (rpcPortValue BitcoinCore) ["18443", "0", "70000", "+5", "18443abc", ""]
      `shouldBe` [Just 18443, Nothing, Nothing, Nothing, Nothing, Nothing]
    map (rpcPortValue BitcoinCashNode) ["18443", "0", "70000", "+5", "18443abc", "abc"]
      `shouldBe` [Just 18443, Nothing, Just 4464, Just 5, Just 18443, Nothing]
  it "makes a path plain as lexically_normal, without a trailing slash" $
    map lexicallyNormal ["a/./b/../c/", "/../x", "../x", "a/..", "//a//b", "/", ".", "a/b/"]
      `shouldBe` ["a/c", "/x", "../x", ".", "/a/b", "/", ".", "a/b"]
  it "joins a relative path, cleaned in Core and as written in Bitcoin Cash Node" $ do
    pathOption BitcoinCore "/d" "x/../y/" `shouldBe` "/d/y"
    pathOption BitcoinCashNode "/d" "x/../y" `shouldBe` "/d/x/../y"
    forM_ both $ \k -> pathOption k "/d" "/abs/c" `shouldBe` "/abs/c"
  it "gives each node's names, folders, ports and arguments of its networks" $ do
    let core = NodeNetwork BitcoinCore
        bchn = NodeNetwork BitcoinCashNode
    map (chainName . core) [minBound .. maxBound]
      `shouldBe` [Just "main", Just "test", Just "testnet4", Just "signet", Nothing, Nothing, Just "regtest"]
    map (chainName . bchn) [minBound .. maxBound]
      `shouldBe` [Just "main", Just "test", Just "test4", Nothing, Just "scale", Just "chip", Just "regtest"]
    map (defaultRpcPort . core) (chainsOf BitcoinCore) `shouldBe` [8332, 18332, 48332, 38332, 18443]
    map (defaultRpcPort . bchn) (chainsOf BitcoinCashNode) `shouldBe` [8332, 18332, 28332, 38332, 48332, 18443]
    map (networkArgument . core) [Main, Regtest] `shouldBe` [Just "-chain=main", Just "-chain=regtest"]
    map (networkArgument . bchn) [Main, Testnet4, Regtest] `shouldBe` [Nothing, Just "-testnet4", Just "-regtest"]
    [nodeNetworkOf btcRegTest, nodeNetworkOf btcTest4, nodeNetworkOf bch, nodeNetworkOf bchChip]
      `shouldBe` [core Regtest, core Testnet4, bchn Main, bchn Chipnet]

-- | Run with a home in a new temporary folder, whose @.bitcoin@ is made.
withHome :: (Environment -> FilePath -> IO a) -> IO a
withHome act = withSystemTempDirectory "haskoin-local" $ \tmp -> do
  let home = tmp </> "home"
      dataDir = home </> ".bitcoin"
  createDirectoryIfMissing True dataDir
  act Environment {home = Just home, workingDirectory = tmp, platform = Unix} dataDir

-- | Write a file, making its folder.
write :: FilePath -> ByteString -> IO ()
write path bytes = B.writeFile path bytes

-- | The node found, or a failure of the test.
found :: Environment -> NodeNetwork -> IO LocalNode
found env n = findLocalNode env n >>= either (fail . T.unpack . describeConfigError) return

-- | The problem of a search that fails, with its line.
failure :: Environment -> NodeNetwork -> IO (Maybe Int, ConfigProblem)
failure env n =
  findLocalNode env n >>= \case
    Left e -> return (e.line, e.problem)
    Right x -> fail ("found " <> show x)

coreRegtest, bchnRegtest :: NodeNetwork
coreRegtest = NodeNetwork BitcoinCore Regtest
bchnRegtest = NodeNetwork BitcoinCashNode Regtest

findSpec :: Spec
findSpec = describe "findLocalNode" $ do
  it "takes the defaults of each node when there is no file, with the argument of the network" $
    withHome $ \env dataDir -> do
      n <- found env coreRegtest
      n.arguments `shouldBe` ["-chain=regtest"]
      n.configFile `shouldBe` ConfigAbsent (dataDir </> "bitcoin.conf")
      n.rpc `shouldBe` RpcConfig (TcpEndpoint "127.0.0.1" 18443) (CookieFile (dataDir </> "regtest" </> ".cookie"))
      (n.hostFrom, n.portFrom, n.credentialsFrom, n.dataDirectoryFrom) `shouldBe` (Default, Default, Default, Default)
      (n.dataDirectory, n.blocksDirectory) `shouldBe` (dataDir </> "regtest", dataDir </> "regtest" </> "blocks")
      m <- found env (NodeNetwork BitcoinCashNode Testnet4)
      (m.arguments, m.rpc.endpoint) `shouldBe` (["-testnet4"], TcpEndpoint "127.0.0.1" 28332)
      c <- found env (NodeNetwork BitcoinCore Testnet4)
      c.rpc.endpoint `shouldBe` TcpEndpoint "127.0.0.1" 48332
      main <- found env (NodeNetwork BitcoinCashNode Main)
      (main.arguments, main.dataDirectory) `shouldBe` ([], dataDir)
  it "uses no argument when the file chooses the network, and says where each value was written" $
    withHome $ \env dataDir -> do
      let conf = dataDir </> "bitcoin.conf"
      write conf "regtest=1\nrpcport=1\n[regtest]\nrpcport=18502\nrpcuser=alice\nrpcpassword=p@ss w=rd!\"'$\\\n"
      forM_ both $ \k -> do
        n <- found env (NodeNetwork k Regtest)
        n.arguments `shouldBe` []
        n.rpc `shouldBe` RpcConfig (TcpEndpoint "127.0.0.1" 18502) (UserPassword "alice" (password "p@ss w=rd!\"'$\\"))
        (n.portFrom, n.credentialsFrom) `shouldBe` (Written (Origin conf 4), Written (Origin conf 6))
  it "includes files relative to the data directory, the network's first in Core and last in Bitcoin Cash Node" $
    withHome $ \env dataDir -> do
      write (dataDir </> "bitcoin.conf") "regtest=1\nincludeconf=a.conf\n[regtest]\nincludeconf=b.conf\n"
      write (dataDir </> "a.conf") "rpcuser=fromA\nrpcpassword=pa\nincludeconf=missing.conf\n"
      write (dataDir </> "b.conf") "rpcuser=fromB\nrpcpassword=pb\n"
      core <- found env coreRegtest
      core.rpc.credentials `shouldBe` UserPassword "fromB" (password "pb")
      core.configFile `shouldBe` ConfigRead (dataDir </> "bitcoin.conf") [dataDir </> "b.conf", dataDir </> "a.conf"]
      bchn <- found env bchnRegtest
      bchn.rpc.credentials `shouldBe` UserPassword "fromA" (password "pa")
      bchn.credentialsFrom `shouldBe` Written (Origin (dataDir </> "a.conf") 2)
  it "fails on an included file that cannot be read, and on Core's included folder" $
    withHome $ \env dataDir -> do
      write (dataDir </> "bitcoin.conf") "includeconf=nothing.conf\n"
      forM_ both $ \k ->
        failure env (NodeNetwork k Regtest) `shouldReturn` (Nothing, IncludeFailed (dataDir </> "nothing.conf"))
      write (dataDir </> "bitcoin.conf") "includeconf=sub\n"
      createDirectoryIfMissing True (dataDir </> "sub")
      failure env coreRegtest `shouldReturn` (Nothing, IncludeIsFolder (dataDir </> "sub"))
      fmap (.configFile) (found env bchnRegtest)
        `shouldReturn` ConfigRead (dataDir </> "bitcoin.conf") [dataDir </> "sub"]
  it "follows datadir= of the file, which must exist and, for Core, hold no other bitcoin.conf" $
    withHome $ \env dataDir -> do
      let elsewhere = dataDir </> ".." </> "elsewhere"
          conf = dataDir </> "bitcoin.conf"
      write conf ("datadir=" <> B.pack (map (toEnum . fromEnum) elsewhere) <> "\n")
      forM_ both $ \k ->
        failure env (NodeNetwork k Regtest) >>= \case
          (Just 1, NoDataDirectory _) -> return ()
          other -> expectationFailure (show other)
      createDirectoryIfMissing True elsewhere
      core <- found env coreRegtest
      core.dataDirectory `shouldBe` lexicallyNormal elsewhere </> "regtest"
      core.dataDirectoryFrom `shouldBe` Written (Origin conf 1)
      core.rpc.credentials `shouldBe` CookieFile (lexicallyNormal elsewhere </> "regtest" </> ".cookie")
      bchn <- found env bchnRegtest
      bchn.dataDirectory `shouldBe` elsewhere </> "regtest"
      write (elsewhere </> "bitcoin.conf") ""
      failure env coreRegtest `shouldReturn` (Just 1, IgnoredConfig (lexicallyNormal elsewhere </> "bitcoin.conf"))
      _ <- found env bchnRegtest
      B.appendFile conf "allowignoredconf=1\n"
      fmap (.dataDirectory) (found env coreRegtest) `shouldReturn` lexicallyNormal elsewhere </> "regtest"
  it "takes rpccookiefile relative to the network's folder, and Core's negation as no credentials" $
    withHome $ \env dataDir -> do
      let conf = dataDir </> "bitcoin.conf"
      write conf "rpccookiefile=my.cookie\n"
      forM_ both $ \k -> do
        n <- found env (NodeNetwork k Regtest)
        n.rpc.credentials `shouldBe` CookieFile (dataDir </> "regtest" </> "my.cookie")
        n.credentialsFrom `shouldBe` Written (Origin conf 1)
      write conf "rpccookiefile=/run/node.cookie\n"
      fmap (.rpc.credentials) (found env coreRegtest) `shouldReturn` CookieFile "/run/node.cookie"
      write conf "norpccookiefile=1\n"
      failure env coreRegtest `shouldReturn` (Just 1, NoCredentials)
      fmap (.rpc.credentials) (found env bchnRegtest) `shouldReturn` CookieFile (dataDir </> "regtest" </> "0")
      write conf "norpccookiefile=1\nrpcpassword=x\n"
      fmap (.rpc.credentials) (found env coreRegtest) `shouldReturn` UserPassword "" (password "x")
  it "reads a negated rpcpassword as the password 0, as both nodes do" $
    withHome $ \env dataDir -> do
      write (dataDir </> "bitcoin.conf") "rpcuser=bob\nrpcpassword=secret\nnorpcpassword=1\n"
      forM_ both $ \k ->
        fmap (.rpc.credentials) (found env (NodeNetwork k Regtest)) `shouldReturn` UserPassword "bob" (password "0")
  it "refuses a network-only option outside its section, as the node does, on other networks than main" $
    withHome $ \env dataDir -> do
      write (dataDir </> "bitcoin.conf") "rpcport=18505\n"
      forM_ both $ \k -> do
        failure env (NodeNetwork k Regtest) `shouldReturn` (Just 1, NetworkOnlyOutsideSection "rpcport" "regtest")
        fmap (.rpc.endpoint) (found env (NodeNetwork k Main)) `shouldReturn` TcpEndpoint "127.0.0.1" 18505
  it "takes the port of rpcconnect, below rpcport, in Core" $
    withHome $ \env dataDir -> do
      let conf = dataDir </> "bitcoin.conf"
      write conf "rpcconnect=127.0.0.2:9999\n"
      n <- found env coreRegtest
      (n.rpc.endpoint, n.hostFrom, n.portFrom)
        `shouldBe` (TcpEndpoint "127.0.0.2" 9999, Written (Origin conf 1), Written (Origin conf 1))
      B.appendFile conf "[regtest]\nrpcport=7\n"
      fmap (.rpc.endpoint) (found env coreRegtest) `shouldReturn` TcpEndpoint "127.0.0.2" 7
      write conf "rpcconnect=h:x\n"
      failure env coreRegtest `shouldReturn` (Just 1, BadRpcConnect "h:x")
      write conf "[regtest]\nrpcport=abc\n"
      failure env coreRegtest `shouldReturn` (Just 2, BadRpcPort "abc")
  it "refuses the options of bitcoin-cli that Bitcoin Cash Node does not know, as that node does" $
    withHome $ \env dataDir -> do
      let conf = dataDir </> "bitcoin.conf"
      write conf "regtest=1\nrpcwait=1\n"
      failure env bchnRegtest `shouldReturn` (Just 2, NodeRefusesOption "rpcwait")
      fmap (.rpc.endpoint) (found env coreRegtest) `shouldReturn` TcpEndpoint "127.0.0.1" 18443
      write conf "rpcconnect=127.0.0.2\n"
      failure env bchnRegtest `shouldReturn` (Just 1, NodeRefusesOption "rpcconnect")
  it "says when the file chooses another network, and lets Core's argument win over chain=" $
    withHome $ \env dataDir -> do
      let conf = dataDir </> "bitcoin.conf"
      write conf "regtest=1\n"
      failure env (NodeNetwork BitcoinCashNode Main) `shouldReturn` (Nothing, OtherNetworkChosen "regtest")
      failure env (NodeNetwork BitcoinCore Main) >>= \case
        (Just 1, ChainConflict names) -> names `shouldMatchList` ["chain", "regtest"]
        other -> expectationFailure (show other)
      write conf "chain=regtest\n"
      fmap (.arguments) (found env (NodeNetwork BitcoinCore Main)) `shouldReturn` ["-chain=main"]
      write conf "chain=nonet\n"
      fmap (.arguments) (found env coreRegtest) `shouldReturn` ["-chain=regtest"]
  it "puts the blocks under blocksdir with the network's folder, which must exist" $
    withHome $ \env dataDir -> do
      let conf = dataDir </> "bitcoin.conf"
          blocks = dataDir </> ".." </> "blocks"
      write conf ("blocksdir=" <> B.pack (map (toEnum . fromEnum) blocks) <> "\n")
      forM_ both $ \k ->
        failure env (NodeNetwork k Regtest) >>= \case
          (Just 1, NoBlocksDirectory _) -> return ()
          other -> expectationFailure (show other)
      createDirectoryIfMissing True blocks
      core <- found env coreRegtest
      (core.blocksDirectory, core.blocksDirectoryFrom)
        `shouldBe` (lexicallyNormal blocks </> "regtest" </> "blocks", Written (Origin conf 1))
      fmap (.blocksDirectory) (found env (NodeNetwork BitcoinCashNode Main)) `shouldReturn` blocks </> "blocks"
  it "goes on with no options when bitcoin.conf cannot be read, as both nodes do" $
    withHome $ \env dataDir -> do
      let conf = dataDir </> "bitcoin.conf"
      write conf "rpcport=1\n"
      locked conf $ \closed ->
        if not closed
          then pendingWith "this user reads every file"
          else forM_ both $ \k -> do
            n <- found env (NodeNetwork k Regtest)
            n.configFile `shouldSatisfy` \case
              ConfigUnreadable p _ -> p == conf
              _ -> False
            n.rpc.endpoint `shouldBe` TcpEndpoint "127.0.0.1" 18443
  it "finds the data directory of macOS, and / for an unset HOME" $ do
    defaultDataDirectory (Environment (Just "/Users/u") "/" MacOS)
      `shouldBe` "/Users/u/Library/Application Support/Bitcoin"
    defaultDataDirectory (Environment Nothing "/" Unix) `shouldBe` "/.bitcoin"
    defaultDataDirectory (Environment (Just "") "/" Unix) `shouldBe` "/.bitcoin"

-- | The node found with no network given, checked to be what
-- 'findLocalNode' finds for the network that it names, with no argument.
foundDefault :: Environment -> NodeKind -> IO LocalNode
foundDefault env k = do
  n <- findDefaultNode env k >>= either (fail . T.unpack . describeConfigError) return
  n.arguments `shouldBe` []
  findLocalNode env n.network `shouldReturn` Right n
  return n

-- | The problem of a search with no network given that fails, with its line.
defaultFailure :: Environment -> NodeKind -> IO (Maybe Int, ConfigProblem)
defaultFailure env k =
  findDefaultNode env k >>= \case
    Left e -> return (e.line, e.problem)
    Right x -> fail ("found " <> show x)

defaultSpec :: Spec
defaultSpec = describe "findDefaultNode" $ do
  it "takes main, its port and the cookie of the main folder when there is no file" $
    withHome $ \env dataDir -> forM_ both $ \k -> do
      n <- foundDefault env k
      n.network `shouldBe` NodeNetwork k Main
      n.configFile `shouldBe` ConfigAbsent (dataDir </> "bitcoin.conf")
      n.rpc `shouldBe` RpcConfig (TcpEndpoint "127.0.0.1" 8332) (CookieFile (dataDir </> ".cookie"))
      (n.dataDirectory, n.blocksDirectory) `shouldBe` (dataDir, dataDir </> "blocks")
  it "takes the network of each spelling that the node knows, and main for the other node's" $
    withHome $ \env dataDir -> do
      let core =
            [ ("testnet=1\n", Testnet3, 18332),
              ("chain=test\n", Testnet3, 18332),
              ("testnet4=1\n", Testnet4, 48332),
              ("chain=testnet4\n", Testnet4, 48332),
              ("signet=1\n", Signet, 38332),
              ("chain=signet\n", Signet, 38332),
              ("regtest=\n", Regtest, 18443),
              ("chain=regtest\n", Regtest, 18443),
              ("chain=main\n", Main, 8332),
              ("scalenet=1\nchipnet=1\n", Main, 8332)
            ]
          bchn =
            [ ("testnet=1\n", Testnet3, 18332),
              ("testnet4=1\n", Testnet4, 28332),
              ("scalenet=1\n", Scalenet, 38332),
              ("chipnet=1\n", Chipnet, 48332),
              ("regtest=\n", Regtest, 18443),
              ("chain=regtest\nsignet=1\n", Main, 8332)
            ]
      forM_ [(BitcoinCore, core), (BitcoinCashNode, bchn)] $ \(k, cases) ->
        forM_ cases $ \(file, c, port) -> do
          write (dataDir </> "bitcoin.conf") file
          n <- foundDefault env k
          (file, n.network, n.rpc.endpoint) `shouldBe` (file, NodeNetwork k c, TcpEndpoint "127.0.0.1" port)
          n.rpc.credentials `shouldBe` CookieFile (dataDir </> dataSubdirectory c </> ".cookie")
  it "reads the network from the default section only, the last value winning" $
    withHome $ \env dataDir -> forM_ both $ \k -> do
      write (dataDir </> "bitcoin.conf") "[regtest]\nregtest=1\n[test]\ntestnet=1\n"
      fmap (.network.chain) (foundDefault env k) `shouldReturn` Main
      write (dataDir </> "bitcoin.conf") "regtest=1\nregtest=0\ntestnet=1\n"
      fmap (.network.chain) (foundDefault env k) `shouldReturn` Testnet3
      write (dataDir </> "bitcoin.conf") "regtest=1\nnoregtest=1\n"
      fmap (.network.chain) (foundDefault env k) `shouldReturn` Main
  it "takes the network's section over the default one, by the name of the section of each node" $
    withHome $ \env dataDir -> do
      let conf = dataDir </> "bitcoin.conf"
      write conf . B.concat $
        [ "testnet4=1\nrpcuser=u\nrpcpassword=p\nrpcport=1\n",
          "[main]\nrpcport=2\n[testnet4]\nrpcport=3\nrpcpassword=core\n[test4]\nrpcport=4\nrpcpassword=bchn\n"
        ]
      core <- foundDefault env BitcoinCore
      (core.rpc.endpoint, core.rpc.credentials, core.portFrom)
        `shouldBe` (TcpEndpoint "127.0.0.1" 3, UserPassword "u" (password "core"), Written (Origin conf 8))
      bchn <- foundDefault env BitcoinCashNode
      (bchn.rpc.endpoint, bchn.rpc.credentials, bchn.portFrom)
        `shouldBe` (TcpEndpoint "127.0.0.1" 4, UserPassword "u" (password "bchn"), Written (Origin conf 11))
  it "refuses a network-only option in the default section alone, off main, as the node does" $
    withHome $ \env dataDir -> do
      write (dataDir </> "bitcoin.conf") "regtest=1\nrpcport=1\n[main]\nrpcport=2\n"
      forM_ both $ \k ->
        defaultFailure env k `shouldReturn` (Just 2, NetworkOnlyOutsideSection "rpcport" "regtest")
      write (dataDir </> "bitcoin.conf") "rpcport=1\n"
      forM_ both $ \k -> fmap (.rpc.endpoint) (foundDefault env k) `shouldReturn` TcpEndpoint "127.0.0.1" 1
  it "refuses two networks, as each node does, and Core's chain= that names none" $
    withHome $ \env dataDir -> do
      let conflict k file names = do
            write (dataDir </> "bitcoin.conf") file
            defaultFailure env k >>= \case
              (Just _, ChainConflict ns) -> ns `shouldMatchList` names
              other -> expectationFailure (show other)
      forM_ both $ \k -> conflict k "regtest=1\ntestnet=1\n" ["regtest", "testnet"]
      conflict BitcoinCore "chain=regtest\ntestnet4=1\n" ["chain", "testnet4"]
      conflict BitcoinCore "chain=main\nsignet=1\n" ["chain", "signet"]
      conflict BitcoinCashNode "testnet4=1\nchipnet=1\n" ["testnet4", "chipnet"]
      write (dataDir </> "bitcoin.conf") "chain=regtest\nchain=test\n"
      fmap (.network.chain) (foundDefault env BitcoinCore) `shouldReturn` Regtest
      write (dataDir </> "bitcoin.conf") "rpcuser=a\nchain=nonet\n"
      defaultFailure env BitcoinCore `shouldReturn` (Just 2, UnknownChain "nonet")
  it "follows an includeconf that chooses the network, as the node does and its bitcoin-cli does not" $
    withHome $ \env dataDir -> do
      write (dataDir </> "bitcoin.conf") "includeconf=net.conf\n"
      write (dataDir </> "net.conf") "regtest=1\n[regtest]\nrpcport=18555\n"
      forM_ both $ \k -> do
        n <- foundDefault env k
        (n.network.chain, n.rpc.endpoint) `shouldBe` (Regtest, TcpEndpoint "127.0.0.1" 18555)
        n.configFile `shouldBe` ConfigRead (dataDir </> "bitcoin.conf") [dataDir </> "net.conf"]
      write (dataDir </> "bitcoin.conf") "testnet=1\nincludeconf=net.conf\n"
      forM_ both $ \k ->
        defaultFailure env k >>= \case
          (Just _, ChainConflict ns) -> ns `shouldMatchList` ["regtest", "testnet"]
          other -> expectationFailure (show other)
  it "reads the files of the default data directory of the environment" $
    withSystemTempDirectory "haskoin-local" $ \tmp -> do
      let env = Environment {home = Just tmp, workingDirectory = tmp, platform = MacOS}
          dataDir = tmp </> "Library" </> "Application Support" </> "Bitcoin"
      createDirectoryIfMissing True dataDir
      write (dataDir </> "bitcoin.conf") "regtest=1\n"
      forM_ both $ \k -> do
        n <- foundDefault env k
        (n.network.chain, n.dataDirectory) `shouldBe` (Regtest, dataDir </> "regtest")
  it "reads the files by both nodes' rules at once, which can choose different networks" $
    withHome $ \env dataDir -> do
      write (dataDir </> "bitcoin.conf") "chipnet=1\n"
      found' <- findDefaultNodes env
      [(k, (.network) <$> n) | (k, n) <- found']
        `shouldBe` [ (BitcoinCore, Right (NodeNetwork BitcoinCore Main)),
                     (BitcoinCashNode, Right (NodeNetwork BitcoinCashNode Chipnet))
                   ]
  it "names the network of a node by the chain that it reports" $
    forM_ both $ \k -> forM_ (chainsOf k) $ \c ->
      (chainName (NodeNetwork k c) >>= chainOfName k) `shouldBe` Just c

-- | Take every permission from a file or folder for an action, and give
-- them back after. The action learns whether this user is then refused.
locked :: FilePath -> (Bool -> IO a) -> IO a
locked path act = do
  kept <- getPermissions path
  bracket_ (setPermissions path emptyPermissions) (setPermissions path kept) $ do
    refused <- try @IOException (B.readFile path)
    act (either (const True) (const False) refused)

probeSpec :: Spec
probeSpec = describe "probeLocalNode" $ do
  it "finds no node when the cookie is not there and no password is set" $
    withHome $ \env dataDir -> do
      n <- found env coreRegtest
      probeLocalNode n `shouldReturn` NotRunning (NoCookie (dataDir </> "regtest" </> ".cookie"))
  it "finds no node when nothing listens" $
    withHome $ \env _ -> do
      n <- found env coreRegtest
      port <- closedPort
      let closed = n {rpc = RpcConfig (TcpEndpoint "127.0.0.1" port) (UserPassword "u" (password "p"))}
      probeLocalNode closed >>= \case
        NotRunning (CannotConnect _) -> return ()
        other -> expectationFailure (show other)
  it "says that a cookie that is there cannot be read, and names a folder that cannot be entered" $
    withHome $ \env dataDir -> do
      let netDir = dataDir </> "regtest"
          cookie = netDir </> ".cookie"
      createDirectoryIfMissing True netDir
      write cookie "__cookie__:abc"
      n <- found env coreRegtest
      locked cookie $ \closed ->
        if not closed
          then pendingWith "this user reads every file"
          else
            probeLocalNode n >>= \case
              Unreadable p _ -> p `shouldBe` cookie
              other -> expectationFailure (show other)
      locked netDir $ \closed -> do
        canRead <- readable <$> getPermissions netDir
        if not closed && canRead
          then pendingWith "this user enters every folder"
          else
            probeLocalNode n >>= \case
              Unreadable p _ -> p `shouldBe` netDir
              other -> expectationFailure (show other)

zmqSpec :: Spec
zmqSpec = describe "the sockets of ZeroMQ" $ do
  let note k a = ZmqNotification k a Nothing
  it "gives each needed topic its first socket, reached on the loopback when bound to all" $ do
    let notes =
          [ note "hashblock" "tcp://0.0.0.0:28332",
            note "hashblock" "tcp://127.0.0.1:1",
            note "hashtx" "tcp://[::]:28333",
            note "rawtx" "ipc:///run/zmq.sock",
            note "sequence" "tcp://*:28334"
          ]
    zmqSockets BitcoinCore Nothing notes [HashBlock, HashTx, RawTx, Sequence, HashBlock]
      `shouldBe` Right
        ( Map.fromList
            [ (HashBlock, TcpEndpoint "127.0.0.1" 28332),
              (HashTx, TcpEndpoint "::1" 28333),
              (RawTx, UnixEndpoint "/run/zmq.sock"),
              (Sequence, TcpEndpoint "127.0.0.1" 28334)
            ]
        )
    zmqSockets BitcoinCore Nothing notes [] `shouldBe` Right Map.empty
  it "writes the lines of the missing topics on the default address, naming the file" $
    zmqAdvice BitcoinCore (Just "/home/u/.bitcoin/bitcoin.conf") [] [HashBlock, HashTx] []
      `shouldBe` T.unlines
        [ "Bitcoin Core does not publish the ZeroMQ topics hashblock and hashtx.",
          "Add these lines to its configuration file /home/u/.bitcoin/bitcoin.conf, \
          \above any [section] line, and restart it:",
          "",
          "zmqpubhashblock=tcp://127.0.0.1:28332",
          "zmqpubhashtx=tcp://127.0.0.1:28332"
        ]
  it "reuses the node's address in its own syntax, and says which topics it has no option for" $ do
    let core = [note "hashblock" "ipc:///run/z.sock"]
        bchn = [note "hashblock" "ipc:///run/z.sock"]
    zmqAdvice BitcoinCore Nothing core [HashTx] [HashDs]
      `shouldBe` T.unlines
        [ "Bitcoin Core does not publish the ZeroMQ topic hashtx.",
          "Add this line to its configuration file (bitcoin.conf in its data directory), \
          \above any [section] line, and restart it:",
          "",
          "zmqpubhashtx=unix:/run/z.sock",
          "",
          "Bitcoin Core cannot publish the ZeroMQ topic hashds: it has no option for it."
        ]
    zmqAdvice BitcoinCashNode Nothing bchn [] [Sequence]
      `shouldBe` "Bitcoin Cash Node cannot publish the ZeroMQ topic sequence: it has no option for it.\n"
    zmqAdvice BitcoinCashNode (Just "c") [note "hashtx" "tcp://0.0.0.0:5"] [HashBlock, RawBlock, RawTx] []
      `shouldBe` T.unlines
        [ "Bitcoin Cash Node does not publish the ZeroMQ topics hashblock, rawblock and rawtx.",
          "Add these lines to its configuration file c, above any [section] line, and restart it:",
          "",
          "zmqpubhashblock=tcp://0.0.0.0:5",
          "zmqpubrawblock=tcp://0.0.0.0:5",
          "zmqpubrawtx=tcp://0.0.0.0:5"
        ]
  it "fails with the missing and unsupported topics and the advice" $
    zmqSockets BitcoinCashNode (Just "c") [note "hashblock" "tcp://0.0.0.0:5"] [HashBlock, HashTx, Sequence]
      `shouldBe` Left
        ( ZmqMissing
            MissingTopics
              { node = BitcoinCashNode,
                missing = [HashTx],
                unsupported = [Sequence],
                advice = zmqAdvice BitcoinCashNode (Just "c") [note "hashblock" "tcp://0.0.0.0:5"] [HashTx] [Sequence]
              }
        )
  it "fails on an address that cannot be read" $
    zmqSockets BitcoinCore Nothing [note "hashblock" "udp://x"] [HashBlock]
      `shouldBe` Left (ZmqBadAddress HashBlock "udp://x")
