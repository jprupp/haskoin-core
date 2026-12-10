{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Bitcoind.Local
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The node that the user runs on this machine: where its RPC answers, how
-- to prove oneself to it, where its data and its block files are, found
-- from its files alone as its own @bitcoin-cli@ finds them; and then a
-- probe of what answers there.
--
-- = What it is for
--
-- A program that follows a node, such as Haskoin Store, needs the node's
-- RPC and, to read blocks fast, its @blk*.dat@ files. A user who runs a node
-- has already told it all of that, in @bitcoin.conf@ or by its defaults,
-- and expects a tool on the same machine to find it with no setting, as
-- @bitcoin-cli@ does. 'findLocalNode' answers what @bitcoin-cli@ would
-- reach; 'probeLocalNode' asks what is there, and says, typed, whether it
-- is the node wanted, nothing, a node that refuses the credentials, or a
-- node of another chain or network. A program that finds nothing may then
-- run a node of its own; that choice is the program's, not this module's.
--
-- = How the node is found
--
-- 'findLocalNode' does what @AppInitRPC@ and @CallRPC@ of
-- @src\/bitcoin-cli.cpp@ do, in both nodes, with the rules of the files of
-- "Haskoin.Bitcoind.Config":
--
-- 1. The data directory by default (@GetDefaultDataDir@ of
--    @src\/common\/args.cpp@ of Core, @src\/util\/system.cpp@ of Bitcoin
--    Cash Node): @$HOME\/.bitcoin@ on Linux and other Unix systems,
--    @$HOME\/Library\/Application Support\/Bitcoin@ on macOS, @\/@ for an
--    unset or empty @HOME@. Windows is not handled: the library is for
--    POSIX systems, and the folder there comes from the shell's API.
-- 2. @bitcoin.conf@ in it (@ReadConfigFiles@). A missing file is no error,
--    and neither is one that cannot be read, which both nodes pass over in
--    silence ('ConfigUnreadable' says so). Then the files of
--    @includeconf@, relative to that directory, of the default section
--    and of the network's: Core reads the network's first, Bitcoin Cash
--    Node the default's first, which decides which value wins when both
--    set an option. An @includeconf@ in an included file is ignored, by
--    both. Here the node and its @bitcoin-cli@ part: neither
--    @bitcoin-cli@ registers @includeconf@, so each drops it as an option
--    it does not know and reads no included file. The tests saw
--    @bitcoin-cli@ fail against a node whose network and port were in an
--    included file. This module reads the included files, as the node
--    does, so as to find the node where it is.
-- 3. The network: the user runs @bitcoin-cli@ with no argument when the
--    file chooses the network wanted (@regtest=1@, @chain=testnet4@),
--    else with the argument of the network ('networkArgument'). Both are
--    tried, in that order. 'findDefaultNode' takes no network: it is the
--    first try alone, on whatever network the files choose (see below).
-- 4. @datadir@ set in the file changes the data directory, but no other
--    file is read from it. The network's folder is under it.
-- 5. The RPC: @rpcconnect@ (127.0.0.1 by default, with a port or not),
--    @rpcport@ (which wins over the port of @rpcconnect@), else the port of
--    the network ('defaultRpcPort'). The credentials: @rpcuser@ and
--    @rpcpassword@ when the password is not empty, else the cookie file,
--    @rpccookiefile@ (relative to the network's folder) or @.cookie@ there
--    (@GetAuthCookieFile@ of @src\/rpc\/request.cpp@ of Core,
--    @src\/rpc\/protocol.cpp@ of Bitcoin Cash Node).
-- 6. The folder of blocks: @blocksdir@ with the network's folder name and
--    @blocks@ under it, else @blocks@ in the network's folder
--    (@GetBlocksDirPath@ of Core, @GetBlocksDir@ of Bitcoin Cash Node).
--    @bitcoin-cli@ does not read this option; the node does, by the same
--    rules.
--
-- Beyond @bitcoin-cli@, four rules of the node itself are checked,
-- because a node cannot be running from a file that breaks them: the
-- options that apply outside @[main]@ only in their network's section
-- (@rpcport@, @rpcbind@, @port@…) set in the default section alone, which
-- both nodes refuse on other networks; a @blocksdir@ that does not exist;
-- for Core, a @datadir@ that holds another @bitcoin.conf@; and for Bitcoin
-- Cash Node, an option of its @bitcoin-cli@ that the node does not know,
-- such as @rpcconnect@, which it refuses in its file
-- ('nodeRefusedOption').
--
-- Nothing is created, changed or removed: Bitcoin Cash Node's
-- @bitcoin-cli@ creates the data directory when it is missing, and this
-- module does not.
--
-- = The network the files choose
--
-- A program that is told no network, such as Haskoin Store started with no
-- option, follows the node that runs: 'findDefaultNode' is the node that
-- @bitcoin-cli@ of a kind talks to when run with no argument at all, and
-- 'findLocalNode' of that network gives the same t'LocalNode'. Both nodes
-- choose the network the same way (@GetChainArg@ of
-- @src\/common\/args.cpp@ of Core, @GetChainName@ of
-- @src\/util\/system.cpp@ of Bitcoin Cash Node, called by @AppInitRPC@ of
-- @src\/bitcoin-cli.cpp@ through @SelectBaseParams@):
--
-- * from the options of the network in the default section only: a
--   @regtest=1@ under @[regtest]@ chooses nothing, and main is taken;
-- * each flag by its last value (@regtest=1@ then @regtest=0@ is off),
--   where every other option takes its first;
-- * more than one network chosen is an error of both ('ChainConflict'),
--   and so, in Core, is @chain=@ with any flag, even @chain=main@;
-- * the main file is read first, its network decides which section's
--   @includeconf@ is read, and the network is chosen again on all the
--   files: an included file may choose it, and the node follows. Its
--   @bitcoin-cli@ reads no included file and would stay on main; this
--   module follows the node, as everywhere else.
--
-- They differ in the names: Core knows @testnet@, @testnet4@, @signet@,
-- @regtest@ and @chain=NAME@ (any of @main@, @test@, @testnet4@,
-- @signet@, @regtest@, its first value winning; another name is refused,
-- 'UnknownChain'); Bitcoin Cash Node knows @testnet@, @testnet4@,
-- @scalenet@, @chipnet@ and @regtest@, and no @chain@. Both
-- @bitcoin-cli@ pass over an option that they do not know, and so does
-- Core's node, so @chipnet=1@ is main for Core, and @signet=1@ or
-- @chain=regtest@ main for Bitcoin Cash Node's @bitcoin-cli@ (its node
-- refuses such a file and does not start). The section of testnet4 is
-- @[testnet4]@ for Core and @[test4]@ for Bitcoin Cash Node, and its port
-- 48332 and 28332. This is why the kind is an argument, and why
-- 'findDefaultNodes' gives the reading of each kind: the probe of a
-- reading says which node answers there.
--
-- = What is not handled
--
-- Options that only change how @bitcoin-cli@ waits or what it sends, and
-- not where: @rpcwait@, @rpcclienttimeout@, @rpcwallet@, @stdin@,
-- @stdinrpcpass@ (a password typed by the user, which no file holds), and
-- Core's @ipcconnect@, which only a node built for several processes
-- (@bitcoin-node@) answers; the released @bitcoind@ has no IPC, and
-- @bitcoin-cli@ then uses the RPC. A relative @datadir@ or @blocksdir@ is
-- taken against the working directory given, which is what @bitcoin-cli@
-- does, and is the node's own only when it was started there. A @datadir@
-- of a network's section that does not exist is an error here, where
-- @bitcoin-cli@ would look for the cookie relative to its working
-- directory. Other refusals of the node are not modelled: an option that
-- Bitcoin Cash Node does not know (it reads its file with
-- @ignore_invalid_keys@ false), or a value out of range; the probe then
-- finds nothing running.
--
-- = Telling the nodes apart
--
-- Both nodes use @~\/.bitcoin@, the same ports on main, testnet3 and
-- regtest, and the same names of networks there, so a file or a port says
-- nothing of which node it is. 'probeLocalNode' asks the node: the name in
-- its @subversion@ (@getnetworkinfo@) is the one that each node is built
-- with, @\/Satoshi:@ for Core (@UA_NAME@ of @src\/clientversion.cpp@) and
-- @\/Bitcoin Cash Node:@ for Bitcoin Cash Node (@CLIENT_NAME@ of
-- @src\/clientversion.cpp@), as 'nodeKindOf' reads it. No option changes
-- that name: @-uacomment@ only adds comments in brackets after the
-- version, and both nodes refuse characters other than those of
-- @SAFE_CHARS_UA_COMMENT@ there, so a comment cannot write a slash. The
-- network is then the @chain@ of @getblockchaininfo@. Fields that one node
-- has and the other lacks would also tell them apart, but they change
-- between releases; the name is what the nodes themselves tell their
-- peers.
module Haskoin.Bitcoind.Local
  ( -- * Finding the node
    Environment (..),
    Platform (..),
    currentEnvironment,
    defaultDataDirectory,
    LocalNode (..),
    ConfigFile (..),
    configPath,
    Source (..),
    findLocalNode,
    findDefaultNode,
    findDefaultNodes,

    -- * Probing it
    Probe (..),
    NotRunning (..),
    NodeFacts (..),
    probeLocalNode,
    describeProbe,

    -- * The networks and the files
    module Haskoin.Bitcoind.Config,
  )
where

import Control.Exception (IOException, try)
import Control.Monad (filterM)
import Data.Aeson (Value (..), withObject, (.:))
import Data.Aeson.Types (parseEither)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeLatin1, decodeUtf8')
import Haskoin.Bitcoind.Config
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.Rpc
import System.Directory
  ( canonicalizePath,
    doesDirectoryExist,
    doesFileExist,
    getCurrentDirectory,
    getPermissions,
    searchable,
  )
import System.Environment (lookupEnv)
import System.FilePath (isAbsolute, splitDirectories, takeDirectory, (</>))
import System.IO.Error (isDoesNotExistError, isPermissionError)
import System.Info (os)

-------------------------------------------------------------------------------
-- Finding the node
-------------------------------------------------------------------------------

-- | What the search depends on besides the files: given, so that a test
-- can make a home of its own, and never read inside 'findLocalNode'.
data Environment = Environment
  { -- | @HOME@, as the environment has it
    home :: !(Maybe FilePath),
    -- | where relative paths of the file start, as for @bitcoin-cli@
    workingDirectory :: !FilePath,
    platform :: !Platform
  }
  deriving (Eq, Show)

-- | The systems whose data directory differs.
data Platform
  = -- | Linux and the other Unix systems
    Unix
  | MacOS
  deriving (Eq, Show, Enum, Bounded)

-- | The environment of this process.
currentEnvironment :: IO Environment
currentEnvironment = do
  home <- lookupEnv "HOME"
  workingDirectory <- getCurrentDirectory
  return Environment {home, workingDirectory, platform = if os == "darwin" then MacOS else Unix}

-- | The data directory of both nodes when nothing sets another
-- (@GetDefaultDataDir@).
defaultDataDirectory :: Environment -> FilePath
defaultDataDirectory env = case env.platform of
  Unix -> base </> ".bitcoin"
  MacOS -> base </> "Library" </> "Application Support" </> "Bitcoin"
  where
    base = case env.home of
      Just h | not (null h) -> h
      _ -> "/"

-- | Where a value of t'LocalNode' came from.
data Source
  = -- | the default of the node
    Default
  | -- | this line of a file
    Written !Origin
  deriving (Eq, Show)

-- | The configuration file, and whether it was read.
data ConfigFile
  = -- | read, with the files that it included, in the order read
    ConfigRead !FilePath ![FilePath]
  | -- | not there: the node then runs on its defaults
    ConfigAbsent !FilePath
  | -- | there but not readable, which both nodes pass over in silence:
    -- with why
    ConfigUnreadable !FilePath !Text
  deriving (Eq, Show)

-- | The path of the configuration file, read or not: the file where the
-- user adds an option ('Haskoin.Bitcoind.Zmq.Discover.zmqAdvice'), since a
-- node reads it from there when it starts. Always a path: 'Maybe' only
-- because that is what 'Haskoin.Bitcoind.Zmq.Discover.discoverZmq' takes
-- from a caller that has no file at hand.
configPath :: ConfigFile -> Maybe FilePath
configPath = \case
  ConfigRead p _ -> Just p
  ConfigAbsent p -> Just p
  ConfigUnreadable p _ -> Just p

-- | The node of the user, as its own @bitcoin-cli@ would reach it, with the
-- options that the node reads (see the head of the module on
-- @includeconf@).
data LocalNode = LocalNode
  { network :: !NodeNetwork,
    -- | the arguments that @bitcoin-cli@ is taken to run with: none, or the
    -- network ('networkArgument')
    arguments :: ![Text],
    configFile :: !ConfigFile,
    -- | where its RPC answers, and the credentials, a cookie file or a
    -- user and password
    rpc :: !RpcConfig,
    hostFrom :: !Source,
    portFrom :: !Source,
    credentialsFrom :: !Source,
    -- | the folder of the network, in which the node keeps its cookie,
    -- logs and chain state
    dataDirectory :: !FilePath,
    dataDirectoryFrom :: !Source,
    -- | the folder of the @blk*.dat@ and @rev*.dat@ files
    blocksDirectory :: !FilePath,
    blocksDirectoryFrom :: !Source
  }
  deriving (Eq, Show)

-- | The node of the user for a node and network: where its RPC answers
-- and with which credentials, as @bitcoin-cli@ computes them from the
-- options that the node reads, from the files of the data directory in the
-- home of the environment; or the error that @bitcoin-cli@ or the node
-- would stop on, with its file and line. It reads files only, and changes
-- none; whether something answers is 'probeLocalNode'.
findLocalNode :: Environment -> NodeNetwork -> IO (Either ConfigError LocalNode)
findLocalNode env want = findNode env want.kind (Just want.chain)

-- | The node of the user of a kind, on the network that the files choose,
-- main when they choose none: what that node's @bitcoin-cli@ run with no
-- argument at all would talk to, with the same data directory, section of
-- the network, port and credentials. It is 'findLocalNode' of that network
-- whenever the files choose one that the node runs, with 'arguments' empty;
-- the rules of the files are the same code (see the head of the module on
-- the network that the files choose).
--
-- The kind is given because the two nodes read @bitcoin.conf@ by different
-- rules: Core knows @chain=@ and @signet=1@, Bitcoin Cash Node knows
-- @scalenet=1@ and @chipnet=1@, and each ignores the options of the other,
-- so one file can choose a network for one node and main for the other.
-- What answers is then for 'probeLocalNode' to say; 'findDefaultNodes' reads
-- the files by both rules at once. Errors: 'ChainConflict' when the files
-- choose two networks, which both nodes refuse; 'UnknownChain' when Core's
-- @chain=@ names no network; and those of 'findLocalNode'.
findDefaultNode :: Environment -> NodeKind -> IO (Either ConfigError LocalNode)
findDefaultNode env kind = findNode env kind Nothing

-- | The node of the user as each node would read the files, Bitcoin Core
-- first: 'findDefaultNode' of both kinds, for a program that is given no
-- network and must learn from the machine which node and network to follow.
--
-- Both readings are returned, not the first that succeeds, because a
-- reading that succeeds can still be the wrong node's. A file of Bitcoin
-- Cash Node with @chipnet=1@ is a file of main for Core, which ignores
-- the option; one with @testnet4=1@ is testnet4 for both, at port 28332
-- for Bitcoin Cash Node and 48332 for Core. Probing only Core's reading
-- would find nothing running and never learn that a Bitcoin Cash Node
-- runs. The caller probes each reading that succeeds ('probeLocalNode'),
-- once for two readings that give the same 'rpc', and follows the one that
-- answers 'Answering'; a reading whose probe answers 'OtherNode' names, in
-- its facts, the kind whose reading is the right one.
findDefaultNodes :: Environment -> IO [(NodeKind, Either ConfigError LocalNode)]
findDefaultNodes env = mapM (\k -> (,) k <$> findDefaultNode env k) [minBound .. maxBound]

-- | The search of 'findLocalNode' (a network given) and of
-- 'findDefaultNode' (none: the files choose), one code for both.
findNode :: Environment -> NodeKind -> Maybe Chain -> IO (Either ConfigError LocalNode)
findNode env kind = \case
  Nothing ->
    readFiles [] >>= \case
      Left e -> return (Left e)
      Right (opts, cfg, net) -> case chainOfName kind (decodeLatin1 net) of
        Just c -> resolve (NodeNetwork kind c) [] opts cfg net
        -- only Core's chain= can name a network that does not exist
        Nothing -> return (Left (unknownChain opts net))
  Just c -> do
    let want = NodeNetwork kind c
    case chainName want of
      Nothing -> return (Left (ConfigError confPath Nothing NotANetworkOfNode))
      Just wanted ->
        attempt want [] >>= \case
          Right (Left other)
            | other /= wanted,
              Just a <- networkArgument want ->
                attempt want [a] >>= \case
                  Right (Left again) -> return (Left (ConfigError confPath Nothing (OtherNetworkChosen again)))
                  Right (Right n) -> return (Right n)
                  Left e -> return (Left e)
          Right (Left other) -> return (Left (ConfigError confPath Nothing (OtherNetworkChosen other)))
          Right (Right n) -> return (Right n)
          Left e -> return (Left e)
  where
    base0 = defaultDataDirectory env
    confPath = base0 </> "bitcoin.conf"
    -- the node, when the files choose the network wanted with these
    -- arguments, or else the network that they choose
    attempt :: NodeNetwork -> [Text] -> IO (Either ConfigError (Either Text LocalNode))
    attempt want args =
      readFiles args >>= \case
        Left e -> return (Left e)
        Right (opts, cfg, net)
          | Just net /= (C.pack . T.unpack <$> chainName want) -> return (Right (Left (decodeLatin1 net)))
          | otherwise -> fmap Right <$> resolve want args opts cfg net
    -- Core's error for a chain= that names no network ("Unknown chain"),
    -- on the line that set it
    unknownChain :: Options -> ByteString -> ConfigError
    unknownChain opts net = case lookupOption opts Nothing False "chain" of
      Just e -> ConfigError e.origin.file (Just e.origin.line) (UnknownChain (decodeLatin1 net))
      Nothing -> ConfigError confPath Nothing (UnknownChain (decodeLatin1 net))
    readFiles :: [Text] -> IO (Either ConfigError (Options, ConfigFile, ByteString))
    readFiles args = do
      isFolder <- doesDirectoryExist confPath
      main <-
        if isFolder
          then return $ case kind of
            BitcoinCore -> Left (ConfigError confPath Nothing ConfigIsFolder)
            -- Bitcoin Cash Node opens a folder as a stream that reads no line
            BitcoinCashNode -> Right (Just [], ConfigRead confPath [])
          else
            try (B.readFile confPath) >>= \case
              Right bytes -> return ((\es -> (Just es, ConfigRead confPath [])) <$> readConfig kind confPath bytes)
              Left e
                | isDoesNotExistError e -> return (Right (Nothing, ConfigAbsent confPath))
                | otherwise -> return (Right (Nothing, ConfigUnreadable confPath (ioText e)))
      case main of
        Left e -> return (Left e)
        Right (Nothing, cfg) ->
          return ((\net -> (Options kind [], cfg, net)) <$> selectedChain (Options kind []) args confPath)
        Right (Just entries, _) -> do
          let opts = Options kind entries
          case selectedChain opts args confPath of
            Left e -> return (Left e)
            Right chain0 -> do
              let fromChain = optionValues opts (Just chain0) "includeconf"
                  fromDefault = optionValues opts Nothing "includeconf"
                  names = case kind of
                    BitcoinCore -> fromChain <> fromDefault
                    BitcoinCashNode -> fromDefault <> fromChain
              readIncludes [optionText e | e <- names] >>= \case
                Left e -> return (Left e)
                Right more -> do
                  let everything = Options kind (entries <> concatMap snd more)
                      cfg = ConfigRead confPath (map fst more)
                  return ((\net -> (everything, cfg, net)) <$> selectedChain everything args confPath)
    readIncludes :: [ByteString] -> IO (Either ConfigError [(FilePath, [Entry])])
    readIncludes = \case
      [] -> return (Right [])
      n : rest -> do
        -- relative to the data directory as it was before the file was
        -- read: AbsPathForConfigVal uses the folder cached then
        let raw = C.unpack n
            path
              | isAbsolute raw = raw
              | kind == BitcoinCore && null raw = raw
              | otherwise = base0 </> raw
            failed p = return (Left (ConfigError confPath Nothing p))
        isFolder <- if null path then return False else doesDirectoryExist path
        found <-
          if isFolder
            then case kind of
              BitcoinCore -> failed (IncludeIsFolder path)
              BitcoinCashNode -> return (Right (path, []))
            else
              try (B.readFile path) >>= \case
                Left (_ :: IOException) -> failed (IncludeFailed path)
                Right bytes -> return ((,) path <$> readConfig kind path bytes)
        case found of
          Left e -> return (Left e)
          Right x -> fmap (x :) <$> readIncludes rest
    resolve :: NodeNetwork -> [Text] -> Options -> ConfigFile -> ByteString -> IO (Either ConfigError LocalNode)
    resolve want args opts cfg net = do
      let look = lookupOption opts (Just net)
          wrong :: Origin -> ConfigProblem -> Either ConfigError a
          wrong o p = Left (ConfigError o.file (Just o.line) p)
      -- the data directory: the default section's must exist (the check at
      -- the end of ReadConfigFiles, made before a network is chosen), and
      -- so must the network's
      checkedDefault <- dataDirOf (lookupOption opts Nothing False "datadir")
      checkedNet <- dataDirOf (look False "datadir")
      ignored <- case (kind, checkedNet) of
        (BitcoinCore, Right (dir, Written o)) -> ignoredConfig o dir
        _ -> return Nothing
      blocks <- blocksDirOf (look False "blocksdir")
      return $ do
        _ <- checkedDefault
        (dir, dirFrom) <- checkedNet
        maybe (Right ()) Left ignored
        case unsuitableOption opts net of
          Just e -> wrong e.origin (NetworkOnlyOutsideSection (decodeLatin1 e.name) (decodeLatin1 net))
          Nothing -> Right ()
        case nodeRefusedOption opts of
          Just e -> wrong e.origin (NodeRefusesOption (decodeLatin1 e.name))
          Nothing -> Right ()
        let netDir = case dataSubdirectory want.chain of
              "" -> dir
              sub -> dir </> sub
            connect = look False "rpcconnect"
        (hostBytes, connectPort) <- case splitHostPort kind (maybe "127.0.0.1" optionText connect) of
          Just hp -> Right hp
          Nothing -> case connect of
            Just e -> wrong e.origin (BadRpcConnect (decodeLatin1 (optionText e)))
            Nothing -> Left (ConfigError confPath Nothing (BadRpcConnect "127.0.0.1"))
        host <- utf8 connect "rpcconnect" hostBytes
        (port, portFrom) <- case look True "rpcport" of
          Just e -> case rpcPortValue kind (optionText e) of
            Just p -> Right (p, Written e.origin)
            Nothing -> wrong e.origin (BadRpcPort (decodeLatin1 (optionText e)))
          Nothing -> case connectPort of
            Just p -> Right (p, writtenAt connect)
            Nothing -> Right (defaultRpcPort want, Default)
        let pass = look False "rpcpassword"
        (credentials, credentialsFrom) <- case maybe "" optionText pass of
          "" -> cookieOf netDir (look False "rpccookiefile")
          pw -> do
            let user = look False "rpcuser"
            u <- utf8 user "rpcuser" (maybe "" optionText user)
            p <- utf8 pass "rpcpassword" pw
            Right (UserPassword u (password p), writtenAt pass)
        (blocksDirectory, blocksDirectoryFrom) <- blocks netDir
        return
          LocalNode
            { network = want,
              arguments = args,
              configFile = cfg,
              rpc = RpcConfig {endpoint = TcpEndpoint (T.unpack host) port, credentials},
              hostFrom = writtenAt connect,
              portFrom,
              credentialsFrom,
              dataDirectory = netDir,
              dataDirectoryFrom = dirFrom,
              blocksDirectory,
              blocksDirectoryFrom
            }
      where
        writtenAt :: Maybe Entry -> Source
        writtenAt = maybe Default (\e -> Written e.origin)
        utf8 :: Maybe Entry -> Text -> ByteString -> Either ConfigError Text
        utf8 e n bytes = case decodeUtf8' bytes of
          Right t -> Right t
          Left _ -> case e of
            Just x -> Left (ConfigError x.origin.file (Just x.origin.line) (NotUtf8 n))
            Nothing -> Left (ConfigError confPath Nothing (NotUtf8 n))
        -- the data directory that an entry gives, checked to exist
        dataDirOf :: Maybe Entry -> IO (Either ConfigError (FilePath, Source))
        dataDirOf = \case
          Nothing -> return (Right (base0, Default))
          Just e -> do
            let raw = optionText e
                dir
                  -- Core: GetPathArg gives the default for an empty value
                  | kind == BitcoinCore && B.null raw = Nothing
                  -- Bitcoin Cash Node: system_complete of an empty path is
                  -- empty, which is no folder
                  | B.null raw = Just ""
                  | otherwise = Just (pathOption kind env.workingDirectory raw)
            case dir of
              Nothing -> return (Right (base0, Default))
              Just d -> do
                ok <- if null d then return False else doesDirectoryExist d
                return $
                  if ok
                    then Right (d, Written e.origin)
                    else Left (ConfigError e.origin.file (Just e.origin.line) (NoDataDirectory d))
        ignoredConfig :: Origin -> FilePath -> IO (Maybe ConfigError)
        ignoredConfig o dir = do
          let other = dir </> "bitcoin.conf"
          exists <- doesFileExist other
          if not exists
            then return Nothing
            else do
              origExists <- doesFileExist confPath
              same <-
                if origExists
                  then (==) <$> canonicalizePath other <*> canonicalizePath confPath
                  else return False
              let allowed = case lookupOption opts (Just net) False "allowignoredconf" of
                    Just e -> case e.value of
                      Negated -> False
                      SetTo v -> interpretBool kind v
                    Nothing -> False
              return $
                if same || allowed
                  then Nothing
                  else Just (ConfigError o.file (Just o.line) (IgnoredConfig other))
        blocksDirOf :: Maybe Entry -> IO (FilePath -> Either ConfigError (FilePath, Source))
        blocksDirOf = \case
          Nothing -> return (\netDir -> Right (netDir </> "blocks", Default))
          Just e -> do
            -- Core: a negated or empty blocksdir is an empty path, which
            -- fs::absolute refuses; Bitcoin Cash Node: a negation reads as 0
            let raw = case (kind, e.value) of
                  (BitcoinCore, Negated) -> ""
                  _ -> optionText e
                dir = if B.null raw then "" else pathOption kind env.workingDirectory raw
            ok <- if null dir then return False else doesDirectoryExist dir
            return $ \_ ->
              if ok
                then
                  Right
                    ( case dataSubdirectory want.chain of
                        "" -> dir </> "blocks"
                        sub -> dir </> sub </> "blocks",
                      Written e.origin
                    )
                else Left (ConfigError e.origin.file (Just e.origin.line) (NoBlocksDirectory dir))
        cookieOf :: FilePath -> Maybe Entry -> Either ConfigError (Credentials, Source)
        cookieOf netDir = \case
          Nothing -> Right (CookieFile (netDir </> ".cookie"), Default)
          Just e -> case (kind, e.value) of
            (BitcoinCore, Negated) -> Left (ConfigError e.origin.file (Just e.origin.line) NoCredentials)
            (BitcoinCore, SetTo "") -> Right (CookieFile (netDir </> ".cookie"), Default)
            _ -> Right (CookieFile (pathOption kind netDir (optionText e)), Written e.origin)
    ioText :: IOException -> Text
    ioText = T.pack . show

-------------------------------------------------------------------------------
-- Probing it
-------------------------------------------------------------------------------

-- | What a node says of itself.
data NodeFacts = NodeFacts
  { -- | which node, from its @subversion@; 'Nothing' for neither
    kind :: !(Maybe NodeKind),
    -- | its @subversion@, as @\/Satoshi:32.1.0\/@
    subversion :: !Text,
    -- | its release as a number, as 320100
    version :: !Int,
    -- | its network, as @getblockchaininfo@ names it: @main@, @regtest@…
    chain :: !Text,
    pruned :: !Bool,
    initialBlockDownload :: !Bool
  }
  deriving (Eq, Show)

-- | Why nothing runs.
data NotRunning
  = -- | no password is set and the cookie is not there: the node writes it
    -- when it starts and removes it when it stops
    NoCookie !FilePath
  | -- | no connection could be made to the RPC, with why
    CannotConnect !Text
  deriving (Eq, Show)

-- | What answers where a t'LocalNode' says that the node is.
data Probe
  = -- | the node wanted, and what it says of itself
    Answering !NodeFacts
  | -- | nothing runs there
    NotRunning !NotRunning
  | -- | something answers and refuses the credentials (HTTP 401)
    CredentialsRefused
  | -- | the cookie, or a folder on its way, is there and cannot be read by
    -- this user, with why: the node runs as someone else, or keeps its
    -- files from others
    Unreadable !FilePath !Text
  | -- | the node answers and is still starting, with what it is doing
    Starting !Text
  | -- | a node answers, of another chain or network than the one wanted
    OtherNode !NodeFacts
  | -- | the node answered with something else, such as an error of HTTP
    ProbeFailed !RpcError
  deriving (Eq, Show)

-- | What answers where the node should be: the cookie is checked first,
-- then @getnetworkinfo@ and @getblockchaininfo@ are asked in one request
-- (see the head of the module for how the two nodes are told apart). The
-- credentials never appear in the answer. No call is made again: a node
-- that is 'Starting' is asked again when the caller chooses.
probeLocalNode :: LocalNode -> IO Probe
probeLocalNode node = do
  cookie <- case node.rpc.credentials of
    CookieFile path -> checkCookie path
    UserPassword _ _ -> return Nothing
  case cookie of
    Just p -> return p
    Nothing ->
      runBatch node.rpc ((,) <$> one getNetworkInfo <*> one (rawMethod "getblockchaininfo" [])) >>= \case
        Left (RpcCannotConnect why) -> return (NotRunning (CannotConnect why))
        Left RpcUnauthorized -> return CredentialsRefused
        Left (RpcWarmingUp _ why) -> return (Starting why)
        Left e -> return (ProbeFailed e)
        Right (Left (RpcWarmingUp _ why), _) -> return (Starting why)
        Right (_, Left (RpcWarmingUp _ why)) -> return (Starting why)
        Right (Left e, _) -> return (ProbeFailed e)
        Right (_, Left e) -> return (ProbeFailed e)
        Right (Right info, Right chainInfo) -> case readChain chainInfo of
          Left why -> return (ProbeFailed (RpcMalformed why))
          Right (chain, pruned, initialBlockDownload) -> do
            let facts =
                  NodeFacts
                    { kind = nodeKindOf info,
                      subversion = info.subversion,
                      version = info.version,
                      chain,
                      pruned,
                      initialBlockDownload
                    }
            return $
              if facts.kind == Just node.network.kind && Just chain == chainName node.network
                then Answering facts
                else OtherNode facts
  where
    readChain :: Value -> Either Text (Text, Bool, Bool)
    readChain v = either (Left . T.pack) Right . flip parseEither v $
      withObject "getblockchaininfo" $ \o ->
        (,,) <$> o .: "chain" <*> o .: "pruned" <*> o .: "initialblockdownload"

-- | The outcome of the cookie, or 'Nothing' when it can be read.
checkCookie :: FilePath -> IO (Maybe Probe)
checkCookie path =
  try (B.readFile path) >>= \case
    Right _ -> return Nothing
    Left e
      | isDoesNotExistError e -> return (Just (NotRunning (NoCookie path)))
      | isPermissionError e -> do
          -- a folder on the way that cannot be entered hides the cookie as
          -- a whole: the first such folder is named
          closed <- filterM (fmap not . canEnter) (ancestors path)
          return . Just $ case closed of
            d : _ -> Unreadable d "the folder cannot be entered"
            [] -> Unreadable path (T.pack (show e))
      | otherwise -> return (Just (Unreadable path (T.pack (show e))))
  where
    canEnter d =
      try (getPermissions d) >>= \case
        Right p -> return (searchable p)
        Left (_ :: IOException) -> return True
    ancestors p = drop 1 (scanl1 (</>) (splitDirectories (takeDirectory p)))

-- | A probe as a person reads it in a log.
describeProbe :: Probe -> Text
describeProbe = \case
  Answering f -> "the node answers: " <> f.subversion <> " on " <> f.chain <> state f
  NotRunning (NoCookie p) -> "no node runs: no cookie at " <> T.pack p <> " and no rpcpassword"
  NotRunning (CannotConnect why) -> "no node runs: " <> why
  CredentialsRefused -> "something answers and refuses the credentials"
  Unreadable p why -> "cannot read " <> T.pack p <> ": " <> why
  Starting why -> "the node is starting: " <> why
  OtherNode f -> "another node answers: " <> f.subversion <> " on " <> f.chain
  ProbeFailed e -> describeRpcError e
  where
    state :: NodeFacts -> Text
    state f =
      mconcat
        [ if f.pruned then ", pruned" else "",
          if f.initialBlockDownload then ", in initial block download" else ""
        ]
