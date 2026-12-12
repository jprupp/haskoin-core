{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Bitcoind.Config
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The configuration file of a node, @bitcoin.conf@, read by the rules of
-- the node itself: Bitcoin Core 32.1 or Bitcoin Cash Node 29.2.0. It is
-- pure: the bytes of a file go in, its options come out, and the questions
-- that a client asks of them (which value of an option holds on a network,
-- which network the file chooses) are answered as the node's own
-- @bitcoin-cli@ answers them. "Haskoin.Bitcoind.Local" reads the files and
-- uses this module to find a node on the machine.
--
-- = Why the node's rules, to the letter
--
-- A program that looks for the node of its user must find what the user's
-- own @bitcoin-cli@ finds, or the user sees one tool reach the node and the
-- other fail, with nothing to tell why. The format has many rules that a
-- reader of INI files gets wrong: the first value of an option wins and not
-- the last, a negation cancels the values before it, some options apply
-- outside the section @[main]@ only when written in their network's
-- section, a @#@ in a line of @rpcpassword@ is refused. Each is written
-- here as the source has it, with the function and file that it comes
-- from; where the two nodes differ, both are modelled and the difference is
-- said.
--
-- = The rules
--
-- __Lines__ (@GetConfigOptions@, @src\/common\/config.cpp@ of Core,
-- @src\/util\/system.cpp@ of Bitcoin Cash Node, identical): a file is read
-- line by line; all after the first @#@ is a comment; the line is trimmed
-- of spaces, tabs, @\\r@ and @\\n@; @[NAME]@ starts a section, and every
-- option after it is named @NAME.option@; @name=value@ sets an option,
-- both sides trimmed, the value holding every @=@ after the first; a line
-- that starts with @-@ is refused, and so is a line with no @=@. A line of
-- an option whose name holds @rpcpassword@ and that had a comment is
-- refused, since a @#@ in a password cannot be told from a comment.
--
-- __Sections__ (@InterpretKey@ of Core, @FlagsOfKnownArg@ and
-- @InterpretOption@ of Bitcoin Cash Node): the name is cut at its first
-- dot, so @regtest.rpcport=1@ at the top is the same as @rpcport=1@ under
-- @[regtest]@. An option of the section @[]@ (an empty name) is in the
-- default section for Core, and is read by nothing in Bitcoin Cash Node,
-- which stores it under a key that no lookup asks for.
--
-- __Negation__: @noNAME=1@ cancels the option. @noNAME=0@ is a double
-- negation, which sets it to @1@. Core refuses to negate an option that
-- it registers with @DISALLOW_NEGATION@ (for @bitcoin-cli@: @datadir@,
-- @color@, @rpcid@, @rpcwaittimeout@, @signetchallenge@, @signetseednode@);
-- Bitcoin Cash Node refuses to negate an option without @ALLOW_BOOL@ (for
-- its @bitcoin-cli@: @rpcwaittimeout@ only). Whether a value is true is
-- @InterpretBool@: empty is true, else the number at its start, read as
-- @atoi@ reads it (@LocaleIndependentAtoi@ in Core, which saturates where
-- the C library's @atoi@ of Bitcoin Cash Node truncates to 32 bits).
--
-- __Which value holds__ (@GetSetting@ of @src\/common\/settings.cpp@ of
-- Core; @ArgsManagerHelper::GetArg@ and @IsArgNegated@ of Bitcoin Cash
-- Node, which give the same answers): the section of the network is looked
-- at first, then the default section. In each, a negation that is the last
-- value makes the option negated (read as @0@); otherwise the first value
-- after the last negation holds: in a file, __the first value wins__. An
-- option registered @NETWORK_ONLY@ is taken from the default section only
-- on the main network, or when negated there. Those are, for
-- @bitcoin-cli@, @rpcport@ alone; for the node, @addnode@, @bind@,
-- @connect@, @port@, @rpcbind@, @rpcport@, @wallet@, and in Core also
-- @walletdir@ ('networkOnlyOptions'). The node refuses to start on another
-- network than main when one of these is set in the default section and
-- not in the network's own (@GetUnsuitableSectionOnlyArgs@, called in
-- @AppInitParameterInteraction@ of @src\/init.cpp@ of both).
--
-- __The network__ (@GetChainArg@ of Core, @GetChainName@ of Bitcoin Cash
-- Node): the options @regtest@, @testnet@, @testnet4@, @signet@ and
-- @chain@ in Core, @regtest@, @testnet@, @testnet4@, @scalenet@ and
-- @chipnet@ in Bitcoin Cash Node, read from the command line and the
-- default section only, __the last value winning__; two of them set is an
-- error of both.
--
-- Options of the command line come before the file in every lookup. The
-- only one that this module is given is the network, as the user's
-- @bitcoin-cli -regtest@ has it.
module Haskoin.Bitcoind.Config
  ( -- * Networks
    NodeKind (..),
    Chain (..),
    NodeNetwork (..),
    nodeNetworkOf,
    chainsOf,
    chainName,
    chainOfName,
    dataSubdirectory,
    defaultRpcPort,
    networkArgument,
    nodeName,

    -- * Reading a file
    Entry (..),
    Setting (..),
    Origin (..),
    readConfig,

    -- * Errors
    ConfigError (..),
    ConfigProblem (..),
    describeConfigError,

    -- * Looking up options
    Options (..),
    lookupOption,
    optionText,
    optionValues,
    interpretBool,
    networkOnlyOptions,
    unsuitableOption,
    nodeRefusedOption,
    selectedChain,

    -- * Values of the options of @bitcoin-cli@
    splitHostPort,
    rpcPortValue,
    pathOption,
    lexicallyNormal,
  )
where

import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Int (Int32, Int64)
import Data.List (find)
import Data.Maybe (isJust, mapMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeLatin1)
import Data.Word (Word16)
import Haskoin.Bitcoind.Rpc.Answers (NodeKind (..))
import Haskoin.Network.Data (Network (..))
import System.FilePath (isAbsolute, (</>))

-------------------------------------------------------------------------------
-- Networks
-------------------------------------------------------------------------------

-- | A network that a node can run, whichever node. Not every node runs
-- every one: 'chainsOf' says which.
data Chain
  = Main
  | -- | testnet3, the section @[test]@ of both nodes
    Testnet3
  | Testnet4
  | -- | Bitcoin Core only
    Signet
  | -- | Bitcoin Cash Node only
    Scalenet
  | -- | Bitcoin Cash Node only
    Chipnet
  | Regtest
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | A node and the network that it runs: what a program looks for.
data NodeNetwork = NodeNetwork
  { kind :: !NodeKind,
    chain :: !Chain
  }
  deriving (Eq, Ord, Show)

-- | The node and network of a network of this library.
nodeNetworkOf :: Network -> NodeNetwork
nodeNetworkOf net = case net.name of
  "btc" -> NodeNetwork BitcoinCore Main
  "btctest" -> NodeNetwork BitcoinCore Testnet3
  "btctest4" -> NodeNetwork BitcoinCore Testnet4
  "btcreg" -> NodeNetwork BitcoinCore Regtest
  "bch" -> NodeNetwork BitcoinCashNode Main
  "bchtest3" -> NodeNetwork BitcoinCashNode Testnet3
  "bchtest4" -> NodeNetwork BitcoinCashNode Testnet4
  "bchchip" -> NodeNetwork BitcoinCashNode Chipnet
  "bchreg" -> NodeNetwork BitcoinCashNode Regtest
  other -> error ("Haskoin.Bitcoind.Config.nodeNetworkOf: no node runs the network " <> other)

-- | The networks that a node runs (@CreateBaseChainParams@ of
-- @src\/chainparamsbase.cpp@ of both).
chainsOf :: NodeKind -> [Chain]
chainsOf = \case
  BitcoinCore -> [Main, Testnet3, Testnet4, Signet, Regtest]
  BitcoinCashNode -> [Main, Testnet3, Testnet4, Scalenet, Chipnet, Regtest]

-- | The name of a network for a node, or 'Nothing' when the node does not
-- run it: the name of its section in the file, and what
-- @getblockchaininfo@ gives as @chain@ (@ChainTypeToString@ of Core,
-- @CBaseChainParams@ of Bitcoin Cash Node, whose testnet4 is @test4@).
chainName :: NodeNetwork -> Maybe Text
chainName (NodeNetwork k c) = case (k, c) of
  (_, Main) -> Just "main"
  (_, Testnet3) -> Just "test"
  (BitcoinCore, Testnet4) -> Just "testnet4"
  (BitcoinCashNode, Testnet4) -> Just "test4"
  (BitcoinCore, Signet) -> Just "signet"
  (BitcoinCashNode, Scalenet) -> Just "scale"
  (BitcoinCashNode, Chipnet) -> Just "chip"
  (_, Regtest) -> Just "regtest"
  _ -> Nothing

-- | The network of a node that a name of 'chainName' names, or 'Nothing'
-- when the node has no network of that name: what to look for after
-- 'Haskoin.Bitcoind.Local.probeLocalNode' tells the @chain@ of a node of
-- another network than the one taken.
chainOfName :: NodeKind -> Text -> Maybe Chain
chainOfName k t = find (\c -> chainName (NodeNetwork k c) == Just t) (chainsOf k)

-- | The folder of a network under the data directory: none for main.
dataSubdirectory :: Chain -> FilePath
dataSubdirectory = \case
  Main -> ""
  Testnet3 -> "testnet3"
  Testnet4 -> "testnet4"
  Signet -> "signet"
  Scalenet -> "scalenet"
  Chipnet -> "chipnet"
  Regtest -> "regtest"

-- | The port of the RPC of a network when nothing sets it. The nodes
-- differ on testnet4, Bitcoin Core's being 48332, which is Bitcoin Cash
-- Node's chipnet.
defaultRpcPort :: NodeNetwork -> Int
defaultRpcPort (NodeNetwork k c) = case (k, c) of
  (_, Main) -> 8332
  (_, Testnet3) -> 18332
  (BitcoinCore, Testnet4) -> 48332
  (BitcoinCashNode, Testnet4) -> 28332
  (_, Signet) -> 38332
  (_, Scalenet) -> 38332
  (_, Chipnet) -> 48332
  (_, Regtest) -> 18443

-- | The argument that makes @bitcoin-cli@ use a network whatever the file
-- says, or 'Nothing' when there is none: @-chain=NAME@ for Core, which
-- takes the name of any network and is the form that the other options
-- are documented as equal to; @-regtest@ and the like for Bitcoin Cash
-- Node, which has no option for the main network.
networkArgument :: NodeNetwork -> Maybe Text
networkArgument n@(NodeNetwork k c) = case k of
  BitcoinCore -> ("-chain=" <>) <$> chainName n
  BitcoinCashNode -> case c of
    Main -> Nothing
    Testnet3 -> Just "-testnet"
    Testnet4 -> Just "-testnet4"
    Scalenet -> Just "-scalenet"
    Chipnet -> Just "-chipnet"
    Regtest -> Just "-regtest"
    Signet -> Nothing

-- | The name of a node, as its documentation writes it.
nodeName :: NodeKind -> Text
nodeName = \case
  BitcoinCore -> "Bitcoin Core"
  BitcoinCashNode -> "Bitcoin Cash Node"

-------------------------------------------------------------------------------
-- Reading a file
-------------------------------------------------------------------------------

-- | Where a value was written.
data Origin = Origin
  { file :: !FilePath,
    -- | counted from 1, as the node counts in its messages
    line :: !Int
  }
  deriving (Eq, Ord, Show)

-- | What a line sets an option to.
data Setting
  = -- | a value, as written; a double negation (@nofoo=0@) is @1@
    SetTo !ByteString
  | -- | negated (@nofoo@ or @nofoo=1@): read as @0@
    Negated
  deriving (Eq, Show)

-- | A line that sets an option.
data Entry = Entry
  { -- | the part of the name before its first dot, from the section that
    -- the line is in or from the name itself; 'Nothing' when the name has
    -- no dot
    section :: !(Maybe ByteString),
    -- | the name of the option, without @no@
    name :: !ByteString,
    value :: !Setting,
    origin :: !Origin
  }
  deriving (Eq, Show)

-- | Why a file cannot be used, or why a node cannot be found from it.
data ConfigError = ConfigError
  { -- | the file, as the node would open it
    file :: !FilePath,
    -- | the line, when the problem has one
    line :: !(Maybe Int),
    problem :: !ConfigProblem
  }
  deriving (Eq, Show)

-- | The problems, each as the node or its @bitcoin-cli@ has it.
data ConfigProblem
  = -- | a line that starts with @-@
    LeadingDash !Text
  | -- | a line of @rpcpassword@ with a @#@
    HashInPassword
  | -- | a line that is neither a section nor @name=value@
    NotAnOption !Text
  | -- | @conf=@ in a file, which Core refuses (Bitcoin Cash Node ignores it)
    ConfInFile
  | -- | a negation of an option that the program refuses to negate
    NegationRefused !Text
  | -- | an included file that cannot be read, as written in @includeconf@
    IncludeFailed !FilePath
  | -- | an included file that is a folder (Core)
    IncludeIsFolder !FilePath
  | -- | the configuration file is a folder (Core)
    ConfigIsFolder
  | -- | more than one option chooses the network
    ChainConflict ![Text]
  | -- | @chain=@ names no network of Core
    UnknownChain !Text
  | -- | the file chooses another network than the one wanted, and no
    -- argument of @bitcoin-cli@ chooses that one instead
    OtherNetworkChosen !Text
  | -- | the node does not run the network wanted
    NotANetworkOfNode
  | -- | the data directory set in the file does not exist
    NoDataDirectory !FilePath
  | -- | the folder of blocks set in the file does not exist
    NoBlocksDirectory !FilePath
  | -- | Core refuses to start when the data directory that the file
    -- chooses holds another @bitcoin.conf@ (@InitConfig@ of
    -- @src\/common\/init.cpp@), unless @allowignoredconf@ is set
    IgnoredConfig !FilePath
  | -- | an option that applies outside @[main]@ only in its network's
    -- section, set in the default section only: the node refuses to start
    NetworkOnlyOutsideSection !Text !Text
  | -- | an option that the node does not know, which Bitcoin Cash Node
    -- refuses in its file (it reads it with @ignore_invalid_keys@ false)
    NodeRefusesOption !Text
  | -- | @rpcconnect@ with a port that is not one
    BadRpcConnect !Text
  | -- | @rpcport@ that is not a port
    BadRpcPort !Text
  | -- | Core with @norpccookiefile@ and no @rpcpassword@: the client sends
    -- no credentials, which every node refuses
    NoCredentials
  | -- | a value that is not UTF-8, of an option read as text
    NotUtf8 !Text
  deriving (Eq, Show)

-- | An error as a person reads it: the file, the line, and what is wrong.
-- No value is shown that could be a password.
describeConfigError :: ConfigError -> Text
describeConfigError e = T.pack e.file <> maybe "" (\l -> ":" <> T.pack (show l)) e.line <> ": " <> what
  where
    what = case e.problem of
      LeadingDash t -> "options in a configuration file are written without a leading -: " <> t
      HashInPassword -> "a # in a line of rpcpassword cannot be told from a comment"
      NotAnOption t ->
        "not an option, which is written name=value: "
          <> t
          <> if "no" `T.isPrefixOf` t then " (a negated option is written " <> t <> "=1)" else ""
      ConfInFile -> "conf cannot be set in a configuration file; use includeconf="
      NegationRefused n -> "the option " <> n <> " cannot be negated"
      IncludeFailed f -> "cannot read the included file " <> T.pack f
      IncludeIsFolder f -> "the included file " <> T.pack f <> " is a folder"
      ConfigIsFolder -> "the configuration file is a folder"
      ChainConflict ns -> "more than one option chooses the network: " <> T.intercalate ", " ns
      UnknownChain n -> "no network is named " <> n
      OtherNetworkChosen n -> "the file chooses the network " <> n
      NotANetworkOfNode -> "the node does not run that network"
      NoDataDirectory d -> "the data directory " <> T.pack d <> " does not exist"
      NoBlocksDirectory d -> "the blocks directory " <> T.pack d <> " does not exist"
      IgnoredConfig f ->
        "the data directory that the file chooses holds another configuration file, "
          <> T.pack f
          <> ", and the node refuses to start"
      NetworkOnlyOutsideSection n s ->
        "the node refuses "
          <> n
          <> " outside the section ["
          <> s
          <> "] on that network, and does not start"
      NodeRefusesOption n -> "the node does not know the option " <> n <> ", refuses the file, and does not start"
      BadRpcConnect t -> "rpcconnect has a port that is not one: " <> t
      BadRpcPort t -> "rpcport is not a port: " <> t
      NoCredentials -> "the cookie is off (norpccookiefile) and no rpcpassword is set"
      NotUtf8 n -> "the value of " <> n <> " is not UTF-8"

-- | The options that a program refuses to negate, of those that its
-- reader of files knows: @DISALLOW_NEGATION@ in @SetupCliArgs@ of
-- @src\/bitcoin-cli.cpp@ and @SetupChainParamsBaseOptions@ of Core; the
-- options without @ALLOW_BOOL@ in @SetupCliArgs@ of Bitcoin Cash Node.
negationRefused :: NodeKind -> [ByteString]
negationRefused = \case
  BitcoinCore -> ["datadir", "color", "rpcid", "rpcwaittimeout", "signetchallenge", "signetseednode"]
  BitcoinCashNode -> ["rpcwaittimeout"]

-- | The options of a file (@GetConfigOptions@ then @ReadConfigStream@ of
-- both nodes). Every option is kept, known or not, and only those asked
-- for are ever read: the node and its @bitcoin-cli@ each drop the options
-- that they do not register, and they register different ones (see
-- 'nodeRefusedOption' and "Haskoin.Bitcoind.Local" on @includeconf@). The
-- negations refused are those of @bitcoin-cli@. The path names the file in
-- the origins and the errors.
readConfig :: NodeKind -> FilePath -> ByteString -> Either ConfigError [Entry]
readConfig kind path bytes = go Nothing (zip [1 ..] (fileLines bytes))
  where
    go _ [] = Right []
    go prefix ((n, raw) : rest) =
      let (content, usedHash) = case C.elemIndex '#' raw of
            Just i -> (B.take i raw, True)
            Nothing -> (raw, False)
          str = trim content
          failAt p = Left (ConfigError path (Just n) p)
       in if B.null str
            then go prefix rest
            else
              if C.head str == '[' && C.last str == ']'
                then go (Just (B.take (B.length str - 2) (B.drop 1 str))) rest
                else
                  if C.head str == '-'
                    then failAt (LeadingDash (decodeLatin1 str))
                    else case C.elemIndex '=' str of
                      Nothing -> failAt (NotAnOption (decodeLatin1 str))
                      Just i -> do
                        let key = maybe "" (<> ".") prefix <> trim (B.take i str)
                            val = trim (B.drop (i + 1) str)
                        if usedHash && "rpcpassword" `B.isInfixOf` key
                          then failAt HashInPassword
                          else do
                            e <- entry n key val
                            (maybe id (:) e) <$> go prefix rest
    entry n key val =
      let (section, rest) = case C.elemIndex '.' key of
            Just i -> (Just (B.take i key), B.drop (i + 1) key)
            Nothing -> (Nothing, key)
          (negated, name) = case B.stripPrefix "no" rest of
            Just r -> (True, r)
            Nothing -> (False, rest)
          origin = Origin path n
          failAt p = Left (ConfigError path (Just n) p)
       in if kind == BitcoinCore && name == "conf"
            then failAt ConfInFile
            else
              if negated && name `elem` negationRefused kind
                then failAt (NegationRefused (decodeLatin1 name))
                else
                  Right . Just $
                    Entry
                      { section,
                        name,
                        value =
                          if not negated
                            then SetTo val
                            else if interpretBool kind val then Negated else SetTo "1",
                        origin
                      }

-- | The lines of a file as @std::getline@ gives them: split at each
-- @\\n@, with no line after a last @\\n@.
fileLines :: ByteString -> [ByteString]
fileLines bytes = case C.split '\n' bytes of
  ls | not (null ls), B.null (last ls) -> init ls
  ls -> ls

-- | Trim spaces, tabs, @\\r@ and @\\n@, as @TrimString@ with the pattern of
-- @GetConfigOptions@.
trim :: ByteString -> ByteString
trim = C.dropWhile isPad . C.dropWhileEnd isPad
  where
    isPad c = c `elem` (" \t\r\n" :: String)

-------------------------------------------------------------------------------
-- Looking up options
-------------------------------------------------------------------------------

-- | The options of the files read, in the order read, for a node.
data Options = Options
  { kind :: !NodeKind,
    entries :: ![Entry]
  }
  deriving (Eq, Show)

-- | Whether a value is true, by @InterpretBool@: empty is true; else the
-- number at its start, after spaces and a sign, is not 0. Core reads it
-- with @LocaleIndependentAtoi@, which saturates a number too large; Bitcoin
-- Cash Node with the C library's @atoi@, which is @strtol@ cut to 32 bits,
-- so that @4294967296@ is false there.
interpretBool :: NodeKind -> ByteString -> Bool
interpretBool kind s
  | B.null s = True
  | otherwise = case kind of
      BitcoinCore ->
        let t = C.dropWhile (`elem` (" \f\n\r\t\v" :: String)) s
         in case C.uncons t of
              Just ('+', r) | Just ('-', _) <- C.uncons r -> False
              Just ('+', r) -> nonZeroDigits (dropMinus r)
              _ -> nonZeroDigits (dropMinus t)
      BitcoinCashNode ->
        let t = C.dropWhile (`elem` (" \t\n\v\f\r" :: String)) s
            (negative, r) = case C.uncons t of
              Just ('-', x) -> (True, x)
              Just ('+', x) -> (False, x)
              _ -> (False, t)
            digits = C.takeWhile (\c -> c >= '0' && c <= '9') r
            n = if B.null digits then 0 else read (C.unpack digits) :: Integer
            long = max (-(2 ^ (63 :: Int))) (min (2 ^ (63 :: Int) - 1) (if negative then negate n else n))
         in (fromIntegral (fromIntegral long :: Int64) :: Int32) /= 0
  where
    dropMinus r = case C.uncons r of
      Just ('-', x) -> x
      _ -> r
    nonZeroDigits r = C.any (/= '0') (C.takeWhile (\c -> c >= '0' && c <= '9') r)

-- | The entries of a section, 'Nothing' being the default section. An
-- entry of the section @[]@ is in the default section for Core and in no
-- section that Bitcoin Cash Node reads.
inSection :: Options -> Maybe ByteString -> ByteString -> [Entry]
inSection opts sec n = filter (\e -> e.name == n && here e.section) opts.entries
  where
    here s = case (opts.kind, sec) of
      (BitcoinCore, Nothing) -> s == Nothing || s == Just ""
      (BitcoinCashNode, Nothing) -> s == Nothing
      (_, Just x) -> s == Just x

-- | The entry that decides an option in one section: a negation that is
-- last, or else the first value after the last negation.
deciding :: [Entry] -> Maybe Entry
deciding es = case reverse es of
  [] -> Nothing
  l : _ | l.value == Negated -> Just l
  _ -> find (const True) (afterLastNegation es)

afterLastNegation :: [Entry] -> [Entry]
afterLastNegation es = reverse (takeWhile (\e -> e.value /= Negated) (reverse es))

-- | The entry that holds for an option, if any, on a network named as its
-- section ('Nothing' before a network is chosen), for an option that is
-- network-only or not (@GetSetting@ of Core, @GetArg@ and @IsArgNegated@
-- of Bitcoin Cash Node).
lookupOption :: Options -> Maybe ByteString -> Bool -> ByteString -> Maybe Entry
lookupOption opts net networkOnly n =
  case net >>= \s -> deciding (inSection opts (Just s) n) of
    Just e -> Just e
    Nothing ->
      case deciding (inSection opts Nothing n) of
        Just e
          | e.value == Negated -> Just e
          | networkOnly && net /= Just "main" -> Nothing
          | otherwise -> Just e
        Nothing -> Nothing

-- | The text of an option that holds, as @GetArg@ gives it: @0@ when
-- negated.
optionText :: Entry -> ByteString
optionText e = case e.value of
  SetTo v -> v
  Negated -> "0"

-- | The values of an option in one section that a list of values takes,
-- those after its last negation (@includeconf@ in @ReadConfigFiles@).
optionValues :: Options -> Maybe ByteString -> ByteString -> [Entry]
optionValues opts sec n = afterLastNegation (inSection opts sec n)

-- | The options that apply outside @[main]@ only in their network's
-- section, for the node itself (@NETWORK_ONLY@ in @src\/init.cpp@ and
-- @src\/wallet\/init.cpp@ of both).
networkOnlyOptions :: NodeKind -> [ByteString]
networkOnlyOptions = \case
  BitcoinCore -> ["addnode", "bind", "connect", "port", "rpcbind", "rpcport", "wallet", "walletdir"]
  BitcoinCashNode -> ["addnode", "bind", "connect", "port", "rpcbind", "rpcport", "wallet"]

-- | The first option for which the node refuses to start on a network
-- other than main: network-only, set in the default section, and not in
-- the network's (@GetUnsuitableSectionOnlyArgs@ and
-- @OnlyHasDefaultSectionSetting@ of Core, @GetUnsuitableSectionOnlyArgs@
-- of Bitcoin Cash Node).
unsuitableOption :: Options -> ByteString -> Maybe Entry
unsuitableOption opts net
  | net == "main" = Nothing
  | otherwise = case mapMaybe check (networkOnlyOptions opts.kind) of
      e : _ -> Just e
      [] -> Nothing
  where
    check n =
      let setIn sec = case deciding (inSection opts sec n) of
            Just e | e.value /= Negated -> Just e
            _ -> Nothing
       in case (setIn Nothing, setIn (Just net)) of
            (Just e, Nothing) -> Just e
            _ -> Nothing

-- | The first option of the files that the node refuses because it does
-- not know it: for Bitcoin Cash Node, which reads its file with
-- @ignore_invalid_keys@ false (@bitcoind.cpp@), the options of its
-- @bitcoin-cli@ that the node does not register (@SetupCliArgs@ of
-- @src\/bitcoin-cli.cpp@ against @SetupServerArgs@ of @src\/init.cpp@):
-- @rpcconnect@, @rpcwait@, @rpcwaittimeout@, @rpcclienttimeout@,
-- @rpcwallet@, @named@, @getinfo@, @stdin@ and @stdinrpcpass@. A file
-- that sets @rpcconnect@ for the client cannot be the file of a running
-- Bitcoin Cash Node; the tests saw the node stop on it with "Invalid
-- configuration value rpcconnect". Other options that the node does not
-- know are not listed here. Core ignores what it does not know, in both
-- programs.
nodeRefusedOption :: Options -> Maybe Entry
nodeRefusedOption opts = case opts.kind of
  BitcoinCore -> Nothing
  BitcoinCashNode -> find (\e -> e.name `elem` cliOnly) opts.entries
  where
    cliOnly =
      [ "rpcconnect",
        "rpcwait",
        "rpcwaittimeout",
        "rpcclienttimeout",
        "rpcwallet",
        "named",
        "getinfo",
        "stdin",
        "stdinrpcpass"
      ]

-- | The name of the network that the files and the arguments choose, by
-- @GetChainTypeString@ of Core and @GetChainName@ of Bitcoin Cash Node,
-- or why there is none. The arguments are those of @bitcoin-cli@, as
-- 'networkArgument' gives them. The name is that of a section: for Core,
-- @chain=@ may name a network that does not exist, which is kept so that
-- the @includeconf@ of its section is read as Core reads it, and refused
-- when the network is chosen ('UnknownChain').
selectedChain :: Options -> [Text] -> FilePath -> Either ConfigError ByteString
selectedChain opts args path =
  case opts.kind of
    BitcoinCore -> do
      let flags = [(f, flag f) | f <- ["regtest", "signet", "testnet", "testnet4"]]
          chainArg = case argChain of
            Just c -> Just (c, Nothing)
            Nothing -> (\e -> (optionText e, Just e.origin)) <$> lookupOption opts Nothing False "chain"
          on = [f | (f, (True, _)) <- flags]
      if length on + maybe 0 (const 1) chainArg > 1
        then
          conflict
            (map decodeLatin1 (maybe [] (const ["chain"]) chainArg <> on))
            (mapMaybe (snd . snd) flags <> maybe [] (maybe [] pure . snd) chainArg)
        else case (chainArg, on) of
          (Just (c, _), _) -> Right c
          (Nothing, f : _) -> Right (coreName f)
          (Nothing, []) -> Right "main"
    BitcoinCashNode -> do
      let names =
            [ ("regtest", "regtest"),
              ("testnet", "test"),
              ("testnet4", "test4"),
              ("scalenet", "scale"),
              ("chipnet", "chip")
            ]
          on = [(f, s, o) | (f, s) <- names, let (b, o) = flag f, b]
      case on of
        [] -> Right "main"
        [(_, s, _)] -> Right s
        _ -> conflict [decodeLatin1 f | (f, _, _) <- on] [o | (_, _, Just o) <- on]
  where
    argChain = case [T.drop 7 a | a <- args, "-chain=" `T.isPrefixOf` a] of
      c : _ -> Just (C.pack (T.unpack c))
      [] -> Nothing
    argFlag f = ("-" <> decodeLatin1 f) `elem` args
    -- a flag: from the arguments, or else the last value in the default
    -- section; with where that value was written
    flag f
      | argFlag f = (True, Nothing)
      | otherwise = case reverse (inSection opts Nothing f) of
          e : _ -> case e.value of
            Negated -> (False, Just e.origin)
            SetTo v -> (interpretBool opts.kind v, Just e.origin)
          [] -> (False, Nothing)
    coreName f = case f of
      "testnet" -> "test"
      other -> other
    conflict :: [Text] -> [Origin] -> Either ConfigError ByteString
    conflict names origins =
      let (file, line) = case origins of
            o : _ -> (o.file, Just o.line)
            [] -> (path, Nothing)
       in Left (ConfigError file line (ChainConflict names))

-------------------------------------------------------------------------------
-- Values
-------------------------------------------------------------------------------

-- | A host and an optional port, as @rpcconnect@ gives them
-- (@SplitHostPort@ of @src\/util\/strencodings.cpp@): the last colon is
-- the port's when nothing but brackets comes before it or it is the only
-- one, and brackets around the host are taken off. Core refuses a port
-- that is not a number from 1 to 65535 ('Nothing'); Bitcoin Cash Node
-- leaves such a text in the host, which then names no machine.
splitHostPort :: NodeKind -> ByteString -> Maybe (ByteString, Maybe Int)
splitHostPort kind input =
  case C.elemIndexEnd ':' input of
    Just colon
      | colon == 0 || bracketed colon || not (multi colon) ->
          let portText = B.drop (colon + 1) input
           in case portOf portText of
                Just p -> Just (unbracket (B.take colon input), Just p)
                Nothing -> case kind of
                  BitcoinCore -> Nothing
                  BitcoinCashNode -> Just (unbracket input, Nothing)
    _ -> Just (unbracket input, Nothing)
  where
    bracketed colon = C.head input == '[' && B.index input (colon - 1) == 93
    multi colon = isJust (C.elemIndexEnd ':' (B.take colon input))
    unbracket h
      | B.length h >= 2, C.head h == '[', C.last h == ']' = B.take (B.length h - 2) (B.drop 1 h)
      | otherwise = h
    portOf t = case kind of
      -- ToIntegral<uint16_t>: digits only, the whole text, then not 0
      BitcoinCore
        | not (B.null t),
          C.all (\c -> c >= '0' && c <= '9') t,
          n <- read (C.unpack t) :: Integer,
          n > 0,
          n <= 65535 ->
            Just (fromIntegral n)
        | otherwise -> Nothing
      -- ParseInt32: no padding, an optional sign, the whole text, and
      -- then from 1 to 65535
      BitcoinCashNode
        | Just n <- strictInt t, n > 0, n < 65536 -> Just (fromIntegral n)
        | otherwise -> Nothing
    strictInt t =
      let (sign, digits) = case C.uncons t of
            Just ('-', r) -> (-1, r)
            Just ('+', r) -> (1, r)
            _ -> (1, t)
       in if not (B.null digits) && C.all (\c -> c >= '0' && c <= '9') digits
            then Just (sign * read (C.unpack digits) :: Integer)
            else Nothing

-- | The port that @rpcport@ gives, or 'Nothing' for one that no connection
-- can use. Core takes digits only, from 1 to 65535, and refuses the rest.
-- Bitcoin Cash Node reads the number at the start with @strtoll@ (@0@ when
-- there is none, as for a negation), cuts it to an @int@ and then to the
-- 16 bits of a port, as its client of libevent does: @70000@ reaches port
-- 4464 there.
rpcPortValue :: NodeKind -> ByteString -> Maybe Int
rpcPortValue kind t = case kind of
  BitcoinCore
    | not (B.null t),
      C.all (\c -> c >= '0' && c <= '9') t,
      n <- read (C.unpack t) :: Integer,
      n > 0,
      n <= 65535 ->
        Just (fromIntegral n)
    | otherwise -> Nothing
  BitcoinCashNode ->
    let s = C.dropWhile (`elem` (" \t\n\v\f\r" :: String)) t
        (negative, r) = case C.uncons s of
          Just ('-', x) -> (True, x)
          Just ('+', x) -> (False, x)
          _ -> (False, s)
        digits = C.takeWhile (\c -> c >= '0' && c <= '9') r
        n = if B.null digits then 0 else read (C.unpack digits) :: Integer
        long = max (-(2 ^ (63 :: Int))) (min (2 ^ (63 :: Int) - 1) (if negative then negate n else n))
        port = fromIntegral (fromIntegral (fromIntegral long :: Int64) :: Int32) :: Word16
     in if port == 0 then Nothing else Just (fromIntegral port)

-- | A path that an option gives, against the folder that relative paths
-- start from. Core cleans it first (@GetPathArg@: @lexically_normal@ and
-- no trailing slash) and joins it with @\/@ unless absolute; Bitcoin Cash
-- Node joins it as written (@fs::absolute@ of Boost).
pathOption :: NodeKind -> FilePath -> ByteString -> FilePath
pathOption kind base raw =
  let p = case kind of
        BitcoinCore -> lexicallyNormal (C.unpack raw)
        BitcoinCashNode -> C.unpack raw
   in if isAbsolute p then p else base </> p

-- | A path made plain without the file system, as @lexically_normal@ of
-- C++ does on POSIX, and without a trailing slash, as @GetPathArg@ of Core
-- leaves it: repeated slashes and @.@ go, @x\/..@ goes, @..@ at the root
-- goes; an empty result is @.@.
lexicallyNormal :: FilePath -> FilePath
lexicallyNormal p
  | null p = p
  | otherwise =
      let absolute = take 1 p == "/"
          parts = filter (\s -> not (null s) && s /= ".") (splitOn p)
          step acc s
            | s == "..", x : rest <- acc, x /= ".." = rest
            | s == "..", null acc, absolute = acc
            | otherwise = s : acc
          kept = reverse (foldl step [] parts)
          joined = foldr1 (\a b -> a <> "/" <> b) kept
       in case (absolute, kept) of
            (True, []) -> "/"
            (True, _) -> "/" <> joined
            (False, []) -> "."
            (False, _) -> joined
  where
    splitOn s = case break (== '/') s of
      (a, []) -> [a]
      (a, _ : rest) -> a : splitOn rest
