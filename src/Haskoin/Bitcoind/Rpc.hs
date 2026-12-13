{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Bitcoind.Rpc
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- A client of the JSON-RPC of a full node: Bitcoin Core for Bitcoin,
-- Bitcoin Cash Node for Bitcoin Cash.
--
-- = What it is for
--
-- A program that follows a node, such as Haskoin Store, leaves the network
-- and the rules to the node, and asks it for what it has: blocks,
-- transactions, the state of its chain and mempool. The RPC is where it
-- asks; ZeroMQ ("Haskoin.Bitcoind.Zmq") is where it hears that something
-- changed. The rule that the two make together: __nothing is read from the
-- RPC on a clock__. The program hears of a change through ZeroMQ and reads
-- the RPC then, and reads it whole only when it may have missed something:
-- at the start, after a connection to the publisher was made again, and
-- after the counter of a topic skipped. A loop that asks the node every so
-- many seconds whether something changed is late by its period, costs the
-- node work for nothing most of the time, and hides the loss of the
-- publisher behind an answer that looks right.
--
-- = How a call goes
--
-- A call, or a batch of calls, is one request of warpy's JSON-RPC client
-- ("Warpy.Rpc"), on a connection of its own (@Connection: close@), to a
-- TCP port ("Haskoin.Bitcoind.Endpoint"), read by its
-- @Content-Length@: complete when its last byte has come. A connection kept
-- open would hold up the stop of Bitcoin Cash Node for 30 seconds, and an
-- answer read to the end of the connection, as HTTP\/1.0 must be, cost 50 ms
-- a call on Bitcoin Core, which closes late. The RPC is TCP only: neither
-- node serves it on a Unix socket, and an endpoint that is a Unix socket is
-- refused ('RpcCannotConnect'). The credentials
-- are a user and a password, or the cookie file that the node writes at each
-- start, read again for every request ('Warpy.Client.basicFile'), so that
-- a node that started again is reached with its new cookie.
--
-- Every function gives a value: the result, or an 'RpcError' that says
-- whether the call reached the node ('RpcCannotConnect': nothing was sent),
-- whether the node may have run it ('RpcNoAnswer'), and what the node said,
-- a warming node apart ('RpcWarmingUp'). No exception of the network comes
-- out, but those that another thread throws to stop this one. Nothing is
-- retried, and warpy never sends a request twice: the caller knows whether
-- a call may be made twice, and when to make it again.
--
-- = How long a call waits
--
-- 'call' and 'runBatch' wait for the answer as long as the node takes,
-- which for @gettxoutsetinfo@ can be minutes; a node on another machine
-- that vanishes is found by the kernel's keepalive probes, which warpy
-- sets on every connection, with the kernel's timing. A caller that wants
-- a bound chooses it with 'callWithin' and 'runBatchWithin', from the
-- nodes' own values: 'rpcClientTimeout', the 900 seconds that
-- @bitcoin-cli@ waits, or 'rpcServerTimeout', the 30 seconds after which
-- the node itself gives up on a request. A call past its bound is
-- 'RpcNoAnswer': the node may have run it.
--
-- = Any other method
--
-- The methods that Haskoin uses are typed values
-- ("Haskoin.Bitcoind.Rpc.Methods"). Any other is called by its name with
-- its arguments as JSON ('rawMethod'), and gives its result as JSON.
module Haskoin.Bitcoind.Rpc
  ( -- * The node
    RpcConfig (..),
    Credentials (..),
    Password,
    password,
    revealPassword,

    -- * Calls
    call,
    runBatch,
    callWithin,
    runBatchWithin,
    rpcClientTimeout,
    rpcServerTimeout,
    Batch,
    one,
    Method,
    method,

    -- * Errors
    RpcError (..),
    describeRpcError,
    warmupCode,

    -- * Methods and answers
    module Haskoin.Bitcoind.Rpc.Methods,
    module Haskoin.Bitcoind.Rpc.Answers,
  )
where

import Control.Concurrent.MVar (MVar, modifyMVar, newMVar)
import Data.Aeson (Value)
import Data.Aeson qualified as A
import Data.ByteString.Lazy qualified as BL
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeUtf8Lenient)
import Haskoin.Bitcoind.Endpoint (Endpoint (..), describeEndpoint)
import Haskoin.Bitcoind.Rpc.Answers
import Haskoin.Bitcoind.Rpc.Methods
import Haskoin.Bitcoind.Rpc.Protocol
import Network.HTTP.Types (Status (..))
import System.IO.Unsafe (unsafePerformIO)
import Warpy.Client
  ( Credential (..),
    Transport,
    TransportSettings (..),
    basicFile,
    defaultTransportSettings,
    newTransport,
    withTimeout,
  )
import Warpy.Json (Json, jsonOf)
import Warpy.Rpc (Envelope (..), RpcClient (..))
import Warpy.Rpc qualified as W
import Warpy.Schema (anything)

-- | A node to call.
data RpcConfig = RpcConfig
  { -- | where its RPC answers: its TCP port (a Unix socket is refused)
    endpoint :: !Endpoint,
    credentials :: !Credentials
  }
  deriving (Eq, Show)

-- | How the client proves itself to the node.
data Credentials
  = -- | the cookie file that the node writes in its data folder at each
    -- start (@-rpccookiefile@), which holds @__cookie__:@ and a password;
    -- read again for each request
    CookieFile !FilePath
  | -- | a user and a password (@-rpcuser@ and @-rpcpassword@, or an entry
    -- of @-rpcauth@)
    UserPassword !Text !Password
  deriving (Eq, Show)

-- | A password of the RPC. It shows as @\<password\>@, so that a
-- configuration can be logged, and no error of the client holds it.
newtype Password = Password Text
  deriving (Eq)

instance Show Password where
  show _ = "<password>"

-- | A password.
password :: Text -> Password
password = Password

-- | The text of a password: for the one place that needs it, the header
-- of a request. Never log it.
revealPassword :: Password -> Text
revealPassword (Password p) = p

-- | How long @bitcoin-cli@ waits for the answer of a call, in
-- microseconds: 900 seconds, the default of its @-rpcclienttimeout@
-- (@DEFAULT_HTTP_CLIENT_TIMEOUT@ of Bitcoin Core and of Bitcoin Cash Node),
-- for 'callWithin'.
rpcClientTimeout :: Int
rpcClientTimeout = 900000000

-- | How long the node gives a request, in microseconds: 30 seconds, the
-- default of its @-rpcservertimeout@ (@DEFAULT_HTTP_SERVER_TIMEOUT@ of both
-- nodes), after which it has given up on the request itself; for
-- 'callWithin'.
rpcServerTimeout :: Int
rpcServerTimeout = 30000000

-- | Make a call, and give its result or why there is none. It waits as long
-- as the node takes.
call :: RpcConfig -> Method a -> IO (Either RpcError a)
call = callWithin Nothing

-- | 'call', within a bound in microseconds if one is given
-- ('rpcClientTimeout', 'rpcServerTimeout'): past it, 'RpcNoAnswer'.
callWithin :: Maybe Int -> RpcConfig -> Method a -> IO (Either RpcError a)
callWithin bound cfg m =
  clientOf bound cfg >>= \case
    Left e -> return (Left e)
    Right c ->
      W.rpc c (asWarpy m.name m.params) () >>= \case
        Left failure -> return (Left (fromFailure cfg (prefixed m.name) failure))
        Right v -> return (readResult m v)

-- | Make the calls of a batch in one request. The result is an error when
-- the request as a whole failed; otherwise the batch gives what it was
-- built to, in which each call has its own result or error. A batch of no
-- calls sends nothing. It waits as long as the node takes.
runBatch :: RpcConfig -> Batch a -> IO (Either RpcError a)
runBatch = runBatchWithin Nothing

-- | 'runBatch', within a bound in microseconds if one is given.
runBatchWithin :: Maybe Int -> RpcConfig -> Batch a -> IO (Either RpcError a)
runBatchWithin bound cfg b
  | null (batchCalls b) = return (finishBatch b [])
  | otherwise =
      clientOf bound cfg >>= \case
        Left e -> return (Left e)
        Right c ->
          W.runBatch c (traverse (\(n, ps) -> W.one (asWarpy n ps) ()) (batchCalls b)) >>= \case
            Left failure -> return (Left (fromFailure cfg id failure))
            Right answers -> return (finishBatch b (map (either fromNodeError Right) answers))
  where
    fromNodeError :: W.RpcError -> Either RpcError Value
    fromNodeError e = Left (nodeError e.code e.message)

-- | The client of warpy for a node: a connection of its own for each call,
-- the credentials read at each request, and the bound of the call.
--
-- The transport of a node is made once and kept for the life of the
-- program ('transports'), and each call bounds it with its own timeout
-- ('withTimeout'). A transport per call would cost an http-client manager
-- per call, whose reaper thread sleeps five seconds before it sees that its
-- manager is gone: about 1.4 kB a call held for five seconds, so a store
-- that makes many calls would hold a heap that grows with its rate of calls
-- (1,000 quick calls hold 1.37 MB until their reapers wake). One
-- transport a node, with a connection of its own for each call and no
-- connection kept between calls, holds nothing between calls.
clientOf :: Maybe Int -> RpcConfig -> IO (Either RpcError RpcClient)
clientOf bound cfg =
  modifyMVar transports $ \known -> case lookup cfg known of
    Just t -> return (known, Right (client t))
    Nothing -> do
      made <- case cfg.endpoint of
        TcpEndpoint h p -> newTransport settings ("http://" <> T.pack (hostOf h) <> ":" <> T.pack (show p) <> "/")
        UnixEndpoint _ ->
          return (Left "the RPC of a node is reached on a TCP port only, not on a Unix socket")
      return $ case made of
        Left why -> (known, Left (RpcCannotConnect (where' cfg <> why)))
        Right t -> ((cfg, t) : known, Right (client t))
  where
    client t = RpcClient (withTimeout bound t) JsonRpc10
    -- an IPv6 address goes in brackets in a URL
    hostOf h = if ':' `elem` h then "[" <> h <> "]" else h
    settings =
      defaultTransportSettings
        { connectionPerCall = True,
          credential = Just $ case cfg.credentials of
            UserPassword user p -> Basic user (revealPassword p)
            CookieFile path -> basicFile path
        }

-- | The transport of each node that the program has called, by its
-- configuration: one for each, made at its first call. A program calls one
-- node or a few, so the list stays short; a transport that keeps no
-- connection holds no resource of the system between calls.
transports :: MVar [(RpcConfig, Transport)]
transports = unsafePerformIO (newMVar [])
{-# NOINLINE transports #-}

-- | The error of a failure of warpy: whether anything was sent, whether
-- the node may have run the call, what it said.
fromFailure :: RpcConfig -> (Text -> Text) -> W.RpcFailure -> RpcError
fromFailure cfg named = \case
  W.RpcFailed e -> nodeError e.code e.message
  W.RpcRefused st body
    | st.statusCode == 401 -> RpcUnauthorized
    | otherwise -> RpcHttpStatus st.statusCode (decodeUtf8Lenient (BL.toStrict (BL.take 200 body)))
  W.RpcCutShort -> RpcNoAnswer (where' cfg <> "the answer was cut short")
  W.RpcMalformed why -> RpcMalformed (named why)
  -- an answer over warpy's bound on its size ('W.maxAnswer'): read no
  -- further, as one that cannot be read
  W.RpcTooLarge n ->
    RpcMalformed (named ("an answer of more than " <> T.pack (show n) <> " bytes, the bound of the client"))
  W.RpcNoAnswer why -> RpcNoAnswer (where' cfg <> why)
  W.RpcUnreachable why -> RpcCannotConnect (where' cfg <> why)

-- | Where an error happened, before what happened.
where' :: RpcConfig -> Text
where' cfg = T.pack (describeEndpoint cfg.endpoint) <> ": "

-- | Why, after the name of the method.
prefixed :: Text -> Text -> Text
prefixed n why = n <> ": " <> why

-- | The method of warpy for a call: its name and its arguments, by
-- position, and its result as JSON, which the call's reader reads.
asWarpy :: Text -> [Value] -> W.Method () Value
asWarpy n ps = W.method n n (traverse_' (zip [0 :: Int ..] ps)) anyJson
  where
    traverse_' = foldr (\(i, v) rest -> W.param (T.pack (show i)) anyJson (const v) *> rest) (pure ())

-- | Any JSON value, as it is.
anyJson :: Json Value
anyJson = jsonOf "Value" anything A.toEncoding pure
