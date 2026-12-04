{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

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
-- Each call, or batch of calls, is one request of HTTP\/1.1 on a
-- connection of its own, to a TCP port or a Unix socket
-- ("Haskoin.Bitcoind.Endpoint"), and its answer is read by its
-- @Content-Length@, complete when its last byte has come: a fraction of a
-- millisecond on the same machine ("Haskoin.Bitcoind.Rpc.Http" says why
-- that framing and not the end of the connection, which cost 50 ms a call
-- on Bitcoin Core). Neither node
-- serves its RPC on a Unix socket, so that is a relay in front of its port.
-- The credentials are a user and a password, or the cookie file that the
-- node writes at each start, read again for every request, so that a node
-- that started again is reached with its new cookie.
--
-- Every function gives a value: the result, or an 'RpcError' that says
-- whether the call reached the node, whether the node may have run it, and
-- what the node said, a warming node apart ('RpcWarmingUp'). No exception
-- of the network comes out, but those that another thread throws to stop
-- this one. Nothing is retried: the caller knows whether a call may be
-- made twice, and when to make it again.
--
-- The client has no timer: a call waits for its answer as long as the node
-- takes, which for @gettxoutsetinfo@ can be minutes. A node on another
-- machine that vanishes is found by the kernel's keepalive probes, with the
-- kernel's timing ("Haskoin.Bitcoind.Endpoint").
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

import Control.Exception (IOException, bracket, try)
import Data.Base64.Types (extractBase64)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Base64 (encodeBase64')
import Data.ByteString.Char8 qualified as C
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Haskoin.Bitcoind.Endpoint (Endpoint (..), connectEndpoint, describeEndpoint)
import Haskoin.Bitcoind.Rpc.Answers
import Haskoin.Bitcoind.Rpc.Http (AnswerFailure (..), HttpAnswer (..), httpRequest, readAnswer)
import Haskoin.Bitcoind.Rpc.Methods
import Haskoin.Bitcoind.Rpc.Protocol
import Network.Socket (close)
import Network.Socket.ByteString (recv, sendAll)

-- | A node to call.
data RpcConfig = RpcConfig
  { -- | where its RPC answers: its port, or a Unix socket that relays to it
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

-- | Make a call, and give its result or why there is none.
call :: RpcConfig -> Method a -> IO (Either RpcError a)
call cfg m =
  exchange cfg (singleBody m) >>= \case
    Left e -> return (Left e)
    Right answer -> return (decodeSingle m answer.status answer.body)

-- | Make the calls of a batch in one request. The result is an error when
-- the request as a whole failed; otherwise the batch gives what it was
-- built to, in which each call has its own result or error. A batch of no
-- calls sends nothing.
runBatch :: RpcConfig -> Batch a -> IO (Either RpcError a)
runBatch cfg b
  | null (batchCalls b) = return (decodeBatch b 200 "[]")
  | otherwise =
      exchange cfg (encodeBatch b) >>= \case
        Left e -> return (Left e)
        Right answer -> return (decodeBatch b answer.status answer.body)

-- | Send a body to the node, and read its answer of HTTP.
exchange :: RpcConfig -> ByteString -> IO (Either RpcError HttpAnswer)
exchange cfg body =
  authorization cfg.credentials >>= \case
    Left e -> return (Left e)
    Right auth ->
      bracket (try (connectEndpoint cfg.endpoint)) (either (const (return ())) close) $ \case
        Left e -> return (Left (RpcCannotConnect (where' <> ioText e)))
        Right s ->
          try (sendAll s (httpRequest host auth body)) >>= \case
            Left e -> return (Left (RpcCannotConnect (where' <> "the request was not sent: " <> ioText e)))
            Right () ->
              try (readAnswer (recv s 65536)) >>= \case
                Left e -> return (Left (RpcNoAnswer (where' <> ioText e)))
                Right (Left (AnswerCut why)) -> return (Left (RpcNoAnswer (where' <> why)))
                Right (Left (AnswerBad why)) -> return (Left (RpcMalformed why))
                Right (Right answer) -> return (Right answer)
  where
    where' = T.pack (describeEndpoint cfg.endpoint) <> ": "
    host = case cfg.endpoint of
      TcpEndpoint h _ -> C.pack h
      UnixEndpoint _ -> "localhost"

-- | The value of the header @Authorization@, with the cookie read now.
authorization :: Credentials -> IO (Either RpcError ByteString)
authorization = \case
  UserPassword user p -> return (Right (basic (encodeUtf8 user <> ":" <> encodeUtf8 (revealPassword p))))
  CookieFile path ->
    try (B.readFile path) >>= \case
      Left e -> return (Left (RpcCannotConnect ("cannot read the cookie file " <> T.pack path <> ": " <> ioText e)))
      Right contents ->
        -- one line, @__cookie__:@ and the password, which the node ends
        -- with no newline; one that an editor added is taken off
        let line = C.takeWhile (\c -> c /= '\n' && c /= '\r') contents
         in if C.elem ':' line
              then return (Right (basic line))
              else return (Left (RpcCannotConnect ("the cookie file " <> T.pack path <> " holds no password")))
  where
    basic userPass = "Basic " <> extractBase64 (encodeBase64' userPass)

ioText :: IOException -> Text
ioText = T.pack . show
