{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Bitcoind.Rpc.Protocol
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- JSON-RPC as the two nodes speak it, pure: what a call is ('Method'),
-- how calls go together in one request ('Batch'), and what a call that
-- failed says ('RpcError'). The envelope, the request and the reading of
-- the answers are warpy's ("Warpy.Rpc"), which "Haskoin.Bitcoind.Rpc"
-- calls; this module is what Haskoin adds to them.
--
-- = The envelope
--
-- Calls are sent as JSON-RPC 1.0 (@"jsonrpc": "1.0"@), which both nodes
-- speak the same way: each answer has a @result@ and an @error@, one of
-- them null. Bitcoin Core also speaks 2.0, which Bitcoin Cash Node does not;
-- 1.0 keeps one code for both. A single call that fails comes back with an
-- HTTP status that is not 200 and the error in the body (404 for a method
-- that does not exist, 500 for most others); a batch always comes back
-- with 200 and an error in each answer that failed. Both are read the same
-- way, from the body: the status matters only when the body is not JSON-RPC
-- (401 for a wrong password, 403 for a method that @-rpcwhitelist@ forbids,
-- 503 when the node's queue of work is full).
--
-- = Batches
--
-- Both nodes take an array of calls in one request and answer with an array
-- in the same order, each answer with the id of its call. The node runs the calls one after the other: a batch saves the
-- connection and the HTTP of each call, not the work. The answers are
-- matched to the calls by their ids, never by their places.
--
-- 'Batch' is an 'Applicative': calls of different types go in one request,
-- and each gives its own result or its own error, as the node gave it.
--
-- = Why a method is a call, and not warpy's method
--
-- A t'Method' here is a call with its arguments given, and the reader of
-- its result: @getBlockHash 9999@. warpy's @Method p r@ is the method
-- before its arguments, with a schema for each; Haskoin documents no
-- schema of the node's methods, and its users, as Haskoin Store, name the
-- methods of a batch by its calls ('batchCalls') to tell an operator what
-- to allow. "Haskoin.Bitcoind.Rpc" makes a method of warpy of each call
-- when it sends it.
module Haskoin.Bitcoind.Rpc.Protocol
  ( -- * Errors
    RpcError (..),
    describeRpcError,
    warmupCode,

    -- * Calls
    Method (..),
    method,
    Batch,
    one,
    batchCalls,
    readResult,
    finishBatch,
    nodeError,
  )
where

import Data.Bytewise.Json (Value (..))
import Data.Text (Text)
import Data.Text qualified as T

-- | Why a call gave no result. The constructors keep apart what a caller
-- must treat apart: whether the call reached the node, whether the node
-- may have run it, and what the node said.
--
-- No error ever holds the password of the RPC: the node does not repeat it,
-- and the client does not put it in any text.
data RpcError
  = -- | no connection could be made, or the credentials could not be read,
    -- with why: nothing was sent, and the node ran nothing
    RpcCannotConnect !Text
  | -- | the request was sent, and the connection ended before the whole
    -- answer came: the node may have run the call, as it may have
    -- published a transaction that was sent
    RpcNoAnswer !Text
  | -- | the node refused the user and password, or the cookie (HTTP 401)
    RpcUnauthorized
  | -- | the node answered with an HTTP status and a body that is not
    -- JSON-RPC, such as 403 for a method that @-rpcwhitelist@ forbids or
    -- 503 when its queue of work is full; the body is cut to 200 bytes
    RpcHttpStatus !Int !Text
  | -- | the node is starting and does not take calls yet
    -- (@RPC_IN_WARMUP@, -28), with the code and the message that it sent,
    -- such as @Loading block index…@
    RpcWarmingUp !Int !Text
  | -- | the node ran the call and gave this error: its code and message,
    -- as @-5@ for a transaction that it does not have
    RpcNodeError !Int !Text
  | -- | the answer cannot be read as the answer of the call, with why
    RpcMalformed !Text
  deriving (Eq, Show)

-- | The code of the error that both nodes give while they start
-- (@RPC_IN_WARMUP@ in @src\/rpc\/protocol.h@ of both).
warmupCode :: Int
warmupCode = -28

-- | An error as a person reads it in a log.
describeRpcError :: RpcError -> Text
describeRpcError = \case
  RpcCannotConnect why -> "cannot connect to the RPC of the node: " <> why
  RpcNoAnswer why -> "the node gave no whole answer, and may have run the call: " <> why
  RpcUnauthorized -> "the node refused the credentials of the RPC"
  RpcHttpStatus code body -> "the node answered HTTP " <> T.pack (show code) <> ": " <> body
  RpcWarmingUp code why -> "the node is starting (" <> T.pack (show code) <> "): " <> why
  RpcNodeError code why -> "the node gave the error " <> T.pack (show code) <> ": " <> why
  RpcMalformed why -> "the answer of the node cannot be read: " <> why

-- | A call of a method of the RPC, and the reading of its result.
data Method a = MethodCall
  { -- | the name of the method, as @getblockcount@
    name :: !Text,
    -- | its arguments, by position
    params :: ![Value],
    -- | the result read, or why it cannot be
    result :: Value -> Either Text a
  }

instance Functor Method where
  fmap f m = m {result = fmap f . m.result}

-- | A method, its arguments, and the reading of its result.
method :: Text -> [Value] -> (Value -> Either Text a) -> Method a
method = MethodCall

-- | Calls that go in one request, and the reading of their answers, in the
-- order of the calls. Build one with 'one' and the operators of
-- 'Applicative'.
data Batch a = BatchOf
  { -- | the calls, in their order, as a list to which more are prepended
    calls :: [(Text, [Value])] -> [(Text, [Value])],
    -- | read from the front of the answers, and give back the rest
    readAnswers :: [Either RpcError Value] -> Maybe (a, [Either RpcError Value])
  }

instance Functor Batch where
  fmap f b = b {readAnswers = fmap (\(a, rest) -> (f a, rest)) . b.readAnswers}

instance Applicative Batch where
  pure x = BatchOf {calls = id, readAnswers = \answers -> Just (x, answers)}
  bf <*> bx =
    BatchOf
      { calls = bf.calls . bx.calls,
        readAnswers = \answers -> do
          (f, rest) <- bf.readAnswers answers
          (x, rest') <- bx.readAnswers rest
          Just (f x, rest')
      }

-- | One call in a batch, which gives its result or its own error.
one :: Method a -> Batch (Either RpcError a)
one m =
  BatchOf
    { calls = ((m.name, m.params) :),
      readAnswers = \case
        answer : rest -> Just (answer >>= readResult m, rest)
        [] -> Nothing
    }

-- | The calls of a batch, in their order.
batchCalls :: Batch a -> [(Text, [Value])]
batchCalls b = b.calls []

-- | Read the result of a call, or an error that names the method.
readResult :: Method a -> Value -> Either RpcError a
readResult m v = case m.result v of
  Right a -> Right a
  Left why -> Left (RpcMalformed (m.name <> ": " <> why))

-- | Give the answers of the calls of a batch, in the order of the calls,
-- to the batch: what it was built to give, or why the answers are not
-- those of its calls.
finishBatch :: Batch a -> [Either RpcError Value] -> Either RpcError a
finishBatch b answers = case b.readAnswers answers of
  Just (a, []) -> Right a
  _ -> Left (RpcMalformed "the answers do not match the calls")

-- | The error that the node gave, with its code and its message. A node that
-- is still warming up ('warmupCode') is told apart as 'RpcWarmingUp'.
nodeError :: Int -> Text -> RpcError
nodeError code message
  | code == warmupCode = RpcWarmingUp code message
  | otherwise = RpcNodeError code message
