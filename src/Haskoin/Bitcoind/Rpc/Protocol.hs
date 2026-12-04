{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Bitcoind.Rpc.Protocol
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- JSON-RPC as the two nodes speak it, pure: what a call is ('Method'), how
-- calls go together in one request ('Batch'), the body of the request, and
-- the reading of the answer into results or errors ('RpcError').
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
-- in the same order, each answer with the id of its call; this was checked
-- on both. The node runs the calls one after the other: a batch saves the
-- connection and the HTTP of each call, not the work. The answers are
-- matched to the calls by their ids, never by their places.
--
-- 'Batch' is an 'Applicative': calls of different types go in one request,
-- and each gives its own result or its own error, as the node gave it.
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
    encodeBatch,
    decodeBatch,
    decodeSingle,
    singleBody,
  )
where

import Data.Aeson (Value (..), object, (.=))
import Data.Aeson qualified as A
import Data.Aeson.KeyMap qualified as KeyMap
import Data.ByteString (ByteString)
import Data.ByteString.Lazy qualified as BL
import Data.Foldable (toList)
import Data.IntMap.Strict qualified as IntMap
import Data.Scientific (toBoundedInteger)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeUtf8Lenient)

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

-- | The body of a request that makes the calls of a batch, each with its
-- place as its id.
encodeBatch :: Batch a -> ByteString
encodeBatch b =
  BL.toStrict . A.encode $ zipWith envelope [0 :: Int ..] (batchCalls b)

-- | The body of a request that makes one call, with the id 0.
singleBody :: Method a -> ByteString
singleBody m = BL.toStrict (A.encode (envelope (0 :: Int) (m.name, m.params)))

envelope :: Int -> (Text, [Value]) -> Value
envelope i (name, params) =
  object ["jsonrpc" .= ("1.0" :: Text), "id" .= i, "method" .= name, "params" .= params]

-- | Read the answer of a single call: its HTTP status and body.
decodeSingle :: Method a -> Int -> ByteString -> Either RpcError a
decodeSingle m status body = do
  v <- jsonBody status body
  case v of
    Object o -> answerOf o >>= readResult m
    _ -> Left (RpcMalformed (m.name <> ": the answer is not an object"))

-- | Read the answer of a batch: its HTTP status and body. An error of the
-- whole is an error of the request; the result of each call holds its own
-- error otherwise. An empty batch is answered without a request.
decodeBatch :: Batch a -> Int -> ByteString -> Either RpcError a
decodeBatch b status body = do
  let count = length (batchCalls b)
  v <- jsonBody status body
  items <- case v of
    Array a -> Right (toList a)
    -- a whole request refused, as a batch sent to a node that is starting
    Object o -> answerOf o >> Left (RpcMalformed "the node answered a batch with a single answer")
    _ -> Left (RpcMalformed "the answer of a batch is not an array")
  byId <- IntMap.fromList <$> mapM idAndAnswer items
  answers <-
    maybe
      (Left (RpcMalformed "the node gave no answer to a call of the batch"))
      Right
      (mapM (`IntMap.lookup` byId) [0 .. count - 1])
  case b.readAnswers answers of
    Just (a, []) -> Right a
    _ -> Left (RpcMalformed "the answers do not match the calls")
  where
    idAndAnswer = \case
      Object o
        | Just (Number n) <- KeyMap.lookup "id" o,
          Just i <- toBoundedInteger n ->
            Right (i, answerOf o)
      _ -> Left (RpcMalformed "an answer of the batch has no id")

-- | The JSON of a body, or the error that its status says when it has none.
jsonBody :: Int -> ByteString -> Either RpcError Value
jsonBody status body = case A.eitherDecodeStrict body of
  Right v -> Right v
  Left why
    | status == 401 -> Left RpcUnauthorized
    | status /= 200 -> Left (RpcHttpStatus status (decodeUtf8Lenient (BL.toStrict (BL.take 200 (BL.fromStrict body)))))
    | otherwise -> Left (RpcMalformed ("the body is not JSON: " <> T.pack why))

-- | The result of an answer, or its error: an error that is not null wins,
-- and a result may be null.
answerOf :: A.Object -> Either RpcError Value
answerOf o = case (KeyMap.lookup "error" o, KeyMap.lookup "result" o) of
  (Just e, _) | e /= Null -> Left (errorOf e)
  (_, Just r) -> Right r
  _ -> Left (RpcMalformed "an answer with neither a result nor an error")

-- | The error of an answer, with its code and its message.
errorOf :: Value -> RpcError
errorOf = \case
  Object e
    | Just (Number c) <- KeyMap.lookup "code" e,
      Just code <- toBoundedInteger c,
      Just (String message) <- KeyMap.lookup "message" e ->
        if code == warmupCode then RpcWarmingUp code message else RpcNodeError code message
  other -> RpcMalformed ("an error without a code and a message: " <> T.take 200 (T.pack (show other)))
