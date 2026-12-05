{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Store.Api.Errors
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The errors of the API of Haskoin Store as one type, t'ApiError', with
-- the codec of warpy that the server answers them with, the client reads
-- them with, and the documentation lists them from ('storeErrors').
--
-- = Why a type around 'Except'
--
-- Most errors of the store are an 'Except', answered with the status that
-- the error decides and its JSON. A few answers are not: a wallet that is
-- not in the cache yet (429, @{"error":"server-busy"}@ and @Retry-After@),
-- a wallet whose reading failed (503 with the body of 'ServerError' and
-- @Retry-After: 1@), and a transaction that a newer one replaced (410,
-- @"error": "replaced"@). The store writes those by hand today, so that
-- they are in no type, and its client reads them as a 'StringError'. warpy
-- has one error type for an API, which every answer that is not a success
-- must be: t'ApiError' holds 'Except' and those three, so that the client
-- tells them apart and the documentation shows each with its status and
-- headers. The bytes of each are those that the store sends.
--
-- = The one new answer
--
-- A path that the API has with another method was answered 404 by the
-- store; warpy answers 405 with @Allow@, which the owner approved. Its body
-- is the store's JSON of an error, of a name of its own,
-- @method-not-allowed@, with the methods in @allow@ ('MethodNotAllowed').
--
-- = Errors of requests
--
-- A request that does not parse is answered as the store answers it: a
-- capture that does not parse is a 404 (the store's router passes the
-- request on, and no other route takes it), a query parameter that does
-- not parse is a 400 with @Invalid value for parameter NAME: VALUE@, one
-- that is missing a 400 with @Missing parameter NAME@, and a parameter that
-- no route of the path takes a 400 with @Unknown parameter: NAMES@.
module Haskoin.Store.Api.Errors
  ( ApiError (..),
    replaced,
    storeErrors,
    encodeError,
    exceptStatus,
    retrySchema,
  )
where

import Control.Exception (SomeException, fromException)
import Data.Aeson (Value (..), (.:), (.:?))
import Data.Aeson qualified as A
import Data.Aeson.Encoding qualified as E
import Data.Aeson.Types (parseMaybe)
import Data.ByteString.Char8 qualified as C
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word32, Word64)
import Haskoin.Store.Api.Json (exceptJson, txHashSchema)
import Haskoin.Transaction (TxHash, txHashToHex)
import Haskoin.Store.Data (Except (..))
import Network.HTTP.Types
  ( ResponseHeaders,
    Status,
    status400,
    status404,
    status405,
    status409,
    status410,
    status413,
    status429,
    status500,
    status503,
  )
import Warpy.Error (ErrorHeader (..), Errors (..), ParamError (..), Place (..))
import Warpy.Json (Json (..))
import Warpy.Schema (Schema, described, enum, field, integerBetween, named, object, string)
import Warpy.Schema qualified as S

-- | An answer of the API that is not a success.
data ApiError
  = -- | an error of the store, with the status that it decides
    -- ('exceptStatus'); 'BehindFleet' comes with @Retry-After: 1@
    ApiExcept !Except
  | -- | a wallet that is not in the cache yet (429): the seconds after which
    -- to ask again, which the server sends in @Retry-After@. The client
    -- reads errors from their bodies only, and gets 'Nothing' here: the
    -- body does not say.
    ServerBusy !(Maybe Word64)
  | -- | reading a wallet into the cache failed (503, with the body of
    -- 'ServerError' and @Retry-After: 1@)
    WalletFailed
  | -- | the transaction asked for was replaced by another, which a block
    -- confirmed (410): what the store says of it, the other transaction and
    -- the height of its block ('replaced' writes the store's words)
    Replaced !Text !TxHash !Word32
  | -- | the path has other methods than the one asked (405), which the
    -- server also lists in @Allow@
    MethodNotAllowed ![Text]
  deriving stock (Eq, Show)

-- | The answer to a request for a transaction that another replaced, with
-- the store's words: the transaction asked for, the one that replaced it,
-- and the height of the block of that one.
replaced :: TxHash -> TxHash -> Word32 -> ApiError
replaced txid by height =
  Replaced
    ( T.unwords
        [ "Transaction",
          txHashToHex txid,
          "was replaced by",
          txHashToHex by,
          "in the block at height",
          T.pack (show height)
        ]
    )
    by
    height

-- | The status of an error of the store, as the store answers it.
exceptStatus :: Except -> Status
exceptStatus = \case
  ThingNotFound -> status404
  BadRequest -> status400
  UserError {} -> status400
  StringError {} -> status400
  ServerError -> status500
  TxIndexConflict {} -> status409
  ServerTimeout -> status500
  RequestTooLarge -> status413
  BehindFleet -> status503

-- | Seconds, as @Retry-After@ writes them.
retrySchema :: Schema
retrySchema = described "Seconds after which to ask again" (integerBetween (Just 0) Nothing)

-- | The codec of the errors of the API: their statuses, headers and bodies,
-- what the client reads back, and what the documentation lists.
storeErrors :: Errors ApiError
storeErrors =
  Errors
    { encode = encodeError,
      decode = decodeError,
      caught = \e -> ApiExcept <$> fromException e,
      param = ApiExcept . paramExcept,
      notFound = ApiExcept ThingNotFound,
      methodNotAllowed = MethodNotAllowed . map TE.decodeLatin1,
      internal = internalError,
      documented =
        [ (status400, "The request is invalid: a parameter, its value, or the body", exceptJson.schema),
          (status404, "Not found, or an argument in the path that is not valid", exceptJson.schema),
          (status405, "The path does not have this method; Allow lists those it has", methodSchema),
          (status409, "A short transaction number matches several transactions", exceptJson.schema),
          (status410, "The transaction was replaced by another", replacedSchema),
          (status413, "The body of the request is too large", exceptJson.schema),
          (status429, "A wallet asked for is not in the cache yet: ask again after Retry-After", busySchema),
          (status500, "An error of the server, or a request that took too long", exceptJson.schema),
          ( status503,
            "The server is not synchronized with the network, or reading a wallet failed: \
            \ask again after Retry-After",
            exceptJson.schema
          )
        ],
      headers =
        [ ErrorHeader
            { name = "Retry-After",
              description = "Seconds after which to ask again",
              schema = retrySchema,
              statuses = [status429, status503],
              value = retryAfter
            }
        ]
    }
  where
    internalError :: SomeException -> IO ApiError
    internalError _ = return (ApiExcept ServerError)

-- | The value of @Retry-After@ of an error, if it has one.
retryAfter :: ApiError -> Maybe C.ByteString
retryAfter = \case
  ApiExcept BehindFleet -> Just "1"
  ServerBusy s -> C.pack . show <$> s
  WalletFailed -> Just "1"
  _ -> Nothing

-- | The status and body of an error, as the store writes them. The headers
-- are those of 'storeErrors', which the server adds.
encodeError :: ApiError -> (Status, ResponseHeaders, E.Encoding)
encodeError = \case
  ApiExcept e -> (exceptStatus e, [], exceptJson.encode e)
  ServerBusy _ -> (status429, [], E.pairs (E.pair "error" (E.text "server-busy")))
  WalletFailed -> (status503, [], exceptJson.encode ServerError)
  -- an object of aeson, as the store writes it, whose keys are in order
  Replaced m by height ->
    ( status410,
      [],
      A.toEncoding $
        A.object
          [ "error" A..= ("replaced" :: Text),
            "message" A..= m,
            "replaced-by" A..= by,
            "height" A..= height
          ]
    )
  MethodNotAllowed ms ->
    ( status405,
      [],
      E.pairs $
        E.pair "error" (E.text "method-not-allowed")
          <> E.pair "message" (E.text ("Method not allowed: the path has " <> T.intercalate ", " ms))
          <> E.pair "allow" (E.list E.text ms)
    )

-- | An error from its status and body, on the client.
decodeError :: Status -> Value -> Maybe ApiError
decodeError st v = case errorName of
  Just "server-busy" | st == status429 -> Just (ServerBusy Nothing)
  Just "server-error" | st == status503 -> Just WalletFailed
  Just "replaced"
    | st == status410 ->
        flip parseMaybe v . A.withObject "Replaced" $ \o ->
          Replaced <$> o .: "message" <*> o .: "replaced-by" <*> o .: "height"
  Just "method-not-allowed"
    | st == status405 -> MethodNotAllowed <$> parseMaybe (A.withObject "MethodNotAllowed" (.: "allow")) v
  Just _ -> ApiExcept <$> parseMaybe exceptJson.decode v
  Nothing -> Nothing
  where
    errorName = parseMaybe (A.withObject "Error" (\o -> o .:? "error")) v >>= id :: Maybe Text

-- | The 'Except' of a request that does not parse, with the store's words.
paramExcept :: ParamError -> Except
paramExcept = \case
  Missing _ n -> UserError ("Missing parameter " <> T.unpack n)
  Invalid InPath _ _ _ -> ThingNotFound
  Invalid _ n t _ -> UserError (T.unpack ("Invalid value for parameter " <> n <> ": " <> t))
  -- the store names the parameters refused, and not those that the route
  -- takes, which warpy gives beside them
  Unknown ns _ -> UserError ("Unknown parameter: " <> T.unpack (T.intercalate ", " ns))
  BodyTooLarge _ -> RequestTooLarge
  BadBody _ -> UserError "Failed to parse request body"
  -- the words of the endpoint for that parameter ('Warpy.Request.refusedWith')
  Worded w _ -> UserError (T.unpack w)

-- | The body of a 405.
methodSchema :: Schema
methodSchema =
  named "MethodNotAllowed" $
    object
      [ field "error" (enum ["method-not-allowed"]),
        field "message" string,
        field "allow" (S.array string)
      ]

-- | The body of a 410.
replacedSchema :: Schema
replacedSchema =
  named "Replaced" $
    object
      [ field "error" (enum ["replaced"]),
        field "height" (integerBetween (Just 0) (Just (toInteger (maxBound :: Word32)))),
        field "message" string,
        field "replaced-by" txHashSchema
      ]

-- | The body of a 429.
busySchema :: Schema
busySchema = named "ServerBusy" (object [field "error" (enum ["server-busy"])])
