{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
-- |
-- Module      : Haskoin.Store.WebClient
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Client for the REST API of Haskoin Store.
--
-- Build a request value, such as t'GetAddrBalance', and pass it to 'apiCall'.
-- The response type follows from the request type. Responses are read from
-- the JSON of the API ('ApiResponse'). A call returns the error that the
-- server answered with, as t'Haskoin.Store.Data.Except', or the response.
--
-- @
-- import Data.Default (def)
--
-- balance :: Address -> IO (Either Except Balance)
-- balance addr = 'apiCall' def (GetAddrBalance addr)
-- @
--
-- Requests that take long lists of addresses, transactions or blocks can be
-- split into several calls with 'apiBatch'.
module Haskoin.Store.WebClient
  ( -- * Calls
    ApiConfig (..),
    apiCall,
    apiBatch,
    Batchable (..),
    apiEvents,
    apiEventsAfter,

    -- * Blocks
    GetBlock (..),
    GetBlocks (..),
    GetBlockRaw (..),
    GetBlockBest (..),
    GetBlockBestRaw (..),
    GetBlockLatest (..),
    GetBlockHeight (..),
    GetBlockHeights (..),
    GetBlockHeightRaw (..),
    GetBlockTime (..),
    GetBlockTimeRaw (..),

    -- * Transactions
    GetTx (..),
    GetTxs (..),
    GetTxRaw (..),
    GetTxsRaw (..),
    GetTxsBlock (..),
    GetTxsBlockRaw (..),
    GetTxAfter (..),
    PostTx (..),
    GetMempool (..),
    GetEvents (..),

    -- * Addresses
    GetAddrTxs (..),
    GetAddrsTxs (..),
    GetAddrTxsFull (..),
    GetAddrsTxsFull (..),
    GetAddrBalance (..),
    GetAddrsBalance (..),
    GetAddrUnspent (..),
    GetAddrTokens (..),
    GetTokenHolders (..),
    GetTokenUnspent (..),
    GetTokenTxs (..),
    GetAddrsUnspent (..),

    -- * Extended public keys
    GetXPub (..),
    GetXPubTxs (..),
    GetXPubTxsFull (..),
    GetXPubBalances (..),
    GetXPubUnspent (..),
    DelCachedXPub (..),

    -- * Health
    GetHealth (..),
    GetDbStats (..),

    -- * Parameters
    StartParam (..),
    OffsetParam (..),
    LimitParam (..),
    LimitsParam (..),
    HeightParam (..),
    HeightsParam (..),
    Store.DeriveType (..),
    NoCache (..),
    NoTx (..),
  )
where

import Control.Arrow (second)
import Control.Exception
import Control.Lens ((.~), (?~), (^.))
import Data.Aeson qualified as A
import Data.Aeson.Types qualified as A
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BSL
import Data.Default (Default, def)
import Data.Monoid (Endo (..), appEndo)
import Data.String.Conversions (cs)
import Data.Text (Text)
import Data.Text qualified as Text
import Data.Text.Encoding qualified as Text
import Haskoin.Block (blockHashToHex)
import Haskoin.Network
import Haskoin.Store.Data qualified as Store
import Haskoin.Store.WebCommon
import Haskoin.Transaction
import Haskoin.Util
import Network.HTTP.Client
  ( HttpException (..),
    ManagerSettings (..),
    Request (..),
    RequestBody (..),
    defaultManagerSettings,
  )
import Network.HTTP.Client.Internal (socketConnection)
import Network.HTTP.Types (StdMethod (..))
import Network.HTTP.Types.Status
import Network.Socket qualified as Socket
import Network.Wreq qualified as HTTP
import Network.Wreq.Types (Payload (..), ResponseChecker)
import Numeric.Natural (Natural)

-- | Configuration specifying the Network and the Host for API calls.
-- Default instance:
--
-- @
-- ApiConfig
-- { net = bch
-- , host = "https://api.haskoin.com/"
-- , socket = Nothing
-- }
-- @
--
-- A server on the same machine may listen on a Unix socket, as haskoin-store
-- does with @--socket@. Give its path in 'socket', and every request
-- goes to it, whatever host the URL names, which then only has to be a URL
-- of plain HTTP, such as @http:\/\/localhost\/@: a socket of the machine
-- needs no encryption.
data ApiConfig = ApiConfig
  { -- | network to query; its name is appended to the host
    net :: !Network,
    -- | base URL of the API, ending in a slash
    host :: !String,
    -- | a Unix socket that every request goes to, in place of the host and
    -- port of the URL
    socket :: !(Maybe FilePath)
  }
  deriving (Eq, Show)

instance Default ApiConfig where
  def =
    ApiConfig
      { net = bch,
        host = "https://api.haskoin.com/",
        socket = Nothing
      }

-- | Make a call to the haskoin-store API.
--
-- Usage (default options):
--
-- > apiCall def $ GetAddrsTxs addrs def
--
-- With options:
--
-- > apiCall def $ GetAddrsUnspent addrs def {limit = Just 10}
--
-- Only @GET@ and @POST@ endpoints are supported. The result is the error
-- that the server answered with, or the response. A request that could
-- not be made, or got no answer, is an error too ('Haskoin.Store.Data.StringError' with
-- the reason): no exception of the HTTP client leaves this function.
apiCall ::
  (ApiResource a b) =>
  ApiConfig ->
  a ->
  IO (Either Store.Except b)
apiCall (ApiConfig net apiHost through) res =
  case toOptions net res of
    Left e -> return (Left e)
    -- as for a parameter of the query string that cannot be written
    Right _ | not (pathEncodes net res) -> return (Left (Store.UserError "Invalid Param"))
    Right args ->
      let url = apiHost <> net.name <> cs (queryPath net res)
       in case resourceMethod $ asProxy res of
            GET -> getJSON net (args <> via through) url
            POST ->
              case resourceBody res of
                Just (PostBox body) -> postJSON net (args <> via through) url body
                _ -> return . Left $ Store.StringError "Could not post resource"
            _ -> return . Left $ Store.StringError "Unsupported HTTP method"

-- | Batch commands that have a large list of arguments:
--
-- > apiBatch 20 def (GetAddrsTxs addrs def)
--
-- The list is split into chunks of the given size, one call is made per chunk,
-- and the results are concatenated. The calls stop at the first error. A
-- size of zero is taken for one.
apiBatch ::
  (Batchable a b) =>
  Natural ->
  ApiConfig ->
  a ->
  IO (Either Store.Except b)
apiBatch i conf res = go mempty (resourceBatch i res)
  where
    go acc [] = return (Right acc)
    go acc (r : rs) =
      apiCall conf r >>= \case
        Left e -> return (Left e)
        Right b -> go (acc <> b) rs

-- | Listen to the events of a server: new blocks and changes of the
-- mempool. A function is called with each event as it comes, and says
-- whether to go on. This returns when the function says no, when the
-- server ends the stream, which it does to a client that falls too far
-- behind, or with the error that the server answered.
--
-- 'apiCall' cannot do this: it waits for a whole response, and this one
-- has no end.
--
-- > apiEvents def $ \event -> print event >> return True
apiEvents :: ApiConfig -> (Store.Event -> IO Bool) -> IO (Either Store.Except ())
apiEvents conf = listenEvents conf Nothing

-- | 'apiEvents' from an event on: the function is called with what came
-- after it. A client that lost its connection calls this with the last
-- event it heard, and misses nothing.
--
-- The server keeps its last ten thousand events. When it no longer has the
-- one given, or never had it, the answer is 'Haskoin.Store.Data.ThingNotFound': the
-- client cannot know what it missed, and has to read what it follows again
-- and listen with 'apiEvents'. A transaction has an event when it enters
-- the mempool and another if it leaves unconfirmed, both with its hash, and
-- the server starts after the first: some events may be told twice, none
-- is left out. In a fleet any server takes up from an event of another.
apiEventsAfter :: ApiConfig -> Store.Event -> (Store.Event -> IO Bool) -> IO (Either Store.Except ())
apiEventsAfter conf = listenEvents conf . Just

-- | The events of a server, from now or from after one of them.
listenEvents :: ApiConfig -> Maybe Store.Event -> (Store.Event -> IO Bool) -> IO (Either Store.Except ())
listenEvents (ApiConfig net apiHost through) after onEvent = do
  r <- try (reaching (HTTP.foldGetWith (jsonOpts (via through)) step BS.empty url))
  return $ case r of
    Left Stopped -> Right ()
    Right (Left e) -> Left e
    Right (Right _) -> Right ()
  where
    url = apiHost <> net.name <> "/events" <> maybe "" (("?after=" <>) . cs . name) after
    name (Store.EventBlock h) = blockHashToHex h
    name (Store.EventTx h) = txHashToHex h
    -- one event a line; a chunk may end in the middle of one
    step pending chunk = go (pending <> chunk)
    go bytes = case BS.elemIndex 10 bytes of
      Nothing
        -- an event is a hundred bytes: this is not a stream of events
        | BS.length bytes > maxEventLine -> throwIO (Store.StringError "A line of the events is too long")
        | otherwise -> return bytes
      Just i -> do
        let (line, rest) = (BS.take i bytes, BS.drop (i + 1) bytes)
        -- A line that is not an event this client knows is left out: a
        -- newer server may tell of more than blocks and transactions, and
        -- to stop there would lose the events that follow, without a
        -- word.
        continue <- maybe (return True) onEvent (A.decodeStrict line)
        if continue then go rest else throwIO Stopped

-- | The most bytes of a line of @\/events@ that the client keeps while it
-- waits for the end of the line.
maxEventLine :: Int
maxEventLine = 65536

-- | Thrown inside 'apiEvents' to leave the stream when the caller has
-- heard enough.
data Stopped = Stopped
  deriving (Show)

instance Exception Stopped

-- | Requests that can be split into several smaller ones whose results are
-- concatenated: the requests that 'apiBatch' takes. Its instances are the
-- requests of the API that hold a list of blocks (by hash or by height),
-- transactions or addresses, where a long list would make a request too large
-- for one call; the class is exported so that the instances show which those are.
class (ApiResource a b, Monoid b) => Batchable a b where
  -- | Split a request into requests with lists of at most this size.
  resourceBatch :: Natural -> a -> [a]

instance Batchable GetBlocks (Store.SerialList Store.BlockData) where
  resourceBatch i (GetBlocks hs t) =
    (`GetBlocks` t) <$> chunksOf i hs

instance Batchable GetBlockHeights (Store.SerialList Store.BlockData) where
  resourceBatch i (GetBlockHeights (HeightsParam hs) n) =
    (`GetBlockHeights` n)
      <$> (HeightsParam <$> chunksOf i hs)

instance Batchable GetTxs (Store.SerialList Store.Transaction) where
  resourceBatch i (GetTxs ts) =
    GetTxs <$> chunksOf i ts

instance Batchable GetTxsRaw (Store.RawResultList Tx) where
  resourceBatch i (GetTxsRaw ts) =
    GetTxsRaw <$> chunksOf i ts

instance Batchable GetAddrsTxs (Store.SerialList Store.TxRef) where
  resourceBatch i (GetAddrsTxs as l) =
    (`GetAddrsTxs` l) <$> chunksOf i as

instance Batchable GetAddrsTxsFull (Store.SerialList Store.Transaction) where
  resourceBatch i (GetAddrsTxsFull as l) =
    (`GetAddrsTxsFull` l) <$> chunksOf i as

instance Batchable GetAddrsBalance (Store.SerialList Store.Balance) where
  resourceBatch i (GetAddrsBalance as) =
    GetAddrsBalance <$> chunksOf i as

instance Batchable GetAddrsUnspent (Store.SerialList Store.Unspent) where
  resourceBatch i (GetAddrsUnspent as l) =
    (`GetAddrsUnspent` l) <$> chunksOf i as

------------------
-- API Internal --
------------------

-- | HTTP options carrying the query string parameters of a request.
toOptions ::
  (ApiResource a b) =>
  Network ->
  a ->
  Either Store.Except (Endo HTTP.Options)
toOptions net res =
  mconcat <$> mapM f (snd $ queryParams res)
  where
    f (ParamBox p) = toOption net p

-- | HTTP option for one query string parameter.
toOption ::
  (Param a) =>
  Network ->
  a ->
  Either Store.Except (Endo HTTP.Options)
toOption net a = do
  res <-
    maybeToEither (Store.UserError "Invalid Param") $
      encodeParam net a
  return $ applyOpt (paramLabel a) res

-- | Send the requests through a Unix socket, if one is given. The settings
-- make a manager for each request, which a client that calls a local
-- server now and then does not notice.
via :: Maybe FilePath -> Endo HTTP.Options
via Nothing = mempty
via (Just path) = Endo $ HTTP.manager .~ Left (unixSocket path)

-- | Settings of an HTTP client whose every connection goes to a Unix
-- socket, whatever host and port the URL names.
unixSocket :: FilePath -> ManagerSettings
unixSocket path =
  defaultManagerSettings
    { managerRawConnection = return $ \_ _ _ -> do
        s <- Socket.socket Socket.AF_UNIX Socket.Stream Socket.defaultProtocol
        Socket.connect s (Socket.SockAddrUnix path) `onException` Socket.close s
        socketConnection s 8192
    }

-- | Set a query string parameter to comma-separated values.
applyOpt :: Text -> [Text] -> Endo HTTP.Options
applyOpt p t = Endo $ HTTP.param p .~ [Text.intercalate "," t]

-- | Make a @GET@ request and read the JSON response.
getJSON ::
  (ApiResponse a) =>
  Network ->
  Endo HTTP.Options ->
  String ->
  IO (Either Store.Except a)
getJSON net opts url = do
  r <- reaching (HTTP.getWith (jsonOpts opts) url)
  return (r >>= readResponse net)

-- | Make a @POST@ request with a body of text and read the JSON response.
postJSON ::
  (ApiResponse a) =>
  Network ->
  Endo HTTP.Options ->
  String ->
  Text ->
  IO (Either Store.Except a)
postJSON net opts url body = do
  r <- reaching (HTTP.postWith (jsonOpts opts) url (Raw "text/plain" (RequestBodyBS (Text.encodeUtf8 body))))
  return (r >>= readResponse net)

-- | Make a request, and give the error that the server answered with
-- ('checkStatus'), or the reason why there was no answer, as a value. A
-- server that is down, a name that does not resolve and a URL that cannot
-- be read are faults a caller has to expect, as much as an error of the
-- server.
reaching :: IO a -> IO (Either Store.Except a)
reaching act =
  (Right <$> act) `catches` [Handler (return . Left), Handler (return . Left . unreached)]
  where
    unreached (HttpExceptionRequest _ why) = Store.StringError ("Could not reach the server: " <> show why)
    unreached (InvalidUrlException url why) = Store.StringError ("Not a URL: " <> url <> ": " <> why)

-- | Read a response from the JSON of its body.
readResponse :: (ApiResponse a) => Network -> HTTP.Response BSL.ByteString -> Either Store.Except a
readResponse net res =
  case A.eitherDecode (res ^. HTTP.responseBody) >>= A.parseEither (parseResponse net) of
    Left e -> Left (Store.StringError ("Could not read the response: " <> e))
    Right a -> Right a

-- | Ask for JSON, and turn error responses into exceptions.
jsonOpts :: Endo HTTP.Options -> HTTP.Options
jsonOpts opts =
  appEndo (opts <> accept <> stat) HTTP.defaults
  where
    accept = Endo $ HTTP.header "Accept" .~ ["application/json"]
    stat = Endo $ HTTP.checkResponse ?~ checkStatus

-- | Throw the error in the body of an unsuccessful response as t'Haskoin.Store.Data.Except'.
-- A health check that answers 503 is not an error: its body says what is
-- wrong.
checkStatus :: ResponseChecker
checkStatus req res
  | statusIsSuccessful status = return ()
  | isHealthPath && code == 503 = return () -- Ignore health checks
  | otherwise = do
      -- the whole body, which may come in pieces, up to a size no error
      -- of the server has
      body <- BS.concat <$> pieces (65536 :: Int)
      throwIO $
        case A.decodeStrict body of
          Just except -> except :: Store.Except
          -- not an error of the server: a proxy's page, most likely
          Nothing ->
            Store.StringError $
              "HTTP " <> show code <> ": " <> cs (Text.take 200 (Text.decodeUtf8Lenient body))
  where
    code = res ^. HTTP.responseStatus . HTTP.statusCode
    message = res ^. HTTP.responseStatus . HTTP.statusMessage
    status = mkStatus code message
    isHealthPath = "/health" `Text.isInfixOf` cs (path req)
    pieces left
      | left <= 0 = return []
      | otherwise = do
          piece <- res ^. HTTP.responseBody
          if BS.null piece then return [] else (piece :) <$> pieces (left - BS.length piece)

---------------
-- Utilities --
---------------

-- | Split a list into chunks of at most this size.
chunksOf :: Natural -> [a] -> [[a]]
chunksOf n xs
  | null xs = []
  | otherwise =
      -- chunks of nothing would never use the list up
      uncurry (:) $ second (chunksOf n) $ splitAt (fromIntegral (max 1 n)) xs
