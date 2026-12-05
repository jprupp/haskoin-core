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
-- The client of the REST API of Haskoin Store as it was before warpy, kept
-- for compatibility: a thin layer over "Haskoin.Store.Api.Client", with the
-- same functions and the same error type, t'Haskoin.Store.Data.Except'.
-- New code calls the endpoint values of "Haskoin.Store.Api" with warpy's
-- 'Warpy.Client.call' and the functions of "Haskoin.Store.Api.Client".
--
-- Build a request value, such as t'GetAddrBalance', and pass it to 'apiCall'.
-- The response type follows from the request type. A call returns the
-- error that the server answered with, as t'Haskoin.Store.Data.Except', or
-- the response.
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
--
-- = What the layer keeps of the old client
--
-- Each request type is called through its endpoint value
-- (the class t'StoreRequest'), and warpy's failures become the errors that the old
-- client gave in the same case ('toExcept'). Two of its errors no longer
-- have a source: @StringError \"Unsupported HTTP method\"@, as
-- t'DelCachedXPub' is now sent with @DELETE@, and @StringError \"Could not
-- post resource\"@, as a t'PostTx' always has its body. t'GetEvents' has
-- no endpoint of its own: its answer never ends, and 'apiEvents' reads it.
-- The stream of 'apiEvents' is still this module's own, over HTTP as
-- before, until warpy reads a response of lines of JSON.
module Haskoin.Store.WebClient
  ( -- * Calls
    ApiConfig (..),
    apiCall,
    apiBatch,
    StoreRequest (..),
    Batchable (..),
    toExcept,
    apiClient,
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

import Control.Exception
import Control.Lens ((.~), (?~), (^.))
import Data.Aeson qualified as A
import Data.Aeson.Encoding qualified as E
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BSL
import Data.Char (toUpper)
import Data.Default (Default, def)
import Data.Monoid (Endo (..), appEndo)
import Data.String.Conversions (cs)
import Data.Text qualified as Text
import Data.Text.Encoding qualified as Text
import Haskoin.Block (Block, blockHashToHex)
import Haskoin.Network
import Haskoin.Store.Api.Addresses
import Haskoin.Store.Api.Blocks
import Haskoin.Store.Api.Client
import Haskoin.Store.Api.Errors (ApiError (..), encodeError)
import Haskoin.Store.Api.Health
import Haskoin.Store.Api.Mempool
import Haskoin.Store.Api.Transactions
import Haskoin.Store.Api.XPubs
import Haskoin.Store.Data qualified as Store
import Haskoin.Store.WebCommon
import Haskoin.Transaction
import Network.HTTP.Client
  ( HttpException (..),
    ManagerSettings (..),
    Request (..),
    defaultManagerSettings,
  )
import Network.HTTP.Client.Internal (socketConnection)
import Network.HTTP.Types.Status
import Network.Socket qualified as Socket
import Network.Wreq qualified as HTTP
import Network.Wreq.Types (ResponseChecker)
import Numeric.Natural (Natural)
import Warpy.Client (call)
import Warpy.Endpoint (Endpoint)
import Warpy.Error (Failure (..))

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
-- does with @--socket@. Give its path in the field @socket@, and every request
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
-- The result is the error that the server answered with, or the response.
-- A request that could not be made, or got no answer, is an error too
-- ('Haskoin.Store.Data.StringError' with the reason), and so is a
-- parameter that cannot be written ('Haskoin.Store.Data.UserError'): no
-- exception of the HTTP client leaves this function.
--
-- Kept for compatibility: 'Warpy.Client.call' with the request's endpoint
-- of "Haskoin.Store.Api" replaces it, and a t'StoreClient' made once
-- ('apiClient') replaces the configuration given at every call.
apiCall :: (StoreRequest a b) => ApiConfig -> a -> IO (Either Store.Except b)
apiCall conf res =
  apiClient conf >>= \case
    Left why -> return (Left why)
    Right sc -> either (Left . toExcept) Right <$> storeRequest sc res

-- | Batch commands that have a large list of arguments:
--
-- > apiBatch 20 def (GetAddrsTxs addrs def)
--
-- The list is split into chunks of the given size, one call is made per chunk,
-- and the results are concatenated. The calls stop at the first error. A
-- size of zero is taken for one.
--
-- Kept for compatibility: 'Haskoin.Store.Api.Client.storeBatch' replaces it.
apiBatch :: (Batchable a b) => Natural -> ApiConfig -> a -> IO (Either Store.Except b)
apiBatch i conf res =
  apiClient conf >>= \case
    Left why -> return (Left why)
    Right sc -> either (Left . toExcept) Right <$> batchCall sc i res

-- | The client of the new API for a configuration of the old one, or the
-- error that the old client gave for a URL that is none.
apiClient :: ApiConfig -> IO (Either Store.Except StoreClient)
apiClient (ApiConfig net apiHost through) = do
  let c = storeConfig net (Text.pack apiHost)
  r <-
    newStoreClient
      StoreConfig {network = net, url = c.url, socket = through, settings = c.settings, limits = c.limits}
  return $ case r of
    Left why -> Left (Store.StringError (capital (Text.unpack why)))
    Right sc -> Right sc
  where
    capital (c : cs') = toUpper c : cs'
    capital [] = []

-- | The error of the old client for a failure of a call: what it gave in
-- the same case. An error of the API that is not an
-- t'Haskoin.Store.Data.Except' (a server that is busy, a transaction
-- replaced) is read from its JSON as the old client read it.
toExcept :: StoreFailure -> Store.Except
toExcept = \case
  Refused _ (ApiExcept e) -> e
  Refused st e -> let (_, _, body) = encodeError e in fromBody st (E.encodingToLazyByteString body)
  Unexpected st body -> fromBody st body
  Undecodable _ why -> Store.StringError ("Could not read the response: " <> Text.unpack why)
  Unreachable why -> Store.StringError ("Could not reach the server: " <> Text.unpack why)
  -- a parameter of the query string that cannot be written
  Unwritable _ _ -> Store.UserError "Invalid Param"
  where
    -- the error in the body, or not an error of the server: a proxy's page,
    -- most likely
    fromBody st body = case A.decode body of
      Just except -> except
      Nothing ->
        Store.StringError $
          "HTTP " <> show (statusCode st) <> ": " <> cs (Text.take 200 (Text.decodeUtf8Lenient (BSL.toStrict body)))

-- | The requests of the old client, each with the endpoint of
-- "Haskoin.Store.Api" that calls it, and its answer as the old client gave
-- it ('Haskoin.Store.Data.SerialList' where the endpoint gives a list, the
-- id alone of a published transaction).
class (ApiResource a b) => StoreRequest a b where
  -- | Call the endpoint of a request.
  storeRequest :: StoreClient -> a -> IO (Either StoreFailure b)

-- | Call an endpoint as it is.
plain :: StoreClient -> Endpoint a b -> a -> IO (Either StoreFailure b)
plain sc = call sc.client

-- | Call an endpoint whose list the old client gave as a
-- 'Haskoin.Store.Data.SerialList'.
listed :: StoreClient -> Endpoint a [b] -> a -> IO (Either StoreFailure (Store.SerialList b))
listed sc e = fmap (fmap Store.SerialList) . call sc.client e

instance StoreRequest GetBlock Store.BlockData where
  storeRequest sc = plain sc (getBlock sc.network)

instance StoreRequest GetBlocks (Store.SerialList Store.BlockData) where
  storeRequest sc = listed sc (getBlocks sc.network)

instance StoreRequest GetBlockRaw (Store.RawResult Block) where
  storeRequest sc = plain sc getBlockRaw

instance StoreRequest GetBlockBest Store.BlockData where
  storeRequest sc = plain sc (getBlockBest sc.network)

instance StoreRequest GetBlockBestRaw (Store.RawResult Block) where
  storeRequest sc = plain sc getBlockBestRaw

instance StoreRequest GetBlockLatest (Store.SerialList Store.BlockData) where
  storeRequest sc = listed sc (getBlockLatest sc.network)

instance StoreRequest GetBlockHeight (Store.SerialList Store.BlockData) where
  storeRequest sc = listed sc (getBlockHeight sc.network)

instance StoreRequest GetBlockHeights (Store.SerialList Store.BlockData) where
  storeRequest sc = listed sc (getBlockHeights sc.network)

instance StoreRequest GetBlockHeightRaw (Store.RawResultList Block) where
  storeRequest sc = plain sc getBlockHeightRaw

instance StoreRequest GetBlockTime Store.BlockData where
  storeRequest sc = plain sc (getBlockTime sc.network)

instance StoreRequest GetBlockTimeRaw (Store.RawResult Block) where
  storeRequest sc = plain sc getBlockTimeRaw

instance StoreRequest GetBlockMTP Store.BlockData where
  storeRequest sc = plain sc (getBlockMTP sc.network)

instance StoreRequest GetBlockMTPRaw (Store.RawResult Block) where
  storeRequest sc = plain sc getBlockMTPRaw

instance StoreRequest GetTx Store.Transaction where
  storeRequest sc = plain sc (getTx sc.network)

instance StoreRequest GetTxs (Store.SerialList Store.Transaction) where
  storeRequest sc = listed sc (getTxs sc.network)

instance StoreRequest GetTxRaw (Store.RawResult Tx) where
  storeRequest sc = plain sc getTxRaw

instance StoreRequest GetTxsRaw (Store.RawResultList Tx) where
  storeRequest sc = plain sc getTxsRaw

instance StoreRequest GetTxsBlock (Store.SerialList Store.Transaction) where
  storeRequest sc = listed sc (getTxsBlock sc.network)

instance StoreRequest GetTxsBlockRaw (Store.RawResultList Tx) where
  storeRequest sc = plain sc getTxsBlockRaw

instance StoreRequest GetTxAfter (Store.GenericResult (Maybe Bool)) where
  storeRequest sc = plain sc getTxAfter

-- | The id alone, as the old client read both answers of a publication.
instance StoreRequest PostTx Store.TxId where
  storeRequest sc = fmap (fmap (\p -> Store.TxId p.txid)) . call sc.client (postTx sc.network)

instance StoreRequest GetMempool (Store.SerialList TxHash) where
  storeRequest sc = listed sc getMempool

instance StoreRequest GetAddrTxs (Store.SerialList Store.TxRef) where
  storeRequest sc = listed sc (getAddrTxs sc.network sc.limits)

instance StoreRequest GetAddrsTxs (Store.SerialList Store.TxRef) where
  storeRequest sc = listed sc (getAddrsTxs sc.network sc.limits)

instance StoreRequest GetAddrTxsFull (Store.SerialList Store.Transaction) where
  storeRequest sc = listed sc (getAddrTxsFull sc.network sc.limits)

instance StoreRequest GetAddrsTxsFull (Store.SerialList Store.Transaction) where
  storeRequest sc = listed sc (getAddrsTxsFull sc.network sc.limits)

instance StoreRequest GetAddrBalance Store.Balance where
  storeRequest sc = plain sc (getAddrBalance sc.network)

instance StoreRequest GetAddrsBalance (Store.SerialList Store.Balance) where
  storeRequest sc = listed sc (getAddrsBalance sc.network)

instance StoreRequest GetAddrUnspent (Store.SerialList Store.Unspent) where
  storeRequest sc = listed sc (getAddrUnspent sc.network sc.limits)

instance StoreRequest GetAddrsUnspent (Store.SerialList Store.Unspent) where
  storeRequest sc = listed sc (getAddrsUnspent sc.network sc.limits)

instance StoreRequest GetAddrTokens (Store.SerialList Store.TokenBalance) where
  storeRequest sc = listed sc (getAddrTokens sc.network)

instance StoreRequest GetTokenHolders (Store.SerialList Store.TokenBalance) where
  storeRequest sc = listed sc (getTokenHolders sc.network)

instance StoreRequest GetTokenUnspent (Store.SerialList Store.Unspent) where
  storeRequest sc = listed sc (getTokenUnspent sc.network sc.limits)

instance StoreRequest GetTokenTxs (Store.SerialList Store.TxRef) where
  storeRequest sc = listed sc (getTokenTxs sc.limits)

instance StoreRequest GetXPub Store.XPubSummary where
  storeRequest sc = plain sc (getXPub sc.network)

instance StoreRequest GetXPubTxs (Store.SerialList Store.TxRef) where
  storeRequest sc = listed sc (getXPubTxs sc.network sc.limits)

instance StoreRequest GetXPubTxsFull (Store.SerialList Store.Transaction) where
  storeRequest sc = listed sc (getXPubTxsFull sc.network sc.limits)

instance StoreRequest GetXPubBalances (Store.SerialList Store.XPubBal) where
  storeRequest sc = listed sc (getXPubBalances sc.network)

instance StoreRequest GetXPubUnspent (Store.SerialList Store.XPubUnspent) where
  storeRequest sc = listed sc (getXPubUnspent sc.network sc.limits)

instance StoreRequest DelCachedXPub (Store.GenericResult Bool) where
  storeRequest sc = plain sc (delCachedXPub sc.network)

instance StoreRequest GetHealth Store.HealthCheck where
  storeRequest sc = plain sc getHealth

instance StoreRequest GetDbStats Store.DbStats where
  storeRequest sc = plain sc getDbStats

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
--
-- Kept for compatibility: t'Haskoin.Store.Api.Client.Batched' replaces it,
-- with the same splitting.
class (StoreRequest a b, Monoid b) => Batchable a b where
  -- | Split a request into requests with lists of at most this size.
  resourceBatch :: Natural -> a -> [a]

  -- | The calls of the parts of a request, one after the other, and their
  -- answers joined in order; the calls stop at the first failure.
  batchCall :: StoreClient -> Natural -> a -> IO (Either StoreFailure b)
  batchCall sc i = go mempty . resourceBatch i
    where
      go acc [] = return (Right acc)
      go acc (r : rs) =
        storeRequest sc r >>= \case
          Left e -> return (Left e)
          Right b -> go (acc <> b) rs

instance Batchable GetBlocks (Store.SerialList Store.BlockData) where
  resourceBatch = batchOf
  batchCall sc i = fmap (fmap Store.SerialList) . storeBatch sc i (getBlocks sc.network)

instance Batchable GetBlockHeights (Store.SerialList Store.BlockData) where
  resourceBatch = batchOf
  batchCall sc i = fmap (fmap Store.SerialList) . storeBatch sc i (getBlockHeights sc.network)

instance Batchable GetTxs (Store.SerialList Store.Transaction) where
  resourceBatch = batchOf
  batchCall sc i = fmap (fmap Store.SerialList) . storeBatch sc i (getTxs sc.network)

-- | Its answer is not a list of JSON, but an object that holds one: each
-- part is read whole.
instance Batchable GetTxsRaw (Store.RawResultList Tx) where
  resourceBatch = batchOf

instance Batchable GetAddrsTxs (Store.SerialList Store.TxRef) where
  resourceBatch = batchOf
  batchCall sc i = fmap (fmap Store.SerialList) . storeBatch sc i (getAddrsTxs sc.network sc.limits)

instance Batchable GetAddrsTxsFull (Store.SerialList Store.Transaction) where
  resourceBatch = batchOf
  batchCall sc i = fmap (fmap Store.SerialList) . storeBatch sc i (getAddrsTxsFull sc.network sc.limits)

instance Batchable GetAddrsBalance (Store.SerialList Store.Balance) where
  resourceBatch = batchOf
  batchCall sc i = fmap (fmap Store.SerialList) . storeBatch sc i (getAddrsBalance sc.network)

instance Batchable GetAddrsUnspent (Store.SerialList Store.Unspent) where
  resourceBatch = batchOf
  batchCall sc i = fmap (fmap Store.SerialList) . storeBatch sc i (getAddrsUnspent sc.network sc.limits)

------------------
-- API Internal --
------------------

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
