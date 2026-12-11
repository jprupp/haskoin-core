{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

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
-- post resource\"@, as a t'PostTx' always has its body. The events
-- have no request type: their answer never ends, and 'apiEvents' reads it, a line at
-- a time, as before. A line of the events longer than 64 kB is no longer
-- refused with @StringError \"A line of the events is too long\"@.
--
-- Two things that the old client did, as http-client does by default, the
-- layer does not: it follows no redirect, which comes back as
-- @StringError \"HTTP 301: redirected to …\"@ with its status and where it
-- pointed, and it takes no proxy that @http_proxy@ or @https_proxy@ name in
-- the environment: a request goes straight to the host of its URL.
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

import Data.Aeson qualified as A
import Data.Aeson.Encoding qualified as E
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Lazy qualified as BSL
import Data.Bytes.Get (runGetS)
import Data.Bytes.Serial (Serial (..))
import Data.Char (toUpper)
import Data.Default (Default, def)
import Data.String.Conversions (cs)
import Data.Text qualified as Text
import Data.Text.Encoding qualified as Text
import Haskoin.Block (Block, blockHashToHex)
import Haskoin.Network
import Haskoin.Store.Api.Addresses
import Haskoin.Store.Api.Blocks
import Haskoin.Store.Api.Client
import Haskoin.Store.Api.Errors (ApiError (..), encodeError)
import Haskoin.Store.Api.Events (EventsRequest (..), noEvents)
import Haskoin.Store.Api.Health
import Haskoin.Store.Api.Mempool
import Haskoin.Store.Api.Transactions
import Haskoin.Store.Api.XPubs
import Haskoin.Store.Data qualified as Store
import Haskoin.Store.WebCommon
import Haskoin.Transaction
import Network.HTTP.Types.Status
import Numeric.Natural (Natural)
import Warpy.Client (call)
import Warpy.Endpoint (Endpoint)
import Warpy.Error (Failure (..))
import Warpy.Stream (Stream, Whole)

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
      StoreConfig
        { network = net,
          url = c.url,
          socket = through,
          settings = c.settings,
          limits = c.limits,
          recovery = Nothing
        }
  return $ case r of
    Left why -> Left (Store.StringError (capital (Text.unpack why)))
    Right sc -> Right sc
  where
    capital (c : cs') = toUpper c : cs'
    capital [] = []

-- | The error of the old client for a failure of a call: what it gave in
-- the same case. An error of the API that is not an
-- t'Haskoin.Store.Data.Except' (a server that is busy, a reading of a
-- wallet that failed) is read from its JSON as the old client read it.
toExcept :: StoreFailure -> Store.Except
toExcept = \case
  Refused _ (ApiExcept e) -> e
  Refused st e -> let (_, _, body) = encodeError e in fromBody st (E.encodingToLazyByteString body)
  Unexpected st body -> fromBody st body
  Undecodable _ why -> Store.StringError ("Could not read the response: " <> Text.unpack why)
  -- an answer over warpy's bound on its size, read no further
  AnswerTooLarge n -> Store.StringError ("Could not read the response: it is larger than " <> show n <> " bytes")
  Unreachable why -> Store.StringError ("Could not reach the server: " <> Text.unpack why)
  -- sent, and no answer: a timeout or a dropped connection, which the old
  -- client gave in the same words as a server never reached
  Unanswered why -> Store.StringError ("Could not reach the server: " <> Text.unpack why)
  -- a parameter of the query string that cannot be written
  Unwritable _ _ -> Store.UserError "Invalid Param"
  -- a redirect, which warpy does not follow unasked (the old client
  -- followed it): the status and where it pointed
  Redirected st to -> Store.StringError ("HTTP " <> show (statusCode st) <> ": redirected to " <> Text.unpack to)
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
plain :: (Whole b) => StoreClient -> Endpoint a b -> a -> IO (Either StoreFailure b)
plain sc = call sc.client

-- | Call an endpoint whose list the old client gave as a
-- 'Haskoin.Store.Data.SerialList'.
listed :: StoreClient -> Endpoint a (Stream b) -> a -> IO (Either StoreFailure (Store.SerialList b))
listed sc e = fmap (fmap Store.SerialList) . storeStrict sc e

-- | Call an endpoint that streams the bytes of a serialized value, read
-- whole and decoded, which the old client gave as a
-- 'Haskoin.Store.Data.RawResult'.
rawOne ::
  (Serial b) =>
  StoreClient ->
  Endpoint a (Stream ByteString) ->
  a ->
  IO (Either StoreFailure (Store.RawResult b))
rawOne sc e i = (>>= decoded) <$> storeStrict sc e i
  where
    decoded parts =
      either (Left . Undecodable status200 . Text.pack) (Right . Store.RawResult) (runGetS deserialize (B.concat parts))

-- | Call an endpoint that streams serialized values, read whole, which the
-- old client gave as a 'Haskoin.Store.Data.RawResultList'.
rawList :: StoreClient -> Endpoint a (Stream b) -> a -> IO (Either StoreFailure (Store.RawResultList b))
rawList sc e = fmap (fmap Store.RawResultList) . storeStrict sc e

instance StoreRequest GetBlock Store.BlockData where
  storeRequest sc = plain sc (getBlock sc.network)

instance StoreRequest GetBlocks (Store.SerialList Store.BlockData) where
  storeRequest sc = listed sc (getBlocks sc.network)

instance StoreRequest GetBlockRaw (Store.RawResult Block) where
  storeRequest sc = rawOne sc (getBlockRaw sc.network)

instance StoreRequest GetBlockBest Store.BlockData where
  storeRequest sc = plain sc (getBlockBest sc.network)

instance StoreRequest GetBlockBestRaw (Store.RawResult Block) where
  storeRequest sc = rawOne sc getBlockBestRaw

instance StoreRequest GetBlockLatest (Store.SerialList Store.BlockData) where
  storeRequest sc = listed sc (getBlockLatest sc.network)

instance StoreRequest GetBlockHeight (Store.SerialList Store.BlockData) where
  storeRequest sc = listed sc (getBlockHeight sc.network)

instance StoreRequest GetBlockHeights (Store.SerialList Store.BlockData) where
  storeRequest sc = listed sc (getBlockHeights sc.network)

instance StoreRequest GetBlockHeightRaw (Store.RawResultList Block) where
  storeRequest sc = rawList sc getBlockHeightRaw

instance StoreRequest GetBlockTime Store.BlockData where
  storeRequest sc = plain sc (getBlockTime sc.network)

instance StoreRequest GetBlockTimeRaw (Store.RawResult Block) where
  storeRequest sc = rawOne sc (getBlockTimeRaw sc.network)

instance StoreRequest GetBlockMTP Store.BlockData where
  storeRequest sc = plain sc (getBlockMTP sc.network)

instance StoreRequest GetBlockMTPRaw (Store.RawResult Block) where
  storeRequest sc = rawOne sc (getBlockMTPRaw sc.network)

instance StoreRequest GetTx Store.Transaction where
  storeRequest sc = plain sc (getTx sc.network)

instance StoreRequest GetTxs (Store.SerialList Store.Transaction) where
  storeRequest sc = listed sc (getTxs sc.network)

instance StoreRequest GetTxRaw (Store.RawResult Tx) where
  storeRequest sc = plain sc (getTxRaw sc.network)

instance StoreRequest GetTxsRaw (Store.RawResultList Tx) where
  storeRequest sc = rawList sc (getTxsRaw sc.network)

instance StoreRequest GetTxsBlock (Store.SerialList Store.Transaction) where
  storeRequest sc = listed sc (getTxsBlock sc.network)

instance StoreRequest GetTxsBlockRaw (Store.RawResultList Tx) where
  storeRequest sc = rawList sc (getTxsBlockRaw sc.network)

instance StoreRequest GetTxAfter (Store.GenericResult (Maybe Bool)) where
  storeRequest sc = plain sc (getTxAfter sc.network)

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

instance StoreRequest GetHealth Store.Health where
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
--
-- Kept for compatibility: 'Haskoin.Store.Api.Client.storeEventLines'
-- replaces it, and 'Haskoin.Store.Api.Client.storeEvents' listens over the
-- WebSocket.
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
--
-- Kept for compatibility: 'Haskoin.Store.Api.Client.storeEventLines' with
-- @after@ replaces it.
apiEventsAfter :: ApiConfig -> Store.Event -> (Store.Event -> IO Bool) -> IO (Either Store.Except ())
apiEventsAfter conf = listenEvents conf . Just

-- | The events of a server, from now or from after one of them, as lines
-- of JSON over HTTP ('storeEventLines').
listenEvents :: ApiConfig -> Maybe Store.Event -> (Store.Event -> IO Bool) -> IO (Either Store.Except ())
listenEvents conf after onEvent =
  apiClient conf >>= \case
    Left why -> return (Left why)
    Right sc -> either (Left . toExcept) Right <$> storeEventLines sc (noEvents {after = name <$> after}) onEvent
  where
    name (Store.EventBlock h) = blockHashToHex h
    name (Store.EventTx h) = txHashToHex h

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

instance Batchable GetTxsRaw (Store.RawResultList Tx) where
  resourceBatch = batchOf
  batchCall sc i = fmap (fmap Store.RawResultList) . storeBatch sc i (getTxsRaw sc.network)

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
