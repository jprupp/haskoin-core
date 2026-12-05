{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Store.Api.Client
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The client of the API of Haskoin Store, over warpy: what a program needs,
-- beyond warpy's own 'Warpy.Client.call', 'callEach' and 'connect', to talk to a store
-- with the endpoint values of "Haskoin.Store.Api".
--
-- A call is warpy's, with an endpoint value and its input:
--
-- @
-- Right store <- 'newStoreClient' ('storeConfig' bch \"https:\/\/api.haskoin.com\/\")
-- r <- 'Warpy.Client.call' store.client (getAddrBalance store.network) (GetAddrBalance addr)
-- @
--
-- What this module adds is what is particular to this API:
--
-- * __The context of the endpoints__, gathered once in a t'StoreClient':
--   the network, which most endpoints take because their codecs depend on
--   it, the limits of the server that the documentation of a page states,
--   and warpy's client with the errors of the API ('storeErrors'). The
--   base URL of a store names the network, as the store's own client always
--   did: @https:\/\/api.haskoin.com\/bch@.
--
-- * __Batches__ ('storeBatch'): a long list of addresses, transactions or
--   blocks split into requests of at most so many items, called one after
--   the other, and their answers joined in order, as the old client's
--   @apiBatch@ did; each answer is read an item at a time ('callEach'). The
--   requests that split are those of the class t'Batched'.
--
-- * __The events__: new blocks and the transactions that enter or leave
--   the mempool, over the WebSocket of @\/events@ ('storeEvents'), or as
--   lines of JSON over HTTP ('storeEventLines'), as the old client read
--   them.
--
-- The old client, "Haskoin.Store.WebClient", is a layer over this one that
-- keeps its functions and its error type.
module Haskoin.Store.Api.Client
  ( -- * Clients of a store
    StoreConfig (..),
    storeConfig,
    StoreClient (..),
    newStoreClient,
    StoreFailure,

    -- * Batches
    Batched (..),
    storeBatch,
    chunksOf,

    -- * Events
    storeEvents,
    storeEventLines,
  )
where

import Control.Applicative ((<|>))
import Control.Arrow (second)
import Data.Aeson.Encoding qualified as E
import Control.Exception (IOException, catch)
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.Text (Text)
import Haskoin.Network.Data (Network (..))
import Haskoin.Store.Api.Common (ApiLimits, unknownLimits)
import Haskoin.Store.Api.Errors (ApiError, storeErrors)
import Haskoin.Store.Api.Events (EventsRequest, eventsRequest, eventsSocket)
import Haskoin.Store.Api.Json (eventJson)
import Haskoin.Store.Data (Event)
import Haskoin.Store.WebCommon
import Numeric.Natural (Natural)
import Data.Text qualified as T
import Warpy.Client
  ( Client (..),
    TransportSettings,
    callEach,
    connect,
    defaultTransportSettings,
    newTransport,
    unixTransport,
  )
import Warpy.Endpoint (Endpoint, get)
import Warpy.Json (Json (..), jsonOf)
import Warpy.Response (jsonLines, withContentType)
import Warpy.Error (Failure)
import Warpy.Socket (Channel (..), Received (..))

-- | Why a call to a store gave no value: an error that the store answered
-- ('ApiError'), or one of warpy's failures.
type StoreFailure = Failure ApiError

-- | Where a store is, and how to reach it.
data StoreConfig = StoreConfig
  { -- | the network of the store
    network :: !Network,
    -- | the base URL of the API of the network, its name included:
    -- @https:\/\/api.haskoin.com\/bch@ ('storeConfig' makes it)
    url :: !Text,
    -- | a Unix socket that every request goes to, in place of the host of
    -- the URL, which then only has to be a URL of plain HTTP, as
    -- @http:\/\/localhost\/bch@
    socket :: !(Maybe FilePath),
    -- | timeouts, connections and credentials
    settings :: !TransportSettings,
    -- | the limits of the server, if known, which only the documentation of
    -- the endpoints states ('unknownLimits')
    limits :: !ApiLimits
  }

-- | The configuration of a store at the base URL of its API, without the
-- name of the network, which this adds as the store's own client always
-- did: @storeConfig bch \"https:\/\/api.haskoin.com\/\"@ is the API at
-- @https:\/\/api.haskoin.com\/bch@. Default settings, no socket, limits
-- not known.
storeConfig :: Network -> Text -> StoreConfig
storeConfig net base =
  StoreConfig
    { network = net,
      url = base <> T.pack net.name,
      socket = Nothing,
      settings = defaultTransportSettings,
      limits = unknownLimits
    }

-- | A client of a store, with the context that its endpoints take.
data StoreClient = StoreClient
  { network :: !Network,
    limits :: !ApiLimits,
    -- | warpy's client, which 'Warpy.Client.call' takes
    client :: !(Client ApiError)
  }

-- | A client of a store, or why its URL is none.
newStoreClient :: StoreConfig -> IO (Either Text StoreClient)
newStoreClient cfg = do
  t <- case cfg.socket of
    Nothing -> newTransport cfg.settings cfg.url
    Just file -> unixTransport cfg.settings file cfg.url
  return $ fmap (\tr -> StoreClient cfg.network cfg.limits (Client tr storeErrors)) t

-- | Requests that split into requests of fewer items, whose answers joined
-- in order are the answer of the whole: those that hold a list of blocks
-- (by hash or by height), of transactions or of addresses, where a long
-- list would make a request too large for one call. The other parameters
-- of the request go with every part.
class Batched i where
  -- | The parts of a request, of at most this many items each; zero is
  -- taken for one, and a request of no items has no part.
  batchOf :: Natural -> i -> [i]

instance Batched GetBlocks where
  batchOf n (GetBlocks hs t) = (`GetBlocks` t) <$> chunksOf n hs

instance Batched GetBlockHeights where
  batchOf n (GetBlockHeights (HeightsParam hs) t) = (`GetBlockHeights` t) . HeightsParam <$> chunksOf n hs

instance Batched GetTxs where
  batchOf n (GetTxs ts) = GetTxs <$> chunksOf n ts

instance Batched GetTxsRaw where
  batchOf n (GetTxsRaw ts) = GetTxsRaw <$> chunksOf n ts

instance Batched GetAddrsTxs where
  batchOf n (GetAddrsTxs as l) = (`GetAddrsTxs` l) <$> chunksOf n as

instance Batched GetAddrsTxsFull where
  batchOf n (GetAddrsTxsFull as l) = (`GetAddrsTxsFull` l) <$> chunksOf n as

instance Batched GetAddrsBalance where
  batchOf n (GetAddrsBalance as) = GetAddrsBalance <$> chunksOf n as

instance Batched GetAddrsUnspent where
  batchOf n (GetAddrsUnspent as l) = (`GetAddrsUnspent` l) <$> chunksOf n as

-- | Call an endpoint that answers a list with a request split into parts
-- of at most this many items ('batchOf'), one call after the other, and
-- join their answers in order. The calls stop at the first failure. Each
-- answer is read an item at a time ('callEach'), so the items are not
-- held twice.
storeBatch :: (Batched i) => StoreClient -> Natural -> Endpoint i [a] -> i -> IO (Either StoreFailure [a])
storeBatch sc n e i = go [] (batchOf n i)
  where
    go acc [] = return (Right (concat (reverse acc)))
    go acc (r : rs) = do
      ref <- newIORef []
      callEach sc.client e r (\a -> modifyIORef' ref (a :) >> return True) >>= \case
        Left f -> return (Left f)
        Right () -> do
          xs <- readIORef ref
          go (reverse xs : acc) rs

-- | Split a list into chunks of at most this size; zero is taken for one,
-- so that the list is used up.
chunksOf :: Natural -> [a] -> [[a]]
chunksOf n xs
  | null xs = []
  | otherwise = uncurry (:) $ second (chunksOf n) $ splitAt (fromIntegral (max 1 n)) xs

-- | Listen to the events of a store over the WebSocket of @\/events@: a
-- function is called with each event as it comes, and says whether to go
-- on. This returns when the function says no, or when the store closes
-- the connection, as it does to a client that falls too far behind. A
-- message that is not an event this client knows is left out, as a newer
-- store may tell of more than blocks and transactions.
--
-- The request says where to start ('Haskoin.Store.Api.Events.noEvents'
-- for now) and what to hear about. A store at @https:\/\/@ is listened
-- to over @wss:\/\/@.
storeEvents :: StoreClient -> EventsRequest -> (Event -> IO Bool) -> IO (Either StoreFailure ())
storeEvents sc req onEvent = connect sc.client (eventsSocket sc.network) req loop
  where
    loop ch =
      ch.receive >>= \case
        Message ev -> do
          continue <- onEvent ev
          if continue then loop ch else leave ch
        Garbled _ -> loop ch
        Closed _ _ -> return ()
    -- the caller has heard enough: a store that has closed its end
    -- already, or that goes away, does not make that a failure
    leave ch = ch.close 1000 "enough" `catch` \(_ :: IOException) -> return ()

-- | Listen to the events of a store as lines of JSON over HTTP, the
-- stream of @GET \/events@: as 'storeEvents', but over plain HTTP, which a
-- proxy that knows nothing of WebSocket passes, and over HTTPS. A line
-- that is not an event this client knows is left out, as a newer store
-- may tell of more than blocks and transactions; to stop there would lose
-- the events that follow without a word.
storeEventLines :: StoreClient -> EventsRequest -> (Event -> IO Bool) -> IO (Either StoreFailure ())
storeEventLines sc req onEvent = callEach sc.client lenient req (maybe (return True) onEvent)
  where
    -- 'getEvents', whose lines are read as events or as nothing
    lenient =
      get "The events, as lines of JSON" (eventsRequest sc.network) $
        withContentType "application/json" (jsonLines anyEvent)
    anyEvent =
      jsonOf
        "EventOrOther"
        eventJson.schema
        (maybe E.null_ eventJson.encode)
        (\v -> (Just <$> eventJson.decode v) <|> pure Nothing)
