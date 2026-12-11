{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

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
-- A call is 'storeCall', with an endpoint value and its input:
--
-- @
-- Right store <- 'newStoreClient' ('storeConfig' bch \"https:\/\/api.haskoin.com\/\")
-- r <- 'storeCall' store (getAddrBalance store.network) (GetAddrBalance addr)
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
-- * __Lists and raw blocks read in parts__: an endpoint that answers a
--   list, or a raw block, is a t'Warpy.Stream.Stream', and 'storeCall'
--   does not compile on it. 'storeEach' hands its items to a function one
--   at a time, 'storeWith' gives an action that reads the next one, both
--   in the memory of one item, however long the answer; 'storeStrict'
--   reads it whole, at the cost of its length, within the client's bound
--   on an answer; 'storeStrictChoice' the same of a block of
--   Blockchain.info, a stream in JSON or in hexadecimal as asked.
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
-- * __Calls that recover__, if asked for ('recovery'): a store that
--   answers \"not now\" (429 or 503, with @Retry-After@) is asked again
--   after the wait it names, a redirect is followed, a store not reached
--   is tried again, by the rules of warpy's 'Warpy.Client.callWith'. Off
--   by default: then a call sends one request, as 'Warpy.Client.call'
--   does. The easy case is one line:
--
-- @
-- Right store <- 'newStoreClient' ('storeConfig' bch url) {recovery = Just 'defaultRecovery'}
-- @
--
-- The old client, "Haskoin.Store.WebClient", is a layer over this one that
-- keeps its functions and its error type.
module Haskoin.Store.Api.Client
  ( -- * Clients of a store
    StoreConfig (..),
    storeConfig,
    StoreClient (..),
    newStoreClient,
    storeCall,
    StoreFailure,

    -- * Lists and raw blocks, read in parts
    storeEach,
    storeWith,
    storeStrict,
    storeStrictChoice,

    -- * Calls that recover
    Recovery (..),
    Step (..),
    defaultRecovery,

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
import Control.Exception (IOException, catch)
import Data.Aeson.Encoding qualified as E
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Network.Data (Network (..))
import Haskoin.Store.Api.Common (ApiLimits, unknownLimits)
import Haskoin.Store.Api.Errors (ApiError, storeErrors)
import Haskoin.Store.Api.Events (EventsRequest, eventsRequest, eventsSocket)
import Haskoin.Store.Api.Json (eventJson)
import Haskoin.Store.Data (Event)
import Haskoin.Store.WebCommon
import Numeric.Natural (Natural)
import Warpy.Client
  ( Client (..),
    Recovery (..),
    Step (..),
    TransportSettings,
    call,
    callEach,
    callEachWith,
    callStrict,
    callStrictChoice,
    callStrictChoiceWith,
    callStrictWith,
    callWith,
    connect,
    connectWith,
    defaultRecovery,
    defaultTransportSettings,
    newTransport,
    unixTransport,
    withCall,
    withCallWith,
  )
import Warpy.Endpoint (Endpoint, get)
import Warpy.Error (Failure)
import Warpy.Json (Json (..), jsonOf)
import Warpy.Response (jsonLines, withContentType)
import Warpy.Socket (Channel (..), Received (..), SocketEndpoint)
import Warpy.Stream (Stream, Whole)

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
    limits :: !ApiLimits,
    -- | whether, and within what bounds, a call recovers from what HTTP
    -- says can be recovered (see 'storeCall'). 'Nothing', the default:
    -- every call sends one request, waits for nothing and follows no
    -- redirect.
    recovery :: !(Maybe Recovery)
  }

-- | The configuration of a store at the base URL of its API, without the
-- name of the network, which this adds as the store's own client always
-- did: @storeConfig bch \"https:\/\/api.haskoin.com\/\"@ is the API at
-- @https:\/\/api.haskoin.com\/bch@. Default settings, no socket, limits
-- not known, no recovery.
storeConfig :: Network -> Text -> StoreConfig
storeConfig net base =
  StoreConfig
    { network = net,
      url = base <> T.pack net.name,
      socket = Nothing,
      settings = defaultTransportSettings,
      limits = unknownLimits,
      recovery = Nothing
    }

-- | A client of a store, with the context that its endpoints take.
data StoreClient = StoreClient
  { network :: !Network,
    limits :: !ApiLimits,
    -- | warpy's client, which 'Warpy.Client.call' takes; a call made with
    -- it directly sends one request whatever 'recovering' says
    client :: !(Client ApiError),
    -- | the 'recovery' of the configuration, which the calls of this
    -- module use, with 'repeatable' off (see 'storeCall')
    recovering :: !(Maybe Recovery)
  }

-- | A client of a store, or why its URL is none.
newStoreClient :: StoreConfig -> IO (Either Text StoreClient)
newStoreClient cfg = do
  t <- case cfg.socket of
    Nothing -> newTransport cfg.settings cfg.url
    Just file -> unixTransport cfg.settings file cfg.url
  return $ fmap (\tr -> StoreClient cfg.network cfg.limits (Client tr storeErrors) (notRepeated <$> cfg.recovery)) t
  where
    notRepeated r = r {repeatable = False}

-- | Call an endpoint of the store: once, as 'Warpy.Client.call', or, with
-- a 'recovery' in the configuration, as 'Warpy.Client.callWith', which
-- waits the @Retry-After@ of a 429 or a 503 and asks again, follows a
-- redirect by its safe rules, tries again a store that was not reached,
-- and gives up within the bounds of the t'Recovery' with the last failure.
-- 'storeBatch', 'storeEvents' and 'storeEventLines' recover the same way.
--
-- A request that got no answer is sent again only when its method makes
-- that harmless (@GET@, @DELETE@), never for @POST \/transactions@: a
-- client cannot know whether the store published the transaction, and the
-- caller decides. That is the one endpoint of the store that this client
-- sends with @POST@ (those that the store also takes by @POST@, a long list
-- in a form, the client sends with @GET@), so the client turns
-- 'repeatable' off rather than tell the endpoints apart: it would change
-- nothing else.
--
-- The trade-off is warpy's: with a recovery the caller no longer learns
-- what came of each request, only of the last one. 'onStep' tells each
-- step taken, for a log.
storeCall :: (Whole o) => StoreClient -> Endpoint i o -> i -> IO (Either StoreFailure o)
storeCall sc = maybe call callWith sc.recovering sc.client

-- | Hand the items of a stream to a function one at a time, as they come,
-- until it says to stop: 'callEach', or 'callEachWith' with the client's
-- recovery. A raw block comes as parts of its bytes.
storeEach :: StoreClient -> Endpoint i (Stream a) -> i -> (a -> IO Bool) -> IO (Either StoreFailure ())
storeEach sc = maybe callEach callEachWith sc.recovering sc.client

-- | Read a stream with an action that gives its next item, 'Nothing' at its
-- end: 'withCall', or 'withCallWith' with the client's recovery.
storeWith :: StoreClient -> Endpoint i (Stream a) -> i -> (IO (Maybe a) -> IO r) -> IO (Either StoreFailure r)
storeWith sc = maybe withCall withCallWith sc.recovering sc.client

-- | Read a stream whole, its items in memory: 'callStrict', or
-- 'callStrictWith' with the client's recovery. For a list known to be
-- short; the client's bound on an answer ('Warpy.Client.maxAnswer') bounds it.
storeStrict :: StoreClient -> Endpoint i (Stream a) -> i -> IO (Either StoreFailure [a])
storeStrict sc = maybe callStrict callStrictWith sc.recovering sc.client

-- | 'storeStrict' of an answer that is one of two streams, as a parameter
-- chooses (@\/blockchain\/rawblock@ in JSON or in hexadecimal):
-- 'callStrictChoice', or 'callStrictChoiceWith' with the client's recovery.
storeStrictChoice ::
  StoreClient -> Endpoint i (Either (Stream a) (Stream b)) -> i -> IO (Either StoreFailure (Either [a] [b]))
storeStrictChoice sc = maybe callStrictChoice callStrictChoiceWith sc.recovering sc.client

-- | 'connect', or 'connectWith' with the client's recovery.
storeConnect ::
  StoreClient -> SocketEndpoint i up down -> i -> (Channel up down -> IO a) -> IO (Either StoreFailure a)
storeConnect sc = maybe connect connectWith sc.recovering sc.client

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
storeBatch :: (Batched i) => StoreClient -> Natural -> Endpoint i (Stream a) -> i -> IO (Either StoreFailure [a])
storeBatch sc n e i = go [] (batchOf n i)
  where
    go acc [] = return (Right (concat (reverse acc)))
    go acc (r : rs) = do
      ref <- newIORef []
      storeEach sc e r (\a -> modifyIORef' ref (a :) >> return True) >>= \case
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
storeEvents sc req onEvent = storeConnect sc (eventsSocket sc.network) req loop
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
storeEventLines sc req onEvent = storeEach sc lenient req (maybe (return True) onEvent)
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
