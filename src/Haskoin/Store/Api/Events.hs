{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Events
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- @\/events@ of the API of Haskoin Store, as values of warpy: the new
-- blocks and the transactions that enter or leave the mempool, as a stream
-- of lines of JSON over HTTP ('getEvents') and as a WebSocket at the same
-- path ('eventsSocket'), whose client sends commands that choose what it
-- hears about.
--
-- = The parameters
--
-- Both read the same parameters when they open (the type t'EventsRequest'), which
-- choose what the client hears about from the first event: where in the
-- log to start, quiet, addresses, an extended public key and the types of
-- its addresses, a Bloom filter and its numbers. The codecs read what the
-- store reads; what the store checks of their meaning (a filter that is
-- not one, @derive@ without @xpub@) it answers with words of its own.
--
-- = A stream of lines
--
-- Each event is a line of JSON, not a JSON array, which a client could not
-- read until it ended: a response of lines of JSON ('jsonLines'), which the
-- client reads a line at a time.
module Haskoin.Store.Api.Events
  ( EventsRequest (..),
    noEvents,
    eventsRequest,
    getEvents,
    eventsSocket,
  )
where

import Data.Maybe (isJust)
import Data.Text (Text)
import Data.Word (Word32)
import Haskoin.Address (Address)
import Haskoin.Crypto.Keys (XPubKey)
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Network.Data (Net, Network)
import Haskoin.Store.Api.Common (anyCaseBool, boundedCodec, xPubDeriveCodec)
import Haskoin.Store.Api.Docs (documented, explained)
import Haskoin.Store.Api.Docs.Native
import Haskoin.Store.Api.Json (eventCommandJson, eventJson)
import Haskoin.Store.Api.Params (addressCodec, xPubCodec)
import Haskoin.Store.Data (DeriveType, Event, EventCommand)
import Haskoin.Transaction (hexToTxHash)
import Network.HTTP.Types (status404)
import Warpy.Codec (Codec (..), separatedOrEmpty)
import Warpy.Endpoint (Endpoint, errorsAt, get)
import Warpy.Request (Request, defaulted, optional, refusedWith, segment)
import Warpy.Response (jsonLines, withContentType)
import Warpy.Schema (Charset (..), Schema (..), Shape (..), Str (..), described, string)
import Warpy.Socket (SocketEndpoint, describedSocket, websocket)
import Warpy.Stream (Stream)

-- | What a client of @\/events@ asks for when it opens.
data EventsRequest (n :: Net) = EventsRequest
  { -- | start after the event of this hash, of a block or a transaction,
    -- as written; at the end of the log when 'Nothing'
    after :: !(Maybe Text),
    -- | no transactions until something is watched
    quiet :: !Bool,
    -- | addresses to watch
    addresses :: ![Address n],
    -- | an extended public key to watch
    xpub :: !(Maybe XPubKey),
    -- | the types of the addresses of the key; legacy when none
    derive :: ![DeriveType],
    -- | a Bloom filter in hexadecimal
    filter :: !(Maybe Text),
    -- | its number of hash functions, its tweak and its flags; all three
    -- are required with a filter, and a filter lacking one is refused
    functions :: !(Maybe Word32),
    tweak :: !(Maybe Word32),
    flags :: !(Maybe Word32)
  }
  deriving stock (Eq, Show)

-- | A request for every event from the end of the log: no parameters.
noEvents :: (EventsRequest n)
noEvents = EventsRequest Nothing False [] Nothing [] Nothing Nothing Nothing Nothing

-- | The parameters of @\/events@, as the store reads them: in the order in
-- which its handler reads them, each refused with its words (@The
-- parameter after is not a hash@, @Could not read parameter quiet@), so
-- that the first wrong one is answered as the store answers it. The
-- numbers are decimal digits that fit 32 bits ('boundedCodec'). The store
-- reads @functions@, @tweak@ and @flags@ only with a @filter@; these read
-- them always, and refuse one that is wrong without a filter, which the
-- store ignores.
eventsRequest :: (KnownNetwork n) => Network n -> Request (EventsRequest n) (EventsRequest n)
eventsRequest net =
  segment "events"
    *> ( inOrder
           <$> refusedWith
             "The parameter after is not a hash"
             (explained getEventStreamAfterDoc (\c -> optional "after" c (.after)) eventIdCodec)
           <*> worded "quiet" (explained getEventStreamQuietDoc (\c -> defaulted "quiet" False c (.quiet)) anyCaseBool)
           <*> worded
             "addresses"
             ( explained
                 getEventStreamAddressesDoc
                 (\c -> defaulted "addresses" [] c (.addresses))
                 (separatedOrEmpty "," (addressCodec net))
             )
           <*> worded
             "derive"
             ( explained
                 getEventStreamDeriveDoc
                 (\c -> defaulted "derive" [] c (.derive))
                 (separatedOrEmpty "," (xPubDeriveCodec net))
             )
           <*> worded "xpub" (explained getEventStreamXpubDoc (\c -> optional "xpub" c (.xpub)) (xPubCodec net))
           <*> number getEventStreamFunctionsDoc "functions" (.functions)
           <*> number getEventStreamTweakDoc "tweak" (.tweak)
           <*> number getEventStreamFlagsDoc "flags" (.flags)
           <*> worded "filter" (explained getEventStreamFilterDoc (\c -> optional "filter" c (.filter)) filterCodec)
       )
  where
    inOrder a q as d x fu tw fl fi = EventsRequest a q as x d fi fu tw fl
    worded n = refusedWith ("Could not read parameter " <> n)
    number d n sel = worded n (explained d (\c -> optional n c sel) (boundedCodec "Word32"))

-- | @GET \/events@: the events as a stream of lines of JSON, one event a
-- line, for as long as the client reads ('Warpy.Client.callEach' reads
-- them as they come). The store writes them as @application\/json@, not as
-- the @application\/x-ndjson@ of 'jsonLines'.
getEvents :: (KnownNetwork n) => Network n -> Endpoint (EventsRequest n) (Stream Event)
getEvents net =
  errorsAt [status404] . documented getEventStreamDoc $
    get "The events, as lines of JSON" (eventsRequest net) (withContentType "application/json" (jsonLines eventJson))

-- | @\/events@ as a WebSocket: the same parameters, the commands of the
-- client up ('EventCommand'), and the events down.
eventsSocket :: (KnownNetwork n) => Network n -> SocketEndpoint (EventsRequest n) (EventCommand n) Event
eventsSocket net =
  describedSocket
    "The events of the store, one a message. The client may send commands that choose \
    \the transactions it hears about; a command that the server cannot read or cannot do \
    \closes the connection with 1008 and the reason."
    (websocket "The events, over a WebSocket" (eventsRequest net) (eventCommandJson net) eventJson)

-- | The hash of a block or a transaction, as the store reads @after@:
-- sixty-four hexadecimal digits of either case, kept as written.
eventIdCodec :: Codec Text
eventIdCodec =
  Codec
    { name = "EventId",
      schema =
        described "The hash of a block or a transaction, in hexadecimal" $
          Schema Nothing Nothing [] (SString (Str (Just 64) (Just 64) (Just HexAny) Nothing Nothing)),
      parse = \t -> if isJust (hexToTxHash t) then Right t else Left "not a hash",
      render = id,
      refuse = const Nothing,
      examples = []
    }

-- | A Bloom filter in hexadecimal, which the store reads with its numbers
-- as a command @filterload@ and refuses with its own words.
filterCodec :: Codec Text
filterCodec =
  Codec
    { name = "BloomFilter",
      schema = described "A Bloom filter, in hexadecimal" string,
      parse = Right,
      render = id,
      refuse = const Nothing,
      examples = []
    }
