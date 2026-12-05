{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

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
-- Each event is a line of JSON, as the store has written them since
-- before warpy: not a JSON array, which a client could not read until it
-- ended. warpy has no response of lines of JSON, so 'getEvents' answers
-- the bytes, which the documentation describes; its client reads them with
-- 'eventJson', a line at a time.
module Haskoin.Store.Api.Events
  ( EventsRequest (..),
    noEvents,
    eventsRequest,
    getEvents,
    eventsSocket,
  )
where

import Data.ByteString.Lazy qualified as L
import Data.Maybe (isJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32)
import Haskoin.Address (Address)
import Haskoin.Crypto.Keys (XPubKey)
import Haskoin.Network.Data (Network)
import Haskoin.Store.Api.Common (xPubDeriveCodec)
import Haskoin.Store.Api.Docs (documented, explained)
import Haskoin.Store.Api.Docs.Native
import Haskoin.Store.Api.Json (eventCommandJson, eventJson)
import Haskoin.Store.Api.Params (addressCodec, xPubCodec)
import Haskoin.Store.Data (DeriveType, Event, EventCommand)
import Haskoin.Transaction (hexToTxHash)
import Network.HTTP.Types (status400, status404, status429, status503)
import Text.Read (readMaybe)
import Warpy.Codec (Codec (..), separatedOrEmpty)
import Warpy.Json (Json (..))
import Warpy.Endpoint (Endpoint, errorsAt, get)
import Warpy.Request (Request, defaulted, optional, segment)
import Warpy.Response (bytes)
import Warpy.Schema (Charset (..), Schema (..), Shape (..), Str (..), described, integerBetween, string)
import Warpy.Socket (SocketEndpoint, describedSocket, websocket)

-- | What a client of @\/events@ asks for when it opens.
data EventsRequest = EventsRequest
  { -- | start after the event of this hash, of a block or a transaction,
    -- as written; at the end of the log when 'Nothing'
    after :: !(Maybe Text),
    -- | no transactions until something is watched
    quiet :: !Bool,
    -- | addresses to watch
    addresses :: ![Address],
    -- | an extended public key to watch
    xpub :: !(Maybe XPubKey),
    -- | the types of the addresses of the key; legacy when none
    derive :: ![DeriveType],
    -- | a Bloom filter in hexadecimal
    filter :: !(Maybe Text),
    -- | its number of hash functions, its tweak and its flags; zero when
    -- left out
    functions :: !(Maybe Word32),
    tweak :: !(Maybe Word32),
    flags :: !(Maybe Word32)
  }
  deriving stock (Eq, Show)

-- | A request for every event from the end of the log: no parameters.
noEvents :: EventsRequest
noEvents = EventsRequest Nothing False [] Nothing [] Nothing Nothing Nothing Nothing

-- | The parameters of @\/events@, as the store reads them.
eventsRequest :: Network -> Request EventsRequest EventsRequest
eventsRequest net =
  segment "events"
    *> ( EventsRequest
           <$> explained getEventStreamAfterDoc (\c -> optional "after" c (.after)) eventIdCodec
           <*> explained getEventStreamQuietDoc (\c -> defaulted "quiet" False c (.quiet)) anyCaseBool
           <*> explained
             getEventStreamAddressesDoc
             (\c -> defaulted "addresses" [] c (.addresses))
             (separatedOrEmpty "," (addressCodec net))
           <*> explained getEventStreamXpubDoc (\c -> optional "xpub" c (.xpub)) (xPubCodec net)
           <*> explained
             getEventStreamDeriveDoc
             (\c -> defaulted "derive" [] c (.derive))
             (separatedOrEmpty "," (xPubDeriveCodec net))
           <*> explained getEventStreamFilterDoc (\c -> optional "filter" c (.filter)) filterCodec
           <*> explained getEventStreamFunctionsDoc (\c -> optional "functions" c (.functions)) readCodec
           <*> explained getEventStreamTweakDoc (\c -> optional "tweak" c (.tweak)) readCodec
           <*> explained getEventStreamFlagsDoc (\c -> optional "flags" c (.flags)) readCodec
       )

-- | @GET \/events@: the events as a stream of lines of JSON, one event a
-- line, for as long as the client reads.
getEvents :: Network -> Endpoint EventsRequest L.ByteString
getEvents net =
  errorsAt [status400, status404, status429, status503] . documented getEventStreamDoc $
    get "The events, as lines of JSON" (eventsRequest net) (bytes "application/json" linesSchema)
  where
    -- the schema of a line, which a body of one line conforms to
    linesSchema = eventJson.schema

-- | @\/events@ as a WebSocket: the same parameters, the commands of the
-- client up ('EventCommand'), and the events down.
eventsSocket :: Network -> SocketEndpoint EventsRequest EventCommand Event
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

-- | @true@ or @false@ in any case, as the store reads @quiet@; written in
-- lowercase.
anyCaseBool :: Codec Bool
anyCaseBool =
  Codec
    { name = "Boolean",
      schema = described "true or false, in any case" string,
      parse = \t -> case T.toLower t of
        "true" -> Right True
        "false" -> Right False
        _ -> Left "neither true nor false",
      render = \b -> if b then "true" else "false",
      refuse = const Nothing,
      examples = [True]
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

-- | A number of 32 bits as the store reads the numbers of a filter, with
-- Haskell's 'read'; written in decimal.
readCodec :: Codec Word32
readCodec =
  Codec
    { name = "Word32",
      schema = integerBetween (Just 0) (Just (toInteger (maxBound :: Word32))),
      parse = maybe (Left "not a number") Right . readMaybe . T.unpack,
      render = T.pack . show,
      refuse = const Nothing,
      examples = [0]
    }
