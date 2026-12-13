{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Common
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- What the endpoints of the API of Haskoin Store share: the limits of a
-- server that its documentation states (the type t'ApiLimits'), the parameters of a
-- page of results, the flag that leaves out the transactions of a block,
-- the derivation of the addresses of an extended public key as the store's
-- routes read it, and the responses in JSON.
--
-- = Limits are an argument
--
-- How many results a page has at most, and by default, is the server's
-- setting: the client sends a number, and the server cuts it down. The
-- documentation of a server can still state its limits, so the endpoints
-- take them as an argument, as warpy's design says of what is known when a
-- program starts; a client that does not know them passes 'unknownLimits',
-- and the wire is the same either way.
module Haskoin.Store.Api.Common
  ( -- * Limits
    ApiLimits (..),
    unknownLimits,

    -- * Pieces of requests
    pageRequest,
    noTxRequest,
    xPubDeriveCodec,

    -- * Codecs of the store's own readers
    anyCaseBool,
    decimalNatural,
    boundedCodec,

    -- * Codecs with the examples of a network
    blockHashWithExample,
    blockHashesWithExample,
    txHashWithExample,
    txHashesWithExample,
    heightWithExample,
    heightsWithExample,
    timeWithExample,
    addressWithExample,
    addressesWithExample,
    xPubWithExample,

    -- * Responses
    jsonAnswer,
    listAnswer,
    rawAnswer,
    utf8JsonAnswer,
    utf8ListAnswer,
    utf8Json,
  )
where

import Data.ByteString (ByteString)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Read qualified as TR
import Data.Word (Word32)
import Haskoin.Address (Address)
import Haskoin.Block (BlockHash)
import Haskoin.Crypto.Keys (XPubKey)
import Haskoin.Network.Data (Network (..))
import Haskoin.Store.Api.Docs (ParamText (..), explained, prose)
import Haskoin.Store.Api.Docs.Native (heightParamDoc, limitParamDoc, notxParamDoc, offsetParamDoc)
import Haskoin.Store.Api.Params
  ( addressCodec,
    addressesCodec,
    blockHashCodec,
    blockHashesCodec,
    deriveCodec,
    exampleAddress,
    exampleBlockHash,
    exampleTime,
    exampleTxHash,
    exampleXPub,
    heightCodec,
    heightsCodec,
    limitCodec,
    noTxCodec,
    offsetCodec,
    startCodec,
    timeCodec,
    txHashCodec,
    txHashesCodec,
    xPubCodec,
  )
import Haskoin.Store.Data (DeriveType (..), textToDeriveType)
import Haskoin.Store.WebCommon
  ( HeightParam (..),
    HeightsParam (..),
    LimitsParam (..),
    NoTx (..),
    OffsetParam (..),
    TimeParam (..),
  )
import Haskoin.Transaction (TxHash)
import Numeric.Natural (Natural)
import Warpy.Codec (Codec (..), withCodecExamples)
import Warpy.Json (Json)
import Warpy.Request (Request, defaulted, optional)
import Warpy.Response (Response, json, jsonList, jsonStream, withContentType)
import Warpy.Schema (decimalString, described, string)
import Warpy.Stream (JsonForm (..), Stream)

-- | The limits of a server, as its documentation states them: each
-- 'Nothing' when it is not known, or the server has none.
data ApiLimits = ApiLimits
  { -- | the most items of a list in an answer
    maxItems :: !(Maybe Word32),
    -- | the most full transactions in an answer
    maxFullItems :: !(Maybe Word32),
    -- | the items of a list when the request gives no limit
    defItems :: !(Maybe Word32),
    -- | the largest offset of a page
    maxOffset :: !(Maybe Word32)
  }
  deriving stock (Eq, Show)

-- | The limits of a server that a client does not know.
unknownLimits :: ApiLimits
unknownLimits = ApiLimits Nothing Nothing Nothing Nothing

-- | The parameters of a page of results, @limit@, @offset@ and @height@ (the
-- start), as the store reads them; whether its items are full
-- transactions, which have a maximum of their own. The client leaves out an
-- offset of zero, as the store's client does.
pageRequest :: ApiLimits -> Bool -> Request LimitsParam LimitsParam
pageRequest lims full =
  LimitsParam
    <$> explained (limits limitParamDoc) (\c -> optional "limit" c (.limit)) limitCodec
    <*> explained offsetParamDoc (\c -> defaulted "offset" (OffsetParam 0) c (.offset)) offsetCodec
    <*> explained heightParamDoc (\c -> optional "height" c (.start)) startCodec
  where
    most = if full then maybe lims.maxItems Just lims.maxFullItems else lims.maxItems
    limits p =
      p
        { about =
            prose
              ( T.lines (T.strip p.about)
                  <> ["This server gives " <> count m <> " at most." | Just m <- [most]]
                  <> ["It gives " <> count d <> " when no limit is given." | Just d <- [lims.defItems]]
              )
        }
    count n = T.pack (show n)

-- | @notx@: leave out the transactions of a block but its coinbase. The
-- client leaves it out when false.
noTxRequest :: (i -> NoTx) -> Request i NoTx
noTxRequest sel = explained notxParamDoc (\c -> defaulted "notx" (NoTx False) c sel) noTxCodec

-- | The type of the addresses of an extended public key, as the store's
-- routes of extended keys read it: as 'deriveCodec' writes it and refuses,
-- but read on a network without SegWit as legacy whatever the text names,
-- as the store's @readDerive@ does.
xPubDeriveCodec :: Network -> Codec DeriveType
xPubDeriveCodec net = c {parse = parseIt}
  where
    c = deriveCodec net
    parseIt t
      | net.segWit = c.parse t
      | otherwise = case textToDeriveType t of
          Just _ -> Right DeriveNormal
          Nothing -> Left ("not legacy, normal, compat, segwit or taproot: " <> t :: Text)

-- | An answer in JSON, as the store's native endpoints send it.
jsonAnswer :: Json o -> Response o
jsonAnswer = json

-- | A list in JSON, sent and read an item at a time ('jsonList'): the
-- store sends it while it reads it, and a client reads it with
-- 'Haskoin.Store.Api.Client.storeEach', or whole with
-- 'Haskoin.Store.Api.Client.storeStrict'.
listAnswer :: Json a -> Response (Stream a)
listAnswer = jsonList

-- | A value in its serialization, in hexadecimal under @result@, sent and
-- read as parts of its bytes: a raw block, which may be hundreds of
-- megabytes. The codec of the whole value documents it (its schema and
-- examples); the bytes on the wire are those of the value sent whole.
rawAnswer :: Json w -> Response (Stream ByteString)
rawAnswer w = jsonStream w (InField "result" HexString)

-- | An answer in JSON as the store writes it with its helper
-- @streamEncoding@: as @application\/json; charset=utf-8@. The store chose
-- the content type by the helper that wrote an answer, not by the API: every
-- endpoint of Blockchain.info used that helper, and so did the two of the
-- double-spend proofs, which are native; its other native endpoints write
-- @application\/json@ ('jsonAnswer'). So the endpoint of an answer says
-- which helper the store wrote it with, and the bytes of the header are the
-- store's.
utf8JsonAnswer :: Json o -> Response o
utf8JsonAnswer = withContentType utf8Json . json

-- | 'listAnswer' as @application\/json; charset=utf-8@ ('utf8JsonAnswer'),
-- still sent and read an item at a time.
utf8ListAnswer :: Json a -> Response (Stream a)
utf8ListAnswer = withContentType utf8Json . jsonList

-- | The content type of the store's @streamEncoding@.
utf8Json :: ByteString
utf8Json = "application/json; charset=utf-8"

-- | @true@ or @false@ in any case, as the store reads @quiet@ of
-- @\/events@ and the flags of Blockchain.info (its @readBool@); written in
-- lowercase. The flags of the native API are stricter ('noTxCodec').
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
      examples = []
    }

-- | A whole number as the store reads its counts, offsets, heights and
-- times (its @readNat@): decimal digits and nothing else, so no sign (not
-- even @-0@ or @+1@), no hexadecimal, no parentheses and no white space,
-- unlike Haskell's 'read', which takes a minus sign, hexadecimal, parentheses
-- and white space; leading zeros are digits like any other. 'Nothing' for
-- anything else.
decimalNatural :: Text -> Maybe Natural
decimalNatural t = case TR.decimal t of
  Right (n, rest) | T.null rest -> Just n
  _ -> Nothing

-- | A number of a bounded type without sign as the store reads it (its
-- @readBounded@): 'decimalNatural' within the type, and refused past its
-- largest value, where 'read' wraps around to another number (@-1@ to
-- the largest, @4294967296@ to @0@ in 32 bits). Written in decimal. The
-- schema is the pattern of the digits, a string, since a client writes it
-- in a path or a query, and the description states the largest. The name
-- is that of the type.
boundedCodec :: forall a. (Show a, Integral a, Bounded a) => Text -> Codec a
boundedCodec n =
  Codec
    { name = n,
      schema = described ("Decimal digits only, of a number from 0 to " <> top) decimalString,
      parse = \t -> case decimalNatural t of
        Just v | toInteger v <= toInteger (maxBound :: a) -> Right (fromIntegral v)
        Just _ -> Left ("larger than " <> top)
        Nothing -> Left "not decimal digits",
      render = T.pack . show,
      refuse = const Nothing,
      examples = []
    }
  where
    top = T.pack (show (toInteger (maxBound :: a)))

-- | A block hash, with the genesis block of the network for an example: a
-- block of every store of the network.
blockHashWithExample :: Network -> Codec BlockHash
blockHashWithExample net = withCodecExamples [exampleBlockHash net] blockHashCodec

-- | Block hashes, with the genesis block of the network for an example.
blockHashesWithExample :: Network -> Codec [BlockHash]
blockHashesWithExample net = withCodecExamples [[exampleBlockHash net]] blockHashesCodec

-- | A transaction id, with that of the transaction of the genesis block of
-- the network for an example.
txHashWithExample :: Network -> Codec TxHash
txHashWithExample net = withCodecExamples [exampleTxHash net] txHashCodec

-- | Transaction ids, with that of the transaction of the genesis block of
-- the network for an example.
txHashesWithExample :: Network -> Codec [TxHash]
txHashesWithExample net = withCodecExamples [[exampleTxHash net]] txHashesCodec

-- | A block height, with that of the genesis block for an example.
heightWithExample :: Codec HeightParam
heightWithExample = withCodecExamples [HeightParam 0] heightCodec

-- | Block heights, with that of the genesis block for an example.
heightsWithExample :: Codec HeightsParam
heightsWithExample = withCodecExamples [HeightsParam [0]] heightsCodec

-- | A time, with that of the genesis block of the network for an example.
timeWithExample :: Network -> Codec TimeParam
timeWithExample net = withCodecExamples [TimeParam (exampleTime net)] timeCodec

-- | An address of the network, with the address of the key that the genesis
-- block of Bitcoin pays for an example.
addressWithExample :: Network -> Codec Address
addressWithExample net = withCodecExamples [exampleAddress] (addressCodec net)

-- | Addresses of the network, with the address of the key that the genesis
-- block of Bitcoin pays for an example.
addressesWithExample :: Network -> Codec [Address]
addressesWithExample net = withCodecExamples [[exampleAddress]] (addressesCodec net)

-- | An extended public key of the network, with the master key of the first
-- test vector of BIP 32 for an example.
xPubWithExample :: Network -> Codec XPubKey
xPubWithExample net = withCodecExamples [exampleXPub] (xPubCodec net)
