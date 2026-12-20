{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Binfo.Params
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The parameters of the Blockchain.info API of Haskoin Store, as codecs of
-- warpy. The codecs of the native API are in "Haskoin.Store.Api.Params";
-- the routes of Blockchain.info read their parameters each in its own way,
-- and these codecs read exactly what the store reads, also where it is
-- loose: flags in any case, addresses separated by @|@ or @,@.
--
-- They are a module of their own because the endpoints of the JSON
-- answers ("Haskoin.Store.Api.Binfo") and those of the plain text answers
-- ("Haskoin.Store.Api.Binfo.Query") share them.
module Haskoin.Store.Api.Binfo.Params
  ( -- * Numbers
    natCodec,

    -- * Addresses and keys
    binfoAddrsCodec,
    hash160Codec,
    pubKeyCodec,

    -- * Blocks and transactions
    binfoTxIdCodec,
    binfoHeightCodec,

    -- * The rest
    binfoFilterCodec,
    binfoDateCodec,
    currencyCodec,
    jsonFormatCodec,
    hexFormatCodec,

    -- * Codecs with the examples of a network
    binfoAddrWithExample,
    binfoAddrsWithExample,
    binfoTxIdWithExample,
    binfoBlockIdWithExample,
    binfoDayWithExample,
  )
where

import Control.Applicative ((<|>))
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Serialize qualified as S
import Data.Text (Text)
import Data.Text qualified as T
import Data.Time (Day, defaultTimeLocale, formatTime, utctDay)
import Data.Time.Clock.POSIX (posixSecondsToUTCTime)
import Data.Word (Word64)
import Haskoin.Block (blockHashToHex)
import Haskoin.Crypto (Hash160)
import Haskoin.Crypto.Keys (PublicKey, xPubExport, xPubImport)
import Haskoin.Network.Data (Network (..))
import Haskoin.Store.Api.Common (decimalNatural)
import Haskoin.Store.Api.Json (addressSchema, blockHashSchema, txHashSchema, xPubSchema)
import Haskoin.Store.Api.Params (exampleAddress, exampleBlockHash, exampleTime, exampleTxHash)
import Haskoin.Store.Data
  ( BinfoAddr (..),
    BinfoBlockId (..),
    BinfoDate (..),
    BinfoFilter (..),
    BinfoHeight (..),
    BinfoTxId (..),
    StoreNet,
    parseBinfoAddr,
    parseBinfoBlockId,
    parseBinfoDate,
    parseBinfoFilter,
    parseBinfoHeight,
    parseBinfoTxId,
    storeAddrToText,
    storeTextToAddr,
  )
import Haskoin.Transaction (txHashToHex)
import Haskoin.Util (decodeHex, decodeSerial, encodeHex)
import Numeric.Natural (Natural)
import Warpy.Codec (Codec (..), withCodecExamples)
import Warpy.Schema (anyOf, decimalString, described, enum, hexString, integerBetween, string)

-- | A count, an offset or a number of confirmations, as the store reads
-- them (its @readNat@): decimal digits and nothing else
-- ('Haskoin.Store.Api.Common.decimalNatural'); written in decimal.
natCodec :: Codec Natural
natCodec =
  Codec
    { name = "Natural",
      schema = described "Decimal digits only" decimalString,
      parse = maybe (Left "not decimal digits") Right . decimalNatural,
      render = T.pack . show,
      refuse = const Nothing,
      examples = []
    }

-- | An address or an extended public key, as @\/blockchain\/rawaddr@ reads
-- it in its path: an address of the network, else an extended key.
binfoAddrCodec :: Network StoreNet -> Codec BinfoAddr
binfoAddrCodec net =
  Codec
    { name = "BinfoAddr",
      schema = described "An address, or an extended public key" (anyOf [addressSchema, xPubSchema]),
      parse = \t ->
        maybe (Left "neither an address nor an extended public key") Right $
          (BinfoAddr <$> storeTextToAddr net t) <|> (BinfoXpub <$> xPubImport net t),
      render = either (const "") id . binfoAddrText net,
      refuse = either Just (const Nothing) . binfoAddrText net,
      examples = []
    }

-- | Addresses and extended public keys, separated by @|@ or @,@, as the
-- store reads @active@, @activeP2SH@, @activeBech32@ and @onlyShow@
-- ('parseBinfoAddr'): empty items are skipped, and an empty text is no
-- address at all. Written separated by @|@.
binfoAddrsCodec :: Network StoreNet -> Codec [BinfoAddr]
binfoAddrsCodec net =
  Codec
    { name = "BinfoAddrs",
      schema = described "Addresses and extended public keys, separated by | or ," string,
      parse = maybe (Left "an address or extended public key that is not one") Right . parseBinfoAddr net,
      render = T.intercalate "|" . map (either (const "") id . binfoAddrText net),
      refuse = \as -> case [why | Left why <- map (binfoAddrText net) as] of
        why : _ -> Just why
        [] -> Nothing,
      examples = []
    }

-- | The text of an address or of an extended key on a network, or why it
-- has none.
binfoAddrText :: Network StoreNet -> BinfoAddr -> Either Text Text
binfoAddrText net (BinfoAddr a) =
  maybe (Left ("the address has no text form on " <> T.pack net.name)) Right (storeAddrToText net a)
binfoAddrText net (BinfoXpub x) = Right (xPubExport net x)

-- | A hash of 160 bits in hexadecimal, as @\/blockchain\/q\/hashtoaddress@
-- reads it: exactly twenty bytes; another length matches no route (404),
-- as the store answers it. Written as its twenty bytes.
hash160Codec :: Codec Hash160
hash160Codec =
  Codec
    { name = "Hash160",
      schema = described "A hash of 160 bits, in hexadecimal" (hexString (Just 40)),
      parse = \t ->
        maybe (Left "not a hash of 160 bits") Right (decodeHex t >>= either (const Nothing) Just . decodeSerial),
      render = encodeHex . S.encode,
      refuse = const Nothing,
      examples = []
    }

-- | A public key in hexadecimal, compressed or not, as
-- @\/blockchain\/q\/addrpubkey@ reads it.
pubKeyCodec :: Codec PublicKey
pubKeyCodec =
  Codec
    { name = "PublicKey",
      schema = described "A public key, in hexadecimal" (anyOf [hexString (Just 66), hexString (Just 130)]),
      parse = \t -> maybe (Left "not a public key") Right (decodeHex t >>= either (const Nothing) Just . decodeSerial),
      render = encodeHex . runPutS . serialize,
      refuse = const Nothing,
      examples = []
    }

-- | A transaction by hash, or by its short number ('parseBinfoTxId').
binfoTxIdCodec :: Codec BinfoTxId
binfoTxIdCodec =
  Codec
    { name = "BinfoTxIdParam",
      schema =
        described
          "A transaction id, or its short number"
          (anyOf [txHashSchema, integerBetween (Just 0) (Just (toInteger (maxBound :: Word64)))]),
      parse = maybe (Left "neither a transaction id nor a short number") Right . parseBinfoTxId,
      render = \case
        BinfoTxIdHash h -> txHashToHex h
        BinfoTxIdIndex i -> T.pack (show i),
      refuse = const Nothing,
      examples = []
    }

-- | A height of any size, in decimal digits ('parseBinfoHeight'). One above
-- 4294967295 is read, and the store refuses it (400); a text that is not
-- decimal digits is not read (404).
binfoHeightCodec :: Codec BinfoHeight
binfoHeightCodec =
  Codec
    { name = "BinfoHeight",
      schema = described "Decimal digits only" decimalString,
      parse = maybe (Left "not decimal digits") Right . parseBinfoHeight,
      render = \case
        BinfoHeightAt h -> T.pack (show h)
        BinfoHeightPast d -> d,
      refuse = const Nothing,
      examples = []
    }

-- | A block by hash, or by height ('parseBinfoBlockId').
binfoBlockIdCodec :: Codec BinfoBlockId
binfoBlockIdCodec =
  Codec
    { name = "BinfoBlockIdParam",
      schema =
        described
          "A block hash, or a height"
          (anyOf [blockHashSchema, decimalString]),
      parse = maybe (Left "neither a block hash nor a height") Right . parseBinfoBlockId,
      render = \case
        BinfoBlockHash h -> blockHashToHex h
        BinfoBlockIndex i -> T.pack (show i)
        BinfoBlockPast d -> d,
      refuse = const Nothing,
      examples = []
    }

-- | Which transactions to list, by the number that Blockchain.info gives
-- each filter ('parseBinfoFilter'): @6@ is read as all of them, as @0@ is,
-- and all of them is written @0@.
binfoFilterCodec :: Codec BinfoFilter
binfoFilterCodec =
  Codec
    { name = "BinfoFilter",
      schema = described "0 or 6: all; 1: sent; 2: received; 3: moved; 5: confirmed; 7: unconfirmed" (enum digits),
      parse = maybe (Left "not a filter: 0, 1, 2, 3, 5, 6 or 7") Right . parseBinfoFilter,
      render = \case
        BinfoFilterAll -> "0"
        BinfoFilterSent -> "1"
        BinfoFilterReceived -> "2"
        BinfoFilterMoved -> "3"
        BinfoFilterConfirmed -> "5"
        BinfoFilterMempool -> "7",
      refuse = const Nothing,
      examples = []
    }
  where
    digits = ["0", "1", "2", "3", "5", "6", "7"]

-- | A day, as @\/blockchain\/export-history@ reads @start@ and @end@
-- ('parseBinfoDate'): @dd-mm-yyyy@ or @dd\/mm\/yyyy@, from the first of
-- January 1970. Written @dd-mm-yyyy@; a day that the store would not read
-- back is refused.
binfoDateCodec :: Codec Day
binfoDateCodec =
  Codec
    { name = "BinfoDate",
      schema = described "A day, as dd-mm-yyyy or dd/mm/yyyy" string,
      parse = maybe (Left "not a day as dd-mm-yyyy or dd/mm/yyyy") Right . readDay,
      render = showDay,
      refuse = \d ->
        if readDay (showDay d) == Just d
          then Nothing
          else Just "a day that the store cannot read: before 1970, or of a year of more than four digits",
      examples = []
    }
  where
    showDay = T.pack . formatTime defaultTimeLocale "%d-%m-%Y"
    readDay t = do
      BinfoDate s <- parseBinfoDate t
      return (utctDay (posixSecondsToUTCTime (fromIntegral s)))

-- | A currency, in any case: the store makes it upper case and refuses
-- one that its source of prices does not list.
currencyCodec :: Codec Text
currencyCodec =
  Codec
    { name = "Currency",
      schema = described "The code of a currency, such as USD, in any case" string,
      parse = Right,
      render = id,
      refuse = const Nothing,
      examples = []
    }

-- | @format@ of the endpoints that answer only JSON: @json@, or nothing.
jsonFormatCodec :: Codec ()
jsonFormatCodec =
  Codec
    { name = "JsonFormat",
      schema = enum ["json"],
      parse = \t -> if t == "json" then Right () else Left "not json",
      render = const "json",
      refuse = const Nothing,
      examples = []
    }

-- | @format@ of the endpoints that answer JSON or hexadecimal: whether it
-- is @hex@.
hexFormatCodec :: Codec Bool
hexFormatCodec =
  Codec
    { name = "Format",
      schema = enum ["json", "hex"],
      parse = \case
        "hex" -> Right True
        "json" -> Right False
        _ -> Left "neither json nor hex",
      render = \h -> if h then "hex" else "json",
      refuse = const Nothing,
      examples = []
    }

-- | An address or an extended key, with the address of the key that the
-- genesis block of Bitcoin pays for an example
-- ('Haskoin.Store.Api.Params.exampleAddress').
binfoAddrWithExample :: Network StoreNet -> Codec BinfoAddr
binfoAddrWithExample net = withCodecExamples [BinfoAddr exampleAddress] (binfoAddrCodec net)

-- | Addresses and extended keys, with that address for an example.
binfoAddrsWithExample :: Network StoreNet -> Codec [BinfoAddr]
binfoAddrsWithExample net = withCodecExamples [[BinfoAddr exampleAddress]] (binfoAddrsCodec net)

-- | A transaction, with the transaction of the genesis block of the network
-- for an example.
binfoTxIdWithExample :: Network StoreNet -> Codec BinfoTxId
binfoTxIdWithExample net = withCodecExamples [BinfoTxIdHash (exampleTxHash net)] binfoTxIdCodec

-- | A block, with the genesis block of the network for an example.
binfoBlockIdWithExample :: Network StoreNet -> Codec BinfoBlockId
binfoBlockIdWithExample net = withCodecExamples [BinfoBlockHash (exampleBlockHash net)] binfoBlockIdCodec

-- | A day, with the day of the genesis block of the network for an example.
binfoDayWithExample :: Network StoreNet -> Codec Day
binfoDayWithExample net =
  withCodecExamples [utctDay (posixSecondsToUTCTime (fromIntegral (exampleTime net)))] binfoDateCodec
