{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Store.Api.Params
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The parameters of the API of Haskoin Store as codecs of warpy
-- ('Warpy.Codec.Codec'): one value for each type that has a
-- t'Haskoin.Store.WebCommon.Param'
-- instance in "Haskoin.Store.WebCommon", which the server parses with, the
-- client renders with, and the documentation shows.
--
-- = Why
--
-- The store moves onto warpy, where an endpoint is a value made of codecs
-- (see warpy's DESIGN.md, section 13). This module is the first step: the
-- codecs, beside the class that they replace. The class stays until the
-- endpoints and the client are moved; nothing here changes what the old
-- code does.
--
-- = The same text, the same refusals
--
-- Each codec reads exactly the texts that the store reads today, and
-- refuses exactly the others: the store's server splits the text of a
-- parameter on commas and gives the pieces to 'Haskoin.Store.WebCommon.parseParam', and a codec
-- here reads the whole text as that does. A parameter of one value refuses a
-- text with a comma, as 'Haskoin.Store.WebCommon.parseParam' refuses two pieces; a list refuses an
-- empty text, which splits into one empty piece. The specs hold each codec
-- to its t'Haskoin.Store.WebCommon.Param' instance on generated values and texts, valid and not.
--
-- = Values that cannot be written
--
-- 'Haskoin.Store.WebCommon.encodeParam' answers 'Nothing' for a value that the network cannot write:
-- an address of a kind that the network does not have, a derivation of
-- SegWit addresses on a network without SegWit, a start that would read back
-- as another kind of start. A codec here refuses those values with the
-- reason (the field @refuse@ of a codec), and warpy's client then fails the
-- call before it sends anything, where the old client returned a
-- @UserError@ (query) or called 'error' (path).
--
-- A list that the server requires to have an item is refused too when it
-- is empty: its text would be empty, and the server refuses it. The old
-- client sent it, and the server answered an error; warpy's client answers
-- that error without a request.
--
-- = The network
--
-- Addresses, extended public keys and derivations are written as the
-- network writes them, so their codecs are functions of the t'Network', as
-- warpy's design says of context known at start. The others are values.
--
-- The t'Haskoin.Store.WebCommon.Param' instances stay in "Haskoin.Store.WebCommon" and this module
-- does not call them: when the class goes, these stand alone.
--
-- = Examples
--
-- The codecs carry no examples. An example of a parameter is what the page
-- of the reference sends when a reader tries an operation, so it must be
-- valid on the server that serves the page, and on every network that a
-- server may follow: the endpoints give their parameters the values of the
-- last section, made from the constants of the network ('exampleBlockHash'
-- and the others), where the parameter is used. A parameter that no value
-- serves on every network, such as the category of a token, has none, and
-- the reader types one.
module Haskoin.Store.Api.Params
  ( -- * Hashes
    blockHashCodec,
    blockHashesCodec,
    txHashCodec,
    txHashesCodec,

    -- * Addresses and keys
    addressCodec,
    addressesCodec,
    xPubCodec,
    deriveCodec,

    -- * Pages
    startCodec,
    offsetCodec,
    limitCodec,

    -- * Blocks
    heightCodec,
    heightsCodec,
    timeCodec,

    -- * Flags
    noCacheCodec,
    noTxCodec,

    -- * Examples
    exampleBlockHash,
    exampleTxHash,
    exampleTime,
    examplePublicKey,
    exampleAddress,
    exampleXPub,
  )
where

import Control.Applicative ((<|>))
import Control.Monad (guard)
import Data.ByteString qualified as BS
import Data.List.NonEmpty qualified as NE
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64)
import Haskoin.Address (Address, addrToText, pubKeyAddr, textToAddr)
import Haskoin.Block (BlockHash, BlockHeader (..), blockHashToHex, headerHash, hexToBlockHash)
import Haskoin.Crypto.Keys (PublicKey, XPubKey, deriveXPubKey, makeXPrvKey, xPubExport, xPubImport)
import Haskoin.Network.Constants (btc)
import Haskoin.Network.Data (Network (..))
import Haskoin.Script (ScriptOutput (..), decodeOutput)
import Haskoin.Store.Api.Json (base58Pattern)
import Haskoin.Store.Data (DeriveType (..), deriveTypeToText, textToDeriveType)
import Haskoin.Store.WebCommon
  ( HeightParam (..),
    HeightsParam (..),
    LimitParam (..),
    NoCache (..),
    NoTx (..),
    OffsetParam (..),
    StartParam (..),
    TimeParam (..),
  )
import Haskoin.Transaction (Tx (..), TxHash (..), TxOut (..), hexToTxHash, txHash, txHashToHex)
import Haskoin.Util (decodeSerial)
import Warpy.Codec (Codec (..), bool, bounded, describedCodec, mapCodec, natural, separated)
import Warpy.Schema
  ( Charset (..),
    Schema (..),
    Shape (..),
    Str (..),
    anyOf,
    described,
    enum,
    integerBetween,
    matching,
    string,
  )

-- | The text of a parameter of one value: the text, unless it has a comma,
-- which the server reads as two values, and refuses.
single :: Text -> Either Text a -> Either Text a
single t r
  | T.any (== ',') t = Left "one value is expected, and a comma separates two"
  | otherwise = r

-- | A list in one parameter, separated by commas, as 'separated' of warpy
-- reads it, writes it and documents it, for a list type: the empty list is
-- refused, since its text, the empty text, reads back as one empty item,
-- which the server refuses. Its render writes the empty text, which no
-- client sends.
commaList :: Codec a -> Codec [a]
commaList c =
  Codec
    { name = s.name,
      schema = s.schema,
      parse = fmap NE.toList . s.parse,
      render = maybe "" s.render . NE.nonEmpty,
      refuse = maybe (Just "an empty list, which the server refuses") s.refuse . NE.nonEmpty,
      examples = [NE.toList x | x <- s.examples]
    }
  where
    s = separated "," c

-- | Sixty-four hexadecimal digits of either case, as the store reads a hash;
-- it writes them in lowercase.
hashText :: Text -> Schema
hashText d =
  described d (Schema Nothing Nothing [] (SString (Str (Just 64) (Just 64) (Just HexAny) Nothing Nothing)))

-- | A block hash (@block@), in the hexadecimal of block explorers, with its
-- bytes reversed.
blockHashCodec :: Codec BlockHash
blockHashCodec =
  Codec
    { name = "BlockHash",
      schema = hashText "A block hash, in hexadecimal, as block explorers show it",
      parse = \t -> single t (maybe (Left "not a block hash") Right (hexToBlockHash t)),
      render = blockHashToHex,
      refuse = const Nothing,
      examples = []
    }

-- | Block hashes separated by commas (@blocks@).
blockHashesCodec :: Codec [BlockHash]
blockHashesCodec = commaList blockHashCodec

-- | A transaction hash (@txid@, and the category of tokens), in the
-- hexadecimal of block explorers.
txHashCodec :: Codec TxHash
txHashCodec =
  Codec
    { name = "TxHash",
      schema = hashText "A transaction id, in hexadecimal, as block explorers show it",
      parse = \t -> single t (maybe (Left "not a transaction hash") Right (hexToTxHash t)),
      render = txHashToHex,
      refuse = const Nothing,
      examples = []
    }

-- | Transaction hashes separated by commas (@txids@).
txHashesCodec :: Codec [TxHash]
txHashesCodec = commaList txHashCodec

-- | An address of the network (@address@), in its text form there:
-- CashAddr on Bitcoin Cash, Base58 or Bech32 on Bitcoin, as 'textToAddr'
-- reads and 'addrToText' writes. An address that has no text form on the
-- network is refused. Its schema has no pattern: 'textToAddr' also reads
-- forms that the store never writes, such as CashAddr in capitals.
addressCodec :: Network -> Codec Address
addressCodec net =
  Codec
    { name = "Address",
      schema = described ("An address of " <> T.pack net.name <> ", in its text form there") string,
      parse = \t -> single t (maybe (Left "not an address of the network") Right (textToAddr net t)),
      render = either id id . text,
      refuse = either Just (const Nothing) . text,
      examples = []
    }
  where
    -- the text of an address, or why there is none; the render of a refused
    -- address writes the reason, which no client sends, since it asks
    -- 'refuse' first
    text a = maybe (Left ("the address has no text form on " <> T.pack net.name)) Right (addrToText net a)

-- | Addresses of the network separated by commas (@addresses@).
addressesCodec :: Network -> Codec [Address]
addressesCodec = commaList . addressCodec

-- | An extended public key (@xpub@), exported for the network as BIP 32
-- says ('xPubExport'), and read back with 'xPubImport', which refuses white
-- space around it.
xPubCodec :: Network -> Codec XPubKey
xPubCodec net =
  Codec
    { name = "XPubKey",
      schema =
        described "An extended public key, as BIP 32 exports it for the network" (matching base58Pattern string),
      parse = \t -> single t (maybe (Left "not an extended public key of the network") Right (xPubImport net t)),
      render = xPubExport net,
      refuse = const Nothing,
      examples = []
    }

-- | The type of the addresses derived from an extended public key
-- (@derive@): @legacy@ (or its old name @normal@), @compat@, @segwit@ or
-- @taproot@. On a network without SegWit only the legacy type is read, and
-- another is refused, as 'Haskoin.Store.WebCommon.encodeParam' refuses it:
-- Taproot is a version of SegWit, and such a network has neither.
deriveCodec :: Network -> Codec DeriveType
deriveCodec net =
  Codec
    { name = "DeriveType",
      schema =
        described "The type of the addresses derived from the key; normal is an old name of legacy" $
          enum
            ( if net.segWit
                then ["legacy", "normal", "compat", "segwit", "taproot"]
                else ["legacy", "normal"]
            ),
      parse = \t -> single t $ case textToDeriveType t of
        Nothing -> Left "not legacy, normal, compat, segwit or taproot"
        Just d
          | allowed d -> Right d
          | otherwise -> Left "the network has no SegWit addresses",
      render = deriveTypeToText,
      refuse = \d ->
        if allowed d
          then Nothing
          else Just (T.pack net.name <> " has no SegWit addresses"),
      examples = []
    }
  where
    allowed d = net.segWit || d == DeriveNormal

-- | Heights up to this are heights, and larger numbers times, in a start.
startLimit :: Integer
startLimit = 1230768000

-- | Where a page starts (@height@): a transaction hash, a block height up to
-- 1230768000, or a Unix time after it. A height above that limit, or a time
-- at or below it, would read back as the other, so it is refused, as
-- 'Haskoin.Store.WebCommon.encodeParam' refuses it.
startCodec :: Codec StartParam
startCodec =
  Codec
    { name = "Start",
      schema =
        described
          "A transaction hash, a block height up to 1230768000, or a Unix time after it"
          (anyOf [hashText "A transaction id", integerBetween (Just 0) (Just (toInteger (maxBound :: Word64)))]),
      parse = \t ->
        single t . maybe (Left "not a transaction hash, a height or a time") Right $
          hashStart t <|> heightStart t <|> timeStart t,
      render = \case
        StartParamHash h -> txHashToHex (TxHash h)
        StartParamHeight h -> T.pack (show h)
        StartParamTime u -> T.pack (show u),
      refuse = \case
        StartParamHash _ -> Nothing
        StartParamHeight h
          | toInteger h <= startLimit -> Nothing
          | otherwise -> Just "a height above 1230768000 reads as a time"
        StartParamTime u
          | toInteger u > startLimit -> Nothing
          | otherwise -> Just "a time at or before 1230768000 reads as a height",
      examples = []
    }
  where
    hashStart t = do
      guard (T.length t == 64)
      TxHash h <- hexToTxHash t
      return (StartParamHash h)
    heightStart t = do
      h <- either (const Nothing) Just (natural.parse t)
      guard (toInteger h <= startLimit)
      return (StartParamHeight h)
    timeStart t = do
      u <- either (const Nothing) Just ((bounded "UnixTime" :: Codec Word64).parse t)
      guard (toInteger u > startLimit)
      return (StartParamTime u)

-- | Results to skip (@offset@): decimal digits and nothing else.
offsetCodec :: Codec OffsetParam
offsetCodec =
  describedCodec "Results to skip after the start" $
    mapCodec "Offset" (Right . OffsetParam) (.get) natural

-- | Results to give at most (@limit@); @0@ asks for the most the server
-- gives. Decimal digits and nothing else.
limitCodec :: Codec LimitParam
limitCodec =
  describedCodec "Results to give at most; 0 asks for the most the server gives" $
    mapCodec "Limit" (Right . LimitParam) (.get) natural

-- | A block height (@height@): decimal digits and nothing else.
heightCodec :: Codec HeightParam
heightCodec =
  describedCodec "A block height" $
    mapCodec "Height" (Right . HeightParam) (.get) natural

-- | Block heights separated by commas (@heights@).
heightsCodec :: Codec HeightsParam
heightsCodec =
  Codec
    { name = c.name,
      schema = c.schema,
      parse = fmap HeightsParam . c.parse,
      render = c.render . (.get),
      refuse = c.refuse . (.get),
      examples = []
    }
  where
    c = commaList natural

-- | A Unix time in seconds (@time@), that fits in 64 bits.
timeCodec :: Codec TimeParam
timeCodec =
  describedCodec "A Unix time, in seconds" $
    mapCodec "Time" (Right . TimeParam) (.get) (bounded "UnixTime")

-- | Whether to answer without the cache of extended public keys
-- (@nocache@): @true@ or @false@.
noCacheCodec :: Codec NoCache
noCacheCodec =
  describedCodec "Answer without the cache of extended public keys" $
    mapCodec "NoCache" (Right . NoCache) (.get) bool

-- | The hash of the genesis block of a network (@block@), which every store
-- of the network has.
exampleBlockHash :: Network -> BlockHash
exampleBlockHash net = headerHash net.genesisHeader

-- | The id of the only transaction of the genesis block of a network (@txid@),
-- the Merkle root of the block.
exampleTxHash :: Network -> TxHash
exampleTxHash net = txHash net.genesisTx

-- | The time of the genesis block of a network (@time@): the block at or
-- before it is the genesis block.
exampleTime :: Network -> Word64
exampleTime net = fromIntegral net.genesisHeader.timestamp

-- | The public key that the genesis block of Bitcoin pays (@04678afd...@),
-- read from the output of that block: a key of every network, whose address
-- has history on the main ones.
examplePublicKey :: PublicKey
examplePublicKey =
  case [k | o <- btc.genesisTx.outputs, Right (PayPK k) <- [decodeSerial o.script >>= decodeOutput]] of
    k : _ -> k
    [] -> error "Haskoin.Store.Api.Params: the genesis block of Bitcoin pays no public key"

-- | The address that pays to the hash of 'examplePublicKey' (@address@),
-- which every network writes: in Base58 on Bitcoin, in CashAddr on Bitcoin
-- Cash.
exampleAddress :: Address
exampleAddress = pubKeyAddr examplePublicKey

-- | The master public key of the first test vector of BIP 32 (@xpub@), made
-- from its seed, which every network exports with its own prefix.
exampleXPub :: XPubKey
exampleXPub =
  either (error . ("Haskoin.Store.Api.Params: the seed of BIP 32 is refused: " <>)) deriveXPubKey $
    makeXPrvKey (BS.pack [0 .. 15])

-- | Whether to leave out the transactions of a block but its coinbase
-- (@notx@): @true@ or @false@.
noTxCodec :: Codec NoTx
noTxCodec =
  describedCodec "Leave out the transaction ids of a block, but that of its coinbase" $
    mapCodec "NoTx" (Right . NoTx) (.get) bool
