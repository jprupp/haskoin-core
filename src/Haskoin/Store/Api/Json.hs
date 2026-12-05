{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RequiredTypeArguments #-}

-- |
-- Module      : Haskoin.Store.Api.Json
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The JSON of the native API of Haskoin Store as codecs of warpy
-- ('Warpy.Json.Json'): for each type of "Haskoin.Store.Data" that travels in
-- JSON, its encoder, its parser and a schema written by hand beside them.
-- The types of the API compatible with Blockchain.info are in
-- "Haskoin.Store.Api.Json.Binfo", which uses the pieces at the top of this
-- one.
--
-- = Why the encoders are the old ones
--
-- The JSON of the store must not change by one byte when it moves onto
-- warpy. So every codec here is made of the existing encoder ('Data.Aeson.toEncoding'
-- or 'marshalEncoding') and the existing parser ('Data.Aeson.parseJSON' or
-- 'unmarshalValue'), unchanged, and only the schema is new. warpy's
-- DESIGN.md (section 7) says why a schema written beside a fast encoder,
-- and held to it by a property, was chosen over one codec from which the
-- encoder, the parser and the schema all come: that would have meant
-- rewriting the encoders, at the risk of the bytes.
--
-- = How tight the schemas are
--
-- A schema says what the encoder writes, as exactly as warpy's schemas can
-- say it, and no more exactly: fields that are always there are required,
-- fields written only sometimes are optional, @null@ is allowed only where
-- the encoder writes it, fixed words are enumerations, numbers have the
-- bounds of their Haskell type (so that the OpenAPI file shows their
-- format, such as @uint64@), and hashes are 64 lowercase hexadecimal
-- digits. Where a field depends on another (@spent@ and @spender@ of an
-- output, @following@ and @stop@ of the node), the schema is a choice of
-- the shapes the encoder writes. The specs check every generated value of
-- every type against its schema, and that it decodes back: a failure there
-- means that the schema is wrong, never the encoder.
--
-- warpy's schemas have no regular expressions, so an address, an extended
-- public key and a time written as text are only strings; and they have no
-- @allOf@, so a check of the health whose JSON adds a @text@ to that of its
-- type has a schema of its own here.
--
-- = The network
--
-- The text of an address and of an extended public key depends on the
-- network, and so do some fields: @weight@ of a block is written only on a
-- network with SegWit, @token@ of an output only on Bitcoin Cash. A codec of
-- such a type is a function of the t'Network', and its schema is exactly
-- that of the network.
--
-- = Addresses with no text form
--
-- A field that holds an address of the network is written @null@ by the
-- encoder when the address has no text form there (see @addressValue@ of
-- "Haskoin.Store.Data"). The store never makes such an address: it takes
-- them from the scripts of the network. The schemas say what the store
-- writes, a string, and such a value does not read back.
module Haskoin.Store.Api.Json
  ( -- * Pieces of schemas
    txHashSchema,
    blockHashSchema,
    hashSchema,
    hexSchema,
    addressSchema,
    xPubSchema,
    tokenAmountSchema,
    word32Schema,
    word64Schema,
    int32Schema,
    int64Schema,
    tokenDataSchema,

    -- * Patterns of strings
    base58Pattern,
    addressPattern,
    derivationPathPattern,

    -- * Small values
    txHashJson,

    -- * Wrappers of answers
    serialListJson,
    genericResultJson,
    rawResultJson,
    rawResultListJson,
    txIdJson,

    -- * Blocks and transactions
    blockRefJson,
    txRefJson,
    blockDataJson,
    storeInputJson,
    storeOutputJson,
    spenderJson,
    transactionJson,

    -- * Balances and unspent outputs
    balanceJson,
    tokenBalanceJson,
    unspentJson,

    -- * Extended public keys
    xPubBalJson,
    xPubUnspentJson,
    xPubSummaryJson,

    -- * Health
    blockHealthJson,
    timeHealthJson,
    maxHealthJson,
    databaseWritesJson,
    databaseHealthJson,
    mempoolHealthJson,
    priceServiceJson,
    priceHealthJson,
    nodeHealthJson,
    healthCheckJson,

    -- * The database
    openFilesLimitJson,
    dbBlockCacheJson,
    dbFamilyStatsJson,
    dbTotalsJson,
    dbStatsJson,

    -- * Events
    eventJson,
    eventCommandJson,

    -- * Errors
    exceptJson,
  )
where

import Data.Aeson (Value (..))
import Data.Aeson qualified as A
import Data.Aeson.Encoding qualified as E
import Data.Bytes.Serial (Serial)
import Data.Foldable (toList)
import Data.Int (Int32, Int64)
import Data.Maybe (isJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Network.Bloom (maxBloomSize, maxFilterAddSize, maxHashFuncs)
import Haskoin.Network.Data (Network (..))
import Haskoin.Store.Data
  ( Balance,
    BlockData,
    BlockHealth,
    BlockRef,
    DatabaseHealth,
    DatabaseWrites,
    DbBlockCache,
    DbFamilyStats,
    DbStats,
    DbTotals,
    Event,
    EventCommand,
    Except,
    GenericResult (..),
    HealthCheck,
    MaxHealth,
    MempoolHealth,
    PriceHealth,
    PriceService,
    NodeHealth,
    OpenFilesLimit,
    RawResult,
    RawResultList,
    SerialList (..),
    Spender,
    StoreInput,
    StoreOutput,
    TimeHealth,
    TokenBalance,
    Transaction,
    TxId,
    TxRef,
    Unspent,
    XPubBal,
    XPubSummary,
    XPubUnspent,
  )
import Haskoin.Transaction (TxHash)
import Haskoin.Util (MarshalJSON (..))
import Warpy.Json (Json (..), aeson, jsonOf)
import Warpy.Pattern (Pattern)
import Warpy.Pattern qualified as P
import Warpy.Schema
  ( Field,
    Schema,
    anyOf,
    array,
    boolean,
    constant,
    described,
    enum,
    field,
    hexString,
    integerBetween,
    lengthBetween,
    matching,
    named,
    nullSchema,
    nullable,
    object,
    optionalField,
    string,
    withFields,
  )

-----------------------
-- Pieces of schemas --
-----------------------

-- | The schema of a whole number of a bounded type: its bounds, which the
-- OpenAPI file shows as its format.
boundedSchema :: forall a -> (Bounded a, Integral a) => Schema
boundedSchema a = integerBetween (Just (toInteger (minBound :: a))) (Just (toInteger (maxBound :: a)))

-- | A whole number of 32 bits, unsigned: heights, times, versions, indices.
word32Schema :: Schema
word32Schema = boundedSchema Word32

-- | A whole number of 64 bits, unsigned: amounts in satoshi, counts, bytes.
word64Schema :: Schema
word64Schema = boundedSchema Word64

-- | A whole number of 32 bits, signed.
int32Schema :: Schema
int32Schema = boundedSchema Int32

-- | A whole number of 64 bits, signed.
int64Schema :: Schema
int64Schema = boundedSchema Int64

-- | A hash of 256 bits as block explorers show it: 64 lowercase hexadecimal
-- digits, its bytes reversed. Unnamed, for a field whose hash is neither a
-- transaction id nor a block hash, such as a Merkle root.
hashSchema :: Schema
hashSchema = hexString (Just 64)

-- | A transaction id, as block explorers show it; a named schema, so that
-- the OpenAPI file refers to it.
txHashSchema :: Schema
txHashSchema = named "TxHash" (described "A transaction id, in hexadecimal, as block explorers show it" hashSchema)

-- | A block hash, as block explorers show it; a named schema.
blockHashSchema :: Schema
blockHashSchema = named "BlockHash" (described "A block hash, in hexadecimal, as block explorers show it" hashSchema)

-- | Bytes in lowercase hexadecimal, of any length: scripts, witnesses,
-- serialized transactions and blocks.
hexSchema :: Schema
hexSchema = hexString Nothing

-- | One or more characters of Base58, the alphabet of Bitcoin's legacy
-- addresses and of extended keys: the digits and letters but @0@, @O@, @I@
-- and @l@. Its length is not fixed: an address of Base58 has fewer
-- characters when its hash starts with zero bytes.
base58Pattern :: Pattern
base58Pattern = P.oneOrMore (P.charIn [('1', '9'), ('A', 'H'), ('J', 'N'), ('P', 'Z'), ('a', 'k'), ('m', 'z')])

-- | An address as 'Haskoin.Address.addrToText' writes it on any network:
-- Base58; Bech32 or Bech32m in lowercase, a prefix, @1@ and at least six
-- characters of its alphabet; or CashAddr in lowercase, a prefix, a colon
-- and characters of the same alphabet. One pattern for every network, so
-- that the schemas that hold an address are not functions of the network:
-- the prefixes differ between networks, the forms do not.
addressPattern :: Pattern
addressPattern =
  P.alternatives
    [ base58Pattern,
      prefix <> P.literal "1" <> P.times 6 Nothing bech32Char,
      prefix <> P.literal ":" <> P.oneOrMore bech32Char
    ]
  where
    prefix = P.oneOrMore (P.charIn [('a', 'z')])
    -- @qpzry9x8gf2tvdw0s3jn54khce6mua7l@, the alphabet of Bech32 and of
    -- CashAddr: the digits but 1, the letters but b, i and o
    bech32Char = P.charIn [('0', '0'), ('2', '9'), ('a', 'a'), ('c', 'h'), ('j', 'n'), ('p', 'z')]

-- | A path below an extended public key as the store writes it: @M@, then
-- each soft index after a slash, in decimal digits: @M\/0\/3@.
derivationPathPattern :: Pattern
derivationPathPattern = P.literal "M" <> P.anyNumberOf (P.literal "/" <> P.oneOrMore P.digit)

-- | An address in its text form on the network of the store; a named
-- schema, with the forms of 'addressPattern'.
addressSchema :: Schema
addressSchema =
  named "Address" $
    described "An address, in its text form on the network: CashAddr on Bitcoin Cash, else Base58 or Bech32" $
      matching addressPattern string

-- | An extended public key, as BIP 32 exports it for the network: Base58;
-- a named schema.
xPubSchema :: Schema
xPubSchema = named "XPubKey" (described "An extended public key, as BIP 32 exports it" (matching base58Pattern string))

-- | A count in decimal digits as Haskell's 'show' writes it: no zero in
-- front but in @0@ itself, of at most so many digits.
countText :: Int -> Schema
countText n =
  lengthBetween (Just 1) (Just n) $
    matching (P.alternatives [P.literal "0", P.charIn [('1', '9')] <> P.anyNumberOf P.digit]) string

-- | A fungible amount of tokens (CashTokens), written as a string of
-- decimal digits, which a JSON number does not hold exactly in many
-- languages: at most 9223372036854775807, the supply that CashTokens allows
-- a category, so at most 19 digits, with no zero in front. The bound
-- itself is not a pattern of digits: a 19-digit string above it conforms,
-- and the parsers refuse it.
tokenAmountSchema :: Schema
tokenAmountSchema = countText 19

-- | A count of tokens of 64 bits written as a string of decimal digits:
-- at most 20 digits, with no zero in front. As for 'tokenAmountSchema', a
-- string above the bound conforms and the parser refuses it.
countSchema :: Schema
countSchema = countText 20

-- | The tokens of an output (CashTokens), as @TokenData@ of
-- "Haskoin.Script" writes them: the category, the fungible amount as a
-- string of at most 19 digits, and the non-fungible token if there is one.
tokenDataSchema :: Schema
tokenDataSchema =
  named "TokenData" $
    object
      [ field "category" txHashSchema,
        field "amount" tokenAmountSchema,
        optionalField "nft" nftSchema
      ]
  where
    nftSchema =
      named "NFToken" $
        object
          [ field "capability" (enum ["none", "mutable", "minting"]),
            field "commitment" hexSchema
          ]

-- | The field @token@ of an output on the networks of Bitcoin Cash, of the
-- schema given; nothing on the others, where it is not written.
tokenField :: Network -> Schema -> [Field]
tokenField net s = [field "token" s | isJust net.cashAddrPrefix]

------------------
-- Small values --
------------------

-- | A codec of the 'Data.Aeson.ToJSON' and 'Data.Aeson.FromJSON' instances of a type, with its
-- schema, under the name given. 'aeson' of warpy, named for what it is here.
instances :: (A.ToJSON a, A.FromJSON a) => Text -> Schema -> Json a
instances = aeson

-- | A codec of the 'MarshalJSON' functions of a type, for a network.
marshalled :: (MarshalJSON Network a) => Text -> Schema -> Network -> Json a
marshalled n s net = jsonOf n s (marshalEncoding net) (unmarshalValue net)

-- | A transaction id alone, as in the list of @\/mempool@.
txHashJson :: Json TxHash
txHashJson = instances "TxHash" txHashSchema


--------------
-- Wrappers --
--------------

-- | A list of values of a codec, as t'SerialList' writes it: a JSON array.
-- For a type with a network, this is how the store writes a list of it.
serialListJson :: Json a -> Json (SerialList a)
serialListJson j =
  Json
    { name = "List of " <> j.name,
      schema = array j.schema,
      encode = E.list j.encode . (.get),
      decode = A.withArray "list" (fmap SerialList . mapM j.decode . toList),
      examples = [SerialList (take 2 j.examples) | not (null j.examples)]
    }

-- | One value under @result@, as t'GenericResult' writes it, under the name
-- given: @{"result": true}@ for the answer of @DELETE \/xpub\/:xpub@.
genericResultJson :: Text -> Json a -> Json (GenericResult a)
genericResultJson n j =
  jsonOf
    n
    (object [field "result" j.schema])
    (\(GenericResult x) -> E.pairs (E.pair "result" (j.encode x)))
    (A.withObject (T.unpack n) (\o -> GenericResult <$> (o A..: "result" >>= j.decode)))

-- | A value in its serialization, in hexadecimal under @result@, as
-- 'RawResult' writes it, under the name given (@RawBlock@, @RawTx@).
rawResultJson :: (Serial a) => Text -> Json (RawResult a)
rawResultJson n = instances n (object [field "result" hexSchema])

-- | Values in their serialization, a JSON array of hexadecimal, as
-- 'RawResultList' writes them, under the name given.
rawResultListJson :: (Serial a) => Text -> Json (RawResultList a)
rawResultListJson n = instances n (array hexSchema)

-- | The id of a transaction that the store published: @{"txid": ...}@.
txIdJson :: Json TxId
txIdJson = instances "TxId" (object [field "txid" txHashSchema])

------------------------------
-- Blocks and transactions --
------------------------------

-- | Where a transaction is: a height and a position in a block, or the time
-- it entered the mempool.
blockRefJson :: Json BlockRef
blockRefJson =
  instances "BlockRef" $
    anyOf
      [ described "In a block" (object [field "height" word32Schema, field "position" word32Schema]),
        described "In the mempool, since this Unix time" (object [field "mempool" word64Schema])
      ]

-- | A transaction of an address, with where it is.
txRefJson :: Json TxRef
txRefJson = instances "TxRef" (object [field "txid" txHashSchema, field "block" blockRefJson.schema])

-- | A block, with its header and what the store adds; @weight@ only on a
-- network with SegWit.
blockDataJson :: Network -> Json BlockData
blockDataJson net =
  marshalled "BlockData" schema net
  where
    schema =
      object $
        [ field "hash" blockHashSchema,
          field "height" word32Schema,
          field "mainchain" boolean,
          field "previous" blockHashSchema,
          field "time" word32Schema,
          field "version" word32Schema,
          field "bits" word32Schema,
          field "nonce" word32Schema,
          field "size" word32Schema,
          field "tx" (array txHashSchema),
          field "merkle" (described "The Merkle root of the transactions" hashSchema),
          field "subsidy" word64Schema,
          field "fees" word64Schema,
          field "outputs" word64Schema,
          field "work" (described "The work of the chain up to the block" (integerBetween (Just 0) Nothing))
        ]
          <> [field "weight" word32Schema | net.segWit]

-- | An input, with the output it spends; that of a coinbase has @null@ for
-- what it does not spend.
storeInputJson :: Network -> Json StoreInput
storeInputJson net =
  marshalled "StoreInput" schema net
  where
    schema =
      anyOf
        [ described "The input of a coinbase" . object $
            [ field "coinbase" (constant (Bool True)),
              field "txid" txHashSchema,
              field "output" word32Schema,
              field "sigscript" hexSchema,
              field "sequence" word32Schema,
              field "pkscript" nullSchema,
              field "value" nullSchema,
              field "address" nullSchema,
              field "witness" (array hexSchema)
            ]
              <> tokenField net nullSchema,
          described "An input that spends an output" . object $
            [ field "coinbase" (constant (Bool False)),
              field "txid" txHashSchema,
              field "output" word32Schema,
              field "sigscript" hexSchema,
              field "sequence" word32Schema,
              field "pkscript" hexSchema,
              field "value" word64Schema,
              field "address" (nullable addressSchema),
              field "witness" (array hexSchema)
            ]
              <> tokenField net (nullable tokenDataSchema)
        ]

-- | The input that spends an output.
spenderJson :: Json Spender
spenderJson = instances "Spender" (object [field "txid" txHashSchema, field "input" word32Schema])

-- | An output, with its address and its spender: @spender@ is @null@
-- exactly when @spent@ is false.
storeOutputJson :: Network -> Json StoreOutput
storeOutputJson net =
  marshalled "StoreOutput" schema net
  where
    schema =
      anyOf
        [ described "An output not spent" (shape False nullSchema),
          described "A spent output" (shape True spenderJson.schema)
        ]
    shape spent spender =
      object $
        [ field "address" (nullable addressSchema),
          field "pkscript" hexSchema,
          field "value" word64Schema,
          field "spent" (constant (Bool spent)),
          field "spender" spender
        ]
          <> tokenField net (nullable tokenDataSchema)

-- | A transaction, with its inputs, outputs, place and fee.
transactionJson :: Network -> Json Transaction
transactionJson net =
  marshalled "Transaction" schema net
  where
    schema =
      object
        [ field "txid" txHashSchema,
          field "size" word32Schema,
          field "version" word32Schema,
          field "locktime" word32Schema,
          field "fee" word64Schema,
          field "inputs" (array (storeInputJson net).schema),
          field "outputs" (array (storeOutputJson net).schema),
          field "block" blockRefJson.schema,
          field "deleted" boolean,
          field "time" word64Schema,
          field "rbf" boolean,
          field "weight" word32Schema
        ]

-----------------------------------
-- Balances and unspent outputs --
-----------------------------------

-- | The balance of an address.
balanceJson :: Network -> Json Balance
balanceJson =
  marshalled "Balance" $
    object
      [ field "address" addressSchema,
        field "confirmed" word64Schema,
        field "unconfirmed" word64Schema,
        field "utxo" word64Schema,
        field "txs" word64Schema,
        field "received" word64Schema
      ]

-- | The tokens of a category that an address holds; amounts of fungible
-- tokens are strings of digits.
tokenBalanceJson :: Network -> Json TokenBalance
tokenBalanceJson =
  marshalled "TokenBalance" $
    object
      [ field "address" addressSchema,
        field "category" txHashSchema,
        field "confirmed" tokenAmountSchema,
        field "unconfirmed" tokenAmountSchema,
        field "nfts" word64Schema,
        field "utxo" word64Schema,
        field "txs" word64Schema,
        field "received" countSchema
      ]

-- | An unspent output.
unspentJson :: Network -> Json Unspent
unspentJson net =
  marshalled "Unspent" schema net
  where
    schema =
      object $
        [ field "address" (nullable addressSchema),
          field "block" blockRefJson.schema,
          field "txid" txHashSchema,
          field "index" word32Schema,
          field "pkscript" hexSchema,
          field "value" word64Schema
        ]
          <> tokenField net (nullable tokenDataSchema)

---------------------------
-- Extended public keys --
---------------------------

-- | The path below an extended public key: the chain, then the index.
pathSchema :: Schema
pathSchema = described "The path below the key: the chain (0 external, 1 change), then the index" (array word32Schema)

-- | The balance of an address of an extended public key.
xPubBalJson :: Network -> Json XPubBal
xPubBalJson net =
  marshalled "XPubBal" (object [field "path" pathSchema, field "balance" (balanceJson net).schema]) net

-- | An unspent output of an address of an extended public key.
xPubUnspentJson :: Network -> Json XPubUnspent
xPubUnspentJson net =
  marshalled "XPubUnspent" (object [field "unspent" (unspentJson net).schema, field "path" pathSchema]) net

-- | The summary of an extended public key: its balance and the last indices
-- used.
xPubSummaryJson :: Json XPubSummary
xPubSummaryJson =
  instances "XPubSummary" $
    object
      [ field "balance" . object $
          [ field "confirmed" word64Schema,
            field "unconfirmed" word64Schema,
            field "received" word64Schema,
            field "utxo" word64Schema
          ],
        field "indices" (object [field "change" word32Schema, field "external" word32Schema])
      ]

------------
-- Health --
------------

-- | A @text@ for people, which the checks of the health add to the JSON of
-- their type.
textField :: Field
textField = field "text" (described "What it says, for people; it may change between versions" string)

-- | A schema of a check with the @text@ that @\/health@ adds to it.
withText :: Schema -> Schema
withText = withFields [textField]

-- | The fields of a t'BlockHealth'.
blockHealthFields :: [Field]
blockHealthFields =
  [ field "headers" (nullable word32Schema),
    field "blocks" word32Schema,
    field "diff" (nullable (integerBetween (Just (negate maxHeight)) (Just maxHeight))),
    field "max" int32Schema,
    field "ok" boolean
  ]
  where
    maxHeight = toInteger (maxBound :: Word32)

-- | The fields of a t'TimeHealth'.
timeHealthFields :: [Field]
timeHealthFields = [field "age" int64Schema, field "max" int64Schema, field "ok" boolean]

-- | The fields of a t'MaxHealth'.
maxHealthFields :: [Field]
maxHealthFields = [field "count" int64Schema, field "max" int64Schema, field "ok" boolean]

-- | Whether the database keeps up with the headers of the node; @headers@
-- and @diff@ are @null@ while the best header is not known.
blockHealthJson :: Json BlockHealth
blockHealthJson = instances "BlockHealth" (object blockHealthFields)

-- | Whether something happened recently enough.
timeHealthJson :: Json TimeHealth
timeHealthJson = instances "TimeHealth" (object timeHealthFields)

-- | Whether there are few enough of something.
maxHealthJson :: Json MaxHealth
maxHealthJson = instances "MaxHealth" (object maxHealthFields)

-- | Whether RocksDB lets the writes through.
databaseWritesJson :: Json DatabaseWrites
databaseWritesJson = instances "DatabaseWrites" (enum ["flowing", "delayed", "stopped"])

-- | The state of the database; a number that RocksDB does not give is
-- @null@.
databaseHealthJson :: Json DatabaseHealth
databaseHealthJson =
  instances "DatabaseHealth" $
    object
      [ field "writes" (nullable databaseWritesJson.schema),
        field "pending-compaction-bytes" (nullable word64Schema),
        field "delayed-write-rate" (nullable word64Schema),
        field "running-compactions" (nullable word32Schema),
        field "running-flushes" (nullable word32Schema),
        field "immutable-memtables" (nullable word32Schema),
        field "size-bytes" (nullable word64Schema),
        field "live-data-bytes" (nullable word64Schema),
        field "background-errors" (nullable word64Schema),
        field "ok" boolean,
        textField
      ]

-- | How the store stands with the mempool of its node.
mempoolHealthJson :: Json MempoolHealth
mempoolHealthJson =
  instances "MempoolHealth" $
    object
      [ field "dirty" boolean,
        field "known" word32Schema,
        field "held" word32Schema,
        field "synced" boolean,
        field "primed" boolean,
        textField
      ]

-- | What a store saw of its requests to one part of its price service:
-- @up@ and @success-age@ are written exactly when @asked@ is true, and the
-- age of the last success is a number when @up@ is true, @null@ for never
-- when it is false.
priceServiceJson :: Json PriceService
priceServiceJson =
  instances "PriceService" $
    anyOf
      [ described "Not asked since the store started" (object [field "asked" (constant (Bool False))]),
        described "The last request succeeded, success-age seconds ago" $
          asked True int64Schema,
        described "The last request failed; the last success was success-age seconds ago, or never (null)" $
          asked False (nullable int64Schema)
      ]
  where
    asked up age =
      object [field "asked" (constant (Bool True)), field "up" (constant (Bool up)), field "success-age" age]

-- | How the store stands with its price service, the ticker and the
-- history. Reported only: it has no @ok@, and never fails the health.
priceHealthJson :: Json PriceHealth
priceHealthJson =
  instances "PriceHealth" $
    object [field "ticker" priceServiceJson.schema, field "history" priceServiceJson.schema, textField]

-- | How the store stands with its node: @stop@, the reason, is written
-- exactly when @following@ is false.
nodeHealthJson :: Json NodeHealth
nodeHealthJson =
  instances "NodeHealth" $
    anyOf
      [ described "The store follows its node" (shape (Bool True) []),
        described "The follower of the store has stopped, for the reason in stop" $
          shape (Bool False) [field "stop" string]
      ]
  where
    shape follows stop =
      object $
        [ field "rpc" boolean,
          field "zmq" boolean,
          field "synced" boolean,
          field "following" (constant follows)
        ]
          <> stop
          <> [field "embedded" boolean, field "ok" boolean, textField]

-- | The health of the store, as @\/health@ answers it. Each check carries a
-- @text@ there that its own JSON does not, so their schemas here have it.
healthCheckJson :: Json HealthCheck
healthCheckJson =
  instances "HealthCheck" $
    object
      [ field "blocks" (withText blockHealthJson.schema),
        field "last-block" (withText timeHealthJson.schema),
        field "last-tx" (withText timeHealthJson.schema),
        field "pending-txs" (withText maxHealthJson.schema),
        field "net" string,
        field "version" string,
        field "time" (described "The time of the check, as Haskell shows it: 2023-11-14 22:13:20 UTC" timeText),
        field "ok" boolean,
        textField,
        field "reorganising" (described "The store is reorganising its chain; not one of the checks" boolean),
        optionalField "node" nodeHealthJson.schema,
        optionalField "database" databaseHealthJson.schema,
        optionalField "mempool" mempoolHealthJson.schema,
        optionalField "prices" priceHealthJson.schema
      ]
  where
    -- 'show' of a 'Data.Time.UTCTime': a year of four digits at least,
    -- below zero with a minus, and fractions of a second if there are any
    timeText = matching timePattern string
    timePattern =
      P.perhaps (P.literal "-")
        <> P.times 4 Nothing P.digit
        <> P.literal "-"
        <> two
        <> P.literal "-"
        <> two
        <> P.literal " "
        <> two
        <> P.literal ":"
        <> two
        <> P.literal ":"
        <> two
        <> P.perhaps (P.literal "." <> P.oneOrMore P.digit)
        <> P.literal " UTC"
    two = P.times 2 (Just 2) P.digit

------------------
-- The database --
------------------

-- | How many files RocksDB keeps open at most: a number, or @unlimited@.
openFilesLimitJson :: Json OpenFilesLimit
openFilesLimitJson = instances "OpenFilesLimit" (anyOf [enum ["unlimited"], word64Schema])

-- | The block cache of the database.
dbBlockCacheJson :: Json DbBlockCache
dbBlockCacheJson =
  instances "DbBlockCache" $
    object
      [ field "capacity-bytes" (nullable word64Schema),
        field "usage-bytes" (nullable word64Schema),
        field "pinned-bytes" (nullable word64Schema),
        textField
      ]

-- | One column family of the database.
dbFamilyStatsJson :: Json DbFamilyStats
dbFamilyStatsJson =
  instances "DbFamilyStats" $
    object
      [ field "name" string,
        field "memtable-bytes" (nullable word64Schema),
        field "table-reader-bytes" (nullable word64Schema),
        field "immutable-memtables" (nullable word64Schema),
        field "pending-compaction-bytes" (nullable word64Schema),
        field "live-data-bytes" (nullable word64Schema),
        field "sst-file-bytes" (nullable word64Schema),
        field "files-per-level" (nullable (array word64Schema)),
        field "estimated-keys" (nullable word64Schema),
        textField
      ]

-- | The fields of a t'DbTotals': sums, of no fixed width, @null@ when a
-- column family lacks a part.
dbTotalsFields :: [Field]
dbTotalsFields =
  [ field k (nullable (integerBetween (Just 0) Nothing))
  | k <-
      [ "memtable-bytes",
        "table-reader-bytes",
        "immutable-memtables",
        "pending-compaction-bytes",
        "live-data-bytes",
        "sst-file-bytes",
        "table-files",
        "estimated-keys",
        "memory-bytes"
      ]
  ]

-- | The totals of the database over its column families, as their own
-- JSON writes them; in t'DbStats' they carry a @text@ too.
dbTotalsJson :: Json DbTotals
dbTotalsJson = instances "DbTotals" (object dbTotalsFields)

-- | The state of the database, as @\/dbstats@ answers it.
dbStatsJson :: Json DbStats
dbStatsJson =
  instances "DbStats" $
    object
      [ field "families" (array dbFamilyStatsJson.schema),
        field "total" (withText dbTotalsJson.schema),
        field "block-cache" dbBlockCacheJson.schema,
        field "running-compactions" (nullable word64Schema),
        field "running-flushes" (nullable word64Schema),
        field "write-stopped" (nullable boolean),
        field "delayed-write-rate-bytes-per-second" (nullable word64Schema),
        field "background-errors" (nullable word64Schema),
        field "open-files-limit" openFilesLimitJson.schema,
        textField
      ]

------------
-- Events --
------------

-- | An event of @\/events@: a new best block, or a transaction that entered
-- or left the mempool.
eventJson :: Json Event
eventJson =
  instances "Event" (object [field "type" (enum ["tx", "block"]), field "id" hashSchema])

-- | A command that a client sends over the WebSocket at @\/events@.
eventCommandJson :: Network -> Json EventCommand
eventCommandJson =
  marshalled "EventCommand" $
    anyOf
      [ described "Watch addresses, or stop watching them" $
          object [field "type" watch, field "addresses" (array addressSchema)],
        described "Watch the addresses of an extended public key, or stop watching them" $
          object
            [ field "type" watch,
              field "xpub" xPubSchema,
              field "derive" (enum ["legacy", "compat", "segwit"])
            ],
        described "Set the Bloom filter of the connection" $
          object
            [ field "type" (enum ["filterload"]),
              field "filter" (lengthBetween Nothing (Just (2 * maxBloomSize)) hexSchema),
              field "functions" (integerBetween (Just 0) (Just (toInteger maxHashFuncs))),
              field "tweak" word32Schema,
              field "flags" (integerBetween (Just 0) (Just 2))
            ],
        described "Add an element to the Bloom filter" $
          object
            [ field "type" (enum ["filteradd"]),
              field "data" (lengthBetween Nothing (Just (2 * maxFilterAddSize)) hexSchema)
            ],
        described "Remove the filter, hear of every transaction, or of none" $
          object [field "type" (enum ["filterclear", "all", "none"])]
      ]
  where
    watch = enum ["watch", "unwatch"]

------------
-- Errors --
------------

-- | An error of the API: its name and message, and the transactions that a
-- short number matches for @multiple-tx-index@.
exceptJson :: Json Except
exceptJson =
  instances "Except" $
    anyOf
      [ object
          [ field "error" . enum $
              [ "not-found-or-invalid-arg",
                "server-error",
                "bad-request",
                "user-error",
                "string-error",
                "server-timeout",
                "request-too-large",
                "behind-fleet"
              ],
            field "message" string
          ],
        object
          [ field "error" (enum ["multiple-tx-index"]),
            field "message" (enum ["Multiple txs match that index"]),
            field "txids" (array txHashSchema)
          ]
      ]

