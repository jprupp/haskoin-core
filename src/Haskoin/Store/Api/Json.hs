{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RequiredTypeArguments #-}
{-# LANGUAGE NoFieldSelectors #-}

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
-- = Why the encoders are those of "Haskoin.Store.Data"
--
-- The JSON of the store must not change by one byte. So every codec here is
-- made of the encoder ('Data.Aeson.toEncoding') and the parser
-- ('Data.Aeson.parseJSON') of its type, and only
-- the schema is written here, held to the encoder by a property test.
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
-- @allOf@, so the @total@ of @\/dbstats@, whose JSON adds a @text@ to that of
-- its type, has a schema of its own here.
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
-- Every address of a network has a text form there. The one exception is
-- the legacy form of Bitcoin Cash in @\/multiaddr@ without @cash_addr@,
-- where a P2SH32 or a token-aware address has no Base58 form: it is written
-- @null@ in a balance, and left out of an output (see
-- 'Haskoin.Store.Data.binfoAddressText'). The schemas say what the store
-- writes for its addresses, a string.
module Haskoin.Store.Api.Json
  ( -- * Pieces of schemas
    txHashSchema,
    blockHashSchema,
    hashSchema,
    hexSchema,
    addressSchema,
    xPubSchema,
    word32Schema,
    word64Schema,
    int32Schema,
    int64Schema,

    -- * Patterns of strings
    base58Pattern,
    addressPattern,
    derivationPathPattern,

    -- * Small values
    networked,
    txHashJson,

    -- * Wrappers of answers
    serialListJson,
    genericResultJson,
    rawResultJson,
    rawResultListJson,
    serialHexJson,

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
    healthJson,
    checkJson,
    serviceHealthJson,
    preparePhaseJson,
    preparationHealthJson,
    nodeHealthJson,
    blocksHealthJson,
    databaseWritesJson,
    databaseHealthJson,
    mempoolHealthJson,
    fleetHealthJson,
    priceServiceJson,
    priceHealthJson,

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
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial (..))
import Data.Foldable (toList)
import Data.Int (Int32, Int64)
import Data.Maybe (isJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Network.Bloom (maxBloomSize, maxFilterAddSize, maxHashFuncs)
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Network.Data (Network (..))
import Haskoin.Store.Data
  ( Balance,
    BlockData,
    BlockRef,
    BlocksHealth,
    Check,
    DatabaseHealth,
    DatabaseWrites,
    DbBlockCache,
    DbFamilyStats,
    DbStats,
    DbTotals,
    Event,
    EventCommand,
    Except,
    FleetHealth,
    GenericResult (..),
    Health,
    MempoolHealth,
    NodeHealth,
    OpenFilesLimit,
    PreparationHealth,
    PreparePhase,
    PriceHealth,
    PriceService,
    RawResult,
    RawResultList,
    SerialList (..),
    ServiceHealth,
    Spender,
    StoreInput,
    StoreOutput,
    TokenBalance,
    Transaction,
    TxRef,
    Unspent,
    XPubBal,
    XPubSummary,
    XPubUnspent,
  )
import Haskoin.Transaction (TxHash)
import Haskoin.Util (decodeHex, encodeHex)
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
    openObject,
    optionalField,
    string,
    withFields,
    withFormat,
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
tokenField :: Network n -> Schema -> [Field]
tokenField net s = [field "token" s | isJust net.cashAddrPrefix]

------------------
-- Small values --
------------------

-- | A codec of the 'Data.Aeson.ToJSON' and 'Data.Aeson.FromJSON' instances of a type, with its
-- schema, under the name given. 'aeson' of warpy, named for what it is here.
instances :: (A.ToJSON a, A.FromJSON a) => Text -> Schema -> Json a
instances = aeson

-- | A codec of the 'Data.Aeson.ToJSON' and 'Data.Aeson.FromJSON' instances of a type of a
-- network, under the name given. The network given fixes the type.
networked :: (A.ToJSON (f n), A.FromJSON (f n)) => Text -> Schema -> Network n -> Json (f n)
networked n s _ = aeson n s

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

-- | A value in its serialization, as a JSON string of hexadecimal: an item
-- of 'rawResultListJson', read one at a time.
serialHexJson :: (Serial a) => Text -> Json a
serialHexJson n =
  jsonOf
    n
    hexSchema
    (E.text . encodeHex . runPutS . serialize)
    (A.withText (T.unpack n) (maybe (fail "not hexadecimal") (either fail return . runGetS deserialize) . decodeHex))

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
blockDataJson :: (KnownNetwork n) => Network n -> Json (BlockData n)
blockDataJson net =
  networked "BlockData" schema net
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
storeInputJson :: (KnownNetwork n) => Network n -> Json (StoreInput n)
storeInputJson net =
  networked "StoreInput" schema net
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
storeOutputJson :: (KnownNetwork n) => Network n -> Json (StoreOutput n)
storeOutputJson net =
  networked "StoreOutput" schema net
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
transactionJson :: (KnownNetwork n) => Network n -> Json (Transaction n)
transactionJson net =
  networked "Transaction" schema net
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
balanceJson :: (KnownNetwork n) => Network n -> Json (Balance n)
balanceJson =
  networked "Balance" $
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
tokenBalanceJson :: (KnownNetwork n) => Network n -> Json (TokenBalance n)
tokenBalanceJson =
  networked "TokenBalance" $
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
unspentJson :: (KnownNetwork n) => Network n -> Json (Unspent n)
unspentJson net =
  networked "Unspent" schema net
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
xPubBalJson :: (KnownNetwork n) => Network n -> Json (XPubBal n)
xPubBalJson net =
  networked "XPubBal" (object [field "path" pathSchema, field "balance" (balanceJson net).schema]) net

-- | An unspent output of an address of an extended public key.
xPubUnspentJson :: (KnownNetwork n) => Network n -> Json (XPubUnspent n)
xPubUnspentJson net =
  networked "XPubUnspent" (object [field "unspent" (unspentJson net).schema, field "path" pathSchema]) net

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

-- | A @text@ for people, which every part of @\/dbstats@ has.
textField :: Field
textField = field "text" (described "What it says, for people; it may change between versions" string)

-- | A schema of a part of @\/dbstats@ with the @text@ that it adds to the
-- JSON of its type.
withText :: Schema -> Schema
withText = withFields [textField]

-- | The schema of a time as the health check writes it: ISO 8601 in UTC, to
-- the second, @2026-12-07T01:02:03Z@.
isoTimeSchema :: Schema
isoTimeSchema =
  withFormat "date-time" $
    matching
      ( P.times 4 Nothing P.digit
          <> P.literal "-"
          <> two
          <> P.literal "-"
          <> two
          <> P.literal "T"
          <> two
          <> P.literal ":"
          <> two
          <> P.literal ":"
          <> two
          <> P.literal "Z"
      )
      string
  where
    two = P.times 2 (Just 2) P.digit

-- | A whole number of seconds that may be negative, as an age is for a
-- header dated ahead of the clock.
secondsSchema :: Text -> Schema
secondsSchema d = described d int64Schema

-- | The answer of @\/health@: @ok@, @degraded@, @text@ and the list of checks.
healthJson :: Json Health
healthJson =
  instances "Health" . described healthRules $
    object
      [ field "ok" (described "Every check is ok, passing or degraded: 200 when true, 503 when not" boolean),
        field "degraded" (described "The server is ok and a check is degraded: someone should look" boolean),
        field "text" (described "What the checks found, for people: the state, then what fails or is degraded" string),
        field "checks" (array checkJson.schema)
      ]

-- | The rules that a client of @\/health@ can rely on, in the description of
-- its schema.
healthRules :: Text
healthRules =
  T.unwords
    [ "The health of the server: ok, degraded, a text for people, and a list of checks.",
      "A client ignores a check of a type that it does not know, and a field of data that it does not know:",
      "a later version may add checks and fields, and may drop checks.",
      "ok, degraded and text, at the root or in each check, are all that a monitor needs."
    ]

-- | One check of @\/health@: one shape for each type that this version
-- knows, with its data, and one for any other type, which a client
-- ignores. A check of a known type whose data does not fit its schema is
-- read as one of another type.
checkJson :: Json Check
checkJson =
  instances "Check" . described checkRules . anyOf $
    [ known "service" "What the server is, and when it answered; it passes" serviceHealthJson.schema,
      known "preparation" "What a server that is not ready yet is doing; it fails" preparationHealthJson.schema,
      known "node" "How the server stands with its node" nodeHealthJson.schema,
      known "blocks" "Whether the server has the recent blocks of its node" blocksHealthJson.schema,
      known "database" "Whether the database takes writes" databaseHealthJson.schema,
      known "mempool" "How the server stands with the mempool of its node; it never fails" mempoolHealthJson.schema,
      known "fleet" "How the server stands with the servers of its fleet" fleetHealthJson.schema,
      known "prices" "How the server stands with its price service; it never fails" priceHealthJson.schema,
      described "A check of a type that this version does not know: ignore its data" $
        shape (described "The type of the check" string) (openObject [])
    ]
  where
    known kind d s = described ("A check of type " <> kind <> ". " <> d) (shape (constant (String kind)) s)
    shape kind s =
      object
        [ field "type" kind,
          field "ok" (described "The check passes or is degraded; false when it fails" boolean),
          field "degraded" (described "The check is degraded: the server works and someone should look" boolean),
          field "text" (described "What the check found, for people; its words change between versions" string),
          field "data" (described "What the check found, for programs; fields may be added" s)
        ]

-- | The rules of a check, in the description of its schema.
checkRules :: Text
checkRules =
  T.unwords
    [ "One check: its type, how it came out, what it found for people, and its data.",
      "Three states: passing (ok true, degraded false), degraded (ok true, degraded true: it works,",
      "someone should look, and the health does not fail) and failing (ok false, degraded false).",
      "ok false with degraded true is read as failing."
    ]

-- | The data of a check of type @service@.
serviceHealthJson :: Json ServiceHealth
serviceHealthJson =
  instances "ServiceHealth" $
    openObject
      [ field "version" (described "The version of the server" string),
        field "net" (described "The name of its network: btc, bch, btctest..." string),
        field "time" (described "When it answered" isoTimeSchema)
      ]

-- | The phase of a server that is not ready yet.
preparePhaseJson :: Json PreparePhase
preparePhaseJson =
  instances "PreparePhase" $
    enum ["starting", "asking", "waiting-for-node", "waiting-for-download", "waiting-for-index", "bootstrap"]

-- | The data of a check of type @preparation@; a number is @null@ until the
-- node has said it.
preparationHealthJson :: Json PreparationHealth
preparationHealthJson =
  instances "PreparationHealth" $
    openObject
      [ field "phase" preparePhaseJson.schema,
        field "rpc" (described "The node answered its last call" boolean),
        field "synced" (described "The node was out of its initial block download at its last answer" boolean),
        field "headers" (described "The height of the node's best header" (nullable word32Schema)),
        field "blocks" (described "The height of the node's best block" (nullable word32Schema)),
        field "index" (described "The height of the node's index of coin statistics" (nullable word32Schema)),
        field "step" (described "The step of the bootstrap, in words" (nullable string)),
        field "problem" (described "Why the node did not answer, in words" (nullable string)),
        field "rebuild" (described "Why the database is built again, if it is" (nullable string))
      ]

-- | The data of a check of type @node@: @stop@, the reason, is a text
-- when the follower has stopped, and @checking@, the progress of the first
-- check of the chain, an object while that runs; @following@ is true
-- exactly when both are @null@.
nodeHealthJson :: Json NodeHealth
nodeHealthJson =
  instances "NodeHealth" $
    anyOf
      [ described "The server follows its node" (shape (Bool True) nullSchema nullSchema),
        described "The follower of the server has stopped, for the reason in stop" $
          shape (Bool False) string (nullable checkingSchema),
        described "The server makes the first check of its chain, a step of every start, and has not stopped" $
          shape (Bool False) nullSchema checkingSchema
      ]
  where
    checkingSchema =
      openObject
        [ field "done" (described "Blocks looked at" int64Schema),
          field "total" (described "Blocks to look at" int64Schema)
        ]
    shape follows stop checking =
      openObject
        [ field "rpc" (described "The node answers its JSON-RPC" boolean),
          field "zmq" (described "The subscription to the node's ZeroMQ messages is connected" boolean),
          field "synced" (described "The node is out of its initial block download" boolean),
          field "following" (constant follows),
          field "stop" stop,
          field "checking" checking,
          field "reorganising" (described "The server takes in a reorganisation of its node's chain; a fact" boolean)
        ]

-- | The data of a check of type @blocks@: @headers@ and @lag@ are @null@
-- while the best header of the node is not known.
blocksHealthJson :: Json BlocksHealth
blocksHealthJson =
  instances "BlocksHealth" $
    openObject
      [ field "headers" (described "The height of the node's best header" (nullable word32Schema)),
        field "blocks" (described "The height of the best block of the database" word32Schema),
        field "lag" (described "Blocks that the database is behind the best header" (nullable lagSchema)),
        field "max-lag" (described "Blocks that the database may be behind" word32Schema),
        field "age" (secondsSchema "Seconds since the best header came"),
        field
          "max-age"
          ( described
              "Seconds that the best header may be old; -1 for no limit"
              (integerBetween (Just (-1)) (Just (toInteger (maxBound :: Word64))))
          )
      ]
  where
    lagSchema = integerBetween (Just (negate maxHeight)) (Just maxHeight)
    maxHeight = toInteger (maxBound :: Word32)

-- | Whether RocksDB lets the writes through.
databaseWritesJson :: Json DatabaseWrites
databaseWritesJson = instances "DatabaseWrites" (enum ["flowing", "delayed", "stopped"])

-- | The data of a check of type @database@; a number that RocksDB does not
-- give is @null@.
databaseHealthJson :: Json DatabaseHealth
databaseHealthJson =
  instances "DatabaseHealth" $
    openObject
      [ field "writes" (nullable databaseWritesJson.schema),
        field "pending-compaction-bytes" (nullable word64Schema),
        field "delayed-write-rate" (nullable word64Schema),
        field "running-compactions" (nullable word32Schema),
        field "running-flushes" (nullable word32Schema),
        field "immutable-memtables" (nullable word32Schema),
        field "size-bytes" (nullable word64Schema),
        field "live-data-bytes" (nullable word64Schema),
        field "background-errors" (nullable word64Schema)
      ]

-- | The data of a check of type @mempool@.
mempoolHealthJson :: Json MempoolHealth
mempoolHealthJson =
  instances "MempoolHealth" $
    openObject
      [ field "synced" (described "The shared mempool holds the node's mempool as last read" boolean),
        field "primed" (described "The shared mempool has been synced once since the server started" boolean),
        field
          "restoring"
          ( described
              "A reorganisation took transactions out of the shared mempool, \
              \and the first whole reading of the node's mempool after it is not taken in yet"
              boolean
          ),
        field "dirty" (described "The server may have missed some, and reads the node's mempool again" boolean),
        field "known" (described "Transactions on their way to the shared mempool" word32Schema),
        field "held" (described "Transactions held: being offered, or waiting for a parent" word32Schema),
        field "pending" (described "Transactions asked of the node and not taken in yet" word32Schema),
        field "max-pending" (described "Pending transactions allowed before the check is degraded" word32Schema),
        field "age" (secondsSchema "Seconds since the newest transaction or the best header came"),
        field "max-age" (secondsSchema "Seconds allowed without either before the check is degraded")
      ]

-- | The data of a check of type @fleet@.
fleetHealthJson :: Json FleetHealth
fleetHealthJson =
  instances "FleetHealth" $
    openObject
      [ field "rebuilding" (described "The fleet's shared mempool is being rebuilt; a fact" boolean),
        field "keeper" (described "This server keeps the shared mempool and moves the fleet tip; a fact" boolean),
        field
          "conflict"
          (described "This server's node follows another chain than the keeper's next block; fails the check" boolean),
        field
          "behind"
          ( described
              "This server's node is two blocks or more behind the keeper's next block; fails the check"
              boolean
          )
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

-- | The data of a check of type @prices@: the ticker and the history.
priceHealthJson :: Json PriceHealth
priceHealthJson =
  instances "PriceHealth" $
    openObject [field "ticker" priceServiceJson.schema, field "history" priceServiceJson.schema]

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
eventCommandJson :: (KnownNetwork n) => Network n -> Json (EventCommand n)
eventCommandJson =
  networked "EventCommand" $
    anyOf
      [ described "Watch addresses, or stop watching them" $
          object [field "type" watch, field "addresses" (array addressSchema)],
        described "Watch the addresses of an extended public key, or stop watching them" $
          object
            [ field "type" watch,
              field "xpub" xPubSchema,
              field "derive" (enum ["legacy", "compat", "segwit", "taproot"])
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
                "behind-fleet",
                "key-exposure"
              ],
            field "message" string
          ],
        object
          [ field "error" (enum ["multiple-tx-index"]),
            field "message" (enum ["Multiple txs match that index"]),
            field "txids" (array txHashSchema)
          ]
      ]
