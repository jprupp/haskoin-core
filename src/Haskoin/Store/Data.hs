{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Data
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Data types of Haskoin Store: what it stores in its database and what its API
-- returns.
--
-- Most types have two encodings:
--
-- * binary ('Serial', 'Binary' and 'Serialize' instances), for the types that
--   the server keeps in its database and its caches, and only for those;
-- * JSON ('ToJSON' and 'FromJSON' instances), the encoding of the API;
--
-- The types that hold addresses or transactions take their network as a
-- type parameter @n@, and their JSON instances need @'KnownNetwork' n@: the
-- text of an address depends on the network. The Blockchain.info types that
-- t'BinfoMultiAddr' holds also have 'MarshalJSON' instances that take a
-- 'BinfoAddrForm', the form in which to write their addresses. Their plain
-- 'ToJSON' instances always write the network's own form (CashAddr on
-- Bitcoin Cash), never the legacy one.
--
-- The binary encoding is written once for each type, in its 'Serial'
-- instance, for any monad. The 'Serialize' instances of these types run
-- that code on a buffer directly, with 'putDirect' and 'getDirect' of
-- "Haskoin.Util.Direct", not through the builder of cereal; they give the
-- same bytes and the same errors. The smallest records, of two or three
-- fields, are only read that way. To write or read a record on its own,
-- use 'encodeSerial' and 'decodeSerial'. The 'Serial' methods are marked
-- @INLINEABLE@ so that GHC can compile them for those functions wherever
-- they are called.
--
-- Types whose names start with @Binfo@ belong to the API compatible with
-- Blockchain.info.
--
-- "Haskoin.Store.Api.Json" and "Haskoin.Store.Api.Json.Binfo" hold codecs
-- of warpy for the types that travel in JSON: these encoders and parsers,
-- unchanged, with a schema of each.
--
-- These types live in haskoin-core, apart from the server, so that clients
-- of the API can use them without depending on RocksDB, Redis or the
-- server, and so that the server and its clients share one version of the
-- types of the chain.
--
-- Values that refer to positions in the chain sort newest first: the binary
-- encoding of t'BlockRef' stores inverted heights and times, and mempool positions
-- sort before confirmed ones. That is the order in which wallets and explorers
-- want history, so database scans return it directly.
module Haskoin.Store.Data
  ( -- * Address Balances
    Balance (..),
    zeroBalance,
    nullBalance,

    -- * Tokens
    TokenBalance (..),
    scriptTokens,

    -- * Block Data
    BlockData (..),
    confirmed,

    -- * Transactions
    TxRef (..),
    TxData (..),
    txDataFee,
    isCoinbaseTx,
    Transaction (..),
    transactionData,
    toTransaction,
    toTransactionWithId,
    StoreInput (..),
    isCoinbase,
    StoreOutput (..),
    Prev (..),
    Spender (..),
    BlockRef (..),
    UnixTime,

    -- * Unspent Outputs
    Unspent (..),

    -- * Extended Public Keys
    XPubSpec (..),
    XPubBal (..),
    XPubUnspent (..),
    XPubSummary (..),
    DeriveType (..),
    textToDeriveType,
    deriveTypeToText,

    -- * Other Data
    TxId (..),
    GenericResult (..),
    SerialList (..),
    RawResult (..),
    RawResultList (..),

    -- * Health
    Health (..),
    healthOf,
    CheckStatus (..),
    Check (..),
    Detail (..),
    checkType,
    ServiceHealth (..),
    serviceCheck,
    PreparationHealth (..),
    PreparePhase (..),
    preparationCheck,
    NodeHealth (..),
    following,
    checkingText,
    checkDueText,
    nodeCheck,
    BlocksHealth (..),
    blocksLag,
    blocksCheck,
    DatabaseWrites (..),
    DatabaseHealth (..),
    databaseCheck,
    MempoolHealth (..),
    mempoolCheck,
    FleetHealth (..),
    fleetCheck,
    PriceHealth (..),
    PriceService (..),
    priceUnavailable,
    pricesCheck,

    -- * Database statistics
    DbStats (..),
    DbFamilyStats (..),
    DbBlockCache (..),
    OpenFilesLimit (..),
    DbTotals (..),
    dbTotals,
    dbStatsText,
    familyText,
    blockCacheText,
    totalsText,
    Event (..),
    EventCommand (..),
    Except (..),

    -- * Blockchain.info API
    BinfoInfo (..),
    BinfoHeight (..),
    parseBinfoHeight,
    BinfoBlockId (..),
    parseBinfoBlockId,
    BinfoTxId (..),
    parseBinfoTxId,
    encodeBinfoTxId,
    BinfoFilter (..),
    parseBinfoFilter,
    BinfoMultiAddr (..),
    BinfoAddrForm (..),
    binfoAddrForm,
    binfoAddressText,
    BinfoShortBal (..),
    BinfoBalance (..),
    toBinfoAddrs,
    BinfoRawAddr (..),
    BinfoAddr (..),
    parseBinfoAddr,
    BinfoWallet (..),
    BinfoUnspent (..),
    binfoHexValue,
    BinfoUnspents (..),
    BinfoBlock (..),
    binfoBlockHead,
    binfoBlockWithTxs,
    BinfoTx (..),
    toBinfoTx,
    toBinfoTxSimple,
    BinfoTxInput (..),
    BinfoTxOutput (..),
    BinfoSpender (..),
    BinfoXPubPath (..),
    BinfoBlockInfo (..),
    toBinfoBlockInfo,
    BinfoSymbol (..),
    BinfoTicker (..),
    BinfoRate (..),
    BinfoHistory (..),
    toBinfoHistory,
    BinfoDate (..),
    parseBinfoDate,
    BinfoHeader (..),
    BinfoMempool (..),
  )
where

import Control.Applicative ((<|>))
import Control.DeepSeq (NFData)
import Control.Exception (Exception)
import Control.Monad (join, mzero, unless, when)
import Data.Aeson
  ( FromJSON (..),
    ToJSON (..),
    Value (..),
    (.!=),
    (.:),
    (.:?),
    (.=),
  )
import Data.Aeson qualified as A
import Data.Aeson.Encoding qualified as A
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Aeson.Types (Pair, Parser, parseMaybe)
import Data.Binary (Binary (get, put))
import Data.Bits (Bits (..))
import Data.Bool (bool)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Default (Default (..))
import Data.Foldable (find, toList)
import Data.Function (on)
import Data.HashMap.Strict (HashMap)
import Data.HashMap.Strict qualified as HashMap
import Data.HashSet (HashSet)
import Data.HashSet qualified as HashSet
import Data.Hashable (Hashable (hashWithSalt))
import Data.Int (Int32, Int64)
import Data.IntMap qualified as IntMap
import Data.IntMap.Strict (IntMap)
import Data.Maybe
  ( catMaybes,
    fromMaybe,
    isJust,
    isNothing,
    maybeToList,
  )
import Data.Ord qualified as Ord
import Data.Proxy (Proxy (..))
import Data.Sequence qualified as Seq
import Data.Serialize (Serialize (..))
import Data.String.Conversions (cs)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as T
import Data.Time.Calendar (Day (ModifiedJulianDay), toGregorian)
import Data.Time.Clock (UTCTime)
import Data.Time.Clock.POSIX
  ( posixSecondsToUTCTime,
    utcTimeToPOSIXSeconds,
  )
import Data.Time.Format
  ( defaultTimeLocale,
    formatTime,
    parseTimeM,
  )
import Data.Word (Word32, Word64)
import GHC.Generics (Generic)
import GHC.Records (HasField (..))
import Haskoin
import Haskoin.Util.Direct (getDirect, putDirect)
-- The fields of the records of the API, which record wildcards bind, have
-- the names of these functions.
import Prelude hiding (head, last, max, min, sequence)

-- | Type of the addresses derived from an extended public key.
--
-- An extended public key does not say which kind its wallet uses, so a
-- request names it. Each kind is the address function of a standard of
-- wallets, from the child key at @m\/0\/i@ and @m\/1\/i@ of the key.
-- The binary form is one byte, the tag of the kind (0 to 3): a store keys
-- its cache by the hash of the key and of this byte, so a tag, once given,
-- is never given to another kind.
data DeriveType
  = -- | legacy pay-to-public-key-hash addresses (@legacy@; @normal@
    -- is read as the same), as BIP 44 wallets use
    DeriveNormal
  | -- | pay-to-witness-public-key-hash nested in pay-to-script-hash
    -- (@compat@), as BIP 49 wallets use
    DeriveP2SH
  | -- | native pay-to-witness-public-key-hash (@segwit@), as BIP 84
    -- wallets use
    DeriveP2WPKH
  | -- | Taproot key path addresses of a single key (@taproot@), as BIP 86
    -- wallets use: the output key is the child key tweaked with no script
    -- tree ('Haskoin.Crypto.Keys.Extended.xPubTaprootAddr')
    DeriveP2TR
  deriving (Show, Eq, Enum, Bounded, Generic, NFData)

-- | Parse a derivation type from @legacy@, @compat@, @segwit@ or @taproot@.
--
-- @normal@ is read as @legacy@ too.
textToDeriveType :: Text -> Maybe DeriveType
textToDeriveType "legacy" = Just DeriveNormal
textToDeriveType "normal" = Just DeriveNormal
textToDeriveType "compat" = Just DeriveP2SH
textToDeriveType "segwit" = Just DeriveP2WPKH
textToDeriveType "taproot" = Just DeriveP2TR
textToDeriveType _ = Nothing

-- | Text form of a derivation type: @legacy@, @compat@, @segwit@ or
-- @taproot@.
--
-- Clients never send the default type, legacy, in a request.
deriveTypeToText :: DeriveType -> Text
deriveTypeToText DeriveNormal = "legacy"
deriveTypeToText DeriveP2SH = "compat"
deriveTypeToText DeriveP2WPKH = "segwit"
deriveTypeToText DeriveP2TR = "taproot"

instance Serial DeriveType where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize DeriveNormal = putWord8 0x00
  serialize DeriveP2SH = putWord8 0x01
  serialize DeriveP2WPKH = putWord8 0x02
  serialize DeriveP2TR = putWord8 0x03

  deserialize =
    getWord8 >>= \case
      0x00 -> return DeriveNormal
      0x01 -> return DeriveP2SH
      0x02 -> return DeriveP2WPKH
      0x03 -> return DeriveP2TR
      x -> fail ("Unknown derivation type: " <> show x)

instance Binary DeriveType where
  put = serialize
  get = deserialize

instance Serialize DeriveType where
  put = serialize
  get = deserialize

instance Default DeriveType where
  def = DeriveNormal

-- | Extended public key with the type of the addresses to derive from it.
data XPubSpec = XPubSpec
  { -- | the extended public key
    key :: !XPubKey,
    -- | type of addresses to derive
    deriv :: !DeriveType
  }
  deriving (Show, Eq, Generic, NFData)

instance Hashable XPubSpec where
  hashWithSalt i = hashWithSalt i . (.key.key)

instance Serial XPubSpec where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize XPubSpec {key = k, deriv = t} = do
    putWord8 k.depth
    serialize k.parent
    putWord32be k.index
    serialize k.chain
    putByteString k.key.get
    serialize t
  deserialize = do
    depth <- getWord8
    parent <- deserialize
    index <- getWord32be
    chain <- deserialize
    -- The internal form of libsecp256k1, as the key was stored; pubKey
    -- checks that it is one
    key <- maybe (fail "XPubSpec: not a public key") return . pubKey =<< getByteString 64
    deriv <- deserialize
    return XPubSpec {key = XPubKey {..}, deriv}

instance Serialize XPubSpec where
  put x = putDirect (serialize x)
  get = getDirect deserialize

instance Binary XPubSpec where
  put = serialize
  get = deserialize

-- | Seconds since the Unix epoch.
type UnixTime = Word64

-- | Binary such that ordering is inverted.
putUnixTime :: (MonadPut m) => Word64 -> m ()
putUnixTime w = putWord64be $ maxBound - w
{-# INLINE putUnixTime #-}

-- | Inverse of 'putUnixTime'.
getUnixTime :: (MonadGet m) => m Word64
getUnixTime = (maxBound -) <$> getWord64be
{-# INLINE getUnixTime #-}

-- | Reference to a block where a transaction is stored.
data BlockRef
  = BlockRef
      { -- | block height in the chain
        height :: !BlockHeight,
        -- | position of transaction within the block
        position :: !Word32
      }
  | -- | the transaction is in the mempool
    MemRef
      { -- | time it entered the mempool
        timestamp :: !UnixTime
      }
  deriving (Show, Read, Eq, Ord, Generic, Hashable, NFData)

-- | Serial entities will sort in reverse order.
instance Serial BlockRef where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize MemRef {timestamp = t} = do
    putWord8 0x00
    putUnixTime t
  serialize BlockRef {height = h, position = p} = do
    putWord8 0x01
    putWord32be (maxBound - h)
    putWord32be (maxBound - p)
  deserialize =
    getWord8 >>= \case
      0x00 -> getmemref
      0x01 -> getblockref
      _ -> fail "Cannot decode BlockRef"
    where
      getmemref = do
        MemRef <$> getUnixTime
      getblockref = do
        h <- (maxBound -) <$> getWord32be
        p <- (maxBound -) <$> getWord32be
        return BlockRef {height = h, position = p}

instance Serialize BlockRef where
  put = serialize
  get = getDirect deserialize

instance Binary BlockRef where
  put = serialize
  get = deserialize

-- | Whether a position is in a block rather than in the mempool.
confirmed :: BlockRef -> Bool
confirmed BlockRef {} = True
confirmed MemRef {} = False

instance ToJSON BlockRef where
  toJSON BlockRef {height = h, position = p} =
    A.object
      [ "height" .= h,
        "position" .= p
      ]
  toJSON MemRef {timestamp = t} =
    A.object ["mempool" .= t]
  toEncoding BlockRef {height = h, position = p} =
    A.pairs $
      mconcat
        [ "height" `A.pair` A.word32 h,
          "position" `A.pair` A.word32 p
        ]
  toEncoding MemRef {timestamp = t} =
    A.pairs $ "mempool" `A.pair` A.word64 t

instance FromJSON BlockRef where
  parseJSON =
    A.withObject "BlockRef" $ \o ->
      b o <|> m o <|> fail "Expected height and position, or mempool"
    where
      b o = do
        height <- o .: "height"
        position <- o .: "position"
        return BlockRef {..}
      m o =
        MemRef <$> o .: "mempool"

-- | Transaction in relation to an address.
data TxRef = TxRef
  { -- | block information
    block :: !BlockRef,
    -- | transaction hash
    txid :: !TxHash
  }
  deriving (Show, Eq, Ord, Generic, Hashable, NFData)

instance Serial TxRef where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize (TxRef b h) = do
    serialize b
    serialize h

  deserialize =
    TxRef <$> deserialize <*> deserialize

instance Binary TxRef where
  put = serialize
  get = deserialize

instance Serialize TxRef where
  put = serialize
  get = getDirect deserialize

instance ToJSON TxRef where
  toJSON x =
    A.object
      [ "txid" .= x.txid,
        "block" .= x.block
      ]
  toEncoding btx =
    A.pairs $
      mconcat
        [ "txid" `A.pair` toEncoding btx.txid,
          "block" `A.pair` toEncoding btx.block
        ]

instance FromJSON TxRef where
  parseJSON =
    A.withObject "TxRef" $ \o -> do
      txid <- o .: "txid"
      block <- o .: "block"
      return TxRef {..}

-- | Address balance information.
data Balance (n :: Net) = Balance
  { -- | address balance
    address :: !(Address n),
    -- | confirmed balance
    confirmed :: !Satoshi,
    -- | unconfirmed balance
    unconfirmed :: !Satoshi,
    -- | number of unspent outputs
    utxo :: !Word64,
    -- | number of transactions
    txs :: !Word64,
    -- | total amount from all outputs in this address, including unconfirmed
    -- and spent ones
    received :: !Satoshi
  }
  deriving (Show, Read, Eq, Ord, Generic, Hashable, NFData)

instance (KnownNetwork n) => Serial (Balance n) where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize b = do
    serialize b.address
    putWord64be b.confirmed.get
    putWord64be b.unconfirmed.get
    putWord64be b.utxo
    putWord64be b.txs
    putWord64be b.received.get

  deserialize = do
    address <- deserialize
    conf <- Satoshi <$> getWord64be
    unconfirmed <- Satoshi <$> getWord64be
    utxo <- getWord64be
    txs <- getWord64be
    received <- Satoshi <$> getWord64be
    return Balance {confirmed = conf, ..}

instance (KnownNetwork n) => Binary (Balance n) where
  put = serialize
  get = deserialize

instance (KnownNetwork n) => Serialize (Balance n) where
  put x = putDirect (serialize x)
  get = getDirect deserialize

-- | Balance of an address that was never used.
zeroBalance :: Address n -> Balance n
zeroBalance a =
  Balance
    { address = a,
      confirmed = Satoshi 0,
      unconfirmed = Satoshi 0,
      utxo = 0,
      txs = 0,
      received = Satoshi 0
    }

-- | Whether a balance is that of an address that was never used.
nullBalance :: Balance n -> Bool
nullBalance
  Balance
    { confirmed = Satoshi 0,
      unconfirmed = Satoshi 0,
      utxo = 0,
      txs = 0,
      received = Satoshi 0
    } = True
nullBalance _ = False

-- | The tokens of one category that an address holds (CashTokens, on
-- Bitcoin Cash).
--
-- It is the counterpart of t'Balance' for the tokens of a category:
-- @confirmedTokens@ plus @unconfirmedTokens@ is the fungible amount the
-- address holds now, counting the mempool, as in t'Balance'. The amounts are
-- in tokens of the category, not in satoshis; the coins of the same outputs
-- are in the address's t'Balance', as those of any output.
--
-- The fields have names of their own, not those of t'Balance': a record
-- update that names only fields that both types have would be ambiguous,
-- and code that updates a t'Balance' would stop compiling. The JSON keys
-- are those of t'Balance'.
--
-- The amounts are written as strings in JSON, as in
-- t'TokenData': a category can have up to
-- 'maxTokenAmount' tokens, more than a JSON number holds exactly in many
-- languages.
--
-- The parser reads them back exactly as they are written: decimal digits
-- and nothing else. The amounts held, confirmed and unconfirmed, are at
-- most 'maxTokenAmount', the whole supply that CashTokens allows a
-- category; the amount received counts tokens again each time they come
-- back to the address, so it can pass what 64 bits hold: haskoin-store
-- keeps it exact up to 2^64 - 1 and stops it there, so from then on it is
-- a lower bound of the true sum (\"at least this much\"), never a number
-- that wrapped around.
data TokenBalance (n :: Net) = TokenBalance
  { -- | address that holds the tokens
    address :: !(Address n),
    -- | category of the tokens
    category :: !TxHash,
    -- | fungible tokens in outputs in blocks that are not being spent
    confirmedTokens :: !TokenAmount,
    -- | fungible tokens that the mempool adds, as in t'Balance'
    unconfirmedTokens :: !TokenAmount,
    -- | number of non-fungible tokens, counting the mempool
    nfts :: !Word64,
    -- | number of unspent outputs that hold tokens of the category, counting
    -- the mempool
    tokenUtxo :: !Word64,
    -- | number of transactions that moved tokens of the category to or from
    -- the address, counting the mempool
    tokenTxs :: !Word64,
    -- | fungible tokens of the category that all the outputs of the address
    -- ever received, counting the mempool and spent outputs
    receivedTokens :: !TokenAmount
  }
  deriving (Show, Read, Eq, Ord, Generic, Hashable, NFData)

instance (KnownNetwork n) => Serial (TokenBalance n) where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize b = do
    serialize b.address
    serialize b.category
    putWord64be b.confirmedTokens.get
    putWord64be b.unconfirmedTokens.get
    putWord64be b.nfts
    putWord64be b.tokenUtxo
    putWord64be b.tokenTxs
    putWord64be b.receivedTokens.get

  deserialize = do
    address <- deserialize
    category <- deserialize
    confirmedTokens <- TokenAmount <$> getWord64be
    unconfirmedTokens <- TokenAmount <$> getWord64be
    nfts <- getWord64be
    tokenUtxo <- getWord64be
    tokenTxs <- getWord64be
    receivedTokens <- TokenAmount <$> getWord64be
    return TokenBalance {..}

instance (KnownNetwork n) => Binary (TokenBalance n) where
  put = serialize
  get = deserialize

instance (KnownNetwork n) => Serialize (TokenBalance n) where
  put x = putDirect (serialize x)
  get = getDirect deserialize

instance (KnownNetwork n) => ToJSON (TokenBalance n) where
  toJSON b =
    A.object
      [ "address" .= toJSON b.address,
        "category" .= b.category,
        "confirmed" .= show b.confirmedTokens.get,
        "unconfirmed" .= show b.unconfirmedTokens.get,
        "nfts" .= b.nfts,
        "utxo" .= b.tokenUtxo,
        "txs" .= b.tokenTxs,
        "received" .= show b.receivedTokens.get
      ]

  toEncoding b =
    A.pairs $
      mconcat
        [ "address" `A.pair` toEncoding b.address,
          "category" `A.pair` toEncoding b.category,
          "confirmed" `A.pair` A.string (show b.confirmedTokens.get),
          "unconfirmed" `A.pair` A.string (show b.unconfirmedTokens.get),
          "nfts" `A.pair` A.word64 b.nfts,
          "utxo" `A.pair` A.word64 b.tokenUtxo,
          "txs" `A.pair` A.word64 b.tokenTxs,
          "received" `A.pair` A.string (show b.receivedTokens.get)
        ]

instance (KnownNetwork n) => FromJSON (TokenBalance n) where
  parseJSON =
    A.withObject "TokenBalance" $ \o -> do
      address <- o .: "address" >>= parseJSON
      category <- o .: "category"
      confirmedTokens <- o .: "confirmed" >>= held
      unconfirmedTokens <- o .: "unconfirmed" >>= held
      nfts <- o .: "nfts"
      tokenUtxo <- o .: "utxo"
      tokenTxs <- o .: "txs"
      receivedTokens <- o .: "received" >>= count
      return TokenBalance {..}
    where
      -- what an address holds of a category is at most its whole supply,
      -- which CashTokens bounds by 'maxTokenAmount'
      held =
        maybe (fail "Not a token amount up to 9223372036854775807") return
          . fmap TokenAmount
          . countText maxTokenAmount.get
      -- what it ever received counts tokens again each time they come
      -- back, and has only the bound of its type
      count = maybe (fail "Not a count of tokens of 64 bits") return . fmap TokenAmount . countText maxBound

-- | The tokens that the script field of an output holds (CashTokens), on the
-- Bitcoin Cash networks.
--
-- The tokens are not a field of their own in t'StoreOutput', t'StoreInput'
-- or t'Unspent': they are written at the front of the script field, which
-- these types carry already, so they are read from it whenever they are
-- needed. The JSON of these types has them in a @token@ field.
--
-- 'Nothing' on the other networks, where the byte 0xef that starts a token
-- prefix is only an undefined opcode, and for a script field whose prefix is
-- not valid, which consensus keeps out of the chain.
scriptTokens :: (KnownNetwork n) => proxy n -> ByteString -> Maybe TokenData
scriptTokens p script
  | isJust (networkOf p).cashAddrPrefix = either (const Nothing) fst (splitTokenData script)
  | otherwise = Nothing

-- | The @token@ field of the JSON of an output: on the Bitcoin Cash networks
-- only, so that the JSON of the other networks has no such field, and @null@
-- for an output without tokens.
tokenPairs :: (KnownNetwork n) => proxy n -> ByteString -> [Pair]
tokenPairs p script
  | isJust (networkOf p).cashAddrPrefix = ["token" .= scriptTokens p script]
  | otherwise = []

-- | 'tokenPairs' as an encoding.
tokenSeries :: (KnownNetwork n) => proxy n -> ByteString -> A.Series
tokenSeries p script
  | isJust (networkOf p).cashAddrPrefix = "token" `A.pair` toEncoding (scriptTokens p script)
  | otherwise = mempty

instance (KnownNetwork n) => ToJSON (Balance n) where
  toJSON b =
    A.object
      [ "address" .= toJSON b.address,
        "confirmed" .= b.confirmed,
        "unconfirmed" .= b.unconfirmed,
        "utxo" .= b.utxo,
        "txs" .= b.txs,
        "received" .= b.received
      ]

  toEncoding b =
    A.pairs $
      mconcat
        [ "address" `A.pair` toEncoding b.address,
          "confirmed" `A.pair` A.word64 b.confirmed.get,
          "unconfirmed" `A.pair` A.word64 b.unconfirmed.get,
          "utxo" `A.pair` A.word64 b.utxo,
          "txs" `A.pair` A.word64 b.txs,
          "received" `A.pair` A.word64 b.received.get
        ]

instance (KnownNetwork n) => FromJSON (Balance n) where
  parseJSON =
    A.withObject "Balance" $ \o -> do
      conf <- o .: "confirmed"
      unconfirmed <- o .: "unconfirmed"
      utxo <- o .: "utxo"
      txs <- o .: "txs"
      received <- o .: "received"
      address <- parseJSON =<< o .: "address"
      return Balance {confirmed = conf, ..}

-- | Unspent output.
data Unspent (n :: Net) = Unspent
  { -- | position of the transaction that created it
    block :: !BlockRef,
    -- | the output
    outpoint :: !OutPoint,
    -- | amount in satoshi
    value :: !Satoshi,
    -- | output script
    script :: !ByteString,
    -- | address of the output script, if it has one
    address :: !(Maybe (Address n))
  }
  deriving (Show, Eq, Ord, Generic, Hashable, NFData)

instance (KnownNetwork n) => Serial (Unspent n) where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize u = do
    serialize u.block
    serialize u.outpoint
    putWord64be u.value.get
    putLengthBytes u.script
    putMaybe serialize u.address

  deserialize = do
    block <- deserialize
    outpoint <- deserialize
    value <- Satoshi <$> getWord64be
    script <- getLengthBytes
    address <- getMaybe deserialize
    return Unspent {..}

instance (KnownNetwork n) => Binary (Unspent n) where
  put = serialize
  get = deserialize

instance (KnownNetwork n) => Serialize (Unspent n) where
  put x = putDirect (serialize x)
  get = getDirect deserialize

instance Coin (Unspent n) where
  coinValue = (.value)
  coinInputKind = scriptInputKind . (.script)

-- | Kind of the input that spends an output with this script, for fee
-- estimation. It is read from the shape of the script bytes, without
-- parsing public keys. A script hash or witness script hash does not tell
-- what it hides, so it is taken for the most common case: a nested witness
-- public key hash, or a one-of-one witness multisig. Any other script
-- counts as a public key hash.
scriptInputKind :: ByteString -> InputKind
scriptInputKind s
  | len == 25 && B.take 3 s == B.pack [0x76, 0xa9, 0x14] && B.drop 23 s == B.pack [0x88, 0xac] =
      InputPKHash
  | len == 23 && B.take 2 s == B.pack [0xa9, 0x14] && B.last s == 0x87 =
      InputNestedWitnessPKHash
  | len == 22 && B.take 2 s == B.pack [0x00, 0x14] =
      InputWitnessPKHash
  | len == 34 && B.take 2 s == B.pack [0x00, 0x20] =
      InputWitnessMulSig 1 1
  | len == 34 && B.take 2 s == B.pack [0x51, 0x20] =
      InputTaproot
  | (len == 35 && B.head s == 0x21 || len == 67 && B.head s == 0x41) && B.last s == 0xac =
      InputPK
  | Right (Script ops) <- runGetS deserialize s,
    Just (m, n) <- multisig ops =
      InputMulSig m n
  | otherwise =
      InputPKHash
  where
    len = B.length s
    multisig (op_m : rest)
      | Just m <- op_int op_m,
        (op_n : [OP_CHECKMULTISIG]) <- drop (length rest - 2) rest,
        Just n <- op_int op_n,
        keys <- take (length rest - 2) rest,
        length keys == n,
        all is_key keys,
        m >= 1,
        m <= n =
          Just (m, n)
    multisig _ = Nothing
    -- OP_1 to OP_16, or a one-byte push for counts above 16
    op_int op = case scriptOpToInt op of
      Right i -> Just i
      Left _ -> case pushOpData op of
        Just b | B.length b == 1 -> Just (fromIntegral (B.head b))
        _ -> Nothing
    is_key op = case pushOpData op of
      Just k -> B.length k == 33 || B.length k == 65
      Nothing -> False

instance (KnownNetwork n) => ToJSON (Unspent n) where
  toJSON u =
    A.object $
      [ "address" .= fmap toJSON u.address,
        "block" .= u.block,
        "txid" .= u.outpoint.hash,
        "index" .= u.outpoint.index,
        "pkscript" .= encodeHex u.script,
        "value" .= u.value
      ]
        <> tokenPairs (Proxy @n) u.script

  toEncoding u =
    A.pairs $
      mconcat
        [ "address" `A.pair` maybe A.null_ toEncoding u.address,
          "block" `A.pair` toEncoding u.block,
          "txid" `A.pair` toEncoding u.outpoint.hash,
          "index" `A.pair` A.word32 u.outpoint.index,
          "pkscript" `A.pair` hexEncoding (B.fromStrict u.script),
          "value" `A.pair` A.word64 u.value.get,
          tokenSeries (Proxy @n) u.script
        ]

instance (KnownNetwork n) => FromJSON (Unspent n) where
  parseJSON =
    A.withObject "Unspent" $ \o -> do
      block <- o .: "block"
      hash <- o .: "txid"
      index <- o .: "index"
      value <- o .: "value"
      script <- o .: "pkscript" >>= jsonHex
      address <-
        o .: "address"
          >>= maybe (return Nothing) (fmap Just . parseJSON)
      return Unspent {outpoint = OutPoint {..}, ..}

-- | Database value for a block entry.
data BlockData (n :: Net) = BlockData
  { -- | height of the block in the chain
    height :: !BlockHeight,
    -- | is this block in the main chain?
    main :: !Bool,
    -- | accumulated work in that block
    work :: !Integer,
    -- | block header
    header :: !BlockHeader,
    -- | size of the block including witnesses
    size :: !Word32,
    -- | weight of this block; 0 on a network without SegWit
    weight :: !Word32,
    -- | block transactions
    txs :: ![TxHash],
    -- | sum of all transaction outputs
    outputs :: !Satoshi,
    -- | sum of all transaction fee
    fee :: !Satoshi,
    -- | block subsidy
    subsidy :: !Satoshi
  }
  deriving (Show, Read, Eq, Ord, Generic, Hashable, NFData)

instance Serial (BlockData n) where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize b = do
    putWord32be b.height
    serialize b.main
    putInteger b.work
    serialize b.header
    putWord32be b.size
    putWord32be b.weight
    putList serialize b.txs
    putWord64be b.outputs.get
    putWord64be b.fee.get
    putWord64be b.subsidy.get

  deserialize = do
    height <- getWord32be
    main <- deserialize
    work <- getInteger
    header <- deserialize
    size <- getWord32be
    weight <- getWord32be
    txs <- getList deserialize
    outputs <- Satoshi <$> getWord64be
    fee <- Satoshi <$> getWord64be
    subsidy <- Satoshi <$> getWord64be
    return BlockData {..}

instance Serialize (BlockData n) where
  put x = putDirect (serialize x)
  get = getDirect deserialize

instance Binary (BlockData n) where
  put = serialize
  get = deserialize

instance FromJSON (BlockData n) where
  parseJSON =
    A.withObject "BlockData" $ \o -> do
      height <- o .: "height"
      main <- o .: "mainchain"
      prev <- o .: "previous"
      timestamp <- o .: "time"
      version <- o .: "version"
      bits <- o .: "bits"
      nonce <- o .: "nonce"
      size <- o .: "size"
      txs <- o .: "tx"
      TxHash merkle <- o .: "merkle"
      subsidy <- o .: "subsidy"
      fee <- o .: "fees"
      outputs <- o .: "outputs"
      work <- o .: "work"
      -- only a network with SegWit has a weight in its JSON, and a block of
      -- another holds 0 ('BlockData' @weight@)
      weight <- o .:? "weight" .!= 0
      return BlockData {header = BlockHeader {..}, ..}

instance (KnownNetwork n) => ToJSON (BlockData n) where
  toJSON b =
    A.object $
      [ "hash" .= headerHash b.header,
        "height" .= b.height,
        "mainchain" .= b.main,
        "previous" .= b.header.prev,
        "time" .= b.header.timestamp,
        "version" .= b.header.version,
        "bits" .= b.header.bits,
        "nonce" .= b.header.nonce,
        "size" .= b.size,
        "tx" .= b.txs,
        "merkle" .= TxHash b.header.merkle,
        "subsidy" .= b.subsidy,
        "fees" .= b.fee,
        "outputs" .= b.outputs,
        "work" .= b.work
      ]
        <> ["weight" .= b.weight | (network @n).segWit]

  toEncoding b =
    A.pairs $
      mconcat
        [ "hash" `A.pair` toEncoding (headerHash b.header),
          "height" `A.pair` A.word32 b.height,
          "mainchain" `A.pair` A.bool b.main,
          "previous" `A.pair` toEncoding b.header.prev,
          "time" `A.pair` A.word32 b.header.timestamp,
          "version" `A.pair` A.word32 b.header.version,
          "bits" `A.pair` A.word32 b.header.bits,
          "nonce" `A.pair` A.word32 b.header.nonce,
          "size" `A.pair` A.word32 b.size,
          "tx" `A.pair` A.list toEncoding b.txs,
          "merkle" `A.pair` toEncoding (TxHash b.header.merkle),
          "subsidy" `A.pair` A.word64 b.subsidy.get,
          "fees" `A.pair` A.word64 b.fee.get,
          "outputs" `A.pair` A.word64 b.outputs.get,
          "work" `A.pair` A.integer b.work,
          bool mempty ("weight" `A.pair` A.word32 b.weight) (network @n).segWit
        ]

-- | Transaction input with information about the output it spends.
data StoreInput (n :: Net)
  = -- | input of a coinbase transaction
    StoreCoinbase
      { -- | null outpoint
        outpoint :: !OutPoint,
        -- | sequence number
        sequence :: !Sequence,
        -- | coinbase data
        script :: !ByteString,
        -- | witness stack
        witness :: !WitnessStack
      }
  | -- | input that spends an output
    StoreInput
      { -- | output spent
        outpoint :: !OutPoint,
        -- | sequence number
        sequence :: !Sequence,
        -- | input script
        script :: !ByteString,
        -- | script of the output spent
        pkscript :: !ByteString,
        -- | amount of the output spent, in satoshi
        value :: !Satoshi,
        -- | witness stack
        witness :: !WitnessStack,
        -- | address of the output spent, if it has one
        address :: !(Maybe (Address n))
      }
  deriving (Show, Read, Eq, Generic, Hashable, NFData)

-- | The order of the derived instance, with the raw sequence: an order for
-- containers, not one of the relative locks
instance Ord (StoreInput n) where
  compare = Ord.comparing key
    where
      key StoreCoinbase {..} = Left (outpoint, sequence.get, script, witness)
      key StoreInput {..} = Right (outpoint, sequence.get, script, pkscript, value, witness, address)

-- | Whether a transaction is a coinbase: it has one input, which spends the null outpoint.
isCoinbaseTx :: Tx n -> Bool
isCoinbaseTx = all ((== nullOutPoint) . (.outpoint)) . (.inputs)

-- | Whether an input is that of a coinbase transaction.
isCoinbase :: StoreInput n -> Bool
isCoinbase StoreCoinbase {} = True
isCoinbase StoreInput {} = False

instance (KnownNetwork n) => ToJSON (StoreInput n) where
  toJSON StoreInput {..} =
    A.object $
      [ "coinbase" .= False,
        "txid" .= outpoint.hash,
        "output" .= outpoint.index,
        "sigscript" .= String (encodeHex script),
        "sequence" .= sequence,
        "pkscript" .= String (encodeHex pkscript),
        "value" .= value,
        "address" .= (toJSON <$> address),
        "witness" .= map encodeHex witness
      ]
        <> tokenPairs (Proxy @n) pkscript
  toJSON StoreCoinbase {..} =
    A.object $
      [ "coinbase" .= True,
        "txid" .= outpoint.hash,
        "output" .= outpoint.index,
        "sigscript" .= String (encodeHex script),
        "sequence" .= sequence,
        "pkscript" .= Null,
        "value" .= Null,
        "address" .= Null,
        "witness" .= map encodeHex witness
      ]
        <> tokenPairs (Proxy @n) B.empty

  toEncoding StoreInput {..} =
    A.pairs $
      mconcat
        [ "coinbase" `A.pair` A.bool False,
          "txid" `A.pair` toEncoding outpoint.hash,
          "output" `A.pair` A.word32 outpoint.index,
          "sigscript" `A.pair` hexEncoding (B.fromStrict script),
          "sequence" `A.pair` A.word32 sequence.get,
          "pkscript" `A.pair` hexEncoding (B.fromStrict pkscript),
          "value" `A.pair` A.word64 value.get,
          "address" `A.pair` maybe A.null_ toEncoding address,
          "witness" `A.pair` A.list (hexEncoding . B.fromStrict) witness,
          tokenSeries (Proxy @n) pkscript
        ]
  toEncoding StoreCoinbase {..} =
    A.pairs $
      mconcat
        [ "coinbase" .= True,
          "txid" `A.pair` toEncoding outpoint.hash,
          "output" `A.pair` A.word32 outpoint.index,
          "sigscript" `A.pair` hexEncoding (B.fromStrict script),
          "sequence" `A.pair` A.word32 sequence.get,
          "pkscript" `A.pair` A.null_,
          "value" `A.pair` A.null_,
          "address" `A.pair` A.null_,
          "witness" `A.pair` A.list (hexEncoding . B.fromStrict) witness,
          tokenSeries (Proxy @n) B.empty
        ]

instance (KnownNetwork n) => FromJSON (StoreInput n) where
  parseJSON =
    A.withObject "StoreInput" $ \o -> do
      coinbase <- o .: "coinbase"
      outpoint <- OutPoint <$> o .: "txid" <*> o .: "output"
      sequence <- o .: "sequence"
      witness <- mapM jsonHex =<< o .: "witness"
      script <- o .: "sigscript" >>= jsonHex
      if coinbase
        then return StoreCoinbase {..}
        else do
          pkscript <- o .: "pkscript" >>= jsonHex
          value <- o .: "value"
          address <-
            o .: "address"
              >>= maybe (return Nothing) (fmap Just . parseJSON)
          return StoreInput {..}

-- | Parse a hex string in JSON.
jsonHex :: Text -> Parser ByteString
jsonHex s =
  case decodeHex s of
    Nothing -> fail "Could not decode hex"
    Just b -> return b

-- | Information about input spending output.
data Spender = Spender
  { -- | input transaction hash
    txid :: !TxHash,
    -- | input position in transaction
    index :: !Word32
  }
  deriving (Show, Read, Eq, Ord, Generic, Hashable, NFData)

instance Serial Spender where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize s = do
    serialize s.txid
    putWord32be s.index
  deserialize = Spender <$> deserialize <*> getWord32be

instance Serialize Spender where
  put = serialize
  get = getDirect deserialize

instance Binary Spender where
  put = serialize
  get = deserialize

instance ToJSON Spender where
  toJSON s =
    A.object
      [ "txid" .= s.txid,
        "input" .= s.index
      ]
  toEncoding s =
    A.pairs $
      mconcat
        [ "txid" `A.pair` toEncoding s.txid,
          "input" `A.pair` A.word32 s.index
        ]

instance FromJSON Spender where
  parseJSON =
    A.withObject "Spender" $ \o ->
      Spender <$> o .: "txid" <*> o .: "input"

-- | Output information.
data StoreOutput (n :: Net) = StoreOutput
  { -- | amount in satoshi
    value :: !Satoshi,
    -- | output script
    script :: !ByteString,
    -- | input that spends it, if spent
    spender :: !(Maybe Spender),
    -- | address of the output script, if it has one
    address :: !(Maybe (Address n))
  }
  deriving (Show, Read, Eq, Ord, Generic, Hashable, NFData)

instance (KnownNetwork n) => ToJSON (StoreOutput n) where
  toJSON o =
    A.object $
      [ "address" .= (toJSON <$> o.address),
        "pkscript" .= encodeHex o.script,
        "value" .= o.value,
        "spent" .= isJust o.spender,
        "spender" .= o.spender
      ]
        <> tokenPairs (Proxy @n) o.script

  toEncoding o =
    A.pairs $
      mconcat
        [ "address" `A.pair` maybe A.null_ toEncoding o.address,
          "pkscript" `A.pair` hexEncoding (B.fromStrict o.script),
          "value" `A.pair` A.word64 o.value.get,
          "spent" `A.pair` A.bool (isJust o.spender),
          "spender" `A.pair` toEncoding o.spender,
          tokenSeries (Proxy @n) o.script
        ]

instance (KnownNetwork n) => FromJSON (StoreOutput n) where
  parseJSON =
    A.withObject "StoreOutput" $ \o -> do
      value <- o .: "value"
      script <- o .: "pkscript" >>= jsonHex
      spender <- o .: "spender"
      address <-
        o .: "address"
          >>= maybe (return Nothing) (fmap Just . parseJSON)
      return StoreOutput {..}

-- | Output spent by an input, as stored with the transaction.
data Prev = Prev
  { -- | output script
    script :: !ByteString,
    -- | amount in satoshi
    value :: !Satoshi
  }
  deriving (Show, Eq, Ord, Generic, Hashable, NFData)

instance Serial Prev where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize p = do
    putLengthBytes p.script
    putWord64be p.value.get
  deserialize = do
    script <- getLengthBytes
    value <- Satoshi <$> getWord64be
    return Prev {..}

instance Binary Prev where
  put = serialize
  get = deserialize

instance Serialize Prev where
  put = serialize
  get = getDirect deserialize

-- | Input with information about the output it spends, which is missing for a coinbase.
toInput :: (KnownNetwork n) => TxIn -> Maybe Prev -> WitnessStack -> StoreInput n
toInput i Nothing w =
  StoreCoinbase
    { outpoint = i.outpoint,
      sequence = i.sequence,
      script = i.script,
      witness = w
    }
toInput i (Just p) w =
  StoreInput
    { outpoint = i.outpoint,
      sequence = i.sequence,
      script = i.script,
      pkscript = p.script,
      value = p.value,
      witness = w,
      address = eitherToMaybe (scriptToAddressBS p.script)
    }

-- | Output with its address and spender.
toOutput :: (KnownNetwork n) => TxOut -> Maybe Spender -> StoreOutput n
toOutput o s =
  StoreOutput
    { value = o.value,
      script = o.script,
      spender = s,
      address = eitherToMaybe (scriptToAddressBS o.script)
    }

-- | Transaction as stored in the database.
data TxData (n :: Net) = TxData
  { -- | position in the chain or mempool
    block :: !BlockRef,
    -- | the transaction
    tx :: !(Tx n),
    -- | outputs spent by each input, by input index
    prevs :: !(IntMap Prev),
    -- | the transaction was removed, for example by a double spend
    deleted :: !Bool,
    -- | the transaction can be replaced by fee
    rbf :: !Bool,
    -- | time it was first seen, or time of its block
    timestamp :: !Word64,
    -- | inputs that spend each output, by output index
    spenders :: !(IntMap Spender)
  }
  deriving (Show, Eq, Ord, Generic, NFData)

instance (KnownNetwork n) => Serial (TxData n) where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize t = do
    serialize t.block
    serialize t.tx
    putIntMap (putWord64be . fromIntegral) serialize t.prevs
    serialize t.deleted
    serialize t.rbf
    putWord64be t.timestamp
    putIntMap (putWord64be . fromIntegral) serialize t.spenders
  deserialize = do
    block <- deserialize
    tx <- deserialize
    prevs <- getIntMap (fromIntegral <$> getWord64be) deserialize
    deleted <- deserialize
    rbf <- deserialize
    timestamp <- getWord64be
    spenders <- getIntMap (fromIntegral <$> getWord64be) deserialize
    return TxData {..}

instance (KnownNetwork n) => Serialize (TxData n) where
  put x = putDirect (serialize x)
  get = getDirect deserialize

instance (KnownNetwork n) => Binary (TxData n) where
  put = serialize
  get = deserialize

-- | A whole number written in decimal digits and nothing else, if it fits
-- its type. 'Text.Read.readMaybe' also takes a sign, hexadecimal and
-- spaces around, and wraps a number that does not fit: @-1@ read as the
-- largest number of the type.
decimal :: forall a. (Integral a, Bounded a) => Text -> Maybe a
decimal t
  | T.null t || T.length t > 20 || T.any (\c -> c < '0' || c > '9') t = Nothing
  | n > toInteger (maxBound :: a) = Nothing
  | otherwise = Just (fromInteger n)
  where
    n = T.foldl' (\acc c -> acc * 10 + toInteger (fromEnum c - fromEnum '0')) 0 t

-- | A count as 'show' writes it, read back exactly: decimal digits and
-- nothing else (no sign, no spaces, no @+@), no zero in front but in @0@
-- itself, and at most the bound given. 'Text.Read.readMaybe' would also
-- read @-1@ into a 'Word64', as its largest value, and spaces around: a
-- wrong amount, with no error. Unlike 'decimal', which reads the numbers
-- of requests, it refuses zeros in front, which the encoder never writes.
countText :: Word64 -> Text -> Maybe Word64
countText bound t
  | T.null t || T.length t > 20 || T.any (\c -> c < '0' || c > '9') t = Nothing
  | T.length t > 1 && T.take 1 t == "0" = Nothing
  | n > toInteger bound = Nothing
  | otherwise = Just (fromInteger n)
  where
    n = T.foldl' (\acc c -> acc * 10 + toInteger (fromEnum c - fromEnum '0')) 0 t

-- | The seconds of a time since 1970, if it is not before then and they
-- fit in 64 bits.
unixSeconds :: UTCTime -> Maybe Word64
unixSeconds t
  | s < 0 || s > toInteger (maxBound :: Word64) = Nothing
  | otherwise = Just (fromInteger s)
  where
    s = floor (utcTimeToPOSIXSeconds t) :: Integer

-- | Read one value from all of the bytes: bytes after it are an error.
whole :: (Serial a) => ByteString -> Either String a
whole = runGetS $ do
  x <- deserialize
  end <- isEmpty
  unless end (fail "Bytes after the value")
  return x

-- | A difference that stops at zero. Amounts are unsigned, and one taken
-- from a smaller one would wrap around to a number near 2^64.
minus :: Satoshi -> Satoshi -> Satoshi
minus a b = if a >= b then Satoshi (a.get - b.get) else Satoshi 0

-- | Fee of a transaction: inputs minus outputs, or zero for a coinbase, and
-- for a transaction whose outputs are worth more than the inputs that the
-- store has for it.
txDataFee :: TxData n -> Satoshi
txDataFee t =
  if isCoinbaseTx t.tx
    then Satoshi 0
    else inputs `minus` outputs
  where
    inputs = mconcat $ map (.value) $ IntMap.elems t.prevs
    outputs = mconcat $ map (.value) t.tx.outputs

-- | Build the API form of a stored transaction. The network decides which
-- output scripts have an address. A SegWit-shaped script has none on Bitcoin
-- Cash, for example. The id is the hash of the transaction without its
-- witness; where it is known, as it is for a transaction read by its id,
-- 'toTransactionWithId' saves serializing and hashing the transaction.
toTransaction :: (KnownNetwork n) => TxData n -> Transaction n
toTransaction t = toTransactionWithId (txHash t.tx) t

-- | 'toTransaction' for a transaction whose id is known, given here. It
-- serializes nothing: the size and the weight are counted from the lengths
-- of the parts of the transaction (@txSizes@). The id is taken as given, so
-- it has to be the id of the transaction.
toTransactionWithId :: (KnownNetwork n) => TxHash -> TxData n -> Transaction n
toTransactionWithId txid t =
  Transaction
    { version = t.tx.version,
      locktime = t.tx.locktime,
      block = t.block,
      deleted = t.deleted,
      rbf = t.rbf,
      timestamp = t.timestamp,
      txid = txid,
      inputs = ins,
      outputs = outs,
      size = fromIntegral full,
      weight = fromIntegral (witless * 3 + full),
      fee =
        if any isCoinbase ins
          then Satoshi 0
          else inv `minus` outv
    }
  where
    (full, witless) = txSizes t.tx
    ins = zipWith3 f [0 ..] t.tx.inputs (t.tx.witness <> repeat [])
    -- read only without a coinbase input, which spends no value
    inv = mconcat [v | StoreInput {value = v} <- ins]
    outs = zipWith g [0 ..] t.tx.outputs
    outv = mconcat $ map (.value) outs
    f n i w = toInput i (IntMap.lookup n t.prevs) w
    g n o = toOutput o $ IntMap.lookup n t.spenders

-- | The length of a transaction serialized, and its length without the
-- witness, counted from the lengths of its parts as 'serialize' writes
-- them: the witness, with its marker and flag, only if 'hasWitness', and
-- one stack for each input.
txSizes :: Tx n -> (Int, Int)
txSizes tx = (if hasWitness tx then witless + 2 + witnesses else witless, witless)
  where
    witless =
      8
        + list (length tx.inputs)
        + sum [40 + pushed (B.length i.script) | i <- tx.inputs]
        + list (length tx.outputs)
        + sum [8 + pushed (B.length o.script) | o <- tx.outputs]
    witnesses = sum [stack w | w <- take (length tx.inputs) (tx.witness <> repeat [])]
    stack w = list (length w) + sum (map (pushed . B.length) w)
    pushed n = list n + n
    -- the length of a count as a variable integer
    list :: Int -> Int
    list n
      | n < 0xfd = 1
      | n <= 0xffff = 3
      | n <= 0xffffffff = 5
      | otherwise = 9

-- | Detailed transaction information.
data Transaction (n :: Net) = Transaction
  { -- | block information for this transaction
    block :: !BlockRef,
    -- | transaction version
    version :: !Word32,
    -- | lock time
    locktime :: !LockTime,
    -- | transaction inputs
    inputs :: ![StoreInput n],
    -- | transaction outputs
    outputs :: ![StoreOutput n],
    -- | this transaction has been deleted and is no longer valid
    deleted :: !Bool,
    -- | this transaction can be replaced in the mempool
    rbf :: !Bool,
    -- | time the transaction was first seen or time of block
    timestamp :: !Word64,
    -- | transaction id
    txid :: !TxHash,
    -- | serialized transaction size (includes witness data)
    size :: !Word32,
    -- | transaction weight
    weight :: !Word32,
    -- | fees that this transaction pays (0 for coinbase)
    fee :: !Satoshi
  }
  deriving (Show, Eq, Generic, Hashable, NFData)

-- | The order of the fields, with the raw lock time: an order for
-- containers, not one of the lock times
instance Ord (Transaction n) where
  compare = Ord.comparing key
    where
      key t =
        ( t.block,
          t.version,
          t.locktime.get,
          t.inputs,
          t.outputs,
          t.deleted,
          t.rbf,
          t.timestamp,
          t.txid,
          t.size,
          t.weight,
          t.fee
        )

-- | The transaction without the information added by the store.
transactionData :: Transaction n -> Tx n
transactionData t =
  Tx
    { inputs = map i t.inputs,
      outputs = map o t.outputs,
      version = t.version,
      locktime = t.locktime,
      witness = w $ map (.witness) t.inputs
    }
  where
    i StoreCoinbase {..} = TxIn {..}
    i StoreInput {..} = TxIn {..}
    o StoreOutput {..} = TxOut {..}
    w xs
      | all null xs = []
      | otherwise = xs

instance (KnownNetwork n) => ToJSON (Transaction n) where
  toJSON t =
    A.object
      [ "txid" .= t.txid,
        "size" .= t.size,
        "version" .= t.version,
        "locktime" .= t.locktime,
        "fee" .= t.fee,
        "inputs" .= map toJSON t.inputs,
        "outputs" .= map toJSON t.outputs,
        "block" .= t.block,
        "deleted" .= t.deleted,
        "time" .= t.timestamp,
        "rbf" .= t.rbf,
        "weight" .= t.weight
      ]

  toEncoding t =
    A.pairs $
      mconcat
        [ "txid" `A.pair` toEncoding t.txid,
          "size" `A.pair` A.word32 t.size,
          "version" `A.pair` A.word32 t.version,
          "locktime" `A.pair` A.word32 t.locktime.get,
          "fee" `A.pair` A.word64 t.fee.get,
          "inputs" `A.pair` A.list toEncoding t.inputs,
          "outputs" `A.pair` A.list toEncoding t.outputs,
          "block" `A.pair` toEncoding t.block,
          "deleted" `A.pair` A.bool t.deleted,
          "time" `A.pair` A.word64 t.timestamp,
          "rbf" `A.pair` A.bool t.rbf,
          "weight" `A.pair` A.word32 t.weight
        ]

instance (KnownNetwork n) => FromJSON (Transaction n) where
  parseJSON = A.withObject "Transaction" $ \o -> do
    version <- o .: "version"
    locktime <- o .: "locktime"
    inputs <- o .: "inputs" >>= mapM parseJSON
    outputs <- o .: "outputs" >>= mapM parseJSON
    block <- o .: "block"
    deleted <- o .: "deleted"
    timestamp <- o .: "time"
    rbf <- o .: "rbf"
    weight <- o .: "weight"
    size <- o .: "size"
    txid <- o .: "txid"
    fee <- o .: "fee"
    return Transaction {..}

-- | Address balances for an extended public key.
data XPubBal (n :: Net) = XPubBal
  { -- | derivation path below the xpub: chain (@0@ external, @1@ change) and
    -- index
    path :: ![KeyIndex],
    -- | balance of the address
    balance :: !(Balance n)
  }
  deriving (Show, Ord, Eq, Generic, NFData)

instance (KnownNetwork n) => Serial (XPubBal n) where
  {-# INLINEABLE serialize #-}
  {-# INLINEABLE deserialize #-}
  serialize b = do
    putList putWord32be b.path
    serialize b.balance
  deserialize = do
    path <- getList getWord32be
    balance <- deserialize
    return XPubBal {..}

instance (KnownNetwork n) => Serialize (XPubBal n) where
  put x = putDirect (serialize x)
  get = getDirect deserialize

instance (KnownNetwork n) => Binary (XPubBal n) where
  put = serialize
  get = deserialize

instance (KnownNetwork n) => ToJSON (XPubBal n) where
  toJSON b =
    A.object
      [ "path" .= b.path,
        "balance" .= toJSON b.balance
      ]

  toEncoding b =
    A.pairs $
      mconcat
        [ "path" `A.pair` A.list A.word32 b.path,
          "balance" `A.pair` toEncoding b.balance
        ]

instance (KnownNetwork n) => FromJSON (XPubBal n) where
  parseJSON =
    A.withObject "XPubBal" $ \o -> do
      path <- o .: "path"
      balance <- parseJSON =<< o .: "balance"
      return XPubBal {..}

-- | Unspent transaction for extended public key.
data XPubUnspent (n :: Net) = XPubUnspent
  { -- | the unspent output
    unspent :: !(Unspent n),
    -- | derivation path of its address below the xpub
    path :: ![KeyIndex]
  }
  deriving (Show, Eq, Ord, Generic, NFData)

instance (KnownNetwork n) => ToJSON (XPubUnspent n) where
  toJSON u =
    A.object
      [ "unspent" .= toJSON u.unspent,
        "path" .= u.path
      ]

  toEncoding u =
    A.pairs $
      mconcat
        [ "unspent" `A.pair` toEncoding u.unspent,
          "path" `A.pair` A.list A.word32 u.path
        ]

instance (KnownNetwork n) => FromJSON (XPubUnspent n) where
  parseJSON =
    A.withObject "XPubUnspent" $ \o -> do
      unspent <- o .: "unspent" >>= parseJSON
      path <- o .: "path"
      return XPubUnspent {..}

-- | Summary of the balances of an extended public key.
data XPubSummary = XPubSummary
  { -- | confirmed balance in satoshi
    confirmed :: !Satoshi,
    -- | unconfirmed balance in satoshi
    unconfirmed :: !Satoshi,
    -- | total received by external addresses, in satoshi
    received :: !Satoshi,
    -- | number of unspent outputs
    utxo :: !Word64,
    -- | index of the last used external address
    external :: !Word32,
    -- | index of the last used change address
    change :: !Word32
  }
  deriving (Eq, Show, Generic, NFData)

instance ToJSON XPubSummary where
  toJSON s =
    A.object
      [ "balance"
          .= A.object
            [ "confirmed" .= s.confirmed,
              "unconfirmed" .= s.unconfirmed,
              "received" .= s.received,
              "utxo" .= s.utxo
            ],
        "indices"
          .= A.object
            [ "change" .= s.change,
              "external" .= s.external
            ]
      ]
  toEncoding s =
    A.pairs $
      mconcat
        [ A.pair "balance" $
            A.pairs $
              mconcat
                [ "confirmed" `A.pair` A.word64 s.confirmed.get,
                  "unconfirmed" `A.pair` A.word64 s.unconfirmed.get,
                  "received" `A.pair` A.word64 s.received.get,
                  "utxo" `A.pair` A.word64 s.utxo
                ],
          A.pair "indices" $
            A.pairs $
              mconcat
                [ "change" `A.pair` A.word32 s.change,
                  "external" `A.pair` A.word32 s.external
                ]
        ]

instance FromJSON XPubSummary where
  parseJSON =
    A.withObject "XPubSummary" $ \o -> do
      b <- o .: "balance"
      i <- o .: "indices"
      conf <- b .: "confirmed"
      unconfirmed <- b .: "unconfirmed"
      received <- b .: "received"
      utxo <- b .: "utxo"
      change <- i .: "change"
      external <- i .: "external"
      return XPubSummary {confirmed = conf, ..}

-- | The answer of @\/health@: whether the store is fit to serve, what it
-- found in a sentence or two for people, and the checks that it made.
--
-- = The problem
--
-- A load balancer, a monitor and an operator read @\/health@, and so does
-- a program in another language.
-- A format with one field for each check breaks such a program at every
-- check that is added, renamed or dropped, and makes a monitor learn every
-- field to know whether anything is wrong. So the answer is a list of
-- checks, each of the same shape, as Consul's health checks are, whose
-- three states (passing, warning, critical) these follow: a generic reader
-- needs three fields of each, and a reader that knows a kind of check reads
-- its data too. A list also allows one kind of check several times.
--
-- = The JSON
--
-- At the root, exactly @ok@, @degraded@, @text@ and @checks@:
--
-- * @ok@: true when every check is ok. HTTP says it too: 200 when true,
--   503 when false.
-- * @degraded@: true when the store is ok and at least one check is
--   degraded: it works, and someone should look. The root has the three
--   states of a check, so a monitor reads the two booleans of the root
--   and needs no check: @ok@ false comes with @degraded@ false, whatever
--   the checks that are degraded beside the one that fails.
-- * @text@: one or two sentences for people: the state, then the first
--   check that fails, or else the first that is degraded (@healthText@).
-- * @checks@: a list of t'Check', each with exactly @type@, @ok@,
--   @degraded@, @text@ and @data@, always present.
--
-- = The rules for clients
--
-- * __Ignore what you do not know.__ A check of an unknown @type@, and a
--   field of @data@ that you do not know, must be ignored, never refused:
--   a newer store adds them.
-- * __Checks come and go.__ A version of the store may add a check, or
--   drop one; a client must not need one to be there.
-- * __@ok@, @degraded@ and @text@ are enough.__ A monitor that reads only
--   them, at the root or for each check, misses nothing that matters.
-- * __The text is for people.__ Its words change between versions: every
--   fact that it says is a field of @data@ too, which a program reads.
--
-- This type keeps to the rules itself: a check of a type it does not know,
-- or of a known type whose @data@ it cannot read, is kept as an
-- 'OtherDetail', with its status, its text and its raw data, and written
-- back as it was read. A client never fails on the @\/health@ of a newer
-- store.
--
-- @ok@ and @degraded@ are not fields of the record but functions of the
-- checks, as @h.ok@ and @h.degraded@ ('HasField' instances): they cannot
-- disagree with them. The parser reads the checks and works them out; the
-- @ok@ and the @degraded@ of the JSON, which the rules make the same, are
-- not read, so the answer of a store that does not write @degraded@ at the
-- root is read too.
data Health = Health
  { -- | what the checks found, for people (@healthText@)
    text :: !Text,
    -- | the checks, in the order in which the store made them
    checks :: ![Check]
  }
  deriving (Show, Eq, Generic, NFData)

-- | @h.ok@: every check is ok, passing or degraded.
instance HasField "ok" Health Bool where
  getField h = all (\c -> c.status /= Failing) h.checks

-- | @h.degraded@: every check is ok, and at least one is degraded.
instance HasField "degraded" Health Bool where
  getField h = h.ok && any (\c -> c.status == Degraded) h.checks

instance ToJSON Health where
  toJSON h =
    A.object ["ok" .= h.ok, "degraded" .= h.degraded, "text" .= h.text, "checks" .= h.checks]
  toEncoding h =
    A.pairs ("ok" .= h.ok <> "degraded" .= h.degraded <> "text" .= h.text <> "checks" .= h.checks)

instance FromJSON Health where
  parseJSON =
    A.withObject "Health" $ \o -> do
      text <- o .: "text"
      checks <- o .: "checks"
      return Health {..}

-- | The answer of a store, from its checks: its text is @healthText@.
healthOf :: [Check] -> Health
healthOf checks = Health {text = healthText checks, checks}

-- | How a check came out. Three states, and no fourth: in the JSON, a
-- check has @ok@ and @degraded@, and @ok@ false with @degraded@ true is
-- not a state. A parser that meets it reads a failing check, the safer of
-- the two readings for a monitor. Not named @Status@, which
-- "Network.HTTP.Types" exports, and a client imports both.
data CheckStatus
  = -- | all is well: @ok@ true, @degraded@ false
    Passing
  | -- | the store works, and someone should look: @ok@ true, @degraded@
    -- true. It does not fail the health of the store, and a load balancer
    -- keeps sending it requests
    Degraded
  | -- | the store cannot answer rightly: @ok@ false, @degraded@ false. The
    -- health of the store fails, and @\/health@ answers 503
    Failing
  deriving (Show, Eq, Ord, Enum, Bounded, Generic, NFData)

-- | One check of the health of a store: how it came out, what it found
-- for people, and what it found for programs.
--
-- In the JSON, @type@ names the kind of check, a stable identifier in
-- lower case with hyphens (@node@, @blocks@...), unique in the list today;
-- a list rather than an object with a key for each kind, so that one kind
-- may come several times in a later version. @data@ is always an object,
-- @{}@ when there is nothing; its fields depend on the type, and a later
-- version may add some. Booleans have names of one word, true when all is
-- well unless the name says the contrary; heights and counts are numbers,
-- times are ISO 8601 in UTC, durations are seconds.
--
-- The functions that make a check of a known type ('nodeCheck',
-- 'blocksCheck'...) judge it from its data: its status and its text come
-- from the data alone, so a store cannot make a check that says one thing
-- and holds another. A check that was read keeps the status and the text
-- that the store wrote.
data Check = Check
  { status :: !CheckStatus,
    -- | what the check found, in plain words, for a person; what fails
    -- first
    text :: !Text,
    -- | its type and its data
    detail :: !Detail
  }
  deriving (Show, Eq, Generic, NFData)

-- | @c.ok@: the check passes or is degraded.
instance HasField "ok" Check Bool where
  getField c = c.status /= Failing

-- | @c.degraded@: the check is degraded.
instance HasField "degraded" Check Bool where
  getField c = c.status == Degraded

instance ToJSON Check where
  toJSON c =
    A.object
      [ "type" .= checkType c.detail,
        "ok" .= c.ok,
        "degraded" .= c.degraded,
        "text" .= c.text,
        "data" .= detailData c.detail
      ]
  toEncoding c =
    A.pairs $
      "type" .= checkType c.detail
        <> "ok" .= c.ok
        <> "degraded" .= c.degraded
        <> "text" .= c.text
        <> A.pair "data" (detailEncoding c.detail)

instance FromJSON Check where
  parseJSON =
    A.withObject "Check" $ \o -> do
      kind <- o .: "type"
      ok <- o .: "ok"
      degraded <- o .: "degraded"
      text <- o .: "text"
      value <- o .: "data"
      let status
            | not ok = Failing
            | degraded = Degraded
            | otherwise = Passing
      return Check {status, text, detail = readDetail kind value}

-- | The type of a check and its data: one constructor for each type that
-- this version knows, with its record, and one for any other.
data Detail
  = -- | @service@: what the store is, and when it answered
    ServiceDetail !ServiceHealth
  | -- | @preparation@: what a store that is not ready yet is doing
    PreparationDetail !PreparationHealth
  | -- | @node@: how the store stands with its node
    NodeDetail !NodeHealth
  | -- | @blocks@: whether the store has the blocks of its node
    BlocksDetail !BlocksHealth
  | -- | @database@: whether the database takes writes
    DatabaseDetail !DatabaseHealth
  | -- | @mempool@: how the store stands with the mempool of its node
    MempoolDetail !MempoolHealth
  | -- | @fleet@: how the store stands with the stores of its fleet
    FleetDetail !FleetHealth
  | -- | @prices@: how the store stands with its price service
    PricesDetail !PriceHealth
  | -- | a check of another type, or of a known type whose data this
    -- version cannot read: its type and its data as they were read, and
    -- written back so
    OtherDetail !Text !Value
  deriving (Show, Eq, Generic, NFData)

-- | The @type@ of a check in the JSON.
checkType :: Detail -> Text
checkType = \case
  ServiceDetail _ -> "service"
  PreparationDetail _ -> "preparation"
  NodeDetail _ -> "node"
  BlocksDetail _ -> "blocks"
  DatabaseDetail _ -> "database"
  MempoolDetail _ -> "mempool"
  FleetDetail _ -> "fleet"
  PricesDetail _ -> "prices"
  OtherDetail kind _ -> kind

-- | The @data@ of a check in the JSON.
detailData :: Detail -> Value
detailData = \case
  ServiceDetail s -> toJSON s
  PreparationDetail p -> toJSON p
  NodeDetail n -> toJSON n
  BlocksDetail b -> toJSON b
  DatabaseDetail d -> toJSON d
  MempoolDetail m -> toJSON m
  FleetDetail f -> toJSON f
  PricesDetail p -> toJSON p
  OtherDetail _ v -> v

-- | The @data@ of a check, written with its fields in their order.
detailEncoding :: Detail -> A.Encoding
detailEncoding = \case
  ServiceDetail s -> toEncoding s
  PreparationDetail p -> toEncoding p
  NodeDetail n -> toEncoding n
  BlocksDetail b -> toEncoding b
  DatabaseDetail d -> toEncoding d
  MempoolDetail m -> toEncoding m
  FleetDetail f -> toEncoding f
  PricesDetail p -> toEncoding p
  OtherDetail _ v -> toEncoding v

-- | The detail of a check of a type, from its @data@: what this version
-- cannot read is kept as it is ('OtherDetail'), never refused.
readDetail :: Text -> Value -> Detail
readDetail kind value = case kind of
  "service" -> known ServiceDetail
  "preparation" -> known PreparationDetail
  "node" -> known NodeDetail
  "blocks" -> known BlocksDetail
  "database" -> known DatabaseDetail
  "mempool" -> known MempoolDetail
  "fleet" -> known FleetDetail
  "prices" -> known PricesDetail
  _ -> OtherDetail kind value
  where
    known :: (FromJSON a) => (a -> Detail) -> Detail
    known f = maybe (OtherDetail kind value) f (parseMaybe parseJSON value)

-- | What the checks say of the whole store, in a sentence or two for
-- people, the @text@ of the root: the state, then the text of the first
-- check that fails, or else of the first that is degraded. A store where
-- all is well says how far it has the chain, whether it reorganises, fills
-- its mempool, or restores what a reorganisation took out of it.
--
-- The store's log says it too, when its health changes. A program reads
-- @ok@ and the checks, not this, whose words change between versions.
healthText :: [Check] -> Text
healthText checks
  | not (null failing) =
      T.unwords $
        ["Not healthy (failing: " <> named failing <> alsoDegraded <> ")."]
          <> take 1 (map (.text) failing)
  | not (null degraded) =
      T.unwords $ ["Healthy, degraded (" <> named degraded <> ")."] <> take 1 (map (.text) degraded)
  | otherwise = T.unwords ("Healthy." : if null summary then ["Every check passes."] else summary)
  where
    failing = filter ((== Failing) . (.status)) checks
    degraded = filter ((== Degraded) . (.status)) checks
    alsoDegraded = if null degraded then "" else "; degraded: " <> named degraded
    named = T.intercalate ", " . map (checkType . (.detail))
    details = map (.detail) checks
    summary =
      [ blocksSummary b top
      | BlocksDetail b <- details,
        Just top <- [b.headers]
      ]
        <> [ "It is reorganising its chain."
           | or [n.reorganising | NodeDetail n <- details]
           ]
        <> [syncingText | MempoolDetail m <- details, not m.synced]
        <> [restoringText | MempoolDetail m <- details, m.restoring]

-- | What a healthy store says of its blocks: its own height, which is what
-- it has. It is at the best header or ahead of it, or a few blocks behind,
-- within @max-lag@.
blocksSummary :: BlocksHealth -> BlockHeight -> Text
blocksSummary b top
  | b.blocks >= top = "It has every block of its node up to height " <> shown b.blocks <> "."
  | otherwise =
      "It has the blocks of its node up to height "
        <> shown b.blocks
        <> ", "
        <> shown (toInteger top - toInteger b.blocks)
        <> " behind its best block at "
        <> shown top
        <> "."

-- | What a store is, and when it answered: the @data@ of the check of type
-- @service@, which always passes. It is here so that a reader of one
-- answer knows which store wrote it, and when.
data ServiceHealth = ServiceHealth
  { -- | the version of the store
    version :: !Text,
    -- | the name of its network: @btc@, @bch@, @btctest@...
    net :: !Text,
    -- | when it answered, in seconds since 1970; in the JSON an ISO 8601
    -- time in UTC, @2026-12-07T01:02:03Z@
    time :: !Word64
  }
  deriving (Show, Eq, Generic, NFData)

instance ToJSON ServiceHealth where
  toJSON = A.object . serviceHealthPairs
  toEncoding = A.pairs . mconcat . serviceHealthPairs

-- | The fields of a t'ServiceHealth' in the JSON, in the order in which they are written.
serviceHealthPairs :: (A.KeyValue e kv) => ServiceHealth -> [kv]
serviceHealthPairs s = ["version" .= s.version, "net" .= s.net, "time" .= isoTime s.time]

instance FromJSON ServiceHealth where
  parseJSON =
    A.withObject "ServiceHealth" $ \o -> do
      version <- o .: "version"
      net <- o .: "net"
      written <- o .: "time"
      -- to the second as the store writes it, or with a fraction, which is
      -- dropped; a year of more than four digits too
      utcTime <-
        maybe (fail ("Not an ISO 8601 time in UTC: " <> written)) return $
          parseTimeM False defaultTimeLocale "%Y-%m-%dT%H:%M:%S%QZ" written
      time <- maybe (fail "A time before 1970, or too far ahead") return (unixSeconds utcTime)
      return ServiceHealth {..}

-- | Seconds since 1970 as an ISO 8601 time in UTC, to the second.
isoTime :: Word64 -> Text
isoTime s =
  T.pack (date <> "T" <> clock <> "Z")
  where
    (days, secondOfDay) = toInteger s `divMod` 86400
    (year, month, day) = toGregorian (ModifiedJulianDay (days + 40587))
    (hours, rest) = secondOfDay `divMod` 3600
    (minutes, seconds) = rest `divMod` 60
    date = pad 4 year <> "-" <> pad 2 (toInteger month) <> "-" <> pad 2 (toInteger day)
    clock = pad 2 hours <> ":" <> pad 2 minutes <> ":" <> pad 2 seconds
    pad :: Int -> Integer -> String
    pad n x = let digits = show x in replicate (n - length digits) '0' <> digits

-- | The check of type @service@: it passes.
serviceCheck :: ServiceHealth -> Check
serviceCheck s =
  Check
    { status = Passing,
      text = "Haskoin Store " <> s.version <> " on " <> s.net <> ", at " <> isoTime s.time <> ".",
      detail = ServiceDetail s
    }

-- | What a store that is not ready is doing: the @data@ of the check of
-- type @preparation@, which always fails.
--
-- A store with an empty database waits for its node to have the chain,
-- then builds its database by the bootstrap. That takes hours on the main
-- network, and the store answers @\/health@ all along, 503, with a check of
-- the service and this one, so that a load balancer sends it nothing and
-- an operator sees how far it is. Each number is @null@ until the node has
-- said it.
data PreparationHealth = PreparationHealth
  { phase :: !PreparePhase,
    -- | the node answered its last call
    rpc :: !Bool,
    -- | the node was out of its initial block download at its last answer
    synced :: !Bool,
    -- | the height of the node's best header at its last answer
    headers :: !(Maybe BlockHeight),
    -- | the height of the node's best block at its last answer
    blocks :: !(Maybe BlockHeight),
    -- | the height that the node's index of coin statistics has reached,
    -- while the store waits for it
    index :: !(Maybe BlockHeight),
    -- | the step of the bootstrap, in words
    step :: !(Maybe Text),
    -- | why the node did not answer, in words
    problem :: !(Maybe Text),
    -- | why the database is built again, if it is: a bootstrap that started
    -- and did not end
    rebuild :: !(Maybe Text)
  }
  deriving (Show, Eq, Generic, NFData)

-- | What a store that is not ready is doing, in the order of its steps.
data PreparePhase
  = -- | @starting@: it has not asked its node anything yet
    PrepareStarting
  | -- | @asking@: it asks its node whether it has the chain
    PrepareAsking
  | -- | @waiting-for-node@: its node does not answer; @problem@ says why
    PrepareWaitingForNode
  | -- | @waiting-for-download@: its node is in its initial block download
    PrepareWaitingForDownload
  | -- | @waiting-for-index@: its node builds its index of coin statistics
    PrepareWaitingForIndex
  | -- | @bootstrap@: it builds its database from the node's files
    PrepareBootstrap
  deriving (Show, Eq, Ord, Enum, Bounded, Generic, NFData)

-- | The name of a phase in the JSON.
phaseName :: PreparePhase -> Text
phaseName = \case
  PrepareStarting -> "starting"
  PrepareAsking -> "asking"
  PrepareWaitingForNode -> "waiting-for-node"
  PrepareWaitingForDownload -> "waiting-for-download"
  PrepareWaitingForIndex -> "waiting-for-index"
  PrepareBootstrap -> "bootstrap"

instance ToJSON PreparePhase where
  toJSON = A.String . phaseName

instance FromJSON PreparePhase where
  parseJSON = A.withText "PreparePhase" $ \t ->
    maybe (fail ("Not a phase of the preparation: " <> cs t)) return $
      find ((== t) . phaseName) [minBound .. maxBound]

instance ToJSON PreparationHealth where
  toJSON = A.object . preparationHealthPairs
  toEncoding = A.pairs . mconcat . preparationHealthPairs

-- | The fields of a t'PreparationHealth' in the JSON, in the order in which they are written.
preparationHealthPairs :: (A.KeyValue e kv) => PreparationHealth -> [kv]
preparationHealthPairs p =
  [ "phase" .= p.phase,
    "rpc" .= p.rpc,
    "synced" .= p.synced,
    "headers" .= p.headers,
    "blocks" .= p.blocks,
    "index" .= p.index,
    "step" .= p.step,
    "problem" .= p.problem,
    "rebuild" .= p.rebuild
  ]

instance FromJSON PreparationHealth where
  parseJSON =
    A.withObject "PreparationHealth" $ \o -> do
      phase <- o .: "phase"
      rpc <- o .: "rpc"
      synced <- o .: "synced"
      headers <- o .: "headers"
      blocks <- o .: "blocks"
      index <- o .: "index"
      step <- o .: "step"
      problem <- o .: "problem"
      rebuild <- o .: "rebuild"
      return PreparationHealth {..}

-- | The check of type @preparation@: it fails, and says what the store is
-- doing.
preparationCheck :: PreparationHealth -> Check
preparationCheck p =
  Check
    { status = Failing,
      text =
        T.unwords $
          sentence ("The store is not ready: it " <> doing)
            : [sentence ("The database is built again: " <> why) | Just why <- [p.rebuild]],
      detail = PreparationDetail p
    }
  where
    doing = case p.phase of
      PrepareStarting -> "is starting"
      PrepareAsking -> "asks its node whether it has the chain"
      PrepareWaitingForNode -> "waits for its node to answer" <> maybe "" (": " <>) p.problem
      PrepareWaitingForDownload ->
        "waits for its node's initial block download to end" <> at "block" p.blocks <> of_ "headers" p.headers
      PrepareWaitingForIndex ->
        T.unwords
          [ "waits for its node's index of coin statistics" <> at "block" p.index <> of_ "blocks" p.blocks <> ",",
            "before it builds its database by the bootstrap"
          ]
      PrepareBootstrap -> "builds its database by the bootstrap" <> maybe "" (": " <>) p.step
    at what = maybe "" (\h -> ", at " <> what <> " " <> shown h)
    of_ what = maybe "" (\h -> " of " <> shown h <> " " <> what)

-- | A text that ends a sentence, with a full stop if it has none.
sentence :: Text -> Text
sentence t
  | T.null t = t
  | T.last t `elem` (".!?" :: String) = t
  | otherwise = t <> "."

-- | How the store stands with its node: the @data@ of the check of type
-- @node@.
--
-- The store has no peers of its own and validates nothing. A full node of
-- the chain (Bitcoin Core, or Bitcoin Cash Node) talks to the network and
-- judges every block and transaction, and the store follows it: it reads
-- the node's JSON-RPC, and hears of each new block and transaction through
-- the node's ZeroMQ messages. So what the store can answer is what its node
-- has, and the check passes only while the store hears from its node, the
-- node is at the head of the chain, and the store still takes its blocks.
-- Four fields say that, and each fails the check when it is false: @rpc@,
-- @zmq@, @synced@ and @following@ ('following'). The store does not follow
-- yet while it checks, at every start, where its node's files hold the
-- blocks of its chain (@checking@): a normal step of a start, said in its
-- own words and not as the alarm of a stop, and failing the check as long
-- as it lasts.
--
-- One field is a fact, not health: whether the store is taking in a
-- reorganisation of its node's chain (@reorganising@). A store holds no
-- request back for it: requests go on being answered, each from one state
-- at the fleet tip, which moves to the new chain as one step, with the
-- mempool that fits it. It is doing its work meanwhile, and the check
-- passes.
--
-- In the JSON, @following@ is a boolean, @stop@ the follower's reason and
-- @checking@ how far the first check of the store's chain has gone
-- (@{\"done\": N, \"total\": M}@); both are @null@ exactly when
-- @following@ is true. The parser holds to that: data whose @following@,
-- @stop@ and @checking@ disagree is not read as this type.
data NodeHealth = NodeHealth
  { -- | the node answers its JSON-RPC. When false, the store can read
    -- nothing more from it: no block, no transaction, and no mempool. It
    -- answers from what it had, which gets older; a client should go to
    -- another store, and the operator should look at the node, and at the
    -- address and credentials that the store has for its RPC
    rpc :: !Bool,
    -- | the subscription to the ZeroMQ messages of the node is connected,
    -- and nothing else. A gap in the messages is not told here: the store
    -- repairs one by reading again, and the repair shows where its effect
    -- is, in @dirty@ of t'MempoolHealth' for the pool and in t'BlocksHealth'
    -- for the chain. When false, the store does not hear of new blocks and
    -- transactions
    zmq :: !Bool,
    -- | the node is out of its initial block download: it has the chain of
    -- the network. When false, the store, which has only what the node has,
    -- is behind the network too
    synced :: !Bool,
    -- | why the follower of the store has stopped, in the follower's own
    -- words; 'Nothing' while the store follows the chain of its node. It
    -- stops for a cause it cannot work past: the node is on another network
    -- or is pruned, its best chain leaves the block the store has settled,
    -- its block files moved, shrank or cannot be read, bytes do not hash to
    -- the block, or an import lacks a coin. A reason and not a boolean, so
    -- that there is no stopped store without a reason
    stop :: !(Maybe Text),
    -- | the store has not stopped, and has not started to follow either:
    -- it is making the first check of its chain with its node's files, and
    -- has looked at this many blocks (first) of this many (second).
    -- 'Nothing' when it is not doing that. A step of every start, which
    -- takes no more than a minute or so on a main network. Not a stop: no
    -- reason is needed, and 'nodeCheck' does not say it as one
    checking :: !(Maybe (Int, Int)),
    -- | the store is taking in a reorganisation of its node's chain.
    -- Requests go on meanwhile, from the fleet tip. A fact
    reorganising :: !Bool
  }
  deriving (Show, Eq, Generic, NFData)

-- | The store follows the chain of its node and takes its blocks: its
-- follower has not stopped and it is not making the first check of its
-- chain (the 'stop' and the 'checking' of the record are both 'Nothing').
-- The @following@ of the JSON.
following :: NodeHealth -> Bool
following n = isNothing n.stop && isNothing n.checking

instance ToJSON NodeHealth where
  toJSON = A.object . nodeHealthPairs
  toEncoding = A.pairs . mconcat . nodeHealthPairs

-- | The fields of a t'NodeHealth' in the JSON, in the order in which they are written.
nodeHealthPairs :: (A.KeyValue e kv) => NodeHealth -> [kv]
nodeHealthPairs n =
  [ "rpc" .= n.rpc,
    "zmq" .= n.zmq,
    "synced" .= n.synced,
    "following" .= following n,
    "stop" .= n.stop,
    "checking" .= (checkingJson <$> n.checking),
    "reorganising" .= n.reorganising
  ]

-- | The @checking@ of the JSON: the blocks looked at, of how many.
checkingJson :: (Int, Int) -> A.Value
checkingJson (done, total) = A.object ["done" .= done, "total" .= total]

instance FromJSON NodeHealth where
  parseJSON =
    A.withObject "NodeHealth" $ \o -> do
      rpc <- o .: "rpc"
      zmq <- o .: "zmq"
      synced <- o .: "synced"
      isFollowing <- o .: "following"
      stop <- o .: "stop"
      checking <-
        o .: "checking" >>= traverse (A.withObject "checking" $ \c -> (,) <$> c .: "done" <*> c .: "total")
      when (isFollowing /= (isNothing stop && isNothing checking)) $
        fail "following is true exactly when stop and checking are null"
      reorganising <- o .: "reorganising"
      return NodeHealth {..}

-- | The check of type @node@: it fails when the node does not answer, its
-- ZeroMQ messages do not arrive, it is in its initial block download, the
-- store no longer follows it (a stop), or the store has not started to
-- follow it yet (it is making the first check of its chain). A node that
-- does not answer is said first: it is the cause of the rest. A stop is
-- said as an alarm, with its reason; the check of the chain is said as the
-- step of a start that it is ('checkingText'), or, while the node does not
-- answer, as a check that waits for it ('checkDueText'): the store owes the
-- check from the moment it loses its node, and cannot make it before the
-- node answers. A stop is the worse of the two: with both, only the stop
-- is said.
nodeCheck :: NodeHealth -> Check
nodeCheck n =
  Check
    { status = if null problems then Passing else Failing,
      text =
        T.unwords $
          (if null problems then [following'] else problems)
            <> [ "The store is taking in a reorganisation of its node's chain: requests go on, from the fleet tip."
               | n.reorganising
               ],
      detail = NodeDetail n
    }
  where
    problems =
      [noRpcText | not n.rpc]
        <> [ if n.rpc then checkingText done total else checkDueText
           | Nothing <- [n.stop],
             Just (done, total) <- [n.checking]
           ]
        <> [noZmqText | not n.zmq]
        <> [downloadText | not n.synced]
        <> [notFollowingText r | Just r <- [n.stop]]
    following' =
      "The store follows its node: the node answers its RPC, its ZeroMQ messages arrive, \
      \and it is out of its initial block download."

-- | What is said of a store whose follower has stopped, with its reason.
notFollowingText :: Text -> Text
notFollowingText reason =
  T.unwords
    [ "The store no longer follows the node's chain: its follower has stopped, and it takes no new block.",
      "Reason: " <> reason
    ]

-- | What is said of a store that has not started to follow its node: it is
-- making the first check of its chain, at the blocks looked at (first) of
-- how many (second). Not an alarm: a step of every start.
checkingText :: Int -> Int -> Text
checkingText done total =
  T.unwords
    [ "The store is not following its node yet: it is checking where the node's files hold",
      "the blocks of its chain, at block",
      T.pack (show done),
      "of",
      T.pack (show total) <> ".",
      "It is a step of every start, and it takes no more than a minute or so on a main network."
    ]

-- | What is said of a store that owes the check of its chain to a node
-- that does not answer: it makes it as soon as the node answers
-- ('checkingText').
checkDueText :: Text
checkDueText =
  "The store is not following its node yet: once the node answers, it checks where the node's files \
  \hold the blocks of its chain, a step of every start of the node."

-- | What is said of a node that does not answer its RPC.
noRpcText :: Text
noRpcText = "The node does not answer its RPC: the store can read nothing more from it until it does."

-- | What is said of a store whose subscription to the ZeroMQ messages of
-- its node is not connected.
noZmqText :: Text
noZmqText =
  "The ZeroMQ messages of the node do not arrive: \
  \the store does not hear of new blocks and transactions until they do."

-- | What is said of a node in its initial block download.
downloadText :: Text
downloadText =
  "The node is in its initial block download: its chain is behind the network's, and so is the store's."

-- | Whether the store has the blocks of its node, and whether its node's
-- best block is recent: the @data@ of the check of type @blocks@.
--
-- The node validates the chain and the store imports what the node has, so
-- the store can be no further than its node. The check fails when the
-- store is more than @maxLag@ blocks behind the best header of its node,
-- as while the node is in its initial block download or the store syncs,
-- and when the best header is older than @maxAge@ seconds (never, when
-- @maxAge@ is 'Nothing', as on a regtest chain): the node may be stuck, or
-- the network found no block for that long. It fails too while
-- the store does not know the best header of its node (@headers@ is
-- 'Nothing', @null@ in the JSON, and so is @lag@): it cannot say that it
-- has every block of a chain whose head it has not heard. That lasts until
-- the store's link to its node is up: a client should ask again in a
-- moment, or go to another store meanwhile.
data BlocksHealth = BlocksHealth
  { -- | height of the best header of the node; 'Nothing' while the store
    -- has not heard its node's best block since it started
    headers :: !(Maybe BlockHeight),
    -- | height of the best block in the database
    blocks :: !BlockHeight,
    -- | blocks that the database may be behind the best header
    maxLag :: !Word32,
    -- | seconds since the best header came, by its time or by when the store
    -- heard of it if that is earlier; zero or less for a header dated ahead
    -- of the clock, as miners may date them
    age :: !Int64,
    -- | seconds that the best header may be old; 'Nothing' for no limit,
    -- as on a regtest chain, where blocks come only when asked for, and
    -- @-1@ in the JSON. Any other negative number is refused when read.
    -- A client that compares @age <= max-age@ must read @-1@ as no limit.
    maxAge :: !(Maybe Word64)
  }
  deriving (Show, Eq, Generic, NFData)

-- | How many blocks the database is behind the best header of the node,
-- negative when it is ahead; 'Nothing' while the best header is not known.
-- As integers: the difference of two heights does not fit their type. The
-- @lag@ of the JSON.
blocksLag :: BlocksHealth -> Maybe Integer
blocksLag b = (\top -> toInteger top - toInteger b.blocks) <$> b.headers

instance ToJSON BlocksHealth where
  toJSON = A.object . blocksHealthPairs
  toEncoding = A.pairs . mconcat . blocksHealthPairs

-- | The fields of a t'BlocksHealth' in the JSON, in the order in which they are written.
blocksHealthPairs :: (A.KeyValue e kv) => BlocksHealth -> [kv]
blocksHealthPairs b =
  [ "headers" .= b.headers,
    "blocks" .= b.blocks,
    "lag" .= blocksLag b,
    "max-lag" .= b.maxLag,
    "age" .= b.age,
    "max-age" .= maybe (-1) toInteger b.maxAge
  ]

instance FromJSON BlocksHealth where
  parseJSON =
    A.withObject "BlocksHealth" $ \o -> do
      headers <- o .: "headers"
      blocks <- o .: "blocks"
      maxLag <- o .: "max-lag"
      age <- o .: "age"
      written <- o .: "max-age"
      maxAge <- case compare written (0 :: Integer) of
        LT | written == -1 -> return Nothing
        LT -> fail "max-age is -1 for no limit, or a number of seconds, not less than 0"
        _
          | written <= toInteger (maxBound :: Word64) -> return (Just (fromInteger written))
          | otherwise -> fail "max-age is too large"
      return BlocksHealth {..}

-- | The check of type @blocks@: it fails when the database is too far
-- behind the best header, or the best header is not known, or too old, and
-- says what fails first.
blocksCheck :: BlocksHealth -> Check
blocksCheck b =
  Check
    { status = if lagOK && ageOK then Passing else Failing,
      text = T.unwords (if lagOK && not ageOK then [ageText, lagText] else [lagText, ageText]),
      detail = BlocksDetail b
    }
  where
    lagOK = maybe False (<= toInteger b.maxLag) (blocksLag b)
    -- a limit past the largest Int64 is shown as that largest one
    durationW limit = duration (fromInteger (Ord.min (toInteger (maxBound :: Int64)) (toInteger limit)))
    ageOK = maybe True (\limit -> toInteger b.age <= toInteger limit) b.maxAge
    lagText = case b.headers of
      Nothing ->
        "The best block of the node is not known yet: \
        \the store has not heard it from its node since it started."
      Just top
        | behind < 0 ->
            T.unwords
              [ "The database is at height " <> shown b.blocks <> ",",
                "ahead of the best header at " <> shown top <> ":",
                "the headers catch up in a moment."
              ]
        | behind == 0 -> "The database has every block up to the best header, at height " <> shown top <> "."
        | lagOK ->
            T.unwords
              [ "The database is " <> plural behind "block" <> " behind the best header,",
                "at height " <> shown top <> ", within the " <> shown b.maxLag <> " allowed."
              ]
        | otherwise ->
            T.unwords
              [ "The database is " <> plural behind "block" <> " behind the best header,",
                "at height " <> shown top <> ", more than the " <> shown b.maxLag <> " allowed:",
                "the store is syncing, or cannot import blocks fast enough."
              ]
        where
          behind = toInteger top - toInteger b.blocks
    ageText = case b.maxAge of
      Nothing
        | b.age <= 0 -> "The best header is new, with no age limit."
        | otherwise -> "The best header is " <> duration b.age <> " old, with no age limit."
      Just limit
        | b.age <= 0 -> "The best header is new, within the " <> durationW limit <> " allowed."
        | ageOK ->
            T.unwords
              [ "The best header is " <> duration b.age <> " old,",
                "within the " <> durationW limit <> " allowed."
              ]
        | otherwise ->
            T.unwords
              [ "The best header is " <> duration b.age <> " old,",
                "more than the " <> durationW limit <> " allowed:",
                "the node may be stuck or behind, or the network has found no block for that long."
              ]

-- | Whether RocksDB lets the writes of the store through.
data DatabaseWrites
  = -- | at full speed
    WritesFlowing
  | -- | slowed down, to let compactions catch up
    WritesDelayed
  | -- | stopped, until compactions or flushes catch up
    WritesStopped
  deriving (Show, Eq, Ord, Enum, Bounded, Generic, NFData)

instance ToJSON DatabaseWrites where
  toJSON = A.String . writesName

instance FromJSON DatabaseWrites where
  parseJSON = A.withText "DatabaseWrites" $ \t ->
    maybe (fail ("Not a state of writes: " <> cs t)) return $
      find ((== t) . writesName) [minBound .. maxBound]

-- | The name of a state of writes in JSON.
writesName :: DatabaseWrites -> Text
writesName = \case
  WritesFlowing -> "flowing"
  WritesDelayed -> "delayed"
  WritesStopped -> "stopped"

-- | The state of the database of the store, as RocksDB reports it: the
-- @data@ of the check of type @database@.
--
-- RocksDB writes to memory first, flushes what it wrote to files, and
-- merges the files in the background (compaction). When compaction falls
-- behind, it slows writes down and then stops them, and a store whose
-- writes are stopped imports nothing: that fails the check, and so does a
-- store that cannot read whether its writes are stopped ('writes' is
-- 'Nothing'). Delayed writes, and errors in the background, make the check
-- degraded: the store imports, and someone should look. Delayed writes are
-- normal while a store syncs, when the check of the blocks fails anyway.
-- The other numbers say why writes are slow, and are not judged: a store
-- that syncs runs compactions all the time.
--
-- Each number is read from a property of RocksDB, and one that RocksDB
-- does not give is 'Nothing', @null@ in the JSON: not known, never 0. A
-- number that cannot be read decides nothing, and the text says that it is
-- not known.
data DatabaseHealth = DatabaseHealth
  { -- | whether writes go through; 'Nothing' when RocksDB does not say
    -- whether it stops writes, or how much it slows them down
    writes :: !(Maybe DatabaseWrites),
    -- | bytes that RocksDB estimates it has to compact, over every column
    -- family
    pendingCompaction :: !(Maybe Word64),
    -- | bytes a second that writes are slowed to, 0 when they are not
    delayedWriteRate :: !(Maybe Word64),
    -- | compactions running
    compactions :: !(Maybe Word32),
    -- | flushes of memory to files running
    flushes :: !(Maybe Word32),
    -- | tables in memory that are full and wait to be flushed, over every
    -- column family
    memtables :: !(Maybe Word32),
    -- | bytes of the table files that the database reads now, over every
    -- column family (@rocksdb.live-sst-files-size@: the files that only an
    -- old version, held by a read or a compaction, still needs are not
    -- counted)
    size :: !(Maybe Word64),
    -- | bytes of those files that hold live data, as RocksDB estimates
    liveData :: !(Maybe Word64),
    -- | errors of the work in the background since the database opened;
    -- after one, RocksDB may refuse writes
    errors :: !(Maybe Word64)
  }
  deriving (Show, Eq, Generic, NFData)

instance ToJSON DatabaseHealth where
  toJSON = A.object . databaseHealthPairs
  toEncoding = A.pairs . mconcat . databaseHealthPairs

-- | The fields of a t'DatabaseHealth' in the JSON, in the order in which they are written.
databaseHealthPairs :: (A.KeyValue e kv) => DatabaseHealth -> [kv]
databaseHealthPairs d =
  [ "writes" .= d.writes,
    "pending-compaction-bytes" .= d.pendingCompaction,
    "delayed-write-rate" .= d.delayedWriteRate,
    "running-compactions" .= d.compactions,
    "running-flushes" .= d.flushes,
    "immutable-memtables" .= d.memtables,
    "size-bytes" .= d.size,
    "live-data-bytes" .= d.liveData,
    "background-errors" .= d.errors
  ]

instance FromJSON DatabaseHealth where
  parseJSON =
    A.withObject "DatabaseHealth" $ \o -> do
      writes <- o .: "writes"
      pendingCompaction <- o .: "pending-compaction-bytes"
      delayedWriteRate <- o .: "delayed-write-rate"
      compactions <- o .: "running-compactions"
      flushes <- o .: "running-flushes"
      memtables <- o .: "immutable-memtables"
      size <- o .: "size-bytes"
      liveData <- o .: "live-data-bytes"
      errors <- o .: "background-errors"
      return DatabaseHealth {..}

-- | The check of type @database@: it fails when writes are stopped or
-- RocksDB does not say, and is degraded when they are delayed or there
-- were errors in the background. Its text says the state of the writes,
-- the errors, the size of the files, and the work that RocksDB has in
-- hand, of which only what there is.
databaseCheck :: DatabaseHealth -> Check
databaseCheck d =
  Check
    { status = case d.writes of
        Nothing -> Failing
        Just WritesStopped -> Failing
        Just WritesDelayed -> Degraded
        Just WritesFlowing
          | erred -> Degraded
          | otherwise -> Passing,
      text =
        T.unwords $
          [ case d.writes of
              Just WritesFlowing -> "RocksDB writes at full speed."
              Just WritesDelayed ->
                T.unwords
                  [ "RocksDB delays writes to " <> maybe "a rate not known" bytes d.delayedWriteRate <> " a second,",
                    "to let compactions catch up."
                  ]
              Just WritesStopped ->
                "RocksDB stopped writes until compactions or flushes catch up: the store imports nothing."
              Nothing ->
                "RocksDB does not say whether it stops or slows down writes: \
                \the store cannot tell whether it imports blocks."
          ]
            <> [ plural n "error" <> " in the background since the database opened: see the log of the store."
               | Just n <- [d.errors],
                 n > 0
               ]
            <> [ case (d.size, d.liveData) of
                   (Just 0, _) -> "The database has written no files yet: what it holds is in memory."
                   (Just n, live) ->
                     "Its files hold " <> bytes n <> ", " <> maybe "live data not known" liveText live <> "."
                   (Nothing, _) -> "The size of its files is not known.",
                 if null work
                   then "Nothing waits to be compacted or flushed."
                   else T.intercalate ", " work <> "."
               ]
            <> ["Not known: " <> T.intercalate ", " unknown <> "." | not (null unknown)],
      detail = DatabaseDetail d
    }
  where
    erred = any (> 0) d.errors
    liveText l = bytes l <> " of them live data"
    -- what RocksDB has to do, without the parts that are nothing or not
    -- known
    work =
      capitalised $
        [bytes n <> " to compact" | Just n <- [d.pendingCompaction], n > 0]
          <> [plural n "compaction" <> " running" | Just n <- [d.compactions], n > 0]
          <> [plural n "flush" <> " running" | Just n <- [d.flushes], n > 0]
          <> [plural n "full table" <> " in memory to flush" | Just n <- [d.memtables], n > 0]
    -- what RocksDB did not say, of the work and the errors
    unknown =
      ["the bytes to compact" | isNothing d.pendingCompaction]
        <> ["the compactions running" | isNothing d.compactions]
        <> ["the flushes running" | isNothing d.flushes]
        <> ["the full tables in memory" | isNothing d.memtables]
        <> ["the errors in the background" | isNothing d.errors]
    capitalised (w : ws) = (T.toUpper (T.take 1 w) <> T.drop 1 w) : ws
    capitalised [] = []

-- | How the store stands with the mempool of its node: the @data@ of the
-- check of type @mempool@, which never fails.
--
-- The store hears of each transaction that enters the mempool of its node
-- through the node's ZeroMQ messages. One that it misses, because it was
-- away, or behind, or had no room, it gets back only by reading the whole
-- mempool of the node again by RPC, which it does when it may have missed
-- one. The mempool of the node is the only one there is to read: a node
-- itself cannot know that it holds every transaction of the network, so
-- @synced@ says that the store has what its node has, and no more.
--
-- Nothing of the mempool fails the health. A store at the head of the
-- chain answers every request rightly from what it has, whatever the state
-- of its mempool: one that just started and is still filling it, one whose
-- node has gone quiet, one that waits for transactions to take in. Two
-- things make the check degraded, for someone to look: no transaction or
-- block for longer than @maxAge@ (the store may hear nothing from its node), and more
-- transactions waiting to be taken in than 'maxPending'. A mempool that is
-- not synced, as after a start or a reorganisation, is neither: the text
-- says it, and @synced@. One that a reorganisation left short says it in
-- @restoring@ too, which nothing else sets.
data MempoolHealth = MempoolHealth
  { -- | whether the shared mempool holds the mempool of the node as the
    -- store last read it: the store has taken in every transaction that
    -- the reading named, and has missed nothing since. What the node took
    -- after the reading is on its way, and leaves it true: a busy node
    -- never stops taking transactions. False means that the store is still
    -- taking in what it read, or may have missed part of the mempool
    -- ('dirty') and is about to read it again
    synced :: !Bool,
    -- | whether the shared mempool has been @synced@ at least once since
    -- the store started, as a pump is primed once it was first filled: a
    -- store whose shared mempool lost what it had is primed and not synced
    primed :: !Bool,
    -- | whether the shared mempool is short of what a reorganisation of
    -- the chain took out of it: true from the moment that the fleet tip
    -- moved off the blocks that a reorganisation abandoned, which takes out
    -- of the shared mempool everything that spent from them, until the
    -- store has taken in everything that the first whole reading of the
    -- node's mempool made after that move named. The node takes back
    -- what is still valid of those blocks, and only that reading brings
    -- it back. Every store of a fleet says the same. While it is true, a
    -- transaction that the node holds may be missing from the shared
    -- mempool, and a balance may lack what it spends or pays. Not the
    -- same as not @synced@, which a single transaction that the shared
    -- mempool refused keeps false until the next block
    restoring :: !Bool,
    -- | whether the store may have missed transactions that its node has,
    -- and has not read the node's mempool since: it gave some up, its
    -- ZeroMQ messages had a gap, or the shared mempool lost what it had
    dirty :: !Bool,
    -- | distinct transaction ids on their way to the shared mempool: to
    -- fetch from the node, fetched and not yet taken in, or held (each id
    -- once)
    known :: !Word32,
    -- | transaction ids held: the shared mempool would not take them yet,
    -- because a parent is missing or a conflict lasts until the next block,
    -- and the store does not ask for them again; some of the @known@, so
    -- never more than @known@
    held :: !Word32,
    -- | transactions of the node's mempool that the store asked its node
    -- for and has not taken in yet
    pending :: !Word32,
    -- | transactions that may be pending before the check is degraded
    maxPending :: !Word32,
    -- | seconds since the newest transaction entered the shared mempool or
    -- the best header came, whichever is newer
    age :: !Int64,
    -- | seconds that may pass without either before the check is degraded
    maxAge :: !Int64
  }
  deriving (Show, Eq, Generic, NFData)

instance ToJSON MempoolHealth where
  toJSON = A.object . mempoolHealthPairs
  toEncoding = A.pairs . mconcat . mempoolHealthPairs

-- | The fields of a t'MempoolHealth' in the JSON, in the order in which they are written.
mempoolHealthPairs :: (A.KeyValue e kv) => MempoolHealth -> [kv]
mempoolHealthPairs m =
  [ "synced" .= m.synced,
    "primed" .= m.primed,
    "restoring" .= m.restoring,
    "dirty" .= m.dirty,
    "known" .= m.known,
    "held" .= m.held,
    "pending" .= m.pending,
    "max-pending" .= m.maxPending,
    "age" .= m.age,
    "max-age" .= m.maxAge
  ]

instance FromJSON MempoolHealth where
  parseJSON =
    A.withObject "MempoolHealth" $ \o -> do
      synced <- o .: "synced"
      primed <- o .: "primed"
      restoring <- o .: "restoring"
      dirty <- o .: "dirty"
      known <- o .: "known"
      held <- o .: "held"
      pending <- o .: "pending"
      maxPending <- o .: "max-pending"
      age <- o .: "age"
      maxAge <- o .: "max-age"
      return MempoolHealth {..}

-- | The check of type @mempool@: degraded when no transaction or block came
-- for too long, or too many transactions wait to be taken in, which it
-- says first; it never fails.
mempoolCheck :: MempoolHealth -> Check
mempoolCheck m =
  Check
    { status = if quiet || crowded then Degraded else Passing,
      text =
        T.unwords $
          [ T.unwords
              [ "No transaction or block came for " <> duration m.age <> ",",
                "more than the " <> duration m.maxAge <> " allowed:",
                "the store may hear nothing from its node."
              ]
          | quiet
          ]
            <> [ T.unwords
                   [ waiting <> ",",
                     "more than the " <> shown m.maxPending <> " allowed:",
                     "the node does not give what the store asks for, or the store cannot take it in fast enough."
                   ]
               | crowded
               ]
            <> [if m.synced then "The shared mempool holds what the node's holds." else syncingText]
            <> [restoringText | m.restoring]
            <> ["It may have missed some, and is about to read the node's mempool again." | m.dirty]
            <> [ T.unwords
                   [ plural m.known "transaction",
                     if m.known == 1 then "is" else "are",
                     "on the way to the shared mempool,",
                     shown m.held <> " held."
                   ]
               | m.known > 0
               ]
            <> [waiting <> ", within the " <> shown m.maxPending <> " allowed." | not crowded, m.pending > 0],
      detail = MempoolDetail m
    }
  where
    quiet = m.age > m.maxAge
    crowded = m.pending > m.maxPending
    waiting =
      plural m.pending "transaction" <> " " <> (if m.pending == 1 then "is" else "are") <> " waiting to be imported"

-- | What is said of a store whose shared mempool is not synced.
syncingText :: Text
syncingText = "Its mempool is not synced yet: it has not taken in all that it read of its node's mempool."

-- | What is said of a store whose shared mempool is short of what a
-- reorganisation took out of it (@restoring@ of t'MempoolHealth').
restoringText :: Text
restoringText =
  "A reorganisation of the chain took transactions out of it, and it has not taken back yet all that the node kept."

-- | How the store stands with the other stores of its fleet: the @data@ of
-- the check of type @fleet@.
--
-- Stores that share one Redis answer from one block, the fleet tip, and
-- one mempool. One store, the keeper, keeps both: it writes the shared
-- mempool and moves the tip. @keeper@ is a fact. @rebuilding@ degrades
-- the check without failing it: the store answers, with part of the
-- mempool. Each of the two others is a boolean named by one word, true
-- when it is wrong, and fails the check ('fleetCheck'), as the fields of
-- 'nodeCheck' do.
--
-- The two that fail say how this store's node stands against the block
-- that the keeper holds next, which every store votes on, each by the
-- chainwork that its own node gives (@getblockheader@): the store never
-- works the figure out itself. A store that fails either does not answer
-- for its fleet, so that a balancer sends its requests elsewhere, and goes
-- on following its node and voting.
data FleetHealth = FleetHealth
  { -- | the fleet's shared mempool is filling again from the keeper's
    -- node, after a change of keeper, an emptied Redis or a restart of
    -- the pool. No request is held back: answers show only part of the
    -- mempool until the keeper's mirror has its node's mempool in it
    -- again. It degrades the check and does not fail it: a balancer
    -- keeps the store, and a reader knows why a transaction is missing
    rebuilding :: !Bool,
    -- | this store is the keeper of its fleet. A fact
    keeper :: !Bool,
    -- | this store's node follows another chain than the keeper's next
    -- block, with at least as much work as that block
    conflict :: !Bool,
    -- | this store's node is on the keeper's chain, two blocks or more
    -- below the keeper's next block
    behind :: !Bool
  }
  deriving (Show, Eq, Generic, NFData)

instance ToJSON FleetHealth where
  toJSON = A.object . fleetHealthPairs
  toEncoding = A.pairs . mconcat . fleetHealthPairs

-- | The fields of a t'FleetHealth' in the JSON, in the order in which they are written.
fleetHealthPairs :: (A.KeyValue e kv) => FleetHealth -> [kv]
fleetHealthPairs f =
  ["rebuilding" .= f.rebuilding, "keeper" .= f.keeper, "conflict" .= f.conflict, "behind" .= f.behind]

instance FromJSON FleetHealth where
  parseJSON =
    A.withObject "FleetHealth" $ \o -> do
      rebuilding <- o .: "rebuilding"
      keeper <- o .: "keeper"
      conflict <- o .: "conflict"
      behind <- o .: "behind"
      return FleetHealth {..}

-- | The check of type @fleet@: it fails when the store's node is in
-- conflict with the keeper's next block or behind it, is degraded while
-- the shared mempool fills again, and says whether the store keeps the
-- fleet.
fleetCheck :: FleetHealth -> Check
fleetCheck f =
  Check
    { status = case (null problems, f.rebuilding) of
        (False, _) -> Failing
        (True, True) -> Degraded
        (True, False) -> Passing,
      text =
        T.unwords $
          problems
            <> [ if f.keeper
                   then "The store is the keeper of its fleet: it writes the shared mempool and moves the fleet tip."
                   else "The store is not the keeper of its fleet."
               ]
            <> [ "The shared mempool is filling again from the keeper's node: answers show only part of \
                 \the mempool until it is full."
               | f.rebuilding
               ],
      detail = FleetDetail f
    }
  where
    -- what fails the check, first in the text
    problems =
      [ "Its node follows another chain than the block that the keeper of its fleet holds next, \
        \with at least as much work: it does not answer for the fleet until its node or the keeper's \
        \takes the other's chain."
      | f.conflict
      ]
        <> [ "Its node is two blocks or more behind the block that the keeper of its fleet holds next: \
             \it does not answer for the fleet until its node catches up."
           | f.behind
           ]

-- | How a store stands with the outside service that gives it prices: the
-- @data@ of the check of type @prices@. Only a store that serves the
-- endpoints of Blockchain.info, on a chain that has a price, asks for
-- prices, and only it has this check.
--
-- The store asks the service in two ways: its ticker, the prices of now by
-- currency, on a period, and its history, the price at a time, only when a
-- request needs one (an export of history). So the data says, for each,
-- only what the store saw of its own requests, and the store sends no
-- request to find out: whether the last one succeeded, and how long ago the
-- last success was.
--
-- A failed last request makes the check degraded, never failing. A store
-- whose price service fails still has every block and answers every
-- request rightly but for the prices in some answers of Blockchain.info,
-- which are stale or missing; taking it out of service would take the
-- blocks away for the prices.
data PriceHealth = PriceHealth
  { -- | the ticker, asked on a period
    ticker :: !PriceService,
    -- | the history, asked when a request needs it
    history :: !PriceService
  }
  deriving (Show, Eq, Generic, NFData)

-- | What a store saw of its requests to one part of its price service. A
-- state that cannot be is not a value: a success has its age, and a store
-- that never had one says so, never a zero.
--
-- In the JSON, @asked@ is always written, a boolean. @up@, whether the last
-- request succeeded, and @success-age@, the seconds since the last success
-- or @null@ for never, are written exactly when @asked@ is true; @up@ true
-- has a number there. The parser holds to that and guesses nothing.
data PriceService
  = -- | the store has not asked since it started: the ticker before its
    -- first request, the history before a request needed it
    PriceNotAsked
  | -- | the last request succeeded, this many seconds ago
    PriceUp !Int64
  | -- | the last request failed; the seconds since the last success, or
    -- 'Nothing' if no request succeeded since the store started
    PriceDown !(Maybe Int64)
  deriving (Show, Eq, Generic, NFData)

-- | Whether the last request of the ticker or of the history failed: the
-- prices that the store gives are stale or missing. A part not asked yet
-- has not failed.
priceUnavailable :: PriceHealth -> Bool
priceUnavailable p = down p.ticker || down p.history
  where
    down = \case
      PriceDown _ -> True
      _ -> False

instance ToJSON PriceService where
  toJSON = \case
    PriceNotAsked -> A.object ["asked" .= False]
    PriceUp age -> A.object ["asked" .= True, "up" .= True, "success-age" .= age]
    PriceDown age -> A.object ["asked" .= True, "up" .= False, "success-age" .= age]

instance FromJSON PriceService where
  parseJSON =
    A.withObject "PriceService" $ \o -> do
      asked <- o .: "asked"
      up <- o .:? "up"
      -- present and null is never; absent is not asked
      age <- traverse (const (o .: "success-age")) (KeyMap.lookup "success-age" o)
      case (asked, up, age) of
        (False, Nothing, Nothing) -> return PriceNotAsked
        (False, _, _) -> fail "a price service not asked has no up and no success-age"
        (True, Just True, Just (Just a)) -> return (PriceUp a)
        (True, Just True, _) -> fail "a price service that is up needs the age of its success"
        (True, Just False, Just a) -> return (PriceDown a)
        (True, _, _) -> fail "a price service asked needs up and success-age"

instance ToJSON PriceHealth where
  toJSON = A.object . priceHealthPairs
  toEncoding = A.pairs . mconcat . priceHealthPairs

-- | The fields of a t'PriceHealth' in the JSON, in the order in which they are written.
priceHealthPairs :: (A.KeyValue e kv) => PriceHealth -> [kv]
priceHealthPairs p = ["ticker" .= p.ticker, "history" .= p.history]

instance FromJSON PriceHealth where
  parseJSON =
    A.withObject "PriceHealth" $ \o -> do
      ticker <- o .: "ticker"
      history <- o .: "history"
      return PriceHealth {..}

-- | The check of type @prices@: degraded when the last request of the
-- ticker or of the history failed, which it says first; it never fails.
pricesCheck :: PriceHealth -> Check
pricesCheck p =
  Check
    { status = if stale then Degraded else Passing,
      text =
        T.unwords $
          ["The prices are stale or missing: the price service failed its last request." | stale]
            <> [service "The ticker of prices" p.ticker, service "The history of prices" p.history],
      detail = PricesDetail p
    }
  where
    stale = priceUnavailable p
    service name = \case
      PriceNotAsked -> name <> " has not been asked since the store started."
      PriceUp age -> name <> " answered its last request, " <> ago age <> "."
      PriceDown Nothing -> name <> " failed its last request, and has not answered once since the store started."
      PriceDown (Just age) -> name <> " failed its last request; it last answered " <> ago age <> "."
    ago age = if age <= 0 then "just now" else duration age <> " ago"

-- | A whole number in decimal, with its thousands set apart by commas, as
-- people read them: @812,347@.
shown :: (Integral a) => a -> Text
shown n
  | n < 0 = "-" <> shown (negate (toInteger n))
  | otherwise = T.intercalate "," (groups (T.pack (show (toInteger n))))
  where
    groups t
      | T.length t <= 3 = [t]
      | otherwise = groups (T.dropEnd 3 t) <> [T.takeEnd 3 t]

-- | A count of things, with the plural of the noun when it is not one:
-- @plural 2 "block"@ is @2 blocks@.
plural :: (Integral a) => a -> Text -> Text
plural 1 noun = "1 " <> noun
plural n noun
  | "sh" `T.isSuffixOf` noun = shown n <> " " <> noun <> "es"
  | otherwise = shown n <> " " <> noun <> "s"

-- | Seconds in the largest unit that keeps them above one: @90@ is
-- @1 minute@, @7200@ is @2 hours@. Whole units, rounded down, which is
-- what a person reads at a glance.
duration :: Int64 -> Text
duration s
  | s < 0 = "0 seconds"
  | s < 60 = plural s "second"
  | s < 3600 = plural (s `div` 60) "minute"
  | s < 86400 = plural (s `div` 3600) "hour"
  | otherwise = plural (s `div` 86400) "day"

-- | Bytes in the largest unit of powers of 1,000 that keeps them above one,
-- with one decimal: @70000000000@ is @70.0 GB@.
bytes :: Word64 -> Text
bytes n = case dropWhile ((> toInteger n) . fst) units of
  (size, unit) : _ | size > 1 -> tenths (toInteger n * 10 `div` size) <> " " <> unit
  _ -> plural n "byte"
  where
    units = [(10 ^ (12 :: Int), "TB"), (10 ^ (9 :: Int), "GB"), (10 ^ (6 :: Int), "MB"), (1000, "kB")]
    tenths t = shown (t `div` 10) <> "." <> shown (t `mod` 10)

-- | The state of the RocksDB database of a store, as @\/dbstats@ answers
-- it: where its memory goes, how big it is on disk, whether it keeps up
-- with the writes, and the limit of open files it runs under.
--
-- An operator reads it to answer, in this order:
--
-- 1. __Where does the memory go?__ RocksDB's memory is outside the GHC
--    heap, so the heap's statistics do not show it. It is the memtables
--    and the table readers of each column family ('families'), and the
--    block cache that they share ('blockCache'). @memory-bytes@ of
--    @total@ adds the three up.
-- 2. __How big is the database on disk?__ The bytes of the table files and
--    of the live data in them, and the files at each level, per column
--    family.
-- 3. __Is it keeping up?__ The bytes that compaction has still to rewrite,
--    the full memtables waiting to be flushed, the compactions and flushes
--    running, and whether writes are stopped or slowed down.
-- 4. __Under which limit?__ The open files allowed ('openFilesLimit'),
--    against the table files there are (@table-files@ of @total@).
--
-- Every number is read from one of RocksDB's properties, named in the
-- comment of its field, and is an integer of bytes or a count, with its
-- unit in its name in the JSON. A property that RocksDB does not give is
-- 'Nothing', @null@ in the JSON, never 0: 0 is a value that RocksDB gave.
--
-- As in the health check, each part of the JSON (the whole, each column
-- family, the block cache and the totals) has a @text@: what its numbers
-- say, in a sentence or two for an operator, written from them by
-- 'dbStatsText', 'familyText', 'blockCacheText' and 'totalsText'. The
-- parser ignores it: the numbers are the data, and the text may change
-- between versions.
--
-- The totals are not fields: 'dbTotals' adds them up from the column
-- families, and the JSON writes them as @total@, so that a reader that
-- does not add finds them. The parser reads @total@ and refuses it when it
-- is not what the column families add up to, as it refuses a missing key,
-- a negative or fractional number, and a column family named twice: it
-- guesses nothing.
--
-- RocksDB's own report, the text of the property @rocksdb.stats@, is not
-- here: it is text for eyes, with tables and histograms whose format
-- changes between versions of RocksDB, and a program cannot read it. What
-- an operator needs of it is in the fields above.
data DbStats = DbStats
  { -- | each column family, in the order in which the store opens them
    families :: ![DbFamilyStats],
    -- | the block cache, which every column family shares
    blockCache :: !DbBlockCache,
    -- | compactions running now (@rocksdb.num-running-compactions@)
    runningCompactions :: !(Maybe Word64),
    -- | flushes of memtables to table files running now
    -- (@rocksdb.num-running-flushes@)
    runningFlushes :: !(Maybe Word64),
    -- | whether RocksDB has stopped every write, until compactions or
    -- flushes catch up (@rocksdb.is-write-stopped@). A store whose writes
    -- are stopped imports nothing
    writeStopped :: !(Maybe Bool),
    -- | bytes a second that writes are slowed down to, to let compactions
    -- catch up; 0 when they are not slowed
    -- (@rocksdb.actual-delayed-write-rate@)
    delayedWriteRate :: !(Maybe Word64),
    -- | errors of the work in the background since the database opened
    -- (@rocksdb.background-errors@); after one, RocksDB may refuse writes
    backgroundErrors :: !(Maybe Word64),
    -- | how many files RocksDB keeps open at most, as the store set it
    -- (@max_open_files@, an option and not a property)
    openFilesLimit :: !OpenFilesLimit
  }
  deriving (Show, Eq, Generic, NFData)

-- | One column family of the database of a store, in t'DbStats'.
data DbFamilyStats = DbFamilyStats
  { -- | its name, as the store opens it: @default@, @tx@, @addr-tx@...
    name :: !Text,
    -- | bytes of its memtables: the one being written, the full ones not
    -- flushed yet, and the flushed ones that an iterator still holds
    -- (@rocksdb.size-all-mem-tables@). Each grows up to the write buffer
    -- of the store before it is flushed
    memtableBytes :: !(Maybe Word64),
    -- | bytes that its open table files hold outside the block cache: their
    -- indexes and Bloom filters, about 0.9% of their data in a store, kept
    -- as long as a file is open (@rocksdb.estimate-table-readers-mem@)
    tableReaderBytes :: !(Maybe Word64),
    -- | full memtables that wait to be flushed to table files
    -- (@rocksdb.num-immutable-mem-table@): more than one or two, and the
    -- flushes fall behind the writes
    immutableMemtables :: !(Maybe Word64),
    -- | bytes that compaction has to rewrite to bring every level under its
    -- target size, as RocksDB estimates them
    -- (@rocksdb.estimate-pending-compaction-bytes@). RocksDB slows writes
    -- down, then stops them, when it grows too large
    pendingCompactionBytes :: !(Maybe Word64),
    -- | bytes of live data in its table files, as RocksDB estimates them
    -- (@rocksdb.estimate-live-data-size@); what is above it in
    -- @sstFileBytes@ is data deleted or written over that compaction has
    -- not dropped yet
    liveDataBytes :: !(Maybe Word64),
    -- | bytes of its table files on disk, those that the database reads now
    -- (@rocksdb.live-sst-files-size@)
    sstFileBytes :: !(Maybe Word64),
    -- | table files at each level, level 0 first
    -- (@rocksdb.num-files-at-level\<N\>@)
    filesPerLevel :: !(Maybe [Word64]),
    -- | keys in it, as RocksDB estimates them, counting those in memtables
    -- (@rocksdb.estimate-num-keys@); a key deleted or written over may be
    -- counted more than once until compaction drops its old versions
    estimatedKeys :: !(Maybe Word64)
  }
  deriving (Show, Eq, Generic, NFData)

-- | The block cache of the database of a store, in t'DbStats': where
-- RocksDB keeps the blocks of table files that it read, shared by every
-- column family.
data DbBlockCache = DbBlockCache
  { -- | bytes that it may hold (@rocksdb.block-cache-capacity@), as the
    -- store set it
    capacityBytes :: !(Maybe Word64),
    -- | bytes that it holds (@rocksdb.block-cache-usage@); once the store
    -- has run a while, close to 'capacityBytes'
    usageBytes :: !(Maybe Word64),
    -- | bytes of those that a read in progress uses and that the cache
    -- cannot drop (@rocksdb.block-cache-pinned-usage@)
    pinnedBytes :: !(Maybe Word64)
  }
  deriving (Show, Eq, Generic, NFData)

-- | How many files RocksDB keeps open at most. It opens each table file
-- that it reads and keeps it open, with its indexes and filters
-- (@tableReaderBytes@), while the limit allows: with fewer allowed than
-- there are table files, it closes some and opens them again, reading
-- their indexes and filters each time.
data OpenFilesLimit
  = -- | no limit: every table file stays open
    OpenFilesUnlimited
  | -- | at most this many
    OpenFilesAtMost !Word64
  deriving (Show, Eq, Generic, NFData)

instance ToJSON OpenFilesLimit where
  toJSON OpenFilesUnlimited = A.String "unlimited"
  toJSON (OpenFilesAtMost n) = toJSON n

instance FromJSON OpenFilesLimit where
  parseJSON = \case
    A.String "unlimited" -> return OpenFilesUnlimited
    v@(A.Number _) -> OpenFilesAtMost <$> parseJSON v
    v -> fail ("Not a limit of open files: " <> show v)

instance ToJSON DbBlockCache where
  toJSON c =
    A.object
      [ "capacity-bytes" .= c.capacityBytes,
        "usage-bytes" .= c.usageBytes,
        "pinned-bytes" .= c.pinnedBytes,
        "text" .= blockCacheText c
      ]

instance FromJSON DbBlockCache where
  parseJSON =
    A.withObject "DbBlockCache" $ \o -> do
      capacityBytes <- o .: "capacity-bytes"
      usageBytes <- o .: "usage-bytes"
      pinnedBytes <- o .: "pinned-bytes"
      return DbBlockCache {..}

instance ToJSON DbFamilyStats where
  toJSON f =
    A.object
      [ "name" .= f.name,
        "memtable-bytes" .= f.memtableBytes,
        "table-reader-bytes" .= f.tableReaderBytes,
        "immutable-memtables" .= f.immutableMemtables,
        "pending-compaction-bytes" .= f.pendingCompactionBytes,
        "live-data-bytes" .= f.liveDataBytes,
        "sst-file-bytes" .= f.sstFileBytes,
        "files-per-level" .= f.filesPerLevel,
        "estimated-keys" .= f.estimatedKeys,
        "text" .= familyText f
      ]

instance FromJSON DbFamilyStats where
  parseJSON =
    A.withObject "DbFamilyStats" $ \o -> do
      name <- o .: "name"
      memtableBytes <- o .: "memtable-bytes"
      tableReaderBytes <- o .: "table-reader-bytes"
      immutableMemtables <- o .: "immutable-memtables"
      pendingCompactionBytes <- o .: "pending-compaction-bytes"
      liveDataBytes <- o .: "live-data-bytes"
      sstFileBytes <- o .: "sst-file-bytes"
      filesPerLevel <- o .: "files-per-level"
      estimatedKeys <- o .: "estimated-keys"
      return DbFamilyStats {..}

-- | The totals of a t'DbStats', over every column family: the @total@ of
-- its JSON.
--
-- A total is 'Nothing' when one of the column families lacks what it adds
-- up, since a sum without a part is not the total. The sums are
-- 'Integer's, which no number of column families can overflow.
data DbTotals = DbTotals
  { -- | bytes of every memtable
    memtableBytes :: !(Maybe Integer),
    -- | bytes of the indexes and filters of every open table file
    tableReaderBytes :: !(Maybe Integer),
    -- | full memtables waiting to be flushed
    immutableMemtables :: !(Maybe Integer),
    -- | bytes that compaction has to rewrite
    pendingCompactionBytes :: !(Maybe Integer),
    -- | bytes of live data
    liveDataBytes :: !(Maybe Integer),
    -- | bytes of the table files
    sstFileBytes :: !(Maybe Integer),
    -- | table files, at every level: what 'openFilesLimit' is for
    tableFiles :: !(Maybe Integer),
    -- | keys, as RocksDB estimates them
    estimatedKeys :: !(Maybe Integer),
    -- | bytes of memory that RocksDB uses outside the GHC heap: the
    -- memtables, the table readers and what the block cache holds
    memoryBytes :: !(Maybe Integer)
  }
  deriving (Show, Eq, Generic, NFData)

-- | Add up the column families of a t'DbStats', and its memory.
dbTotals :: DbStats -> DbTotals
dbTotals s =
  DbTotals
    { memtableBytes = memtables,
      tableReaderBytes = readers,
      immutableMemtables = summed (.immutableMemtables),
      pendingCompactionBytes = summed (.pendingCompactionBytes),
      liveDataBytes = summed (.liveDataBytes),
      sstFileBytes = summed (.sstFileBytes),
      tableFiles = sum <$> traverse (fmap (sum . map toInteger) . (.filesPerLevel)) s.families,
      estimatedKeys = summed (.estimatedKeys),
      memoryBytes = sum <$> sequenceA [memtables, readers, toInteger <$> s.blockCache.usageBytes]
    }
  where
    memtables = summed (.memtableBytes)
    readers = summed (.tableReaderBytes)
    summed :: (DbFamilyStats -> Maybe Word64) -> Maybe Integer
    summed f = sum <$> traverse (fmap toInteger . f) s.families

instance ToJSON DbTotals where
  toJSON t =
    A.object
      [ "memtable-bytes" .= t.memtableBytes,
        "table-reader-bytes" .= t.tableReaderBytes,
        "immutable-memtables" .= t.immutableMemtables,
        "pending-compaction-bytes" .= t.pendingCompactionBytes,
        "live-data-bytes" .= t.liveDataBytes,
        "sst-file-bytes" .= t.sstFileBytes,
        "table-files" .= t.tableFiles,
        "estimated-keys" .= t.estimatedKeys,
        "memory-bytes" .= t.memoryBytes
      ]

instance FromJSON DbTotals where
  parseJSON =
    A.withObject "DbTotals" $ \o -> do
      memtableBytes <- o .: "memtable-bytes"
      tableReaderBytes <- o .: "table-reader-bytes"
      immutableMemtables <- o .: "immutable-memtables"
      pendingCompactionBytes <- o .: "pending-compaction-bytes"
      liveDataBytes <- o .: "live-data-bytes"
      sstFileBytes <- o .: "sst-file-bytes"
      tableFiles <- o .: "table-files"
      estimatedKeys <- o .: "estimated-keys"
      memoryBytes <- o .: "memory-bytes"
      return DbTotals {..}

instance ToJSON DbStats where
  toJSON s =
    A.object
      [ "families" .= s.families,
        "total" .= explained (dbTotals s),
        "block-cache" .= s.blockCache,
        "running-compactions" .= s.runningCompactions,
        "running-flushes" .= s.runningFlushes,
        "write-stopped" .= s.writeStopped,
        "delayed-write-rate-bytes-per-second" .= s.delayedWriteRate,
        "background-errors" .= s.backgroundErrors,
        "open-files-limit" .= s.openFilesLimit,
        "text" .= dbStatsText s
      ]
    where
      -- the totals with what they mean, which takes the limit of open
      -- files of the whole: a t'DbTotals' does not have it
      explained t = case toJSON t of
        A.Object o -> A.Object (KeyMap.insert "text" (A.String (totalsText s)) o)
        v -> v

instance FromJSON DbStats where
  parseJSON =
    A.withObject "DbStats" $ \o -> do
      families <- o .: "families"
      let names = map (.name) families
      unless (HashSet.size (HashSet.fromList names) == length names) $
        fail "a column family is named twice"
      blockCache <- o .: "block-cache"
      runningCompactions <- o .: "running-compactions"
      runningFlushes <- o .: "running-flushes"
      writeStopped <- o .: "write-stopped"
      delayedWriteRate <- o .: "delayed-write-rate-bytes-per-second"
      backgroundErrors <- o .: "background-errors"
      openFilesLimit <- o .: "open-files-limit"
      let stats = DbStats {..}
      total <- o .: "total"
      unless (total == dbTotals stats) $
        fail "the total is not what the column families add up to"
      return stats

-- | What the state of the database says, for people: whether RocksDB keeps
-- up with the writes of the store, and if not, what needs attention. In the
-- JSON of a t'DbStats' as @text@, beside the @text@ of each of its parts.
--
-- It needs attention when writes are stopped or slowed down, when
-- compaction has 64 GiB or more to rewrite (RocksDB's default
-- @soft_pending_compaction_bytes_limit@, where it starts to slow writes
-- down: the store keeps it), when the full memtables of a column family
-- wait in twos or more (two memtables a column family is RocksDB's
-- default, so a second full one means that flushes are behind), when
-- there are more table files than open files allowed, or after an error
-- in the background. A number that RocksDB did not give is said to be not
-- known, and is not taken for a problem. A program should read the
-- numbers, not the text, which may change between versions.
dbStatsText :: DbStats -> Text
dbStatsText s =
  T.unwords . filter (not . T.null) $
    (if attention then "The database needs attention." else "The database keeps up with the writes of the store.")
      : [writesText, compactionText, flushesText, filesText, errorsText, runningText]
  where
    totals = dbTotals s
    stopped = s.writeStopped == Just True
    delayed = maybe False (> 0) s.delayedWriteRate
    farBehind = maybe False (>= compactionFarBehind) totals.pendingCompactionBytes
    flushesBehind = any (maybe False (>= 2) . (.immutableMemtables)) s.families
    errors = maybe False (> 0) s.backgroundErrors
    attention = or [stopped, delayed, farBehind, flushesBehind, tooManyFiles s, errors]
    writesText = case (s.writeStopped, s.delayedWriteRate) of
      (Just True, _) ->
        "RocksDB has stopped every write until compactions or flushes catch up: the store imports nothing."
      (_, Just r)
        | r > 0 -> "RocksDB slows writes down to " <> binaryBytes r <> " a second, to let compactions catch up."
      (Just False, Just _) -> "Writes go through at full speed."
      _ -> "Whether writes are stopped or slowed down is not known."
    compactionText = case totals.pendingCompactionBytes of
      Nothing -> "What compaction has to rewrite is not known."
      Just 0 -> "Compaction has nothing to rewrite."
      Just n
        | farBehind -> "Compaction is far behind, with " <> binaryBytes n <> " to rewrite."
        | otherwise -> "Compaction has " <> binaryBytes n <> " to rewrite."
    flushesText
      | flushesBehind = "Flushes are behind: full memtables wait in a column family."
      | otherwise = ""
    filesText
      | tooManyFiles s =
          "There are more table files than open files allowed: RocksDB closes and opens them again, \
          \and reads their indexes and filters each time."
      | otherwise = ""
    errorsText = case s.backgroundErrors of
      Nothing -> "The errors in the background are not known."
      Just 0 -> ""
      Just n -> plural n "error" <> " in the background since the database opened: RocksDB may refuse writes."
    runningText = case (s.runningCompactions, s.runningFlushes) of
      (Just c, Just f) -> "Running now: " <> plural c "compaction" <> " and " <> plural f "flush" <> "."
      _ -> "What runs now is not known."

-- | RocksDB's default @soft_pending_compaction_bytes_limit@, 64 GiB: from
-- there, compaction is far behind and RocksDB slows writes down.
compactionFarBehind :: Integer
compactionFarBehind = 64 * 1024 ^ (3 :: Int)

-- | There are more table files than RocksDB may keep open. Not when the
-- number of table files is not known.
tooManyFiles :: DbStats -> Bool
tooManyFiles s = case (s.openFilesLimit, (dbTotals s).tableFiles) of
  (OpenFilesAtMost n, Just files) -> files > toInteger n
  _ -> False

-- | What one column family holds, for people: its memory, its size on
-- disk, its keys and the work that it waits for. In the JSON of a
-- t'DbFamilyStats' as @text@.
familyText :: DbFamilyStats -> Text
familyText f =
  T.unwords
    [ "Column family " <> f.name <> ":",
      "memtables " <> knownBytes f.memtableBytes <> ",",
      "table readers (indexes and filters) " <> knownBytes f.tableReaderBytes <> ".",
      "On disk, " <> knownBytes f.sstFileBytes <> " of table files" <> files <> ",",
      "live data " <> knownBytes f.liveDataBytes <> ".",
      maybe "Its keys are not known." (\k -> "About " <> plural k "key" <> ".") f.estimatedKeys,
      case f.pendingCompactionBytes of
        Nothing -> "What compaction has to rewrite is not known."
        Just 0 -> "Nothing to compact."
        Just n -> binaryBytes n <> " to compact.",
      case f.immutableMemtables of
        Nothing -> "The full memtables are not known."
        Just 0 -> "No full memtable waits to be flushed."
        Just n
          | n >= 2 -> plural n "full memtable" <> " wait to be flushed: flushes are behind."
          | otherwise -> plural n "full memtable" <> " waits to be flushed."
    ]
  where
    files = case f.filesPerLevel of
      Nothing -> ", in a number of files not known"
      Just levels ->
        " in "
          <> plural (sum (map toInteger levels)) "file"
          <> " ("
          <> T.intercalate ", " (map shown levels)
          <> " by level)"

-- | What the block cache holds, for people: how much, against what it may
-- hold, and how much of it reads in progress pin. In the JSON of a
-- t'DbBlockCache' as @text@.
blockCacheText :: DbBlockCache -> Text
blockCacheText c =
  T.unwords
    [ "Block cache: used " <> knownBytes c.usageBytes <> " of " <> knownBytes c.capacityBytes <> share <> ",",
      "pinned by reads in progress " <> knownBytes c.pinnedBytes <> "."
    ]
  where
    share = case (c.usageBytes, c.capacityBytes) of
      (Just u, Just cap) | cap > 0 -> " (" <> percent (toInteger u) (toInteger cap) <> ")"
      _ -> ""

-- | What the totals of the database say, for people: the memory of RocksDB
-- outside the GHC heap and where it goes, the size of the database, and
-- its table files against the open files allowed. In the JSON of a
-- t'DbStats' as the @text@ of @total@.
totalsText :: DbStats -> Text
totalsText s =
  T.unwords
    [ "Memory of RocksDB outside the GHC heap: " <> knownInteger t.memoryBytes <> ",",
      "of which memtables " <> knownInteger t.memtableBytes <> ",",
      "table readers "
        <> knownInteger t.tableReaderBytes
        <> " and block cache "
        <> knownBytes s.blockCache.usageBytes
        <> ".",
      "Table files: " <> knownInteger t.sstFileBytes <> ", live data " <> knownInteger t.liveDataBytes <> ".",
      files
    ]
  where
    t = dbTotals s
    files = case (t.tableFiles, s.openFilesLimit) of
      (Nothing, _) -> "The number of table files is not known."
      (Just n, OpenFilesUnlimited) -> plural n "table file" <> ", with no limit of open files: all stay open."
      (Just n, OpenFilesAtMost l)
        | tooManyFiles s ->
            plural n "table file"
              <> ", more than the "
              <> open l
              <> ": RocksDB closes some and opens them again."
        | otherwise -> plural n "table file" <> ", within the " <> open l <> ": all stay open."
    open l = shown l <> " open files allowed"

-- | Bytes in the largest unit that keeps the number above one, with one
-- decimal: @1610612736@ is @1.5 GiB@. The units are powers of 1,024, not of
-- 1,000 as disks are sold.
binaryBytes :: (Integral a) => a -> Text
binaryBytes n = case dropWhile ((> toInteger n) . fst) units of
  (size, unit) : _ -> tenths (toInteger n * 10 `div` size) <> " " <> unit
  [] -> plural (toInteger n) "byte"
  where
    units = [(1024 ^ (i :: Int), u) | (i, u) <- [(4, "TiB"), (3, "GiB"), (2, "MiB"), (1, "KiB")]]
    tenths x = shown (x `div` 10) <> "." <> shown (x `mod` 10)

-- | 'binaryBytes' of a number that may not be known.
knownBytes :: Maybe Word64 -> Text
knownBytes = maybe "not known" binaryBytes

-- | 'binaryBytes' of a total that may not be known.
knownInteger :: Maybe Integer -> Text
knownInteger = maybe "not known" binaryBytes

-- | A share of a whole as a percentage with one decimal, rounded down:
-- @percent 1 3@ is @33.3%@. The total is above 0.
percent :: Integer -> Integer -> Text
percent part total =
  let tenths = part * 1000 `div` total
   in shown (tenths `div` 10) <> "." <> shown (tenths `mod` 10) <> "%"

-- | Event streamed by @\/events@.
data Event
  = -- | a new best block
    EventBlock !BlockHash
  | -- | a transaction entered or left the mempool
    EventTx !TxHash
  deriving (Show, Eq, Generic, NFData)

instance ToJSON Event where
  toJSON (EventTx h) =
    A.object ["type" .= String "tx", "id" .= h]
  toJSON (EventBlock h) =
    A.object ["type" .= String "block", "id" .= h]
  toEncoding (EventTx h) =
    A.pairs ("type" `A.pair` A.text "tx" <> "id" `A.pair` toEncoding h)
  toEncoding (EventBlock h) =
    A.pairs ("type" `A.pair` A.text "block" <> "id" `A.pair` toEncoding h)

instance FromJSON Event where
  parseJSON =
    A.withObject "event" $ \o -> do
      t <- o .: "type"
      case t of
        "tx" -> do
          i <- o .: "id"
          return $ EventTx i
        "block" -> do
          i <- o .: "id"
          return $ EventBlock i
        _ -> fail $ "Could not recognize event type: " <> t

-- | What a client says to the server over the WebSocket at @\/events@, to
-- choose the transactions it hears about.
--
-- A wallet cares for its own transactions, and a busy mempool has thousands
-- of others, each an event that costs the client a request to find out it
-- was not for it. With these the server does the sorting: it knows the body
-- of every transaction as it comes in, and tells a client only of those that
-- touch what the client watches. It follows the three ways a wallet has of
-- saying what is its own: a list of addresses, an extended public key, and
-- the Bloom filter of BIP 37 that SPV clients send to a node, which hides
-- the addresses among false positives.
--
-- A connection starts unfiltered and hears of every transaction, unless the
-- URL that opened it says otherwise. The first of these commands, other
-- than 'EventAll', turns it into a filtered one, which hears of a
-- transaction when it matches the filter or pays to or spends from a
-- watched address or one derived from a watched key. Blocks are always
-- reported: there are few, and they are how a client knows that its
-- transactions confirmed.
--
-- There are no answers. As between a node and an SPV client, a command the
-- server cannot accept ends the connection, with the reason in the close
-- frame.
--
-- A command is a JSON object with a @type@. A key is
-- watched under one type of address, so a wallet that uses several types
-- sends a command for each.
data EventCommand (n :: Net)
  = -- | @{"type":"watch","addresses":[...]}@: watch these addresses as
    -- well
    EventWatch ![Address n]
  | -- | @{"type":"unwatch","addresses":[...]}@: stop watching
    -- these addresses
    EventUnwatch ![Address n]
  | -- | @{"type":"watch","xpub":"...","derive":"segwit"}@: watch the
    -- addresses of this key as well, those in use and the gap after them,
    -- which moves on as they get used; @derive@ may be left out for legacy
    -- addresses
    EventWatchXPub !XPubSpec
  | -- | @{"type":"unwatch","xpub":"...","derive":"segwit"}@: stop
    -- watching this key
    EventUnwatchXPub !XPubSpec
  | -- | @{"type":"filterload","filter":"hex","functions":n,"tweak":n,"flags":n}@:
    -- set the Bloom filter of the connection, in place of the one it had
    EventFilterLoad !BloomFilter
  | -- | @{"type":"filteradd","data":"hex"}@: add an element of at most
    -- 'maxFilterAddSize' bytes to the filter
    EventFilterAdd !ByteString
  | -- | @{"type":"filterclear"}@: remove the filter; the addresses
    -- and keys stay watched
    EventFilterClear
  | -- | @{"type":"all"}@: forget everything watched and the filter,
    -- and hear of every transaction again
    EventAll
  | -- | @{"type":"none"}@: forget everything watched and the filter,
    -- and hear of no transaction, only of blocks, until something is
    -- watched
    EventNone
  deriving (Show, Eq, Generic, NFData)

-- | An element for a Bloom filter, refused when longer than a node takes.
filterElement :: (MonadFail m) => ByteString -> m ByteString
filterElement d
  | B.length d > maxFilterAddSize = fail "Filter element too long"
  | otherwise = return d

-- | The text of an address and that of an extended public key depend on the
-- network.
instance (KnownNetwork n) => ToJSON (EventCommand n) where
  toJSON = \case
    EventWatch as -> addresses "watch" as
    EventUnwatch as -> addresses "unwatch" as
    EventWatchXPub x -> xpub "watch" x
    EventUnwatchXPub x -> xpub "unwatch" x
    EventFilterLoad f ->
      A.object
        [ "type" .= String "filterload",
          "filter" .= encodeHex (B.pack (toList f.array)),
          "functions" .= f.functions,
          "tweak" .= f.tweak,
          "flags" .= B.head (runPutS (serialize f.flags))
        ]
    EventFilterAdd d ->
      A.object ["type" .= String "filteradd", "data" .= encodeHex d]
    EventFilterClear -> A.object ["type" .= String "filterclear"]
    EventAll -> A.object ["type" .= String "all"]
    EventNone -> A.object ["type" .= String "none"]
    where
      addresses t as =
        A.object ["type" .= String t, "addresses" .= map toJSON as]
      xpub t x =
        A.object
          [ "type" .= String t,
            "xpub" .= marshalValue (network @n) x.key,
            "derive" .= deriveTypeToText x.deriv
          ]

instance (KnownNetwork n) => FromJSON (EventCommand n) where
  parseJSON =
    A.withObject "EventCommand" $ \o ->
      o .: "type" >>= \case
        "watch" -> watched o EventWatch EventWatchXPub
        "unwatch" -> watched o EventUnwatch EventUnwatchXPub
        "filterload" -> do
          filterBytes <- hex =<< o .: "filter"
          when (B.length filterBytes > maxBloomSize) $ fail "Filter too large"
          functions <- o .: "functions"
          when (functions > maxHashFuncs) $ fail "Too many hash functions"
          filterTweak <- o .: "tweak"
          flags <- o .: "flags" >>= flag
          return . EventFilterLoad $
            BloomFilter {array = Seq.fromList (B.unpack filterBytes), tweak = filterTweak, ..}
        "filteradd" -> fmap EventFilterAdd $ o .: "data" >>= hex >>= filterElement
        "filterclear" -> return EventFilterClear
        "all" -> return EventAll
        "none" -> return EventNone
        t -> fail $ "Could not recognize command type: " <> t
    where
      watched o as xs =
        o .:? "xpub" >>= \case
          Just v -> do
            key <- unmarshalValue (network @n) v
            name <- o .: "derive"
            deriv <- maybe (fail "Unknown derivation") return (textToDeriveType name)
            return $ xs XPubSpec {..}
          Nothing -> fmap as $ o .: "addresses" >>= mapM parseJSON
      hex = maybe (fail "Not hexadecimal") return . decodeHex
      flag n
        | n > 2 = fail "Unknown filter flags"
        | otherwise = either fail return $ runGetS deserialize (B.singleton n)

-- | Response that wraps a single value, encoded in JSON as @{\"result\": value}@.
newtype GenericResult a = GenericResult {get :: a}
  deriving stock (Show, Eq, Generic)
  deriving anyclass (NFData)

instance (ToJSON a) => ToJSON (GenericResult a) where
  toJSON (GenericResult b) = A.object ["result" .= b]
  toEncoding (GenericResult b) = A.pairs ("result" `A.pair` toEncoding b)

instance (FromJSON a) => FromJSON (GenericResult a) where
  parseJSON =
    A.withObject "GenericResult" $ \o -> GenericResult <$> o .: "result"

-- | Response with a value in its Bitcoin wire serialization, encoded in JSON
-- as a hex string in @{\"result\": hex}@.
newtype RawResult a = RawResult {get :: a}
  deriving stock (Show, Eq, Generic)
  deriving anyclass (NFData)

instance (Serial a) => ToJSON (RawResult a) where
  toJSON (RawResult b) =
    A.object ["result" .= String (encodeHex $ runPutS $ serialize b)]
  toEncoding (RawResult b) =
    A.pairs $ "result" `A.pair` hexEncoding (runPutL $ serialize b)

instance (Serial a) => FromJSON (RawResult a) where
  parseJSON =
    A.withObject "RawResult" $ \o -> do
      res <- o .: "result"
      let m = eitherToMaybe . whole =<< decodeHex res
      maybe (fail "Not the hexadecimal of one value") (return . RawResult) m

-- | List response, a JSON array.
newtype SerialList a = SerialList {get :: [a]}
  deriving stock (Show, Eq, Generic)
  deriving anyclass (NFData)

instance Semigroup (SerialList a) where
  SerialList a <> SerialList b = SerialList (a <> b)

instance Monoid (SerialList a) where
  mempty = SerialList mempty

instance (ToJSON a) => ToJSON (SerialList a) where
  toJSON (SerialList ls) = toJSON ls
  toEncoding (SerialList ls) = A.list toEncoding ls

instance (FromJSON a) => FromJSON (SerialList a) where
  parseJSON = fmap SerialList . parseJSON

-- | List of values in their Bitcoin wire serialization, encoded in JSON as a
-- list of hex strings.
newtype RawResultList a = RawResultList {get :: [a]}
  deriving stock (Show, Eq, Generic)
  deriving anyclass (NFData)

instance Semigroup (RawResultList a) where
  (RawResultList a) <> (RawResultList b) = RawResultList $ a <> b

instance Monoid (RawResultList a) where
  mempty = RawResultList mempty

instance (Serial a) => ToJSON (RawResultList a) where
  toJSON (RawResultList xs) =
    toJSON $ String . encodeHex . runPutS . serialize <$> xs
  toEncoding (RawResultList xs) =
    A.list (hexEncoding . runPutL . serialize) xs

instance (Serial a) => FromJSON (RawResultList a) where
  parseJSON =
    A.withArray "RawResultList" $ \vec ->
      RawResultList <$> mapM parseElem (toList vec)
    where
      deser = eitherToMaybe . whole
      parseElem =
        A.withText "RawResultListItem" $ \t ->
          maybe (fail "Not the hexadecimal of one value") return (decodeHex t >>= deser)

-- | Hash of a transaction, as returned when posting one, encoded in JSON as
-- @{\"txid\": hash}@.
newtype TxId
  = TxId TxHash
  deriving stock (Show, Eq, Generic)
  deriving anyclass (NFData)

instance ToJSON TxId where
  toJSON (TxId h) = A.object ["txid" .= h]
  toEncoding (TxId h) = A.pairs ("txid" `A.pair` toEncoding h)

instance FromJSON TxId where
  parseJSON = A.withObject "txid" $ \o -> TxId <$> o .: "txid"

-- | Errors returned by the API.
data Except
  = -- | the resource does not exist (404)
    ThingNotFound
  | -- | internal error (500)
    ServerError
  | -- | the request is malformed (400)
    BadRequest
  | -- | the request is invalid, with a reason (400)
    UserError !String
  | -- | other error, with a message (400)
    StringError !String
  | -- | a short transaction number matches these transactions (409)
    TxIndexConflict ![TxHash]
  | -- | the request took too long (500)
    ServerTimeout
  | -- | the request asks for too much (413)
    RequestTooLarge
  | -- | the server is not synchronized with the network: it does not have
    -- the block that it would answer from yet (503). A \"fleet\" is the set
    -- of stores that share one Redis and answer from one block, the fleet
    -- tip; a store is behind when its node has not reached that block. The
    -- code of the error in the JSON is @behind-fleet@.
    BehindFleet
  | -- | a transaction posted with @protect=true@ that would make or leave a
    -- coin on an address whose key is shown, and was not sent (400), with
    -- the message that names the rule and the address. The code of the
    -- error in the JSON is @key-exposure@.
    KeyExposure !String
  deriving (Show, Eq, Ord, Generic, NFData)

instance Exception Except

instance ToJSON Except where
  toJSON e =
    A.object $
      case e of
        ThingNotFound ->
          [ "error" .= String "not-found-or-invalid-arg",
            "message" .= String "Item not found or argument invalid"
          ]
        ServerError ->
          [ "error" .= String "server-error",
            "message" .= String "Server error"
          ]
        BadRequest ->
          [ "error" .= String "bad-request",
            "message" .= String "Invalid request"
          ]
        UserError msg' ->
          [ "error" .= String "user-error",
            "message" .= String (cs msg')
          ]
        StringError msg' ->
          [ "error" .= String "string-error",
            "message" .= String (cs msg')
          ]
        TxIndexConflict txids ->
          [ "error" .= String "multiple-tx-index",
            "message" .= String "Multiple txs match that index",
            "txids" .= txids
          ]
        ServerTimeout ->
          [ "error" .= String "server-timeout",
            "message" .= String "Request is taking too long"
          ]
        RequestTooLarge ->
          [ "error" .= String "request-too-large",
            "message" .= String "Request body too large"
          ]
        BehindFleet ->
          [ "error" .= String "behind-fleet",
            "message" .= String "This server is not synchronized with the network"
          ]
        KeyExposure msg' ->
          [ "error" .= String "key-exposure",
            "message" .= String (cs msg')
          ]

instance FromJSON Except where
  parseJSON =
    A.withObject "Except" $ \o -> do
      ctr <- o .: "error"
      -- a message that is not text is shown as it is: an error with an
      -- odd message is still that error
      msg' <-
        o .:? "message" >>= \case
          Nothing -> return ""
          Just (String t) -> return (T.unpack t)
          Just other -> return (cs (A.encode other))
      case ctr of
        String "not-found-or-invalid-arg" ->
          return ThingNotFound
        String "server-error" ->
          return ServerError
        String "bad-request" ->
          return BadRequest
        String "user-error" ->
          return $ UserError msg'
        String "string-error" ->
          return $ StringError msg'
        String "multiple-tx-index" -> do
          txids <- o .: "txids"
          return $ TxIndexConflict txids
        String "server-timeout" ->
          return ServerTimeout
        String "request-too-large" ->
          return RequestTooLarge
        String "behind-fleet" ->
          return BehindFleet
        String "key-exposure" ->
          return $ KeyExposure msg'
        -- an error from a newer server: its name and message are kept,
        -- instead of failing to read the answer at all
        String other ->
          return . StringError $
            T.unpack other <> (if null msg' then "" else ": " <> msg')
        _ -> fail "The error is not named by a text"

---------------------------------------
-- Blockchain.info API Compatibility --
---------------------------------------

-- | Short numeric identifier of a transaction, as used by Blockchain.info: the
-- first eight bytes of its hash, read as a big-endian number, shifted right by
-- eleven bits.
toIntTxId :: TxHash -> Word64
toIntTxId h =
  let bs = runPutS (serialize h)
   in either error id (runGetS getWord64be bs) `shift` (-11)

-- | A height as Blockchain.info routes read it: decimal digits and nothing
-- else, of any length. The store keeps a height in 32 bits, so a larger one
-- is kept as its digits and never read as a number.
data BinfoHeight
  = -- | a height that fits 32 bits
    BinfoHeightAt !Word32
  | -- | a height above 4294967295: its digits, with no zero in front
    BinfoHeightPast !Text
  deriving (Eq, Show, Read, Generic, NFData)

-- | Read a height from the text of a path argument: 'Nothing' unless it is
-- one or more decimal digits (no sign, no space, no @0x@). Zeros in front
-- are dropped. A height of more than ten digits, or of ten digits above
-- 4294967295, is 'BinfoHeightPast'. The text is never read as one number, so
-- its length costs nothing.
parseBinfoHeight :: Text -> Maybe BinfoHeight
parseBinfoHeight t
  | T.null t || T.any (\c -> c < '0' || c > '9') t = Nothing
  | T.null d = Just (BinfoHeightAt 0)
  | n > 10 || (n == 10 && d > "4294967295") = Just (BinfoHeightPast d)
  | otherwise = Just (BinfoHeightAt (fromInteger (T.foldl' step 0 d)))
  where
    d = T.dropWhile (== '0') t
    n = T.length d
    step acc c = acc * 10 + toInteger (fromEnum c - fromEnum '0')

-- | Block identified by hash or by height.
data BinfoBlockId
  = -- | by hash
    BinfoBlockHash !BlockHash
  | -- | by height
    BinfoBlockIndex !Word32
  | -- | by a height above 4294967295: its digits, with no zero in front
    BinfoBlockPast !Text
  deriving (Eq, Show, Read, Generic, NFData)

-- | Read a block identifier from the text of a request parameter: a block
-- hash in hex (64 digits that are also hexadecimal are a hash first), or a
-- height ('parseBinfoHeight').
parseBinfoBlockId :: Text -> Maybe BinfoBlockId
parseBinfoBlockId t =
  (BinfoBlockHash <$> hexToBlockHash t)
    <|> ( \case
            BinfoHeightAt h -> BinfoBlockIndex h
            BinfoHeightPast d -> BinfoBlockPast d
        )
      <$> parseBinfoHeight t

-- | Transaction identified by hash or by short number; see @toIntTxId@.
data BinfoTxId
  = -- | by hash
    BinfoTxIdHash !TxHash
  | -- | by short number
    BinfoTxIdIndex !Word64
  deriving (Eq, Show, Read, Generic, NFData)

-- | Identify a transaction by short number if the flag is 'True', or by hash otherwise.
encodeBinfoTxId :: Bool -> TxHash -> BinfoTxId
encodeBinfoTxId False = BinfoTxIdHash
encodeBinfoTxId True = BinfoTxIdIndex . toIntTxId

-- | Read a transaction identifier from the text of a request parameter: a
-- transaction hash in hex, or a short number.
parseBinfoTxId :: Text -> Maybe BinfoTxId
parseBinfoTxId t =
  (BinfoTxIdHash <$> hexToTxHash t)
    <|> (BinfoTxIdIndex <$> decimal t)

instance ToJSON BinfoTxId where
  toJSON (BinfoTxIdHash h) = toJSON h
  toJSON (BinfoTxIdIndex i) = toJSON i
  toEncoding (BinfoTxIdHash h) = toEncoding h
  toEncoding (BinfoTxIdIndex i) = A.word64 i

instance FromJSON BinfoTxId where
  parseJSON v =
    BinfoTxIdHash <$> parseJSON v
      <|> BinfoTxIdIndex <$> parseJSON v

-- | Which transactions to list in a Blockchain.info response (@filter@).
data BinfoFilter
  = -- | all of them (@0@ or @6@)
    BinfoFilterAll
  | -- | those that decrease the balance (@1@)
    BinfoFilterSent
  | -- | those that increase the balance (@2@)
    BinfoFilterReceived
  | -- | those that leave the balance unchanged except for fees (@3@)
    BinfoFilterMoved
  | -- | confirmed ones (@5@)
    BinfoFilterConfirmed
  | -- | unconfirmed ones (@7@)
    BinfoFilterMempool
  deriving (Eq, Show, Generic, NFData)

-- | Read a filter from the text of a request parameter: the number that
-- Blockchain.info uses for it.
parseBinfoFilter :: Text -> Maybe BinfoFilter
parseBinfoFilter t =
  decimal t >>= \case
    (0 :: Int) -> Just BinfoFilterAll
    1 -> Just BinfoFilterSent
    2 -> Just BinfoFilterReceived
    3 -> Just BinfoFilterMoved
    5 -> Just BinfoFilterConfirmed
    6 -> Just BinfoFilterAll
    7 -> Just BinfoFilterMempool
    _ -> Nothing

-- | Response of @\/blockchain\/multiaddr@.
data BinfoMultiAddr (n :: Net) = BinfoMultiAddr
  { -- | balance of each address and xpub requested
    addresses :: ![BinfoBalance n],
    -- | totals of all of them
    wallet :: !BinfoWallet,
    -- | page of their transactions, newest first
    txs :: ![BinfoTx n],
    -- | information about the chain and prices
    info :: !BinfoInfo,
    -- | always 'True'
    recommendFee :: !Bool,
    -- | addresses are shown in CashAddr format; on a network of Bitcoin
    -- Cash, 'False' writes them in the legacy form of Base58
    cashAddr :: !Bool
  }
  deriving (Eq, Show, Generic, NFData)

instance (KnownNetwork n) => ToJSON (BinfoMultiAddr n) where
  toJSON m =
    A.object $
      [ "addresses" .= map (marshalValue form) m.addresses,
        "wallet" .= m.wallet,
        "txs" .= map (marshalValue form) m.txs,
        "info" .= m.info,
        "recommend_include_fee" .= m.recommendFee
      ]
        ++ ["cash_addr" .= True | m.cashAddr]
    where
      form = binfoAddrForm m.cashAddr

  toEncoding m =
    A.pairs $
      mconcat
        [ "addresses" `A.pair` A.list (marshalEncoding form) m.addresses,
          "wallet" `A.pair` toEncoding m.wallet,
          "txs" `A.pair` A.list (marshalEncoding form) m.txs,
          "info" `A.pair` toEncoding m.info,
          "recommend_include_fee" `A.pair` A.bool m.recommendFee,
          if m.cashAddr then "cash_addr" `A.pair` A.bool True else mempty
        ]
    where
      form = binfoAddrForm m.cashAddr

instance (KnownNetwork n) => FromJSON (BinfoMultiAddr n) where
  parseJSON =
    A.withObject "BinfoMultiAddr" $ \o -> do
      addresses <- mapM parseJSON =<< o .: "addresses"
      wallet <- o .: "wallet"
      txs <- mapM parseJSON =<< o .: "txs"
      info <- o .: "info"
      recommendFee <- o .: "recommend_include_fee"
      -- written only when true: a flag by its presence
      cashAddr <- o .:? "cash_addr" .!= False
      return BinfoMultiAddr {..}

-- | The form in which the Blockchain.info API writes an address.
data BinfoAddrForm
  = -- | the text of the address on its network: CashAddr on Bitcoin Cash
    BinfoNetworkAddr
  | -- | on Bitcoin Cash, the legacy form of Base58 with the prefixes of the
    -- network; on Bitcoin, the same as 'BinfoNetworkAddr'
    BinfoLegacyAddr
  deriving (Eq, Show, Read, Enum, Bounded, Generic, NFData)

-- | The form to write the addresses of a t'BinfoMultiAddr' in, from its
-- @cash_addr@ flag: 'True' is 'BinfoNetworkAddr', 'False' is
-- 'BinfoLegacyAddr'.
binfoAddrForm :: Bool -> BinfoAddrForm
binfoAddrForm True = BinfoNetworkAddr
binfoAddrForm False = BinfoLegacyAddr

-- | The text of an address in a form of the Blockchain.info API, if it has
-- one.
--
-- The chain decides, so that the test networks and regtest of Bitcoin Cash
-- write the legacy form as mainnet does. An address with no Base58 form on
-- Bitcoin Cash (a P2SH32 or a token-aware address) has no legacy text.
binfoAddressText ::
  forall n. (KnownNetwork n) => BinfoAddrForm -> Address n -> Maybe Text
binfoAddressText BinfoNetworkAddr a = Just (addrToText a)
binfoAddressText BinfoLegacyAddr a =
  onChain
    (network @n)
    (Just (addrToText a))
    ( if isPubKeyAddress a || isScriptAddress a
        then addrToBase58 a
        else Nothing
    )

-- | The JSON of an address in a field that must have one: its text in the
-- form, or @null@ for an address that has none in it. A @null@ does not read
-- back as an address, so the mistake shows where the JSON is read, and no
-- wrong text goes out.
binfoAddressValue :: (KnownNetwork n) => BinfoAddrForm -> Address n -> Value
binfoAddressValue form = maybe Null String . binfoAddressText form

-- | 'binfoAddressValue' as an aeson 'A.Encoding', which writes the same
-- bytes as the 'Value' does.
binfoAddressEncoding :: (KnownNetwork n) => BinfoAddrForm -> Address n -> A.Encoding
binfoAddressEncoding form = maybe A.null_ A.text . binfoAddressText form

-- | Response of @\/blockchain\/rawaddr\/:addr@.
data BinfoRawAddr (n :: Net) = BinfoRawAddr
  { -- | address or xpub
    address :: !(BinfoAddr n),
    -- | balance in satoshi
    balance :: !Satoshi,
    -- | number of transactions
    ntx :: !Word64,
    -- | number of unspent outputs
    utxo :: !Word64,
    -- | total received in satoshi
    received :: !Satoshi,
    -- | total sent in satoshi
    sent :: !Int64,
    -- | page of transactions, newest first
    txs :: ![BinfoTx n]
  }
  deriving (Eq, Show, Generic, NFData)

instance (KnownNetwork n) => ToJSON (BinfoRawAddr n) where
  toJSON r =
    A.object
      [ "hash160" .= h160,
        "address" .= address,
        "n_tx" .= r.ntx,
        "n_unredeemed" .= r.utxo,
        "total_received" .= r.received,
        "total_sent" .= r.sent,
        "final_balance" .= r.balance,
        "txs" .= map toJSON r.txs
      ]
    where
      address = case r.address of
        BinfoAddr a -> toJSON a
        BinfoXpub x -> marshalValue (network @n) x
      h160 =
        encodeHex . runPutS . serialize
          <$> case r.address of
            BinfoAddr a -> addressHash160 a
            _ -> Nothing

  toEncoding r =
    A.pairs $
      mconcat
        [ "hash160" `A.pair` fromMaybe A.null_ h160,
          "address" `A.pair` address,
          "n_tx" `A.pair` A.word64 r.ntx,
          "n_unredeemed" `A.pair` A.word64 r.utxo,
          "total_received" `A.pair` A.word64 r.received.get,
          "total_sent" `A.pair` A.int64 r.sent,
          "final_balance" `A.pair` A.word64 r.balance.get,
          "txs" `A.pair` A.list toEncoding r.txs
        ]
    where
      address = case r.address of
        BinfoAddr a -> toEncoding a
        BinfoXpub x -> marshalEncoding (network @n) x
      h160 =
        hexEncoding . runPutL . serialize
          <$> case r.address of
            BinfoAddr a -> addressHash160 a
            _ -> Nothing

instance (KnownNetwork n) => FromJSON (BinfoRawAddr n) where
  parseJSON =
    A.withObject "BinfoRawAddr" $ \o -> do
      addr <- o .: "address"
      address <-
        BinfoAddr <$> parseJSON addr
          <|> BinfoXpub <$> unmarshalValue (network @n) addr
      balance <- o .: "final_balance"
      utxo <- o .: "n_unredeemed"
      ntx <- o .: "n_tx"
      received <- o .: "total_received"
      sent <- o .: "total_sent"
      txs <- mapM parseJSON =<< o .: "txs"
      return BinfoRawAddr {..}

-- | Balance of an address or xpub in @\/blockchain\/balance@.
data BinfoShortBal = BinfoShortBal
  { -- | balance in satoshi
    final :: !Satoshi,
    -- | number of transactions
    ntx :: !Word64,
    -- | total received in satoshi
    received :: !Satoshi
  }
  deriving (Eq, Show, Read, Generic, NFData)

instance ToJSON BinfoShortBal where
  toJSON b =
    A.object
      [ "final_balance" .= b.final,
        "n_tx" .= b.ntx,
        "total_received" .= b.received
      ]
  toEncoding b =
    A.pairs $
      mconcat
        [ "final_balance" `A.pair` A.word64 b.final.get,
          "n_tx" `A.pair` A.word64 b.ntx,
          "total_received" `A.pair` A.word64 b.received.get
        ]

instance FromJSON BinfoShortBal where
  parseJSON =
    A.withObject "BinfoShortBal" $ \o -> do
      final <- o .: "final_balance"
      ntx <- o .: "n_tx"
      received <- o .: "total_received"
      return BinfoShortBal {..}

-- | Balance of an address or xpub in @\/blockchain\/multiaddr@.
data BinfoBalance (n :: Net)
  = -- | balance of an address
    BinfoAddrBalance
      { -- | the address
        address :: !(Address n),
        -- | number of transactions
        txs :: !Word64,
        -- | total received in satoshi
        received :: !Satoshi,
        -- | total sent in satoshi
        sent :: !Satoshi,
        -- | balance in satoshi
        balance :: !Satoshi
      }
  | -- | balance of an xpub
    BinfoXPubBalance
      { -- | the xpub
        xpub :: !XPubKey,
        -- | number of transactions
        txs :: !Word64,
        -- | total received in satoshi
        received :: !Satoshi,
        -- | total sent in satoshi
        sent :: !Satoshi,
        -- | balance in satoshi
        balance :: !Satoshi,
        -- | index of the last used external address
        external :: !Word32,
        -- | index of the last used change address
        change :: !Word32
      }
  deriving (Eq, Show, Generic, NFData)

instance (KnownNetwork n) => MarshalJSON BinfoAddrForm (BinfoBalance n) where
  marshalValue form b@BinfoAddrBalance {} =
    A.object
      [ "address" .= binfoAddressValue form b.address,
        "final_balance" .= b.balance,
        "n_tx" .= b.txs,
        "total_received" .= b.received,
        "total_sent" .= b.sent
      ]
  marshalValue _ b@BinfoXPubBalance {} =
    A.object
      [ "address" .= marshalValue (network @n) b.xpub,
        "change_index" .= b.change,
        "account_index" .= b.external,
        "final_balance" .= b.balance,
        "n_tx" .= b.txs,
        "total_received" .= b.received,
        "total_sent" .= b.sent
      ]

  marshalEncoding form b@BinfoAddrBalance {} =
    A.pairs $
      mconcat
        [ "address" `A.pair` binfoAddressEncoding form b.address,
          "final_balance" `A.pair` A.word64 b.balance.get,
          "n_tx" `A.pair` A.word64 b.txs,
          "total_received" `A.pair` A.word64 b.received.get,
          "total_sent" `A.pair` A.word64 b.sent.get
        ]
  marshalEncoding _ b@BinfoXPubBalance {} =
    A.pairs $
      mconcat
        [ "address" `A.pair` marshalEncoding (network @n) b.xpub,
          "change_index" `A.pair` A.word32 b.change,
          "account_index" `A.pair` A.word32 b.external,
          "final_balance" `A.pair` A.word64 b.balance.get,
          "n_tx" `A.pair` A.word64 b.txs,
          "total_received" `A.pair` A.word64 b.received.get,
          "total_sent" `A.pair` A.word64 b.sent.get
        ]

  unmarshalValue _ = parseJSON

instance (KnownNetwork n) => ToJSON (BinfoBalance n) where
  toJSON = marshalValue BinfoNetworkAddr
  toEncoding = marshalEncoding BinfoNetworkAddr

instance (KnownNetwork n) => FromJSON (BinfoBalance n) where
  parseJSON =
    A.withObject "BinfoBalance" $ \o -> x o <|> a o
    where
      x o = do
        xpub <- unmarshalValue (network @n) =<< o .: "address"
        change <- o .: "change_index"
        external <- o .: "account_index"
        balance <- o .: "final_balance"
        txs <- o .: "n_tx"
        received <- o .: "total_received"
        sent <- o .: "total_sent"
        return BinfoXPubBalance {..}
      a o = do
        address <- parseJSON =<< o .: "address"
        balance <- o .: "final_balance"
        txs <- o .: "n_tx"
        received <- o .: "total_received"
        sent <- o .: "total_sent"
        return BinfoAddrBalance {..}

-- | Totals of all addresses and xpubs in @\/blockchain\/multiaddr@.
data BinfoWallet = BinfoWallet
  { -- | balance in satoshi
    balance :: !Satoshi,
    -- | number of transactions
    txs :: !Word64,
    -- | number of transactions that pass the filter
    filtered :: !Word64,
    -- | total received in satoshi
    received :: !Satoshi,
    -- | total sent in satoshi
    sent :: !Satoshi
  }
  deriving (Eq, Show, Generic, NFData)

instance ToJSON BinfoWallet where
  toJSON w =
    A.object
      [ "final_balance" .= w.balance,
        "n_tx" .= w.txs,
        "n_tx_filtered" .= w.filtered,
        "total_received" .= w.received,
        "total_sent" .= w.sent
      ]
  toEncoding w =
    A.pairs $
      mconcat
        [ "final_balance" `A.pair` A.word64 w.balance.get,
          "n_tx" `A.pair` A.word64 w.txs,
          "n_tx_filtered" `A.pair` A.word64 w.filtered,
          "total_received" `A.pair` A.word64 w.received.get,
          "total_sent" `A.pair` A.word64 w.sent.get
        ]

instance FromJSON BinfoWallet where
  parseJSON =
    A.withObject "BinfoWallet" $ \o -> do
      balance <- o .: "final_balance"
      txs <- o .: "n_tx"
      filtered <- o .: "n_tx_filtered"
      received <- o .: "total_received"
      sent <- o .: "total_sent"
      return BinfoWallet {..}

-- | Amount as a big-endian hex string without leading zeros, as Blockchain.info shows values of unspent outputs.
binfoHexValue :: Satoshi -> Text
binfoHexValue (Satoshi w64) =
  encodeHex $
    if B.null bs || B.head bs `testBit` 7
      then B.cons 0x00 bs
      else bs
  where
    bs =
      B.dropWhile (== 0x00) $
        runPutS $
          serialize w64

-- | Unspent output in @\/blockchain\/unspent@.
data BinfoUnspent (n :: Net) = BinfoUnspent
  { -- | hash of the transaction
    txid :: !TxHash,
    -- | index of the output
    index :: !Word32,
    -- | output script
    script :: !ByteString,
    -- | amount in satoshi
    value :: !Satoshi,
    -- | number of confirmations; @0@ if unconfirmed
    confirmations :: !Int32,
    -- | identifier of the transaction
    txidx :: !BinfoTxId,
    -- | xpub and path of its address, if it belongs to an xpub requested
    xpub :: !(Maybe (BinfoXPubPath n))
  }
  deriving (Eq, Show, Generic, NFData)

instance (KnownNetwork n) => ToJSON (BinfoUnspent n) where
  toJSON u =
    A.object $
      [ "tx_hash_big_endian" .= u.txid,
        "tx_hash" .= encodeHex (runPutS (serialize u.txid.get)),
        "tx_output_n" .= u.index,
        "script" .= encodeHex u.script,
        "value" .= u.value,
        "value_hex" .= binfoHexValue u.value,
        "confirmations" .= u.confirmations,
        "tx_index" .= u.txidx
      ]
        <> [ "xpub" .= toJSON x
           | x <- maybeToList u.xpub
           ]

  toEncoding u =
    A.pairs $
      mconcat
        [ "tx_hash_big_endian" `A.pair` toEncoding u.txid,
          "tx_hash" `A.pair` hexEncoding (runPutL (serialize u.txid.get)),
          "tx_output_n" `A.pair` A.word32 u.index,
          "script" `A.pair` hexEncoding (B.fromStrict u.script),
          "value" `A.pair` A.word64 u.value.get,
          "value_hex" `A.pair` A.text (binfoHexValue u.value),
          "confirmations" `A.pair` A.int32 u.confirmations,
          "tx_index" `A.pair` toEncoding u.txidx,
          maybe mempty (("xpub" `A.pair`) . toEncoding) u.xpub
        ]

instance (KnownNetwork n) => FromJSON (BinfoUnspent n) where
  parseJSON =
    A.withObject "BinfoUnspent" $ \o -> do
      txid <- o .: "tx_hash_big_endian"
      index <- o .: "tx_output_n"
      script <- maybe mzero return . decodeHex =<< o .: "script"
      value <- o .: "value"
      confirmations <- o .: "confirmations"
      txidx <- o .: "tx_index"
      xpub <- mapM parseJSON =<< o .:? "xpub"
      return BinfoUnspent {..}

-- | Response of @\/blockchain\/unspent@.
newtype BinfoUnspents (n :: Net) = BinfoUnspents [BinfoUnspent n]
  deriving stock (Eq, Show, Generic)
  deriving anyclass (NFData)

instance (KnownNetwork n) => ToJSON (BinfoUnspents n) where
  toJSON (BinfoUnspents us) =
    A.object
      [ "notice" .= T.empty,
        "unspent_outputs" .= map toJSON us
      ]

  toEncoding (BinfoUnspents us) =
    A.pairs $
      mconcat
        [ "notice" `A.pair` A.text T.empty,
          "unspent_outputs" `A.pair` A.list toEncoding us
        ]

instance (KnownNetwork n) => FromJSON (BinfoUnspents n) where
  parseJSON =
    A.withObject "BinfoUnspents" $ \o -> do
      us <- mapM parseJSON =<< o .: "unspent_outputs"
      return (BinfoUnspents us)

-- | Block in the Blockchain.info format.
data BinfoBlock (n :: Net) = BinfoBlock
  { -- | block hash
    hash :: !BlockHash,
    -- | block version
    version :: !Word32,
    -- | hash of the previous block
    prev :: !BlockHash,
    -- | Merkle root of the transactions
    merkle :: !Hash256,
    -- | block timestamp
    timestamp :: !Word32,
    -- | difficulty target in compact form
    bits :: !Word32,
    -- | hashes of the children of the block
    next :: ![BlockHash],
    -- | total fees in satoshi
    fee :: !Satoshi,
    -- | nonce
    nonce :: !Word32,
    -- | number of transactions
    ntx :: !Word32,
    -- | size in bytes
    size :: !Word32,
    -- | block index; the height
    index :: !Word32,
    -- | whether it is in the main chain
    main :: !Bool,
    -- | height
    height :: !Word32,
    -- | weight
    weight :: !Word32,
    -- | transactions
    txs :: ![BinfoTx n]
  }
  deriving (Eq, Show, Generic, NFData)

-- | The fields of a block of Blockchain.info but its transactions, in
-- order: what comes before @"tx"@, the last field. A block too large to
-- write whole is written as these, then its transactions streamed.
binfoBlockHead :: BinfoBlock n -> A.Series
binfoBlockHead b =
  mconcat
    [ "hash" `A.pair` toEncoding b.hash,
      "ver" `A.pair` A.word32 b.version,
      "prev_block" `A.pair` toEncoding b.prev,
      "mrkl_root" `A.pair` toEncoding (TxHash b.merkle),
      "time" `A.pair` A.word32 b.timestamp,
      "bits" `A.pair` A.word32 b.bits,
      "next_block" `A.pair` toEncoding b.next,
      "fee" `A.pair` A.word64 b.fee.get,
      "nonce" `A.pair` A.word32 b.nonce,
      "n_tx" `A.pair` A.word32 b.ntx,
      "size" `A.pair` A.word32 b.size,
      "block_index" `A.pair` A.word32 b.index,
      "main_chain" `A.pair` A.bool b.main,
      "height" `A.pair` A.word32 b.height,
      "weight" `A.pair` A.word32 b.weight
    ]

-- | A block of Blockchain.info with these transactions in place of its own.
binfoBlockWithTxs :: [BinfoTx n] -> BinfoBlock n -> BinfoBlock n
binfoBlockWithTxs t BinfoBlock {txs = _, ..} = BinfoBlock {txs = t, ..}

instance (KnownNetwork n) => ToJSON (BinfoBlock n) where
  toJSON b =
    A.object
      [ "hash" .= b.hash,
        "ver" .= b.version,
        "prev_block" .= b.prev,
        "mrkl_root" .= TxHash b.merkle,
        "time" .= b.timestamp,
        "bits" .= b.bits,
        "next_block" .= b.next,
        "fee" .= b.fee,
        "nonce" .= b.nonce,
        "n_tx" .= b.ntx,
        "size" .= b.size,
        "block_index" .= b.index,
        "main_chain" .= b.main,
        "height" .= b.height,
        "weight" .= b.weight,
        "tx" .= map toJSON b.txs
      ]

  toEncoding b =
    A.pairs (binfoBlockHead b <> "tx" `A.pair` A.list toEncoding b.txs)

instance (KnownNetwork n) => FromJSON (BinfoBlock n) where
  parseJSON =
    A.withObject "BinfoBlock" $ \o -> do
      hash <- o .: "hash"
      version <- o .: "ver"
      prev <- o .: "prev_block"
      merkle <- (\(TxHash h) -> h) <$> o .: "mrkl_root"
      timestamp <- o .: "time"
      bits <- o .: "bits"
      next <- o .: "next_block"
      fee <- o .: "fee"
      nonce <- o .: "nonce"
      ntx <- o .: "n_tx"
      size <- o .: "size"
      index <- o .: "block_index"
      main <- o .: "main_chain"
      height <- o .: "height"
      weight <- o .: "weight"
      txs <- o .: "tx" >>= mapM parseJSON
      return BinfoBlock {..}

-- | Transaction in the Blockchain.info format.
data BinfoTx (n :: Net) = BinfoTx
  { -- | hash
    txid :: !TxHash,
    -- | version
    version :: !Word32,
    -- | number of inputs
    inputCount :: !Word32,
    -- | number of outputs
    outputCount :: !Word32,
    -- | size in bytes
    size :: !Word32,
    -- | weight
    weight :: !Word32,
    -- | fee in satoshi
    fee :: !Satoshi,
    -- | IP address of the peer that relayed it (@relayed_by@). Kept so
    -- that the JSON stays that of Blockchain.info, whose clients read it.
    -- 'toBinfoTx' always writes @0.0.0.0@: the store does not keep which
    -- peer sent a transaction, and has no peers of its own.
    relayed :: !ByteString,
    -- | lock time
    locktime :: !LockTime,
    -- | identifier
    index :: !BinfoTxId,
    -- | whether it was removed by a double spend
    doubleSpend :: !Bool,
    -- | whether it can be replaced by fee
    rbf :: !Bool,
    -- | net change to the balance of the addresses requested, and the
    -- balance after it; only in responses about addresses
    balance :: !(Maybe (Int64, Int64)),
    -- | time first seen, or time of its block
    timestamp :: !Word64,
    -- | height of its block, if confirmed; Blockchain.info writes it as
    -- @block_index@ too, with the same value as @blockHeight@
    blockIndex :: !(Maybe Word32),
    -- | height of its block, if confirmed
    blockHeight :: !(Maybe Word32),
    -- | inputs
    inputs :: ![BinfoTxInput n],
    -- | outputs
    outputs :: ![BinfoTxOutput n]
  }
  deriving (Eq, Show, Generic, NFData)

instance (KnownNetwork n) => MarshalJSON BinfoAddrForm (BinfoTx n) where
  marshalValue form t =
    A.object $
      [ "hash" .= t.txid,
        "ver" .= t.version,
        "vin_sz" .= t.inputCount,
        "vout_sz" .= t.outputCount,
        "size" .= t.size,
        "weight" .= t.weight,
        "fee" .= t.fee,
        "relayed_by" .= T.decodeUtf8Lenient t.relayed,
        "lock_time" .= t.locktime,
        "tx_index" .= t.index,
        "double_spend" .= t.doubleSpend,
        "time" .= t.timestamp,
        "block_index" .= t.blockIndex,
        "block_height" .= t.blockHeight,
        "inputs" .= map (marshalValue form) t.inputs,
        "out" .= map (marshalValue form) t.outputs
      ]
        ++ bal
        ++ rbf
    where
      bal =
        case t.balance of
          Nothing -> []
          Just (r, b) -> ["result" .= r, "balance" .= b]
      rbf = ["rbf" .= True | t.rbf]

  marshalEncoding form t =
    A.pairs $
      mconcat
        [ "hash" `A.pair` toEncoding t.txid,
          "ver" `A.pair` A.word32 t.version,
          "vin_sz" `A.pair` A.word32 t.inputCount,
          "vout_sz" `A.pair` A.word32 t.outputCount,
          "size" `A.pair` A.word32 t.size,
          "weight" `A.pair` A.word32 t.weight,
          "fee" `A.pair` A.word64 t.fee.get,
          "relayed_by" `A.pair` A.text (T.decodeUtf8Lenient t.relayed),
          "lock_time" `A.pair` A.word32 t.locktime.get,
          "tx_index" `A.pair` toEncoding t.index,
          "double_spend" `A.pair` A.bool t.doubleSpend,
          "time" `A.pair` A.word64 t.timestamp,
          "block_index" `A.pair` toEncoding t.blockIndex,
          "block_height" `A.pair` maybe A.null_ A.word32 t.blockHeight,
          "inputs" `A.pair` A.list (marshalEncoding form) t.inputs,
          "out" `A.pair` A.list (marshalEncoding form) t.outputs,
          bal,
          rbf
        ]
    where
      bal =
        case t.balance of
          Nothing -> mempty
          Just (r, b) ->
            "result" `A.pair` A.int64 r <> "balance" `A.pair` A.int64 b
      rbf = if t.rbf then "rbf" .= True else mempty

  unmarshalValue _ = parseJSON

instance (KnownNetwork n) => ToJSON (BinfoTx n) where
  toJSON = marshalValue BinfoNetworkAddr
  toEncoding = marshalEncoding BinfoNetworkAddr

instance (KnownNetwork n) => FromJSON (BinfoTx n) where
  parseJSON = A.withObject "BinfoTx" $ \o -> do
    txid <- o .: "hash"
    version <- o .: "ver"
    inputCount <- o .: "vin_sz"
    outputCount <- o .: "vout_sz"
    size <- o .: "size"
    weight <- o .: "weight"
    fee <- o .: "fee"
    relayed <- T.encodeUtf8 <$> o .: "relayed_by"
    locktime <- o .: "lock_time"
    index <- o .: "tx_index"
    doubleSpend <- o .: "double_spend"
    timestamp <- o .: "time"
    blockIndex <- o .: "block_index"
    blockHeight <- o .: "block_height"
    inputs <- o .: "inputs" >>= mapM parseJSON
    outputs <- o .: "out" >>= mapM parseJSON
    -- written only when true: a flag by its presence
    rbf <- o .:? "rbf" .!= False
    res <- o .:? "result"
    bal <- o .:? "balance"
    let balance = (,) <$> res <*> bal
    return BinfoTx {..}

-- | Transaction input in the Blockchain.info format.
data BinfoTxInput (n :: Net) = BinfoTxInput
  { -- | sequence number
    sequence :: !Sequence,
    -- | serialized witness stack
    witness :: !ByteString,
    -- | input script
    script :: !ByteString,
    -- | index of the input
    index :: !Word32,
    -- | output that it spends
    output :: !(BinfoTxOutput n)
  }
  deriving (Eq, Show, Generic, NFData)

instance (KnownNetwork n) => MarshalJSON BinfoAddrForm (BinfoTxInput n) where
  marshalValue form i =
    A.object
      [ "sequence" .= i.sequence,
        "witness" .= encodeHex i.witness,
        "script" .= encodeHex i.script,
        "index" .= i.index,
        "prev_out" .= marshalValue form i.output
      ]

  marshalEncoding form i =
    A.pairs $
      mconcat
        [ "sequence" `A.pair` A.word32 i.sequence.get,
          "witness" `A.pair` hexEncoding (B.fromStrict i.witness),
          "script" `A.pair` hexEncoding (B.fromStrict i.script),
          "index" `A.pair` A.word32 i.index,
          "prev_out" `A.pair` marshalEncoding form i.output
        ]

  unmarshalValue _ = parseJSON

instance (KnownNetwork n) => ToJSON (BinfoTxInput n) where
  toJSON = marshalValue BinfoNetworkAddr
  toEncoding = marshalEncoding BinfoNetworkAddr

instance (KnownNetwork n) => FromJSON (BinfoTxInput n) where
  parseJSON =
    A.withObject "BinfoTxInput" $ \o -> do
      sequence <- o .: "sequence"
      witness <-
        maybe mzero return . decodeHex
          =<< o .: "witness"
      script <-
        maybe mzero return . decodeHex
          =<< o .: "script"
      index <- o .: "index"
      output <-
        o .: "prev_out"
          >>= parseJSON
      return BinfoTxInput {..}

-- | Transaction output in the Blockchain.info format.
data BinfoTxOutput (n :: Net) = BinfoTxOutput
  { -- | type; always @0@
    typ :: !Int,
    -- | whether it is spent
    spent :: !Bool,
    -- | amount in satoshi
    value :: !Satoshi,
    -- | index of the output
    index :: !Word32,
    -- | identifier of its transaction
    txidx :: !BinfoTxId,
    -- | output script
    script :: !ByteString,
    -- | inputs that spend it
    spenders :: ![BinfoSpender],
    -- | address of the output script, if it has one
    address :: !(Maybe (Address n)),
    -- | xpub and path of its address, if it belongs to an xpub requested
    xpub :: !(Maybe (BinfoXPubPath n))
  }
  deriving (Eq, Show, Generic, NFData)

instance (KnownNetwork n) => MarshalJSON BinfoAddrForm (BinfoTxOutput n) where
  marshalValue form o =
    A.object $
      [ "type" .= o.typ,
        "spent" .= o.spent,
        "value" .= o.value,
        "spending_outpoints" .= o.spenders,
        "n" .= o.index,
        "tx_index" .= o.txidx,
        "script" .= encodeHex o.script
      ]
        <> [ "addr" .= v
           | a <- maybeToList o.address,
             v <- maybeToList (binfoAddressText form a)
           ]
        <> [ "xpub" .= toJSON x
           | x <- maybeToList o.xpub
           ]

  marshalEncoding form o =
    A.pairs $
      mconcat $
        [ "type" `A.pair` A.int o.typ,
          "spent" `A.pair` A.bool o.spent,
          "value" `A.pair` A.word64 o.value.get,
          "spending_outpoints" `A.pair` A.list toEncoding o.spenders,
          "n" `A.pair` A.word32 o.index,
          "tx_index" `A.pair` toEncoding o.txidx,
          "script" `A.pair` hexEncoding (B.fromStrict o.script)
        ]
          <> [ "addr" `A.pair` e
             | a <- maybeToList o.address,
               e <- A.text <$> maybeToList (binfoAddressText form a)
             ]
          <> [ "xpub" `A.pair` toEncoding x
             | x <- maybeToList o.xpub
             ]

  unmarshalValue _ = parseJSON

instance (KnownNetwork n) => ToJSON (BinfoTxOutput n) where
  toJSON = marshalValue BinfoNetworkAddr
  toEncoding = marshalEncoding BinfoNetworkAddr

instance (KnownNetwork n) => FromJSON (BinfoTxOutput n) where
  parseJSON =
    A.withObject "BinfoTxOutput" $ \o -> do
      typ <- o .: "type"
      spent <- o .: "spent"
      value <- o .: "value"
      spenders <- o .: "spending_outpoints"
      index <- o .: "n"
      txidx <- o .: "tx_index"
      script <- maybe mzero return . decodeHex =<< o .: "script"
      address <- o .:? "addr" >>= mapM parseJSON
      xpub <- o .:? "xpub" >>= mapM parseJSON
      return BinfoTxOutput {..}

-- | Input that spends an output, in the Blockchain.info format.
data BinfoSpender = BinfoSpender
  { -- | identifier of the spending transaction
    txidx :: !BinfoTxId,
    -- | index of the input
    input :: !Word32
  }
  deriving (Eq, Show, Generic, NFData)

instance ToJSON BinfoSpender where
  toJSON s =
    A.object
      [ "tx_index" .= s.txidx,
        "n" .= s.input
      ]
  toEncoding s =
    A.pairs $
      mconcat
        [ "tx_index" `A.pair` toEncoding s.txidx,
          "n" `A.pair` A.word32 s.input
        ]

instance FromJSON BinfoSpender where
  parseJSON =
    A.withObject "BinfoSpender" $ \o -> do
      txidx <- o .: "tx_index"
      input <- o .: "n"
      return BinfoSpender {..}

-- | Xpub that an address belongs to, with its derivation path.
data BinfoXPubPath (n :: Net) = BinfoXPubPath
  { -- | the xpub
    key :: !XPubKey,
    -- | derivation path of the address below the xpub
    deriv :: !SoftPath
  }
  deriving (Eq, Show, Generic, NFData)

-- | By the fingerprint of the parent and the path first, and then by the
-- rest of the key, so that only equal values compare equal.
instance Ord (BinfoXPubPath n) where
  compare = compare `on` f
    where
      f b =
        ( b.key.parent,
          b.deriv,
          b.key.depth,
          b.key.index,
          b.key.chain,
          b.key.key.get
        )

instance (KnownNetwork n) => ToJSON (BinfoXPubPath n) where
  toJSON p =
    A.object
      [ "m" .= marshalValue (network @n) p.key,
        "path" .= ("M" ++ pathToStr p.deriv)
      ]

  toEncoding p =
    A.pairs $
      mconcat
        [ "m" `A.pair` marshalEncoding (network @n) p.key,
          "path" `A.pair` A.string ("M" ++ pathToStr p.deriv)
        ]

instance (KnownNetwork n) => FromJSON (BinfoXPubPath n) where
  parseJSON =
    A.withObject "BinfoXPubPath" $ \o -> do
      key <- o .: "m" >>= unmarshalValue (network @n)
      deriv <- o .: "path" >>= \t -> maybe (fail ("Not a derivation path: " <> t)) return (parseSoft t)
      return BinfoXPubPath {..}

-- | Information about the chain and prices in @\/blockchain\/multiaddr@.
data BinfoInfo = BinfoInfo
  { -- | number of connected peers (@nconnected@). Kept so that the JSON
    -- stays that of Blockchain.info, whose clients read it. A store that
    -- follows a node has no peers of its own to count.
    connected :: !Word32,
    -- | satoshi per unit of the fiat currency
    conversion :: !Double,
    -- | fiat currency
    fiat :: !BinfoSymbol,
    -- | coin of the network
    crypto :: !BinfoSymbol,
    -- | best block
    head :: !BinfoBlockInfo
  }
  deriving (Eq, Show, Generic, NFData)

instance ToJSON BinfoInfo where
  toJSON i =
    A.object
      [ "nconnected" .= i.connected,
        "conversion" .= i.conversion,
        "symbol_local" .= i.fiat,
        "symbol_btc" .= i.crypto,
        "latest_block" .= i.head
      ]
  toEncoding i =
    A.pairs $
      mconcat
        [ "nconnected" `A.pair` A.word32 i.connected,
          "conversion" `A.pair` A.double i.conversion,
          "symbol_local" `A.pair` toEncoding i.fiat,
          "symbol_btc" `A.pair` toEncoding i.crypto,
          "latest_block" `A.pair` toEncoding i.head
        ]

instance FromJSON BinfoInfo where
  parseJSON =
    A.withObject "BinfoInfo" $ \o -> do
      connected <- o .: "nconnected"
      conversion <- o .: "conversion"
      fiat <- o .: "symbol_local"
      crypto <- o .: "symbol_btc"
      head <- o .: "latest_block"
      return BinfoInfo {..}

-- | Short information about a block in the Blockchain.info format.
data BinfoBlockInfo = BinfoBlockInfo
  { -- | block hash
    hash :: !BlockHash,
    -- | height
    height :: !BlockHeight,
    -- | block timestamp
    timestamp :: !Word32,
    -- | block index; the height
    index :: !BlockHeight
  }
  deriving (Eq, Show, Generic, NFData)

instance ToJSON BinfoBlockInfo where
  toJSON i =
    A.object
      [ "hash" .= i.hash,
        "height" .= i.height,
        "time" .= i.timestamp,
        "block_index" .= i.index
      ]
  toEncoding i =
    A.pairs $
      mconcat
        [ "hash" `A.pair` toEncoding i.hash,
          "height" `A.pair` A.word32 i.height,
          "time" `A.pair` A.word32 i.timestamp,
          "block_index" `A.pair` A.word32 i.index
        ]

instance FromJSON BinfoBlockInfo where
  parseJSON =
    A.withObject "BinfoBlockInfo" $ \o -> do
      hash <- o .: "hash"
      height <- o .: "height"
      timestamp <- o .: "time"
      index <- o .: "block_index"
      return BinfoBlockInfo {..}

-- | Short information about a block.
toBinfoBlockInfo :: BlockData n -> BinfoBlockInfo
toBinfoBlockInfo d =
  BinfoBlockInfo
    { hash = headerHash d.header,
      height = d.height,
      timestamp = d.header.timestamp,
      index = d.height
    }

-- | Historical price of the coin of the network, from the price service.
data BinfoRate = BinfoRate
  { -- | time of the price
    timestamp :: !Word64,
    -- | price in the fiat currency
    price :: !Double,
    -- | volume in the 24 hours before
    vol24 :: !Double
  }
  deriving (Eq, Show, Generic, NFData)

instance ToJSON BinfoRate where
  toJSON r =
    A.object
      [ "timestamp" .= r.timestamp,
        "price" .= r.price,
        "volume24h" .= r.vol24
      ]
  toEncoding r =
    A.pairs $
      mconcat
        [ "timestamp" `A.pair` A.word64 r.timestamp,
          "price" `A.pair` A.double r.price,
          "volume24h" `A.pair` A.double r.vol24
        ]

instance FromJSON BinfoRate where
  parseJSON =
    A.withObject "BinfoRate" $ \o -> do
      timestamp <- o .: "timestamp"
      price <- o .: "price"
      vol24 <- o .: "volume24h"
      return BinfoRate {..}

-- | Entry of @\/blockchain\/export-history@.
data BinfoHistory = BinfoHistory
  { -- | date, as @YYYY-MM-DD@
    date :: !Text,
    -- | time of day
    time :: !Text,
    -- | @sent@ or @received@
    typ :: !Text,
    -- | amount in coins
    amount :: !Double,
    -- | value in fiat at the time
    valueThen :: !Double,
    -- | value in fiat now
    valueNow :: !Double,
    -- | price at the time
    rateThen :: !Double,
    -- | transaction hash
    txid :: !TxHash,
    -- | fee in coins
    fee :: !Double
  }
  deriving (Eq, Show, Generic, NFData)

instance ToJSON BinfoHistory where
  toJSON h =
    A.object
      [ "date" .= h.date,
        "time" .= h.time,
        "type" .= h.typ,
        "amount" .= h.amount,
        "value_then" .= h.valueThen,
        "value_now" .= h.valueNow,
        "exchange_rate_then" .= h.rateThen,
        "tx" .= h.txid,
        "fee" .= h.fee
      ]
  toEncoding h =
    A.pairs $
      mconcat
        [ "date" `A.pair` A.text h.date,
          "time" `A.pair` A.text h.time,
          "type" `A.pair` A.text h.typ,
          "amount" `A.pair` A.double h.amount,
          "value_then" `A.pair` A.double h.valueThen,
          "value_now" `A.pair` A.double h.valueNow,
          "exchange_rate_then" `A.pair` A.double h.rateThen,
          "tx" `A.pair` toEncoding h.txid,
          "fee" `A.pair` A.double h.fee
        ]

instance FromJSON BinfoHistory where
  parseJSON =
    A.withObject "BinfoHistory" $ \o -> do
      date <- o .: "date"
      time <- o .: "time"
      typ <- o .: "type"
      amount <- o .: "amount"
      valueThen <- o .: "value_then"
      valueNow <- o .: "value_now"
      rateThen <- o .: "exchange_rate_then"
      txid <- o .: "tx"
      fee <- o .: "fee"
      return BinfoHistory {..}

-- | History entry from a net amount in satoshi, a time, the price then and now, a
-- fee in satoshi, and a transaction hash.
toBinfoHistory ::
  Int64 ->
  Word64 ->
  Double ->
  Double ->
  Word64 ->
  TxHash ->
  BinfoHistory
toBinfoHistory satoshi timestamp rateThen rateNow fee txid =
  BinfoHistory
    { date = T.pack $ formatTime defaultTimeLocale "%Y-%m-%d" t,
      time = T.pack $ formatTime defaultTimeLocale "%H:%M:%S GMT %Ez" t,
      typ = if satoshi <= 0 then "sent" else "received",
      amount = fromRational v,
      fee = fromRational f,
      valueThen = fromRational v1,
      valueNow = fromRational v2,
      rateThen,
      txid
    }
  where
    t = posixSecondsToUTCTime (realToFrac timestamp)
    v = toRational satoshi / (100 * 1000 * 1000)
    r1 = toRational rateThen
    r2 = toRational rateNow
    f = toRational fee / (100 * 1000 * 1000)
    v1 = v * r1
    v2 = v * r2

-- | Date given as @DD-MM-YYYY@ or @DD\/MM\/YYYY@ in a request, as seconds
-- since the Unix epoch.
newtype BinfoDate = BinfoDate Word64
  deriving stock (Eq, Show, Read, Generic)
  deriving anyclass (NFData)

-- | Read a date from the text of a request parameter, as @dd-mm-yyyy@ or
-- @dd\/mm\/yyyy@.
parseBinfoDate :: Text -> Maybe BinfoDate
parseBinfoDate t =
  (p "%d-%m-%Y" <|> p "%d/%m/%Y") >>= fmap BinfoDate . unixSeconds
  where
    p fmt = parseTimeM False defaultTimeLocale fmt (cs t)

-- | Price of the coin of the network in a fiat currency, from the ticker
-- service.
data BinfoTicker = BinfoTicker
  { -- | price delayed by fifteen minutes
    fifteen :: !Double,
    -- | last price
    last :: !Double,
    -- | buy price
    buy :: !Double,
    -- | sell price
    sell :: !Double,
    -- | currency symbol
    symbol :: !Text
  }
  deriving (Eq, Show, Generic, NFData)

instance Default BinfoTicker where
  def =
    BinfoTicker
      { symbol = "XXX",
        fifteen = 0.0,
        last = 0.0,
        buy = 0.0,
        sell = 0.0
      }

instance ToJSON BinfoTicker where
  toJSON t =
    A.object
      [ "symbol" .= t.symbol,
        "sell" .= t.sell,
        "buy" .= t.buy,
        "last" .= t.last,
        "15m" .= t.fifteen
      ]
  toEncoding t =
    A.pairs $
      mconcat
        [ "symbol" `A.pair` A.text t.symbol,
          "sell" `A.pair` A.double t.sell,
          "buy" `A.pair` A.double t.buy,
          "last" `A.pair` A.double t.last,
          "15m" `A.pair` A.double t.fifteen
        ]

instance FromJSON BinfoTicker where
  parseJSON =
    A.withObject "BinfoTicker" $ \o -> do
      symbol <- o .: "symbol"
      fifteen <- o .: "15m"
      sell <- o .: "sell"
      buy <- o .: "buy"
      last <- o .: "last"
      return BinfoTicker {..}

-- | Currency in the Blockchain.info format.
data BinfoSymbol = BinfoSymbol
  { -- | currency code, such as @USD@
    code :: !Text,
    -- | symbol, such as @$@
    symbol :: !Text,
    -- | name
    name :: !Text,
    -- | satoshi per unit
    conversion :: !Double,
    -- | whether the symbol goes after the amount
    after :: !Bool,
    -- | whether it is a fiat currency
    local :: !Bool
  }
  deriving (Eq, Show, Generic, NFData)

instance Default BinfoSymbol where
  def =
    BinfoSymbol
      { code = "XXX",
        symbol = "¤",
        name = "No currency",
        conversion = 0.0,
        after = False,
        local = True
      }

instance ToJSON BinfoSymbol where
  toJSON s =
    A.object
      [ "code" .= s.code,
        "symbol" .= s.symbol,
        "name" .= s.name,
        "conversion" .= s.conversion,
        "symbolAppearsAfter" .= s.after,
        "local" .= s.local
      ]
  toEncoding s =
    A.pairs $
      mconcat
        [ "code" `A.pair` A.text s.code,
          "symbol" `A.pair` A.text s.symbol,
          "name" `A.pair` A.text s.name,
          "conversion" `A.pair` A.double s.conversion,
          "symbolAppearsAfter" `A.pair` A.bool s.after,
          "local" `A.pair` A.bool s.local
        ]

instance FromJSON BinfoSymbol where
  parseJSON =
    A.withObject "BinfoSymbol" $ \o -> do
      code <- o .: "code"
      symbol <- o .: "symbol"
      name <- o .: "name"
      conversion <- o .: "conversion"
      after <- o .: "symbolAppearsAfter"
      local <- o .: "local"
      return BinfoSymbol {..}

-- | Balances of addresses and xpubs in the Blockchain.info format.
toBinfoAddrs ::
  HashMap (Address n) (Balance n) ->
  HashMap XPubSpec [XPubBal n] ->
  HashMap XPubSpec Word64 ->
  [BinfoBalance n]
toBinfoAddrs onlyAddrs onlyXpubs xpubTxs =
  xpubBals <> addrBals
  where
    xpubBal k xs =
      let f x =
            case x.path of
              [0, _] -> x.balance.received
              _ -> Satoshi 0
          g x = x.balance.confirmed <> x.balance.unconfirmed
          i m x =
            case x.path of
              [m', n] | m == m' -> n + 1
              _ -> 0
          received = mconcat $ map f xs
          bal = mconcat $ map g xs
          sent = received `minus` bal
          count = HashMap.lookupDefault 0 k xpubTxs
          ax = foldl Ord.max 0 $ map (i 0) xs
          cx = foldl Ord.max 0 $ map (i 1) xs
       in BinfoXPubBalance
            { xpub = k.key,
              txs = count,
              received = received,
              sent = sent,
              balance = bal,
              external = ax,
              change = cx
            }
    xpubBals = map (uncurry xpubBal) $ HashMap.toList onlyXpubs
    addrBals =
      let f Balance {confirmed = conf, ..} =
            let sent = received `minus` balance
                balance = conf <> unconfirmed
             in BinfoAddrBalance {..}
       in map f $ HashMap.elems onlyAddrs

-- | Transaction in the Blockchain.info format, without balance information.
toBinfoTxSimple ::
  Bool ->
  Transaction n ->
  BinfoTx n
toBinfoTxSimple numtxid =
  toBinfoTx numtxid HashMap.empty False 0

-- | Inputs of a transaction in the Blockchain.info format.
toBinfoTxInputs ::
  Bool ->
  HashMap (Address n) (Maybe (BinfoXPubPath n)) ->
  Transaction n ->
  [BinfoTxInput n]
toBinfoTxInputs numtxid abook t =
  zipWith f [0 ..] t.inputs
  where
    f n i =
      BinfoTxInput
        { index = n,
          sequence = i.sequence,
          script = i.script,
          witness = wit i,
          output = prev n i
        }
    wit i =
      case i.witness of
        [] -> B.empty
        ws -> runPutS (put_witness ws)
    prev = inputToBinfoTxOutput numtxid abook t
    put_witness ws = do
      putVarInt (length ws)
      mapM_ put_item ws
    put_item bs = do
      putVarInt (B.length bs)
      putByteString bs

-- | Height of the block of a transaction, or 'Nothing' if unconfirmed.
transactionHeight :: Transaction n -> Maybe BlockHeight
transactionHeight Transaction {deleted = True} = Nothing
transactionHeight Transaction {block = MemRef _} = Nothing
transactionHeight Transaction {block = BlockRef h _} = Just h

-- | Transaction in the Blockchain.info format. Arguments: identify transactions
-- by short number; address book of the addresses requested and their xpubs;
-- prune outputs to other addresses of a transaction that increases the balance;
-- balance after the transaction.
toBinfoTx ::
  Bool ->
  HashMap (Address n) (Maybe (BinfoXPubPath n)) ->
  Bool ->
  Int64 ->
  Transaction n ->
  BinfoTx n
toBinfoTx numtxid abook prune bal t =
  BinfoTx
    { version = t.version,
      weight = t.weight,
      relayed = "0.0.0.0",
      txid = txHash tx,
      index = encodeBinfoTxId numtxid (txHash tx),
      inputCount = fromIntegral $ length t.inputs,
      outputCount = fromIntegral $ length t.outputs,
      blockIndex = transactionHeight t,
      blockHeight = transactionHeight t,
      doubleSpend = t.deleted,
      balance =
        if simple
          then Nothing
          else Just (getTxResult aset t, bal),
      outputs =
        let p = prune && getTxResult aset t > 0
            f = toBinfoTxOutput numtxid abook p t
         in catMaybes $ zipWith f [0 ..] t.outputs,
      inputs = toBinfoTxInputs numtxid abook t,
      size = t.size,
      rbf = t.rbf,
      fee = t.fee,
      locktime = t.locktime,
      timestamp = t.timestamp
    }
  where
    tx = transactionData t
    aset = HashMap.keysSet abook
    simple = HashMap.null abook && bal == 0

-- | Net change that a transaction makes to the balance of a set of addresses.
getTxResult :: HashSet (Address n) -> Transaction n -> Int64
getTxResult aset t =
  inputSum + outputSum
  where
    inputSum = sum $ map inputValue t.inputs
    inputValue StoreCoinbase {} = 0
    inputValue StoreInput {address, value} =
      case address of
        Nothing -> 0
        Just a ->
          if testAddr a
            then negate $ fromIntegral value.get
            else 0
    testAddr a = HashSet.member a aset
    outputSum = sum $ map outValue t.outputs
    outValue StoreOutput {address, value} =
      case address of
        Nothing -> 0
        Just a ->
          if testAddr a
            then fromIntegral value.get
            else 0

-- | Output in the Blockchain.info format, or 'Nothing' if it is pruned.
toBinfoTxOutput ::
  Bool ->
  HashMap (Address n) (Maybe (BinfoXPubPath n)) ->
  Bool ->
  Transaction n ->
  Word32 ->
  StoreOutput n ->
  Maybe (BinfoTxOutput n)
toBinfoTxOutput numtxid abook prune t index o =
  if prune && notInBook
    then Nothing
    else
      Just
        BinfoTxOutput
          { typ = 0,
            spent = isJust o.spender,
            value = o.value,
            index = index,
            txidx = encodeBinfoTxId numtxid $ txHash $ transactionData t,
            script = o.script,
            spenders = maybeToList $ toBinfoSpender numtxid <$> o.spender,
            address = o.address,
            xpub = o.address >>= join . flip HashMap.lookup abook
          }
  where
    notInBook = isNothing $ o.address >>= flip HashMap.lookup abook

-- | Spender in the Blockchain.info format.
toBinfoSpender :: Bool -> Spender -> BinfoSpender
toBinfoSpender numtxid s =
  BinfoSpender
    { txidx = encodeBinfoTxId numtxid s.txid,
      input = s.index
    }

-- | Output spent by an input, in the Blockchain.info format.
inputToBinfoTxOutput ::
  Bool ->
  HashMap (Address n) (Maybe (BinfoXPubPath n)) ->
  Transaction n ->
  Word32 ->
  StoreInput n ->
  BinfoTxOutput n
inputToBinfoTxOutput numtxid abook t n i =
  BinfoTxOutput
    { typ = 0,
      spent = True,
      txidx = encodeBinfoTxId numtxid i.outpoint.hash,
      value =
        case i of
          StoreCoinbase {} -> Satoshi 0
          StoreInput {value} -> value,
      script =
        case i of
          StoreCoinbase {} -> B.empty
          StoreInput {pkscript} -> pkscript,
      address =
        case i of
          StoreCoinbase {} -> Nothing
          StoreInput {address} -> address,
      index = i.outpoint.index,
      spenders =
        [ BinfoSpender
            (encodeBinfoTxId numtxid (txHash (transactionData t)))
            n
        ],
      xpub =
        case i of
          StoreCoinbase {} -> Nothing
          StoreInput {address} -> address >>= join . flip HashMap.lookup abook
    }

-- | Address or xpub in a Blockchain.info request.
data BinfoAddr (n :: Net)
  = -- | an address
    BinfoAddr !(Address n)
  | -- | an xpub
    BinfoXpub !XPubKey
  deriving (Eq, Show, Generic, Hashable, NFData)

-- | Parse addresses and xpubs separated by pipes or commas. Returns 'Nothing' if any is invalid.
parseBinfoAddr :: forall n. (KnownNetwork n) => Text -> Maybe [BinfoAddr n]
parseBinfoAddr "" = Just []
parseBinfoAddr s =
  mapM f $
    concatMap (filter (not . T.null) . T.splitOn ",") (T.splitOn "|" s)
  where
    f x =
      BinfoAddr <$> textToAddr x
        <|> BinfoXpub <$> xPubImport (network @n) x

-- | Block header with its transactions in the Blockchain.info format.
data BinfoHeader = BinfoHeader
  { -- | block hash
    hash :: !BlockHash,
    -- | block timestamp
    timestamp :: !Timestamp,
    -- | block index; the height
    index :: !Word32,
    -- | height
    height :: !BlockHeight,
    -- | identifiers of its transactions
    txids :: ![BinfoTxId]
  }
  deriving (Eq, Show, Generic, NFData)

instance ToJSON BinfoHeader where
  toJSON h =
    A.object
      [ "hash" .= h.hash,
        "time" .= h.timestamp,
        "block_index" .= h.index,
        "height" .= h.height,
        "txIndexes" .= h.txids
      ]
  toEncoding h =
    A.pairs $
      mconcat
        [ "hash" `A.pair` toEncoding h.hash,
          "time" `A.pair` A.word32 h.timestamp,
          "block_index" `A.pair` A.word32 h.index,
          "height" `A.pair` A.word32 h.height,
          "txIndexes" `A.pair` A.list toEncoding h.txids
        ]

instance FromJSON BinfoHeader where
  parseJSON =
    A.withObject "BinfoHeader" $ \o -> do
      hash <- o .: "hash"
      timestamp <- o .: "time"
      index <- o .: "block_index"
      height <- o .: "height"
      txids <- o .: "txIndexes"
      return BinfoHeader {..}

-- | Response of @\/blockchain\/unconfirmed-transactions@.
newtype BinfoMempool (n :: Net) = BinfoMempool {get :: [BinfoTx n]}
  deriving stock (Eq, Show, Generic)
  deriving anyclass (NFData)

instance (KnownNetwork n) => ToJSON (BinfoMempool n) where
  toJSON (BinfoMempool txs) =
    A.object ["txs" .= map toJSON txs]

  toEncoding (BinfoMempool txs) =
    A.pairs $ A.pair "txs" $ A.list toEncoding txs

instance (KnownNetwork n) => FromJSON (BinfoMempool n) where
  parseJSON =
    A.withObject "BinfoMempool" $ \o ->
      BinfoMempool <$> (mapM parseJSON =<< o .: "txs")
