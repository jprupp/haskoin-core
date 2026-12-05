{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE FunctionalDependencies #-}

-- |
-- Module      : Haskoin.Store.WebCommon
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Description of the REST API, shared by the server (@Haskoin.Store.Web@ of haskoin-store) and
-- the client ("Haskoin.Store.WebClient").
--
-- Each endpoint is a type, such as t'GetBlock', with an 'ApiResource' instance
-- that gives its HTTP method, path, parameters and response type. Parameters
-- are types with a 'Param' instance, which knows how to encode them in a URL
-- and parse them back.
--
-- Endpoints that return lists take a limit, an offset and a start, in a
-- t'LimitsParam'. Results are ordered from newest to oldest.
-- Describing each endpoint once, as a type, keeps the server and the client from
-- drifting apart: the path, parameters and response type that the server routes
-- are the same ones the client builds requests from.
module Haskoin.Store.WebCommon
  ( ApiResource (..),
    ApiResponse (..),
    PostBox (..),
    ParamBox (..),
    ProxyBox (..),
    GetBlock (..),
    GetBlocks (..),
    GetBlockRaw (..),
    GetBlockBest (..),
    GetBlockBestRaw (..),
    GetBlockLatest (..),
    GetBlockHeight (..),
    GetBlockHeights (..),
    GetBlockHeightRaw (..),
    GetBlockTime (..),
    GetBlockTimeRaw (..),
    GetBlockMTP (..),
    GetBlockMTPRaw (..),
    GetTx (..),
    GetTxs (..),
    GetTxRaw (..),
    GetTxsRaw (..),
    GetTxsBlock (..),
    GetTxsBlockRaw (..),
    GetTxAfter (..),
    PostTx (..),
    GetMempool (..),
    GetEvents (..),
    GetAddrTxs (..),
    GetAddrsTxs (..),
    GetAddrTxsFull (..),
    GetAddrsTxsFull (..),
    GetAddrBalance (..),
    GetAddrsBalance (..),
    GetAddrUnspent (..),
    GetAddrTokens (..),
    GetTokenHolders (..),
    GetTokenUnspent (..),
    GetTokenTxs (..),
    GetAddrsUnspent (..),
    GetXPub (..),
    GetXPubTxs (..),
    GetXPubTxsFull (..),
    GetXPubBalances (..),
    GetXPubUnspent (..),
    DelCachedXPub (..),
    GetHealth (..),
    GetDbStats (..),
    (<:>),
    (<+>),
    (<++>),
    fill,
    noDefBox,
    noMaybeBox,
    asProxy,
    queryPath,
    pathEncodes,
    capturePath,
    paramLabel,
    Param (..),
    StartParam (..),
    OffsetParam (..),
    LimitParam (..),
    LimitsParam (..),
    HeightParam (..),
    HeightsParam (..),
    TimeParam (..),
    NoCache (..),
    NoTx (..),
  )
where

import Control.Applicative ((<|>))
import Control.Monad (guard)
import Data.Aeson qualified as A
import Data.Aeson.Types qualified as A
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial
import Data.Default (Default, def)
import Data.Foldable (toList)
import Data.Proxy (Proxy (..))
import Data.String.Conversions (cs)
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Address
import Haskoin.Block
  ( Block,
    BlockHash,
    blockHashToHex,
    hexToBlockHash,
  )
import Haskoin.Crypto (Hash256)
import Haskoin.Crypto.Keys
import Haskoin.Network.Data
import Haskoin.Store.Data qualified as Store
import Haskoin.Transaction
import Haskoin.Util (MarshalJSON (..), encodeHex)
import Network.HTTP.Types (StdMethod (..))
import Numeric.Natural (Natural)

-------------------
-- API Resources --
-------------------

-- | An endpoint of the API. The request type @a@ determines the response type
-- @b@, which the client reads from its JSON ('ApiResponse').
class (ApiResponse b) => ApiResource a b | a -> b where
  -- | HTTP method; 'GET' by default.
  resourceMethod :: Proxy a -> StdMethod
  resourceMethod _ = GET

  -- | Path of the endpoint, given the encoded values of the parameters that
  -- are part of the path.
  resourcePath :: Proxy a -> ([Text] -> Text)

  -- | Parameters of a request: those that go in the path, and those that go in
  -- the query string.
  queryParams :: a -> ([ParamBox], [ParamBox]) -- (resource, querystring)
  queryParams _ = ([], [])

  -- | Types of the parameters that go in the path, used to build the route
  -- pattern of the server.
  captureParams :: Proxy a -> [ProxyBox]
  captureParams _ = []

  -- | Body of the request, if any.
  resourceBody :: a -> Maybe PostBox
  resourceBody = const Nothing

-- | Body of a request, as the text that is sent: a transaction to publish
-- goes in hex.
newtype PostBox = PostBox Text

-- | How the client reads a response from its JSON.
--
-- The API speaks JSON only. Many responses hold addresses, whose text
-- depends on the network ('MarshalJSON'), so the reader is given the
-- network, and a type that does not need it ignores it.
-- A class of its own, rather than @MarshalJSON Network@, lets each
-- response say which of its JSON instances to use, without new instances
-- on the data types.
class ApiResponse b where
  -- | Read a response from its JSON.
  parseResponse :: Network -> A.Value -> A.Parser b

instance ApiResponse Store.BlockData where
  parseResponse net = unmarshalValue net

instance ApiResponse Store.Transaction where
  parseResponse net = unmarshalValue net

instance ApiResponse Store.Balance where
  parseResponse net = unmarshalValue net

instance ApiResponse Store.TokenBalance where
  parseResponse net = unmarshalValue net

instance ApiResponse Store.Unspent where
  parseResponse net = unmarshalValue net

instance ApiResponse Store.XPubBal where
  parseResponse net = unmarshalValue net

instance ApiResponse Store.XPubUnspent where
  parseResponse net = unmarshalValue net

instance ApiResponse Store.TxRef where
  parseResponse _ = A.parseJSON

instance ApiResponse Store.XPubSummary where
  parseResponse _ = A.parseJSON

instance ApiResponse Store.HealthCheck where
  parseResponse _ = A.parseJSON

instance ApiResponse Store.DbStats where
  parseResponse _ = A.parseJSON

instance ApiResponse Store.TxId where
  parseResponse _ = A.parseJSON

instance ApiResponse Store.Event where
  parseResponse _ = A.parseJSON

instance ApiResponse TxHash where
  parseResponse _ = A.parseJSON

instance (A.FromJSON a) => ApiResponse (Store.GenericResult a) where
  parseResponse _ = A.parseJSON

instance (Serial a) => ApiResponse (Store.RawResult a) where
  parseResponse _ = A.parseJSON

instance (Serial a) => ApiResponse (Store.RawResultList a) where
  parseResponse _ = A.parseJSON

instance (ApiResponse a) => ApiResponse (Store.SerialList a) where
  parseResponse net =
    A.withArray "list" $ fmap Store.SerialList . mapM (parseResponse net) . toList

-- | Parameter value of any type.
data ParamBox = forall p. (Eq p, Param p) => ParamBox !p

-- | Parameter type, without a value.
data ProxyBox = forall p. (Param p) => ProxyBox !(Proxy p)

--------------------
-- Resource Paths --
--------------------

-- Blocks

-- | Request for a block by hash: @GET \/block\/:block@.
data GetBlock = GetBlock !BlockHash !NoTx
  deriving (Eq, Show)

-- | Request for several blocks by hash: @GET \/blocks?blocks=…@.
data GetBlocks = GetBlocks ![BlockHash] !NoTx
  deriving (Eq, Show)

-- | Request for a block by hash, serialized as in the peer-to-peer protocol: @GET \/block\/:block\/raw@.
newtype GetBlockRaw = GetBlockRaw BlockHash
  deriving (Eq, Show)

-- | Request for the best block: @GET \/block\/best@.
newtype GetBlockBest = GetBlockBest NoTx
  deriving (Eq, Show)

-- | Request for the best block, serialized: @GET \/block\/best\/raw@.
data GetBlockBestRaw = GetBlockBestRaw
  deriving (Eq, Show)

-- | Request for the best block and its ancestors, up to 100 blocks: @GET \/block\/latest@.
newtype GetBlockLatest = GetBlockLatest NoTx
  deriving (Eq, Show)

-- | Request for the blocks at a height: @GET \/block\/height\/:height@.
data GetBlockHeight = GetBlockHeight !HeightParam !NoTx
  deriving (Eq, Show)

-- | Request for the blocks at several heights: @GET \/block\/heights?heights=…@.
data GetBlockHeights = GetBlockHeights !HeightsParam !NoTx
  deriving (Eq, Show)

-- | Request for the blocks at a height, serialized: @GET \/block\/height\/:height\/raw@.
newtype GetBlockHeightRaw = GetBlockHeightRaw HeightParam
  deriving (Eq, Show)

-- | Request for the last block with a timestamp at or before a time: @GET \/block\/time\/:time@.
data GetBlockTime = GetBlockTime !TimeParam !NoTx
  deriving (Eq, Show)

-- | Request for the last block with a timestamp at or before a time, serialized: @GET \/block\/time\/:time\/raw@.
newtype GetBlockTimeRaw = GetBlockTimeRaw TimeParam
  deriving (Eq, Show)

-- | Request for the first block with a median time past at or after a time: @GET \/block\/mtp\/:time@.
data GetBlockMTP = GetBlockMTP !TimeParam !NoTx
  deriving (Eq, Show)

-- | Request for the first block with a median time past at or after a time,
-- serialized: @GET \/block\/mtp\/:time\/raw@.
newtype GetBlockMTPRaw = GetBlockMTPRaw TimeParam
  deriving (Eq, Show)

-- Transactions

-- | Request for a transaction: @GET \/transaction\/:txid@.
newtype GetTx = GetTx TxHash
  deriving (Eq, Show)

-- | Request for several transactions: @GET \/transactions?txids=…@.
newtype GetTxs = GetTxs [TxHash]
  deriving (Eq, Show)

-- | Request for a transaction, serialized: @GET \/transaction\/:txid\/raw@.
newtype GetTxRaw = GetTxRaw TxHash
  deriving (Eq, Show)

-- | Request for several transactions, serialized: @GET \/transactions\/raw?txids=…@.
newtype GetTxsRaw = GetTxsRaw [TxHash]
  deriving (Eq, Show)

-- | Request for the transactions of a block: @GET \/transactions\/block\/:block@.
newtype GetTxsBlock = GetTxsBlock BlockHash
  deriving (Eq, Show)

-- | Request for the transactions of a block, serialized: @GET \/transactions\/block\/:block\/raw@.
newtype GetTxsBlockRaw = GetTxsBlockRaw BlockHash
  deriving (Eq, Show)

-- | Request for whether any ancestor of a transaction is a coinbase confirmed
-- after a height, or null if it cannot be computed within limits:
-- @GET \/transaction\/:txid\/after\/:height@.
data GetTxAfter = GetTxAfter !TxHash !HeightParam
  deriving (Eq, Show)

-- | Request to broadcast a transaction: @POST \/transactions@.
newtype PostTx = PostTx Tx
  deriving (Eq, Show)

-- | Request for hashes of mempool transactions, newest first: @GET \/mempool@.
data GetMempool = GetMempool !(Maybe LimitParam) !OffsetParam
  deriving (Eq, Show)

-- | Request for stream of new blocks and mempool transactions: @GET \/events@.
data GetEvents = GetEvents
  deriving (Eq, Show)

-- Address

-- | Request for transactions of an address: @GET \/address\/:address\/transactions@.
data GetAddrTxs = GetAddrTxs !Address !LimitsParam
  deriving (Eq, Show)

-- | Request for transactions of several addresses: @GET \/address\/transactions?addresses=…@.
data GetAddrsTxs = GetAddrsTxs ![Address] !LimitsParam
  deriving (Eq, Show)

-- | Request for full transactions of an address: @GET \/address\/:address\/transactions\/full@.
data GetAddrTxsFull = GetAddrTxsFull !Address !LimitsParam
  deriving (Eq, Show)

-- | Request for full transactions of several addresses: @GET \/address\/transactions\/full?addresses=…@.
data GetAddrsTxsFull = GetAddrsTxsFull ![Address] !LimitsParam
  deriving (Eq, Show)

-- | Request for balance of an address: @GET \/address\/:address\/balance@.
newtype GetAddrBalance = GetAddrBalance Address
  deriving (Eq, Show)

-- | Request for balances of several addresses: @GET \/address\/balances?addresses=…@.
newtype GetAddrsBalance = GetAddrsBalance [Address]
  deriving (Eq, Show)

-- | Request for unspent outputs of an address: @GET \/address\/:address\/unspent@.
data GetAddrUnspent = GetAddrUnspent !Address !LimitsParam
  deriving (Eq, Show)

-- | Request for unspent outputs of several addresses: @GET \/address\/unspent?addresses=…@.
data GetAddrsUnspent = GetAddrsUnspent ![Address] !LimitsParam
  deriving (Eq, Show)

-- | Request for the token balances of an address, one per category
-- (CashTokens): @GET \/address\/:address\/tokens@.
newtype GetAddrTokens = GetAddrTokens Address
  deriving (Eq, Show)

-- Tokens

-- | Request for the holders of the tokens of a category, one token balance
-- per address: @GET \/token\/:category\/holders@.
data GetTokenHolders = GetTokenHolders !TxHash !(Maybe LimitParam) !OffsetParam
  deriving (Eq, Show)

-- | Request for the unspent outputs that hold tokens of a category:
-- @GET \/token\/:category\/unspent@.
data GetTokenUnspent = GetTokenUnspent !TxHash !LimitsParam
  deriving (Eq, Show)

-- | Request for the transactions that touch tokens of a category:
-- @GET \/token\/:category\/transactions@.
data GetTokenTxs = GetTokenTxs !TxHash !LimitsParam
  deriving (Eq, Show)

-- XPubs

-- | Request for summary of an extended public key: @GET \/xpub\/:xpub@.
data GetXPub = GetXPub !XPubKey !Store.DeriveType !NoCache
  deriving (Eq, Show)

-- | Request for transactions of an extended public key: @GET \/xpub\/:xpub\/transactions@.
data GetXPubTxs = GetXPubTxs !XPubKey !Store.DeriveType !LimitsParam !NoCache
  deriving (Eq, Show)

-- | Request for full transactions of an extended public key: @GET \/xpub\/:xpub\/transactions\/full@.
data GetXPubTxsFull = GetXPubTxsFull !XPubKey !Store.DeriveType !LimitsParam !NoCache
  deriving (Eq, Show)

-- | Request for balances of the used addresses of an extended public key: @GET \/xpub\/:xpub\/balances@.
data GetXPubBalances = GetXPubBalances !XPubKey !Store.DeriveType !NoCache
  deriving (Eq, Show)

-- | Request for unspent outputs of an extended public key: @GET \/xpub\/:xpub\/unspent@.
data GetXPubUnspent = GetXPubUnspent !XPubKey !Store.DeriveType !LimitsParam !NoCache
  deriving (Eq, Show)

-- | Request to remove an extended public key from the cache: @DELETE \/xpub\/:xpub@.
data DelCachedXPub = DelCachedXPub !XPubKey !Store.DeriveType
  deriving (Eq, Show)

-- Health

-- | Request for health of the store: @GET \/health@.
data GetHealth = GetHealth
  deriving (Eq, Show)

-- | Request for the state of the database of the store, as typed numbers:
-- @GET \/dbstats@. See t'Haskoin.Store.Data.DbStats'.
data GetDbStats = GetDbStats
  deriving (Eq, Show)

------------
-- Blocks --
------------

instance ApiResource GetBlock Store.BlockData where
  resourcePath _ = ("/block/" <:>)
  queryParams (GetBlock h t) = ([ParamBox h], noDefBox t)
  captureParams _ = [ProxyBox (Proxy :: Proxy BlockHash)]

instance ApiResource GetBlocks (Store.SerialList Store.BlockData) where
  resourcePath _ _ = "/blocks"
  queryParams (GetBlocks hs t) = ([], [ParamBox hs] <> noDefBox t)

instance ApiResource GetBlockRaw (Store.RawResult Block) where
  resourcePath _ = "/block/" <+> "/raw"
  queryParams (GetBlockRaw h) = ([ParamBox h], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy BlockHash)]

instance ApiResource GetBlockBest Store.BlockData where
  resourcePath _ _ = "/block/best"
  queryParams (GetBlockBest t) = ([], noDefBox t)

instance ApiResource GetBlockBestRaw (Store.RawResult Block) where
  resourcePath _ _ = "/block/best/raw"

instance ApiResource GetBlockLatest (Store.SerialList Store.BlockData) where
  resourcePath _ _ = "/block/latest"
  queryParams (GetBlockLatest t) = ([], noDefBox t)

instance ApiResource GetBlockHeight (Store.SerialList Store.BlockData) where
  resourcePath _ = ("/block/height/" <:>)
  queryParams (GetBlockHeight h t) = ([ParamBox h], noDefBox t)
  captureParams _ = [ProxyBox (Proxy :: Proxy HeightParam)]

instance ApiResource GetBlockHeights (Store.SerialList Store.BlockData) where
  resourcePath _ _ = "/block/heights"
  queryParams (GetBlockHeights hs t) = ([], [ParamBox hs] <> noDefBox t)

instance ApiResource GetBlockHeightRaw (Store.RawResultList Block) where
  resourcePath _ = "/block/height/" <+> "/raw"
  queryParams (GetBlockHeightRaw h) = ([ParamBox h], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy HeightParam)]

instance ApiResource GetBlockTime Store.BlockData where
  resourcePath _ = ("/block/time/" <:>)
  queryParams (GetBlockTime u t) = ([ParamBox u], noDefBox t)
  captureParams _ = [ProxyBox (Proxy :: Proxy TimeParam)]

instance ApiResource GetBlockTimeRaw (Store.RawResult Block) where
  resourcePath _ = "/block/time/" <+> "/raw"
  queryParams (GetBlockTimeRaw u) = ([ParamBox u], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy TimeParam)]

instance ApiResource GetBlockMTP Store.BlockData where
  resourcePath _ = ("/block/mtp/" <:>)
  queryParams (GetBlockMTP u t) = ([ParamBox u], noDefBox t)
  captureParams _ = [ProxyBox (Proxy :: Proxy TimeParam)]

instance ApiResource GetBlockMTPRaw (Store.RawResult Block) where
  resourcePath _ = "/block/mtp/" <+> "/raw"
  queryParams (GetBlockMTPRaw u) = ([ParamBox u], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy TimeParam)]

------------------
-- Transactions --
------------------

instance ApiResource GetTx Store.Transaction where
  resourcePath _ = ("/transaction/" <:>)
  queryParams (GetTx h) = ([ParamBox h], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy TxHash)]

instance ApiResource GetTxs (Store.SerialList Store.Transaction) where
  resourcePath _ _ = "/transactions"
  queryParams (GetTxs hs) = ([], [ParamBox hs])

instance ApiResource GetTxRaw (Store.RawResult Tx) where
  resourcePath _ = "/transaction/" <+> "/raw"
  queryParams (GetTxRaw h) = ([ParamBox h], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy TxHash)]

instance ApiResource GetTxsRaw (Store.RawResultList Tx) where
  resourcePath _ _ = "/transactions/raw"
  queryParams (GetTxsRaw hs) = ([], [ParamBox hs])

instance ApiResource GetTxsBlock (Store.SerialList Store.Transaction) where
  resourcePath _ = ("/transactions/block/" <:>)
  queryParams (GetTxsBlock h) = ([ParamBox h], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy BlockHash)]

instance ApiResource GetTxsBlockRaw (Store.RawResultList Tx) where
  resourcePath _ = "/transactions/block/" <+> "/raw"
  queryParams (GetTxsBlockRaw h) = ([ParamBox h], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy BlockHash)]

instance ApiResource GetTxAfter (Store.GenericResult (Maybe Bool)) where
  resourcePath _ = "/transaction/" <++> "/after/"
  queryParams (GetTxAfter h i) = ([ParamBox h, ParamBox i], [])
  captureParams _ =
    [ ProxyBox (Proxy :: Proxy TxHash),
      ProxyBox (Proxy :: Proxy HeightParam)
    ]

instance ApiResource PostTx Store.TxId where
  resourceMethod _ = POST
  resourcePath _ _ = "/transactions"
  resourceBody (PostTx tx) = Just . PostBox . encodeHex . runPutS $ serialize tx

instance ApiResource GetMempool (Store.SerialList TxHash) where
  resourcePath _ _ = "/mempool"
  queryParams (GetMempool l o) = ([], noMaybeBox l <> noDefBox o)

-- | The events are lines of JSON with no end: read them with
-- 'Haskoin.Store.WebClient.apiEvents', not as one response.
instance ApiResource GetEvents (Store.SerialList Store.Event) where
  resourcePath _ _ = "/events"

-------------
-- Address --
-------------

instance ApiResource GetAddrTxs (Store.SerialList Store.TxRef) where
  resourcePath _ = "/address/" <+> "/transactions"
  queryParams (GetAddrTxs a (LimitsParam l o sM)) =
    ([ParamBox a], noMaybeBox l <> noDefBox o <> noMaybeBox sM)
  captureParams _ = [ProxyBox (Proxy :: Proxy Address)]

instance ApiResource GetAddrsTxs (Store.SerialList Store.TxRef) where
  resourcePath _ _ = "/address/transactions"
  queryParams (GetAddrsTxs as (LimitsParam l o sM)) =
    ([], [ParamBox as] <> noMaybeBox l <> noDefBox o <> noMaybeBox sM)

instance ApiResource GetAddrTxsFull (Store.SerialList Store.Transaction) where
  resourcePath _ = "/address/" <+> "/transactions/full"
  queryParams (GetAddrTxsFull a (LimitsParam l o sM)) =
    ([ParamBox a], noMaybeBox l <> noDefBox o <> noMaybeBox sM)
  captureParams _ = [ProxyBox (Proxy :: Proxy Address)]

instance ApiResource GetAddrsTxsFull (Store.SerialList Store.Transaction) where
  resourcePath _ _ = "/address/transactions/full"
  queryParams (GetAddrsTxsFull as (LimitsParam l o sM)) =
    ([], [ParamBox as] <> noMaybeBox l <> noDefBox o <> noMaybeBox sM)

instance ApiResource GetAddrBalance Store.Balance where
  resourcePath _ = "/address/" <+> "/balance"
  queryParams (GetAddrBalance a) = ([ParamBox a], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy Address)]

instance ApiResource GetAddrsBalance (Store.SerialList Store.Balance) where
  resourcePath _ _ = "/address/balances"
  queryParams (GetAddrsBalance as) = ([], [ParamBox as])

instance ApiResource GetAddrUnspent (Store.SerialList Store.Unspent) where
  resourcePath _ = "/address/" <+> "/unspent"
  queryParams (GetAddrUnspent a (LimitsParam l o sM)) =
    ([ParamBox a], noMaybeBox l <> noDefBox o <> noMaybeBox sM)
  captureParams _ = [ProxyBox (Proxy :: Proxy Address)]

instance ApiResource GetAddrsUnspent (Store.SerialList Store.Unspent) where
  resourcePath _ _ = "/address/unspent"
  queryParams (GetAddrsUnspent as (LimitsParam l o sM)) =
    ([], [ParamBox as] <> noMaybeBox l <> noDefBox o <> noMaybeBox sM)

instance ApiResource GetAddrTokens (Store.SerialList Store.TokenBalance) where
  resourcePath _ = "/address/" <+> "/tokens"
  queryParams (GetAddrTokens a) = ([ParamBox a], [])
  captureParams _ = [ProxyBox (Proxy :: Proxy Address)]

instance ApiResource GetTokenHolders (Store.SerialList Store.TokenBalance) where
  resourcePath _ = "/token/" <+> "/holders"
  queryParams (GetTokenHolders c l o) = ([ParamBox c], noMaybeBox l <> noDefBox o)
  captureParams _ = [ProxyBox (Proxy :: Proxy TxHash)]

instance ApiResource GetTokenUnspent (Store.SerialList Store.Unspent) where
  resourcePath _ = "/token/" <+> "/unspent"
  queryParams (GetTokenUnspent c (LimitsParam l o sM)) =
    ([ParamBox c], noMaybeBox l <> noDefBox o <> noMaybeBox sM)
  captureParams _ = [ProxyBox (Proxy :: Proxy TxHash)]

instance ApiResource GetTokenTxs (Store.SerialList Store.TxRef) where
  resourcePath _ = "/token/" <+> "/transactions"
  queryParams (GetTokenTxs c (LimitsParam l o sM)) =
    ([ParamBox c], noMaybeBox l <> noDefBox o <> noMaybeBox sM)
  captureParams _ = [ProxyBox (Proxy :: Proxy TxHash)]

-----------
-- XPubs --
-----------

instance ApiResource GetXPub Store.XPubSummary where
  resourcePath _ = ("/xpub/" <:>)
  queryParams (GetXPub p d n) = ([ParamBox p], noDefBox d <> noDefBox n)
  captureParams _ = [ProxyBox (Proxy :: Proxy XPubKey)]

instance ApiResource GetXPubTxs (Store.SerialList Store.TxRef) where
  resourcePath _ = "/xpub/" <+> "/transactions"
  queryParams (GetXPubTxs p d (LimitsParam l o sM) n) =
    ( [ParamBox p],
      noDefBox d <> noMaybeBox l <> noDefBox o <> noMaybeBox sM <> noDefBox n
    )
  captureParams _ = [ProxyBox (Proxy :: Proxy XPubKey)]

instance ApiResource GetXPubTxsFull (Store.SerialList Store.Transaction) where
  resourcePath _ = "/xpub/" <+> "/transactions/full"
  queryParams (GetXPubTxsFull p d (LimitsParam l o sM) n) =
    ( [ParamBox p],
      noDefBox d <> noMaybeBox l <> noDefBox o <> noMaybeBox sM <> noDefBox n
    )
  captureParams _ = [ProxyBox (Proxy :: Proxy XPubKey)]

instance ApiResource GetXPubBalances (Store.SerialList Store.XPubBal) where
  resourcePath _ = "/xpub/" <+> "/balances"
  queryParams (GetXPubBalances p d n) = ([ParamBox p], noDefBox d <> noDefBox n)
  captureParams _ = [ProxyBox (Proxy :: Proxy XPubKey)]

instance ApiResource GetXPubUnspent (Store.SerialList Store.XPubUnspent) where
  resourcePath _ = "/xpub/" <+> "/unspent"
  queryParams (GetXPubUnspent p d (LimitsParam l o sM) n) =
    ( [ParamBox p],
      noDefBox d <> noMaybeBox l <> noDefBox o <> noMaybeBox sM <> noDefBox n
    )
  captureParams _ = [ProxyBox (Proxy :: Proxy XPubKey)]

instance ApiResource DelCachedXPub (Store.GenericResult Bool) where
  resourceMethod _ = DELETE
  resourcePath _ = ("/xpub/" <:>)
  queryParams (DelCachedXPub p d) = ([ParamBox p], noDefBox d)
  captureParams _ = [ProxyBox (Proxy :: Proxy XPubKey)]

------------
-- Health --
------------

instance ApiResource GetHealth Store.HealthCheck where
  resourcePath _ _ = "/health"

instance ApiResource GetDbStats Store.DbStats where
  resourcePath _ _ = "/dbstats"

-------------
-- Helpers --
-------------

-- | Path made of a prefix followed by one parameter.
(<:>) :: Text -> [Text] -> Text
(<:>) = (<+> "")

-- | Path made of a prefix, one parameter and a suffix.
(<+>) :: Text -> Text -> [Text] -> Text
a <+> b = fill 1 [a, b]

-- | Path made of a prefix, a parameter, an infix and another parameter.
(<++>) :: Text -> Text -> [Text] -> Text
a <++> b = fill 2 [a, b]

-- | Interleave path fragments with this many parameters. Calls 'error' if the number of parameters is wrong.
fill :: Int -> [Text] -> [Text] -> Text
fill i a b
  | length b /= i = error "Invalid query parameters"
  | otherwise = mconcat $ uncurry (<>) <$> zip a (b <> repeat "")

-- | Parameter to send, unless it has its default value.
noDefBox :: (Default p, Param p, Eq p) => p -> [ParamBox]
noDefBox p = [ParamBox p | p /= def]

-- | Parameter to send, if any.
noMaybeBox :: (Param p, Eq p) => Maybe p -> [ParamBox]
noMaybeBox (Just p) = [ParamBox p]
noMaybeBox _ = []

-- | Proxy for the type of a value.
asProxy :: a -> Proxy a
asProxy = const Proxy

-- | Whether the path parameters of a request can be written for the
-- network: an address of another network cannot. 'queryPath' fails with
-- 'error' when they cannot, so ask this first.
pathEncodes :: (ApiResource a b) => Network -> a -> Bool
pathEncodes net a = all ok (fst (queryParams a))
  where
    ok (ParamBox p) = case encodeParam net p of
      Just [_] -> True
      _ -> False

-- | Path of a request, with its path parameters filled in. Fails with
-- 'error' for a parameter that the network cannot write ('pathEncodes').
queryPath :: (ApiResource a b) => Network -> a -> Text
queryPath net a = f $ encParam <$> fst (queryParams a)
  where
    f = resourcePath $ asProxy a
    encParam (ParamBox p) =
      case encodeParam net p of
        Just [res] -> res
        _ -> error "Invalid query param"

-- | Route pattern of an endpoint for the server, such as
-- @\/block\/:block@: its path, with a capture named after each path
-- parameter, preceded by a colon.
capturePath :: (ApiResource a b) => Proxy a -> Text
capturePath proxy =
  f $ toLabel <$> captureParams proxy
  where
    f = resourcePath proxy
    toLabel (ProxyBox p) = ":" <> proxyLabel p

-- | Name of a parameter in URLs.
paramLabel :: (Param p) => p -> Text
paramLabel = proxyLabel . asProxy

-------------
-- Options --
-------------

-- | Type that can be a parameter of a request.
--
-- "Haskoin.Store.Api.Params" has a codec of warpy for each instance, which
-- reads and writes the same texts; they replace this class when the
-- endpoints move onto warpy.
class Param a where
  -- | Name of the parameter in URLs.
  proxyLabel :: Proxy a -> Text

  -- | Encode a value as one or more strings. A list parameter is sent as
  -- comma-separated values.
  encodeParam :: Network -> a -> Maybe [Text]

  -- | Parse a value from one or more strings.
  parseParam :: Network -> [Text] -> Maybe a

instance Param Address where
  proxyLabel = const "address"
  encodeParam net a = (: []) <$> addrToText net a
  parseParam net [a] = textToAddr net a
  parseParam _net _ = Nothing

instance Param [Address] where
  proxyLabel = const "addresses"
  encodeParam net = mapM (addrToText net)
  parseParam net = mapM (textToAddr net)

-- | Where a page of results starts. In URLs it is a transaction hash, a block
-- height, or a Unix timestamp. Numbers up to 1230768000 are heights and larger
-- ones are timestamps.
data StartParam
  = -- | start at a transaction
    StartParamHash {hash :: Hash256}
  | -- | start at a block height
    StartParamHeight {height :: Natural}
  | -- | start at the last block at or before a time
    StartParamTime {time :: Store.UnixTime}
  deriving (Eq, Show)

instance Param StartParam where
  proxyLabel = const "height"
  encodeParam _net p =
    case p of
      StartParamHash h -> return [txHashToHex (TxHash h)]
      StartParamHeight h -> do
        guard $ h <= 1230768000
        return [cs $ show h]
      StartParamTime t -> do
        guard $ t > 1230768000
        return [cs $ show t]
  parseParam _net [s] =
    parseHash <|> parseHeight <|> parseUnix
    where
      parseHash = do
        guard (T.length s == 32 * 2)
        TxHash x <- hexToTxHash s
        return $ StartParamHash x
      parseHeight = do
        x <- natural s
        guard $ x <= 1230768000
        return $ StartParamHeight x
      parseUnix = do
        x <- bounded s
        guard $ x > 1230768000
        return $ StartParamTime x
  parseParam _net _ = Nothing

-- | A whole number written in decimal digits and nothing else.
-- 'Text.Read.readMaybe' also takes hexadecimal and spaces around, and at
-- a type of fixed width a sign and a number that does not fit, which it
-- wraps: @-1@ read as the largest number of the type.
natural :: Text -> Maybe Natural
natural t
  | T.null t || T.length t > 40 || T.any (\c -> c < '0' || c > '9') t = Nothing
  | otherwise = Just (T.foldl' (\acc c -> acc * 10 + fromIntegral (fromEnum c - fromEnum '0')) 0 t)

-- | The same for a type of fixed width: nothing if the number does not fit.
bounded :: forall a. (Integral a, Bounded a) => Text -> Maybe a
bounded t = do
  n <- natural t
  guard (toInteger n <= toInteger (maxBound :: a))
  return (fromIntegral n)

-- | Number of results to skip (@offset@).
newtype OffsetParam = OffsetParam {get :: Natural}
  deriving (Eq, Show, Read, Enum, Ord, Num, Real, Integral)

instance Default OffsetParam where
  def = OffsetParam 0

instance Param OffsetParam where
  proxyLabel = const "offset"
  encodeParam _net (OffsetParam o) = Just [cs $ show o]
  parseParam _net [s] = OffsetParam <$> natural s
  parseParam _net _ = Nothing

-- | Maximum number of results (@limit@).
newtype LimitParam = LimitParam {get :: Natural}
  deriving (Eq, Show, Read, Enum, Ord, Num, Real, Integral)

instance Param LimitParam where
  proxyLabel = const "limit"
  encodeParam _net (LimitParam l) = Just [cs $ show l]
  parseParam _net [s] = LimitParam <$> natural s
  parseParam _net _ = Nothing

-- | Pagination of a list of results.
data LimitsParam = LimitsParam
  { -- | maximum number of results; @0@ means the maximum the server allows,
    -- and 'Nothing' the server default
    limit :: Maybe LimitParam,
    -- | number of results to skip after the start
    offset :: OffsetParam,
    -- | where to start, or from the newest result
    start :: Maybe StartParam
  }
  deriving (Eq, Show)

instance Default LimitsParam where
  def = LimitsParam Nothing def Nothing

-- | Block height (@height@).
newtype HeightParam = HeightParam {get :: Natural}
  deriving (Eq, Show, Read, Enum, Ord, Num, Real, Integral)

instance Param HeightParam where
  proxyLabel = const "height"
  encodeParam _net (HeightParam h) = Just [cs $ show h]
  parseParam _net [s] = HeightParam <$> natural s
  parseParam _net _ = Nothing

-- | List of block heights (@heights@).
newtype HeightsParam = HeightsParam {get :: [Natural]}
  deriving (Eq, Show, Read)

instance Param HeightsParam where
  proxyLabel = const "heights"
  encodeParam _net (HeightsParam hs) = Just $ cs . show <$> hs
  parseParam _net xs = HeightsParam <$> mapM natural xs

-- | Unix timestamp in seconds (@time@).
newtype TimeParam = TimeParam {get :: Store.UnixTime}
  deriving (Eq, Show, Read, Enum, Ord, Num, Real, Integral)

instance Param TimeParam where
  proxyLabel = const "time"
  encodeParam _net (TimeParam t) = Just [cs $ show t]
  parseParam _net [s] = TimeParam <$> bounded s
  parseParam _net _ = Nothing

instance Param XPubKey where
  proxyLabel = const "xpub"
  encodeParam net p = Just [xPubExport net p]
  parseParam net [s] = xPubImport net s
  parseParam _net _ = Nothing

instance Param Store.DeriveType where
  proxyLabel = const "derive"
  encodeParam net p = do
    guard (net.segWit || p == Store.DeriveNormal)
    Just [Store.deriveTypeToText p]
  parseParam net d = do
    res <- case d of
      [x] -> Store.textToDeriveType x
      _ -> Nothing
    guard (net.segWit || res == Store.DeriveNormal)
    return res

-- | Do not use the cache to answer an xpub query (@nocache@).
newtype NoCache = NoCache {get :: Bool}
  deriving (Eq, Show, Read)

instance Default NoCache where
  def = NoCache False

instance Param NoCache where
  proxyLabel = const "nocache"
  encodeParam _net (NoCache True) = Just ["true"]
  encodeParam _net (NoCache False) = Just ["false"]
  parseParam _net = \case
    ["true"] -> Just $ NoCache True
    ["false"] -> Just $ NoCache False
    _ -> Nothing

-- | Leave out the transaction hashes of a block, except that of the coinbase
-- (@notx@).
newtype NoTx = NoTx {get :: Bool}
  deriving (Eq, Show, Read)

instance Default NoTx where
  def = NoTx False

instance Param NoTx where
  proxyLabel = const "notx"
  encodeParam _net (NoTx True) = Just ["true"]
  encodeParam _net (NoTx False) = Just ["false"]
  parseParam _net = \case
    ["true"] -> Just $ NoTx True
    ["false"] -> Just $ NoTx False
    _ -> Nothing

instance Param BlockHash where
  proxyLabel = const "block"
  encodeParam _net b = Just [blockHashToHex b]
  parseParam _net [s] = hexToBlockHash s
  parseParam _net _ = Nothing

instance Param [BlockHash] where
  proxyLabel = const "blocks"
  encodeParam _net bs = Just $ blockHashToHex <$> bs
  parseParam _net = mapM hexToBlockHash

instance Param TxHash where
  proxyLabel = const "txid"
  encodeParam _net t = Just [txHashToHex t]
  parseParam _net [s] = hexToTxHash s
  parseParam _net _ = Nothing

instance Param [TxHash] where
  proxyLabel = const "txids"
  encodeParam _net ts = Just $ txHashToHex <$> ts
  parseParam _net = mapM hexToTxHash
