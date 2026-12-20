{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.WebCommon
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The requests of the REST API of Haskoin Store, one type for each endpoint.
-- They are the inputs of the endpoint values of "Haskoin.Store.Api", which
-- "Haskoin.Store.Api.Client" calls.
--
-- Parameters are types with a 'Param' instance, which knows how to encode them
-- in a URL and parse them back.
--
-- Endpoints that return lists take a limit, an offset and a start, in a
-- t'LimitsParam'. Results are ordered from newest to oldest.
module Haskoin.Store.WebCommon
  ( startLimit,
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
    PostTx (.., PostTx),
    GetMempool (..),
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
    GetHealth (..),
    GetDbStats (..),
    Param (..),
    StartParam (..),
    OffsetParam (..),
    LimitParam (..),
    LimitsParam (..),
    HeightParam (..),
    HeightsParam (..),
    TimeParam (..),
    NoTx (..),
  )
where

import Control.Applicative ((<|>))
import Control.Monad (guard)
import Data.Default (Default, def)
import Data.Proxy (Proxy (..))
import Data.String.Conversions (cs)
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Address
import Haskoin.Block
  ( BlockHash,
    blockHashToHex,
    hexToBlockHash,
  )
import Haskoin.Crypto (Hash256)
import Haskoin.Crypto.Keys
import Haskoin.Network.Constants (KnownNetwork, networkOf)
import Haskoin.Network.Data
import Haskoin.Store.Data qualified as Store
import Haskoin.Transaction
import Numeric.Natural (Natural)

--------------
-- Requests --
--------------

-- Blocks

-- | Request for a block by hash: @GET \/block\/:block@.
data GetBlock = GetBlock !BlockHash !NoTx
  deriving (Eq, Show)

-- | Request for several blocks by hash: @GET \/blocks?blocks=…@.
data GetBlocks = GetBlocks ![BlockHash] !NoTx
  deriving (Eq, Show)

-- | Request for a block by hash, in the Bitcoin wire format: @GET \/block\/:block\/raw@.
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

-- | Request to broadcast a transaction: @POST \/transactions@. The second
-- field asks for protection against key exposure: 'Nothing' sends the
-- transaction as it is; @'Just' exempt@ (@protect=true@, @exempt=...@) asks
-- the store to refuse a transaction that would make or leave a coin on an
-- address whose key is shown, but for the addresses of @exempt@, which no
-- rule looks at (the payees, typically). A list without protection cannot
-- be written.
data PostTx (n :: Net) = PostTxWith !(Tx n) !(Maybe [Address n])
  deriving (Eq, Show)

-- | A request to broadcast a transaction without protection:
-- @'PostTxWith' tx 'Nothing'@.
pattern PostTx :: Tx n -> PostTx n
pattern PostTx tx = PostTxWith tx Nothing

-- | Request for hashes of mempool transactions, newest first: @GET \/mempool@.
data GetMempool = GetMempool !(Maybe LimitParam) !OffsetParam
  deriving (Eq, Show)

-- Address

-- | Request for transactions of an address: @GET \/address\/:address\/transactions@.
data GetAddrTxs (n :: Net) = GetAddrTxs !(Address n) !LimitsParam
  deriving (Eq, Show)

-- | Request for transactions of several addresses: @GET \/address\/transactions?addresses=…@.
data GetAddrsTxs (n :: Net) = GetAddrsTxs ![Address n] !LimitsParam
  deriving (Eq, Show)

-- | Request for full transactions of an address: @GET \/address\/:address\/transactions\/full@.
data GetAddrTxsFull (n :: Net) = GetAddrTxsFull !(Address n) !LimitsParam
  deriving (Eq, Show)

-- | Request for full transactions of several addresses: @GET \/address\/transactions\/full?addresses=…@.
data GetAddrsTxsFull (n :: Net) = GetAddrsTxsFull ![Address n] !LimitsParam
  deriving (Eq, Show)

-- | Request for balance of an address: @GET \/address\/:address\/balance@.
newtype GetAddrBalance (n :: Net) = GetAddrBalance (Address n)
  deriving (Eq, Show)

-- | Request for balances of several addresses: @GET \/address\/balances?addresses=…@.
newtype GetAddrsBalance (n :: Net) = GetAddrsBalance [Address n]
  deriving (Eq, Show)

-- | Request for unspent outputs of an address: @GET \/address\/:address\/unspent@.
data GetAddrUnspent (n :: Net) = GetAddrUnspent !(Address n) !LimitsParam
  deriving (Eq, Show)

-- | Request for unspent outputs of several addresses: @GET \/address\/unspent?addresses=…@.
data GetAddrsUnspent (n :: Net) = GetAddrsUnspent ![Address n] !LimitsParam
  deriving (Eq, Show)

-- | Request for the token balances of an address, one per category
-- (CashTokens): @GET \/address\/:address\/tokens@.
newtype GetAddrTokens (n :: Net) = GetAddrTokens (Address n)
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
data GetXPub = GetXPub !XPubKey !Store.DeriveType
  deriving (Eq, Show)

-- | Request for transactions of an extended public key: @GET \/xpub\/:xpub\/transactions@.
data GetXPubTxs = GetXPubTxs !XPubKey !Store.DeriveType !LimitsParam
  deriving (Eq, Show)

-- | Request for full transactions of an extended public key: @GET \/xpub\/:xpub\/transactions\/full@.
data GetXPubTxsFull = GetXPubTxsFull !XPubKey !Store.DeriveType !LimitsParam
  deriving (Eq, Show)

-- | Request for balances of the used addresses of an extended public key: @GET \/xpub\/:xpub\/balances@.
data GetXPubBalances = GetXPubBalances !XPubKey !Store.DeriveType
  deriving (Eq, Show)

-- | Request for unspent outputs of an extended public key: @GET \/xpub\/:xpub\/unspent@.
data GetXPubUnspent = GetXPubUnspent !XPubKey !Store.DeriveType !LimitsParam
  deriving (Eq, Show)

-- Health

-- | Request for health of the store: @GET \/health@.
data GetHealth = GetHealth
  deriving (Eq, Show)

-- | Request for the state of the database of the store, as typed numbers:
-- @GET \/dbstats@. See t'Haskoin.Store.Data.DbStats'.
data GetDbStats = GetDbStats
  deriving (Eq, Show)

-------------
-- Options --
-------------

-- | Type that can be a parameter of a request.
--
-- "Haskoin.Store.Api.Params" has a codec of warpy for each instance, which
-- reads and writes the same texts: the endpoints use those codecs, and the
-- specs hold them to this class.
class Param (n :: Net) a where
  -- | Name of the parameter in URLs. The first argument names the network,
  -- as t'Network' @n@ or @'Data.Proxy.Proxy' n@ does; a value of the network
  -- is read from its 'KnownNetwork' instance.
  proxyLabel :: proxy n -> Proxy a -> Text

  -- | Encode a value as one or more strings. A list parameter is sent as
  -- comma-separated values.
  encodeParam :: proxy n -> a -> Maybe [Text]

  -- | Parse a value from one or more strings.
  parseParam :: proxy n -> [Text] -> Maybe a

instance (KnownNetwork n) => Param n (Address n) where
  proxyLabel _ _ = "address"
  encodeParam _net a = Just [addrToText a]
  parseParam _net [a] = textToAddr a
  parseParam _net _ = Nothing

instance (KnownNetwork n) => Param n [Address n] where
  proxyLabel _ _ = "addresses"
  encodeParam _net = Just . map addrToText
  parseParam _net = mapM textToAddr

-- | Numbers up to this are heights, and larger numbers times, in a start.
startLimit :: Integer
startLimit = 1230768000

-- | Where a page of results starts. In URLs it is a transaction hash, a block
-- height, or a Unix timestamp. Numbers up to 'startLimit' are heights and
-- larger ones are timestamps.
data StartParam
  = -- | start at a transaction
    StartParamHash {hash :: Hash256}
  | -- | start at a block height
    StartParamHeight {height :: Natural}
  | -- | start at the last block at or before a time
    StartParamTime {time :: Store.UnixTime}
  deriving (Eq, Show)

instance Param n StartParam where
  proxyLabel _ = const "height"
  encodeParam _net p =
    case p of
      StartParamHash h -> return [txHashToHex (TxHash h)]
      StartParamHeight h -> do
        guard $ toInteger h <= startLimit
        return [cs $ show h]
      StartParamTime t -> do
        guard $ toInteger t > startLimit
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
        guard $ toInteger x <= startLimit
        return $ StartParamHeight x
      parseUnix = do
        x <- bounded s
        guard $ toInteger x > startLimit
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

instance Param n OffsetParam where
  proxyLabel _ = const "offset"
  encodeParam _net (OffsetParam o) = Just [cs $ show o]
  parseParam _net [s] = OffsetParam <$> natural s
  parseParam _net _ = Nothing

-- | Maximum number of results (@limit@).
newtype LimitParam = LimitParam {get :: Natural}
  deriving (Eq, Show, Read, Enum, Ord, Num, Real, Integral)

instance Param n LimitParam where
  proxyLabel _ = const "limit"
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

instance Param n HeightParam where
  proxyLabel _ = const "height"
  encodeParam _net (HeightParam h) = Just [cs $ show h]
  parseParam _net [s] = HeightParam <$> natural s
  parseParam _net _ = Nothing

-- | List of block heights (@heights@).
newtype HeightsParam = HeightsParam {get :: [Natural]}
  deriving (Eq, Show, Read)

instance Param n HeightsParam where
  proxyLabel _ = const "heights"
  encodeParam _net (HeightsParam hs) = Just $ cs . show <$> hs
  parseParam _net xs = HeightsParam <$> mapM natural xs

-- | Unix timestamp in seconds (@time@).
newtype TimeParam = TimeParam {get :: Store.UnixTime}
  deriving (Eq, Show, Read, Enum, Ord, Num, Real, Integral)

instance Param n TimeParam where
  proxyLabel _ = const "time"
  encodeParam _net (TimeParam t) = Just [cs $ show t]
  parseParam _net [s] = TimeParam <$> bounded s
  parseParam _net _ = Nothing

instance (KnownNetwork n) => Param n XPubKey where
  proxyLabel _ = const "xpub"
  encodeParam p x = Just [xPubExport (networkOf p) x]
  parseParam p [s] = xPubImport (networkOf p) s
  parseParam _ _ = Nothing

instance (KnownNetwork n) => Param n Store.DeriveType where
  proxyLabel _ = const "derive"
  encodeParam p d = do
    guard ((networkOf p).segWit || d == Store.DeriveNormal)
    Just [Store.deriveTypeToText d]
  parseParam p d = do
    res <- case d of
      [x] -> Store.textToDeriveType x
      _ -> Nothing
    guard ((networkOf p).segWit || res == Store.DeriveNormal)
    return res

-- | Leave out the transaction hashes of a block, except that of the coinbase
-- (@notx@).
newtype NoTx = NoTx {get :: Bool}
  deriving (Eq, Show, Read)

instance Default NoTx where
  def = NoTx False

instance Param n NoTx where
  proxyLabel _ = const "notx"
  encodeParam _net (NoTx True) = Just ["true"]
  encodeParam _net (NoTx False) = Just ["false"]
  parseParam _net = \case
    ["true"] -> Just $ NoTx True
    ["false"] -> Just $ NoTx False
    _ -> Nothing

instance Param n BlockHash where
  proxyLabel _ = const "block"
  encodeParam _net b = Just [blockHashToHex b]
  parseParam _net [s] = hexToBlockHash s
  parseParam _net _ = Nothing

instance Param n [BlockHash] where
  proxyLabel _ = const "blocks"
  encodeParam _net bs = Just $ blockHashToHex <$> bs
  parseParam _net = mapM hexToBlockHash

instance Param n TxHash where
  proxyLabel _ = const "txid"
  encodeParam _net t = Just [txHashToHex t]
  parseParam _net [s] = hexToTxHash s
  parseParam _net _ = Nothing

instance Param n [TxHash] where
  proxyLabel _ = const "txids"
  encodeParam _net ts = Just $ txHashToHex <$> ts
  parseParam _net = mapM hexToTxHash
