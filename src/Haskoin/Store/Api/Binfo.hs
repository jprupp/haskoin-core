{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Binfo
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The Blockchain.info API of Haskoin Store, as values of warpy: the
-- endpoints that answer JSON here, those that answer plain text in
-- "Haskoin.Store.Api.Binfo.Query", and 'binfoApi', the list of them all.
--
-- = Inputs of their own
--
-- "Haskoin.Store.WebCommon" has no request types for this API, so each
-- endpoint takes a record of what its route reads, with the store's
-- defaults, which the client leaves out. The parameters are read as the
-- store reads them ("Haskoin.Store.Api.Binfo.Params"), and @format@, which
-- the store takes only as @json@ but on @rawtx@ and @rawblock@, is never
-- sent.
--
-- = JSON, and its content type
--
-- This API answers as @application\/json; charset=utf-8@, and most of the
-- native API as @application\/json@; the answers here say so
-- ('Haskoin.Store.Api.Common.utf8JsonAnswer'). @rawtx@ and
-- @rawblock@ answer hexadecimal text instead when asked, so their answer is
-- one of two ('Warpy.Response.choice'), which the client tells apart by the
-- content type.
--
-- = Under POST
--
-- @multiaddr@, @balance@, @unspent@ and @export-history@ are also answered
-- under @POST@, with their parameters in a form
-- ('Haskoin.Store.Api.Docs.postedAs'), and the documentation gives those
-- operations names of their own, such as @postBinfoBalance@.
module Haskoin.Store.Api.Binfo
  ( -- * The whole API
    binfoApi,

    -- * Wallets
    BinfoActive (..),
    BinfoMultiAddrRequest (..),
    getBinfoMultiAddr,
    BinfoBalanceRequest (..),
    getBinfoBalance,
    BinfoRawAddrRequest (..),
    getBinfoRawAddr,
    BinfoUnspentRequest (..),
    getBinfoUnspent,
    BinfoHistoryRequest (..),
    getBinfoHistory,

    -- * Blocks and transactions
    BinfoTxRequest (..),
    getBinfoRawTx,
    BinfoBlockRequest (..),
    getBinfoBlock,
    BinfoLatestRequest (..),
    getBinfoLatest,
    BinfoMempoolRequest (..),
    getBinfoMempool,
    BinfoBlockHeightRequest (..),
    getBinfoBlockHeight,
    BinfoBlocksDayRequest (..),
    getBinfoBlocksDay,

    -- * Pieces
    binfoBlockForm,
    binfoBlockParts,
    binfoBlocksOfParts,
  )
where

import Data.ByteString (ByteString)
import Data.HashMap.Strict (HashMap)
import Data.Text (Text)
import Data.Time (Day)
import Data.Word (Word64)
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Network.Data (Net, Network)
import Haskoin.Store.Api.Binfo.Params
import Haskoin.Store.Api.Binfo.Query (blockHexCodec, queryApi, txHexCodec)
import Haskoin.Store.Api.Common (anyCaseBool, boundedCodec, utf8Json, utf8JsonAnswer, utf8ListAnswer, xPubDeriveCodec)
import Haskoin.Store.Api.Docs (documented, explained, postedAs)
import Haskoin.Store.Api.Docs.Binfo qualified as D
import Haskoin.Store.Api.Json.Binfo
import Haskoin.Store.Api.Params (exampleTime)
import Haskoin.Store.Data
  ( BinfoAddr,
    BinfoBlock (..),
    BinfoBlockId,
    BinfoBlockInfo,
    BinfoFilter (..),
    BinfoHeader,
    BinfoHeight (..),
    BinfoHistory,
    BinfoMempool,
    BinfoMultiAddr,
    BinfoRawAddr,
    BinfoShortBal,
    BinfoTx,
    BinfoTxId,
    BinfoUnspents,
    DeriveType (..),
    binfoBlockWithTxs,
  )
import Haskoin.Transaction (Tx)
import Network.HTTP.Types (status404)
import Numeric.Natural (Natural)
import Warpy.Codec (Codec (..), withCodecExamples)
import Warpy.Endpoint (Endpoint, errorsAt, get)
import Warpy.Json (Json (..), aeson)
import Warpy.OpenApi (Described, document)
import Warpy.Request (Request, capture, defaulted, optional, path, refusedWith, required, within)
import Warpy.Response (Response, choice, hexText, jsonStream, text, withContentType)
import Warpy.Schema (described, dictionary)
import Warpy.Stream (JsonForm (..), Part (..), Stream)

-- | Every endpoint of the Blockchain.info API, in the order of the store's
-- documentation, for the list of the whole API ("Haskoin.Store.Api").
binfoApi :: (KnownNetwork n) => Network n -> [Described]
binfoApi net =
  [ document (getBinfoBalance net),
    document (getBinfoRawAddr net),
    document (getBinfoMempool net),
    document (getBinfoMultiAddr net),
    document (getBinfoBlock net),
    document getBinfoLatest,
    document (getBinfoBlocksDay net),
    document (getBinfoBlockHeight net),
    document (getBinfoRawTx net),
    document (getBinfoUnspent net),
    document (getBinfoHistory net)
  ]
    <> queryApi net

-- | The addresses and extended public keys of a wallet: @active@, whose
-- extended keys give legacy addresses, @activeP2SH@, nested SegWit, and
-- @activeBech32@, native SegWit. The store reads addresses only in
-- @active@.
data BinfoActive (n :: Net) = BinfoActive
  { active :: ![BinfoAddr n],
    activeP2SH :: ![BinfoAddr n],
    activeBech32 :: ![BinfoAddr n]
  }
  deriving stock (Eq, Show)

-- | The parameters of a wallet, each left out when empty. @active@ has an
-- example, the address of the key that the genesis block of Bitcoin pays,
-- although it may be left out: the endpoints that read a wallet answer
-- nothing without one, and a reader who tries them wants an answer.
activeRequest :: (KnownNetwork n) => Network n -> Request (BinfoActive n) (BinfoActive n)
activeRequest net =
  BinfoActive
    <$> addrs D.binfoActiveDoc "active" (.active) (binfoAddrsWithExample net)
    <*> addrs D.binfoActiveP2SHDoc "activeP2SH" (.activeP2SH) (binfoAddrsCodec net)
    <*> addrs D.binfoActiveBech32Doc "activeBech32" (.activeBech32) (binfoAddrsCodec net)
  where
    addrs d n sel = invalidAddress . explained d (\c -> defaulted n [] c sel)

-- | What @\/blockchain\/multiaddr@ reads.
data BinfoMultiAddrRequest (n :: Net) = BinfoMultiAddrRequest
  { wallet :: !(BinfoActive n),
    -- | the part of the wallet to show, all of it when empty
    onlyShow :: ![BinfoAddr n],
    -- | @n@: the most transactions, the server's default if none
    count :: !(Maybe Natural),
    offset :: !Natural,
    -- | @noCompact@
    noCompact :: !Bool,
    -- | @no_compact@, a synonym of @noCompact@; either one true keeps the
    -- answer whole
    noCompactOld :: !Bool,
    currency :: !(Maybe Text),
    cashAddr :: !Bool,
    -- | @txidindex@: transactions by hash, not by short number
    txidIndex :: !Bool,
    filter :: !BinfoFilter
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/multiaddr@: the balances and transactions of a
-- wallet; also under @POST@.
getBinfoMultiAddr :: (KnownNetwork n) => Network n -> Endpoint (BinfoMultiAddrRequest n) (BinfoMultiAddr n)
getBinfoMultiAddr net =
  postedAs D.postBinfoMultiAddrDoc . errorsAt [status404] . documented D.getBinfoMultiAddrDoc $
    get
      "The balances and transactions of a wallet"
      ( path "blockchain/multiaddr"
          *> ( BinfoMultiAddrRequest
                 <$> wallet net (.wallet)
                 <*> invalidAddress
                   (explained D.binfoOnlyShowDoc (\c -> defaulted "onlyShow" [] c (.onlyShow)) (binfoAddrsCodec net))
                 <*> explained D.binfoCountDoc (\c -> optional "n" c (.count)) natCodec
                 <*> offsetRequest (.offset)
                 <*> explained D.binfoNoCompactDoc (\c -> defaulted "noCompact" False c (.noCompact)) anyCaseBool
                 <*> explained D.binfoNoCompactDoc (\c -> defaulted "no_compact" False c (.noCompactOld)) anyCaseBool
                 <*> currencyRequest (.currency)
                 <*> cashAddrRequest (.cashAddr)
                 <*> txidIndexRequest (.txidIndex)
                 <*> explained D.binfoFilterDoc (\c -> defaulted "filter" BinfoFilterAll c (.filter)) binfoFilterCodec
             )
          <* jsonOnly
      )
      (binfoAnswer (binfoMultiAddrJson net))

-- | What @\/blockchain\/balance@ reads.
data BinfoBalanceRequest (n :: Net) = BinfoBalanceRequest
  { wallet :: !(BinfoActive n),
    -- | addresses in CashAddr on Bitcoin Cash, legacy if false
    cashAddr :: !Bool
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/balance@: the balance of each address and extended
-- key of a wallet, by its text; also under @POST@.
getBinfoBalance :: (KnownNetwork n) => Network n -> Endpoint (BinfoBalanceRequest n) (HashMap Text BinfoShortBal)
getBinfoBalance net =
  postedAs D.postBinfoBalanceDoc . errorsAt [status404] . documented D.getBinfoBalanceDoc $
    get
      "The balances of a wallet"
      ( path "blockchain/balance"
          *> (BinfoBalanceRequest <$> wallet net (.wallet) <*> cashAddrRequest (.cashAddr))
          <* jsonOnly
      )
      (binfoAnswer balancesJson)
  where
    balancesJson =
      aeson "BinfoBalances" $
        described "The balance of each address and extended key, by its text" (dictionary binfoShortBalJson.schema)

-- | What @\/blockchain\/rawaddr\/:address@ reads.
data BinfoRawAddrRequest (n :: Net) = BinfoRawAddrRequest
  { address :: !(BinfoAddr n),
    -- | the addresses of an extended key
    derive :: !DeriveType,
    -- | the most transactions, the server's default if none
    limit :: !(Maybe Natural),
    offset :: !Natural,
    txidIndex :: !Bool
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/rawaddr\/:address@: the balance and transactions of
-- an address or of an extended public key. The store answers it also at
-- @\/blockchain\/address\/:address@ and @\/blockchain\/xpub\/:address@,
-- which its documentation does not list, and neither does this.
getBinfoRawAddr :: (KnownNetwork n) => Network n -> Endpoint (BinfoRawAddrRequest n) (BinfoRawAddr n)
getBinfoRawAddr net =
  errorsAt [status404] . documented D.getBinfoRawAddrDoc $
    get
      "The balance and transactions of an address or extended key"
      ( path "blockchain/rawaddr"
          *> ( BinfoRawAddrRequest
                 <$> explained D.addressParamDoc (\c -> capture "address" c (.address)) (binfoAddrWithExample net)
                 <*> explained
                   D.xpubDeriveDoc
                   (\c -> defaulted "derive" DeriveNormal c (.derive))
                   (xPubDeriveCodec net)
                 <*> explained D.binfoLimitDoc (\c -> optional "limit" c (.limit)) natCodec
                 <*> offsetRequest (.offset)
                 <*> txidIndexRequest (.txidIndex)
             )
          <* jsonOnly
      )
      (binfoAnswer (binfoRawAddrJson net))

-- | What @\/blockchain\/unspent@ reads.
data BinfoUnspentRequest (n :: Net) = BinfoUnspentRequest
  { wallet :: !(BinfoActive n),
    -- | the most outputs: 250 by default, and never more than 1000
    limit :: !Natural,
    -- | the fewest confirmations of an output
    confirmations :: !Natural,
    txidIndex :: !Bool
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/unspent@: the unspent outputs of a wallet; also
-- under @POST@.
getBinfoUnspent :: (KnownNetwork n) => Network n -> Endpoint (BinfoUnspentRequest n) (BinfoUnspents n)
getBinfoUnspent net =
  postedAs D.postBinfoUnspentDoc . errorsAt [status404] . documented D.getBinfoUnspentDoc $
    get
      "The unspent outputs of a wallet"
      ( path "blockchain/unspent"
          *> ( BinfoUnspentRequest
                 <$> wallet net (.wallet)
                 <*> explained D.binfoLimitDoc (\c -> defaulted "limit" 250 c (.limit)) natCodec
                 <*> explained D.binfoConfirmationsDoc (\c -> defaulted "confirmations" 0 c (.confirmations)) natCodec
                 <*> txidIndexRequest (.txidIndex)
             )
          <* jsonOnly
      )
      (binfoAnswer (binfoUnspentsJson net))

-- | What @\/blockchain\/export-history@ reads.
data BinfoHistoryRequest (n :: Net) = BinfoHistoryRequest
  { wallet :: !(BinfoActive n),
    -- | the first day
    start :: !Day,
    -- | the last day
    end :: !Day,
    currency :: !(Maybe Text)
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/export-history@: the transactions of a wallet
-- between two days, with their values in a currency; also under @POST@.
getBinfoHistory :: (KnownNetwork n) => Network n -> Endpoint (BinfoHistoryRequest n) (Stream BinfoHistory)
getBinfoHistory net =
  postedAs D.postBinfoHistoryDoc . errorsAt [status404] . documented D.getBinfoHistoryDoc $
    get
      "The history of a wallet"
      ( path "blockchain/export-history"
          *> ( BinfoHistoryRequest
                 <$> wallet net (.wallet)
                 <*> explained D.binfoStartDoc (\c -> required "start" c (.start)) (binfoDayWithExample net)
                 <*> explained D.binfoEndDoc (\c -> required "end" c (.end)) (binfoDayWithExample net)
                 <*> currencyRequest (.currency)
             )
          <* jsonOnly
      )
      (utf8ListAnswer binfoHistoryJson)

-- | What @\/blockchain\/rawtx\/:txid@ reads.
data BinfoTxRequest = BinfoTxRequest
  { txid :: !BinfoTxId,
    -- | the transaction in hexadecimal, not in JSON
    hex :: !Bool,
    txidIndex :: !Bool
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/rawtx\/:txid@: a transaction, in JSON or, with
-- @format=hex@, serialized in hexadecimal. A short number that names
-- several transactions is answered 409.
getBinfoRawTx :: (KnownNetwork n) => Network n -> Endpoint BinfoTxRequest (Either (BinfoTx n) (Tx n))
getBinfoRawTx net =
  errorsAt [status404] . documented D.getBinfoRawTxDoc $
    get
      "A transaction"
      ( path "blockchain/rawtx"
          *> ( BinfoTxRequest
                 <$> explained D.binfoTxIdDoc (\c -> capture "txid" c (.txid)) (binfoTxIdWithExample net)
                 <*> hexRequest (.hex)
                 <*> txidIndexRequest (.txidIndex)
             )
      )
      (choice (binfoAnswer (binfoTxJson net)) (text txHexCodec))

-- | What @\/blockchain\/rawblock\/:block@ reads.
data BinfoBlockRequest = BinfoBlockRequest
  { block :: !BinfoBlockId,
    -- | the block in hexadecimal, not in JSON
    hex :: !Bool,
    txidIndex :: !Bool
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/rawblock\/:block@: a block by hash or by height, in
-- JSON or, with @format=hex@, serialized in hexadecimal. Either is a
-- stream: in JSON, the block without its transactions, then each of them
-- ('binfoBlockForm'); in hexadecimal, the bytes of the block in parts.
getBinfoBlock ::
  (KnownNetwork n) =>
  Network n -> Endpoint BinfoBlockRequest (Either (Stream (Part (BinfoBlock n) (BinfoTx n))) (Stream ByteString))
getBinfoBlock net =
  errorsAt [status404] . documented D.getBinfoBlockDoc $
    get
      "A block"
      ( path "blockchain/rawblock"
          *> ( BinfoBlockRequest
                 <$> explained D.binfoBlockIdDoc (\c -> capture "block" c (.block)) (binfoBlockIdWithExample net)
                 <*> hexRequest (.hex)
                 <*> txidIndexRequest (.txidIndex)
             )
      )
      ( choice
          (withContentType utf8Json (jsonStream (binfoBlockJson net) (binfoBlockForm net)))
          (hexText "text/plain; charset=utf-8" blockHexCodec.schema)
      )

-- | A block of Blockchain.info written in parts: its fields, then its
-- transactions streamed under @tx@, the bytes of 'binfoBlockJson'. Its
-- stream is an 'Warpy.Stream.Opens' with the block, its transactions left
-- out, then an 'Warpy.Stream.Inside' for each transaction.
binfoBlockForm :: (KnownNetwork n) => Network n -> JsonForm (Part (BinfoBlock n) (BinfoTx n))
binfoBlockForm net = Headed (binfoBlockHeadJson net) "tx" (ArrayOf (binfoTxJson net))

-- | A block of Blockchain.info as the items of its stream
-- ('binfoBlockForm'): the block without its transactions, then each.
binfoBlockParts :: BinfoBlock n -> [Part (BinfoBlock n) (BinfoTx n)]
binfoBlockParts b = Opens (binfoBlockWithTxs [] b) : map Inside b.txs

-- | The blocks of the items of a stream of them ('binfoBlockForm'), read
-- whole: each with the transactions that follow it. A transaction before
-- any block is not of the stream.
binfoBlocksOfParts :: (KnownNetwork n) => [Part (BinfoBlock n) (BinfoTx n)] -> Either Text [BinfoBlock n]
binfoBlocksOfParts = \case
  [] -> Right []
  Inside _ : _ -> Left "a transaction before its block"
  Opens b : rest ->
    let (inside, more) = span isInside rest
     in (binfoBlockWithTxs [t | Inside t <- inside] b :) <$> binfoBlocksOfParts more
  where
    isInside = \case
      Inside _ -> True
      Opens _ -> False

-- | What @\/blockchain\/latestblock@ reads.
newtype BinfoLatestRequest = BinfoLatestRequest
  { txidIndex :: Bool
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/latestblock@: the best block, with the ids of its
-- transactions.
getBinfoLatest :: Endpoint BinfoLatestRequest BinfoHeader
getBinfoLatest =
  documented D.getBinfoLatestDoc $
    get
      "The best block"
      (path "blockchain/latestblock" *> (BinfoLatestRequest <$> txidIndexRequest (.txidIndex)) <* jsonOnly)
      (binfoAnswer binfoHeaderJson)

-- | What @\/blockchain\/unconfirmed-transactions@ reads.
data BinfoMempoolRequest = BinfoMempoolRequest
  { -- | the most transactions, the server's default if none
    limit :: !(Maybe Natural),
    offset :: !Natural,
    txidIndex :: !Bool
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/unconfirmed-transactions@: the transactions of the
-- mempool.
getBinfoMempool :: (KnownNetwork n) => Network n -> Endpoint BinfoMempoolRequest (BinfoMempool n)
getBinfoMempool net =
  documented D.getBinfoMempoolDoc $
    get
      "The transactions of the mempool"
      ( path "blockchain/unconfirmed-transactions"
          *> ( BinfoMempoolRequest
                 <$> explained D.binfoLimitDoc (\c -> optional "limit" c (.limit)) natCodec
                 <*> offsetRequest (.offset)
                 <*> txidIndexRequest (.txidIndex)
             )
          <* jsonOnly
      )
      (binfoAnswer (binfoMempoolJson net))

-- | What @\/blockchain\/block-height\/:height@ reads.
data BinfoBlockHeightRequest = BinfoBlockHeightRequest
  { -- | decimal digits of any length; the store refuses one above 4294967295
    -- (400), as it reads it ('Haskoin.Store.Data.parseBinfoHeight')
    height :: !BinfoHeight,
    txidIndex :: !Bool
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/block-height\/:height@: the blocks at a height,
-- those of other chains included. The height is decimal digits, of any
-- length (the store refuses a height above 4294967295, 400); anything else,
-- @-1@ among them, matches no route (404), as the store answers it. Each block is written in parts ('binfoBlockForm').
getBinfoBlockHeight ::
  (KnownNetwork n) => Network n -> Endpoint BinfoBlockHeightRequest (Stream (Part (BinfoBlock n) (BinfoTx n)))
getBinfoBlockHeight net =
  documented D.getBinfoBlockHeightDoc $
    get
      "The blocks at a height"
      ( path "blockchain/block-height"
          *> ( BinfoBlockHeightRequest
                 <$> explained
                   D.getBinfoBlockHeightHeightDoc
                   (\c -> capture "height" c (.height))
                   (withCodecExamples [BinfoHeightAt 0] binfoHeightCodec)
                 <*> txidIndexRequest (.txidIndex)
             )
          <* jsonOnly
      )
      ( withContentType
          utf8Json
          (jsonStream (binfoBlocksJson net) (InField "blocks" (ArrayOfParts (binfoBlockForm net))))
      )

-- | What @\/blockchain\/blocks\/:milliseconds@ reads.
newtype BinfoBlocksDayRequest = BinfoBlocksDayRequest
  { -- | a time in milliseconds since 1970: decimal digits that fit 64 bits;
    -- anything else is not found (404), as the store answers it
    milliseconds :: Word64
  }
  deriving stock (Eq, Show)

-- | @GET \/blockchain\/blocks\/:milliseconds@: the blocks of the day before
-- a time.
getBinfoBlocksDay :: Network n -> Endpoint BinfoBlocksDayRequest (Stream BinfoBlockInfo)
getBinfoBlocksDay net =
  documented D.getBinfoBlocksDayDoc $
    get
      "The blocks of a day"
      ( path "blockchain/blocks"
          *> ( BinfoBlocksDayRequest
                 <$> explained
                   D.getBinfoBlocksDayMillisecondsDoc
                   (\c -> capture "milliseconds" c (.milliseconds))
                   (withCodecExamples [1000 * exampleTime net] (boundedCodec "Milliseconds"))
             )
          <* jsonOnly
      )
      (utf8ListAnswer binfoBlockInfoJson)

-- | An answer in JSON as the store writes those of Blockchain.info: as
-- @application\/json; charset=utf-8@ ('utf8JsonAnswer').
binfoAnswer :: Json o -> Response o
binfoAnswer = utf8JsonAnswer

-- | The wallet of a request.
wallet :: (KnownNetwork n) => Network n -> (i -> BinfoActive n) -> Request i (BinfoActive n)
wallet net sel = within sel (activeRequest net)

-- | The store's words for addresses and keys of a wallet that do not read.
invalidAddress :: Request i a -> Request i a
invalidAddress = refusedWith "invalid address"

-- | @offset@, zero by default.
offsetRequest :: (i -> Natural) -> Request i Natural
offsetRequest sel = explained D.binfoOffsetDoc (\c -> defaulted "offset" 0 c sel) natCodec

-- | @txidindex@, false by default.
txidIndexRequest :: (i -> Bool) -> Request i Bool
txidIndexRequest sel = explained D.binfoTxIdIndexDoc (\c -> defaulted "txidindex" False c sel) anyCaseBool

-- | @cashaddr@, false by default.
cashAddrRequest :: (i -> Bool) -> Request i Bool
cashAddrRequest sel = explained D.binfoCashAddrDoc (\c -> defaulted "cashaddr" False c sel) anyCaseBool

-- | @currency@, the server's default if none.
currencyRequest :: (i -> Maybe Text) -> Request i (Maybe Text)
currencyRequest sel = explained D.binfoCurrencyDoc (\c -> optional "currency" c sel) currencyCodec

-- | @format@ of @rawtx@ and @rawblock@: JSON by default.
hexRequest :: (i -> Bool) -> Request i Bool
hexRequest sel = explained D.binfoFormatDoc (\c -> defaulted "format" False c sel) hexFormatCodec

-- | @format@ of the endpoints that answer only JSON, which the client
-- never sends.
jsonOnly :: Request i ()
jsonOnly = explained D.binfoJsonFormatDoc (\c -> defaulted "format" () c (const ())) jsonFormatCodec
