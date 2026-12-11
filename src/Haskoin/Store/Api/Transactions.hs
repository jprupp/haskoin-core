{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Transactions
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The endpoints of the transactions of the API of Haskoin Store, as values
-- of warpy: transactions by id, those of a block, their serialized form,
-- the check of a coinbase after a height, and the publication of a new
-- transaction. Their inputs are the request types of
-- "Haskoin.Store.WebCommon".
--
-- = The answer of a publication
--
-- @POST \/transactions@ answers 200 with @{"txid": ...}@ when the store has
-- the transaction in a block already, and 202 with a @message@ beside it
-- when the node took it. The old client read both as a t'TxId' and lost
-- the message; t'Published' keeps it, and its status says which it is.
module Haskoin.Store.Api.Transactions
  ( -- * Transactions
    getTx,
    getTxRaw,
    getTxs,
    getTxsRaw,
    getTxsBlock,
    getTxsBlockRaw,
    getTxAfter,

    -- * Publishing
    postTx,
    Published (..),
    publishedJson,
    txBody,
  )
where

import Data.Aeson ((.:), (.:?))
import Data.Aeson qualified as A
import Data.Aeson.Encoding qualified as E
import Data.ByteString.Char8 qualified as C
import Data.ByteString.Lazy qualified as L
import Data.Bytes.Get (isEmpty, runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Char (isSpace)
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Block (BlockHash)
import Haskoin.Network.Data (Network (..), getNetworkTx)
import Haskoin.Store.Api.Common
  ( blockHashWithExample,
    heightWithExample,
    jsonAnswer,
    listAnswer,
    txHashWithExample,
    txHashesWithExample,
  )
import Haskoin.Store.Api.Docs (documented, explained)
import Haskoin.Store.Api.Docs.Native
import Haskoin.Store.Api.Json
  ( genericResultJson,
    rawResultJson,
    rawResultListJson,
    serialHexJson,
    transactionJson,
    txHashSchema,
  )
import Haskoin.Store.Data (GenericResult, RawResult, Transaction)
import Haskoin.Store.WebCommon
import Haskoin.Transaction (Tx (..), TxHash, hexToTxHash)
import Haskoin.Transaction.Judge (maxTxSize)
import Haskoin.Util (decodeHex, encodeHex)
import Network.HTTP.Types (status200, status202)
import Warpy.Endpoint (Endpoint, alsoPost, get, post)
import Warpy.Json (Json, booleanJson, jsonOf, nullableJson)
import Warpy.Request (BodyCodec (..), Request, body, capture, path, required, segment)
import Warpy.Response (jsonStream, statuses)
import Warpy.Schema (described, field, hexString, object, optionalField, string)
import Warpy.Stream (JsonForm (..), Stream)

-- | @GET \/transaction\/:txid@: a transaction by id.
getTx :: Network -> Endpoint GetTx Transaction
getTx net =
  documented getTransactionDoc $
    get
      "A transaction by id"
      (segment "transaction" *> (GetTx <$> txid net (\(GetTx h) -> h)))
      (jsonAnswer (transactionJson net))

-- | @GET \/transaction\/:txid\/raw@: a transaction by id, serialized.
getTxRaw :: Network -> Endpoint GetTxRaw (RawResult Tx)
getTxRaw net =
  documented getRawTransactionDoc $
    get
      "A transaction by id, serialized"
      (segment "transaction" *> (GetTxRaw <$> txid net (\(GetTxRaw h) -> h)) <* segment "raw")
      (jsonAnswer (rawResultJson "RawTx"))

-- | @GET \/transactions@: transactions by id. Unlike the other lists, it
-- is not answered under @POST@, which is the publication ('postTx').
getTxs :: Network -> Endpoint GetTxs (Stream Transaction)
getTxs net =
  documented getTransactionsDoc $
    get
      "Transactions by id"
      (segment "transactions" *> (GetTxs <$> txids net (\(GetTxs hs) -> hs)))
      (listAnswer (transactionJson net))

-- | @GET \/transactions\/raw@: transactions by id, serialized; also under
-- @POST@.
getTxsRaw :: Network -> Endpoint GetTxsRaw (Stream Tx)
getTxsRaw net =
  alsoPost . documented getRawTransactionsDoc $
    get
      "Transactions by id, serialized"
      (path "transactions/raw" *> (GetTxsRaw <$> txids net (\(GetTxsRaw hs) -> hs)))
      (jsonStream (rawResultListJson @Tx "RawTxs") (ArrayOf (serialHexJson "RawTxHex")))

-- | @GET \/transactions\/block\/:block@: the transactions of a block.
getTxsBlock :: Network -> Endpoint GetTxsBlock (Stream Transaction)
getTxsBlock net =
  documented getBlockTransactionsDoc $
    get
      "The transactions of a block"
      (path "transactions/block" *> (GetTxsBlock <$> block net (\(GetTxsBlock h) -> h)))
      (listAnswer (transactionJson net))

-- | @GET \/transactions\/block\/:block\/raw@: the transactions of a block,
-- serialized.
getTxsBlockRaw :: Network -> Endpoint GetTxsBlockRaw (Stream Tx)
getTxsBlockRaw net =
  documented getRawBlockTransactionsDoc $
    get
      "The transactions of a block, serialized"
      (path "transactions/block" *> (GetTxsBlockRaw <$> block net (\(GetTxsBlockRaw h) -> h)) <* segment "raw")
      (jsonStream (rawResultListJson @Tx "RawTxs") (ArrayOf (serialHexJson "RawTxHex")))

-- | @GET \/transaction\/:txid\/after\/:height@: whether a coinbase of the
-- chain is in the ancestry of a transaction after a height, @null@ when
-- the store cannot tell.
getTxAfter :: Network -> Endpoint GetTxAfter (GenericResult (Maybe Bool))
getTxAfter net =
  documented cbAfterHeightDoc $
    get
      "Whether a transaction descends from a coinbase after a height"
      ( segment "transaction"
          *> ( GetTxAfter
                 <$> txid net (\(GetTxAfter h _) -> h)
                 <* segment "after"
                 <*> explained
                   blockHeightParamDoc
                   (\c -> capture "height" c (\(GetTxAfter _ i) -> i))
                   heightWithExample
             )
      )
      (jsonAnswer (genericResultJson "NullableBooleanResult" (nullableJson booleanJson)))

-- | @POST \/transactions@: publish a transaction, sent in hexadecimal.
postTx :: Network -> Endpoint PostTx Published
postTx net =
  documented postTransactionDoc $
    post
      "Publish a transaction"
      (segment "transactions" *> (PostTx <$> body (txBody net) (\(PostTx tx) -> tx)))
      ( statuses
          [ (status200, "The store has the transaction in a block: it was not sent"),
            (status202, "The node took the transaction, or had it already")
          ]
          (\p -> maybe status200 (const status202) p.message)
          (jsonAnswer publishedJson)
      )

-- | What @POST \/transactions@ answers: the id of the transaction, and
-- what the node said when it took it, which a transaction that the store
-- has in a block does not have.
data Published = Published
  { txid :: !TxHash,
    -- | what the node said, for an answer 202
    message :: !(Maybe Text)
  }
  deriving stock (Eq, Show)

-- | The JSON of t'Published', as the store writes it: @txid@, then
-- @message@ if there is one.
publishedJson :: Json Published
publishedJson =
  jsonOf
    "Published"
    ( object
        [ field "txid" txHashSchema,
          optionalField "message" (described "What the node said of the transaction" string)
        ]
    )
    ( \p ->
        E.pairs $
          E.pair "txid" (A.toEncoding p.txid)
            <> maybe mempty (E.pair "message" . E.text) p.message
    )
    ( A.withObject "Published" $ \o -> do
        h <- o .: "txid"
        hash <- maybe (fail "Not a transaction id") return (hexToTxHash h)
        Published hash <$> o .:? "message"
    )

-- | The body of @POST \/transactions@: the transaction in hexadecimal,
-- white space ignored, in the format that the nodes of the network read
-- (without witnesses on a network without SegWit), and nothing after it;
-- of at most twice the largest transaction of the network and four
-- kilobytes, past which the store answers 413. The client refuses a
-- transaction with witnesses on a network without SegWit, which the store
-- would not read.
txBody :: Network -> BodyCodec Tx
txBody net =
  BodyCodec
    { contentType = "text/plain",
      schema = described "A transaction in hexadecimal; white space is ignored" (hexString Nothing),
      maxBytes = 2 * maxTxSize net + 4096,
      parse = readTx . C.filter (not . isSpace) . L.toStrict,
      render = L.fromStrict . C.pack . T.unpack . encodeHex . runPutS . serialize,
      refuse = \tx ->
        if not net.segWit && not (null tx.witness)
          then Just (T.pack net.name <> " has no SegWit: a transaction with witnesses cannot be sent")
          else Nothing
    }
  where
    readTx bytes = case decodeHex (T.pack (C.unpack bytes)) of
      Nothing -> Left "Failed to parse request body"
      Just raw -> either (const (Left "Failed to parse request body")) Right (runGetS whole raw)
    whole = do
      tx <- getNetworkTx net
      done <- isEmpty
      if done then return tx else fail "Trailing bytes after transaction"

-- | A transaction id in the path, with its words and its example.
txid :: Network -> (i -> TxHash) -> Request i TxHash
txid net sel = explained txidParamDoc (\c -> capture "txid" c sel) (txHashWithExample net)

-- | Transaction ids in the query, with their words and their example.
txids :: Network -> (i -> [TxHash]) -> Request i [TxHash]
txids net sel = explained txidsParamDoc (\c -> required "txids" c sel) (txHashesWithExample net)

-- | A block hash in the path, with its words and its example.
block :: Network -> (i -> BlockHash) -> Request i BlockHash
block net sel = explained blockParamDoc (\c -> capture "block" c sel) (blockHashWithExample net)
