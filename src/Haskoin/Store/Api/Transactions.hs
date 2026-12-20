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
-- when the node took it. t'Published' holds the id and the message, and its
-- status says which answer it is.
--
-- = Protection against key exposure
--
-- With @protect=true@ the store refuses, before the node sees it, a
-- transaction that would make or leave a coin on an address whose key is
-- already shown, or that the transaction itself shows, and answers the error
-- @key-exposure@. @exempt@ names the addresses that no rule looks at: those
-- that are not the wallet's own, its payees. A list without @protect=true@
-- is refused, since an ignored one would look like protection. The answer
-- carries @"checked": true@ when the rules ran; a store that ignores
-- @protect@ does not write it, so no field means no check.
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
import Data.Foldable (fold)
import Data.Maybe (isJust)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Address (Address)
import Haskoin.Block (BlockHash)
import Haskoin.Network.Constants (KnownNetwork (..), getNetworkTx)
import Haskoin.Network.Data (Network)
import Haskoin.Store.Api.Common
  ( addressesWithExample,
    blockHashWithExample,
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
import Haskoin.Transaction.Builder (maxTxSize)
import Haskoin.Util (decodeHex, encodeHex)
import Network.HTTP.Types (status200, status202)
import Warpy.Codec (Codec (..), bool, describedCodec, withCodecExamples)
import Warpy.Endpoint (Endpoint, alsoPost, get, post)
import Warpy.Error (ParamError (..), Place (..))
import Warpy.Json (Json, booleanJson, jsonOf, nullableJson)
import Warpy.Request (BodyCodec (..), Request (..), body, capture, defaulted, optional, path, required, segment)
import Warpy.Response (jsonStream, statuses)
import Warpy.Schema (boolean, described, field, hexString, object, optionalField, string)
import Warpy.Stream (JsonForm (..), Stream)

-- | @GET \/transaction\/:txid@: a transaction by id.
getTx :: forall n. (KnownNetwork n) => Endpoint GetTx (Transaction n)
getTx =
  documented getTransactionDoc $
    get
      "A transaction by id"
      (segment "transaction" *> (GetTx <$> txid (Proxy @n) (\(GetTx h) -> h)))
      (jsonAnswer transactionJson)

-- | @GET \/transaction\/:txid\/raw@: a transaction by id, serialized.
getTxRaw :: forall n. (KnownNetwork n) => Endpoint GetTxRaw (RawResult (Tx n))
getTxRaw =
  documented getRawTransactionDoc $
    get
      "A transaction by id, serialized"
      (segment "transaction" *> (GetTxRaw <$> txid (Proxy @n) (\(GetTxRaw h) -> h)) <* segment "raw")
      (jsonAnswer (rawResultJson "RawTx"))

-- | @GET \/transactions@: transactions by id. Unlike the other lists, it
-- is not answered under @POST@, which is the publication ('postTx').
getTxs :: forall n. (KnownNetwork n) => Endpoint GetTxs (Stream (Transaction n))
getTxs =
  documented getTransactionsDoc $
    get
      "Transactions by id"
      (segment "transactions" *> (GetTxs <$> txids (Proxy @n) (\(GetTxs hs) -> hs)))
      (listAnswer transactionJson)

-- | @GET \/transactions\/raw@: transactions by id, serialized; also under
-- @POST@.
getTxsRaw :: forall n. (KnownNetwork n) => Endpoint GetTxsRaw (Stream (Tx n))
getTxsRaw =
  alsoPost . documented getRawTransactionsDoc $
    get
      "Transactions by id, serialized"
      (path "transactions/raw" *> (GetTxsRaw <$> txids (Proxy @n) (\(GetTxsRaw hs) -> hs)))
      (jsonStream (rawResultListJson @(Tx n) "RawTxs") (ArrayOf (serialHexJson "RawTxHex")))

-- | @GET \/transactions\/block\/:block@: the transactions of a block.
getTxsBlock :: forall n. (KnownNetwork n) => Endpoint GetTxsBlock (Stream (Transaction n))
getTxsBlock =
  documented getBlockTransactionsDoc $
    get
      "The transactions of a block"
      (path "transactions/block" *> (GetTxsBlock <$> block (Proxy @n) (\(GetTxsBlock h) -> h)))
      (listAnswer transactionJson)

-- | @GET \/transactions\/block\/:block\/raw@: the transactions of a block,
-- serialized.
getTxsBlockRaw :: forall n. (KnownNetwork n) => Endpoint GetTxsBlockRaw (Stream (Tx n))
getTxsBlockRaw =
  documented getRawBlockTransactionsDoc $
    get
      "The transactions of a block, serialized"
      (path "transactions/block" *> (GetTxsBlockRaw <$> block (Proxy @n) (\(GetTxsBlockRaw h) -> h)) <* segment "raw")
      (jsonStream (rawResultListJson @(Tx n) "RawTxs") (ArrayOf (serialHexJson "RawTxHex")))

-- | @GET \/transaction\/:txid\/after\/:height@: whether a coinbase of the
-- chain is in the ancestry of a transaction after a height, @null@ when
-- the store cannot tell.
getTxAfter :: (KnownNetwork n) => proxy n -> Endpoint GetTxAfter (GenericResult (Maybe Bool))
getTxAfter p =
  documented cbAfterHeightDoc $
    get
      "Whether a transaction descends from a coinbase after a height"
      ( segment "transaction"
          *> ( GetTxAfter
                 <$> txid p (\(GetTxAfter h _) -> h)
                 <* segment "after"
                 <*> explained
                   blockHeightParamDoc
                   (\c -> capture "height" c (\(GetTxAfter _ i) -> i))
                   heightWithExample
             )
      )
      (jsonAnswer (genericResultJson "NullableBooleanResult" (nullableJson booleanJson)))

-- | @POST \/transactions@: publish a transaction, sent in hexadecimal, with
-- or without protection against key exposure (see the module header).
postTx :: forall n. (KnownNetwork n) => Endpoint (PostTx n) Published
postTx =
  documented postTransactionDoc $
    post
      "Publish a transaction"
      ( segment "transactions"
          *> ( PostTxWith
                 <$> body (txBody) (\(PostTxWith tx _) -> tx)
                 <*> protection
             )
      )
      ( statuses
          [ (status200, "The store has the transaction in a block: it was not sent"),
            (status202, "The node took the transaction, or had it already")
          ]
          (\p -> maybe status200 (const status202) p.message)
          (jsonAnswer publishedJson)
      )

-- | @protect@ and @exempt@ of @POST \/transactions@: 'Nothing' without
-- protection, the exempt addresses with it. @protect@ is exactly @true@ or
-- @false@, as @notx@ reads it, and @false@ when left out. @exempt@ is a list
-- of addresses of the network, as on every other endpoint. Each parameter
-- is read first, so that a value that does not read is refused in its own
-- words; then a list without @protect=true@ is refused, as \"exempt needs
-- protect=true\". The client writes neither without protection, and no
-- @exempt@ for an empty list.
protection :: forall n. (KnownNetwork n) => Request (PostTx n) (Maybe [Address n])
protection = needsProtect ((,) <$> protect <*> exempt)
  where
    protect =
      explained protectParamDoc (\c -> defaulted "protect" False c (\(PostTxWith _ p) -> isJust p)) protectCodec
    exempt = explained exemptParamDoc (\c -> optional "exempt" c (\(PostTxWith _ p) -> listed p)) exemptCodec
    exemptCodec = addressesWithExample
    listed = \case
      Just xs@(_ : _) -> Just xs
      _ -> Nothing
    needsProtect r = r {run = \inc -> r.run inc >>= decide}
    decide = \case
      (True, xs) -> Right (Just (fold xs))
      (False, Nothing) -> Right Nothing
      (False, Just xs) ->
        Left
          ( Worded
              "exempt needs protect=true"
              (Invalid InQuery "exempt" (exemptCodec.render xs) "a list of exempt addresses without protect=true")
          )

-- | @protect@: exactly @true@ or @false@, with @true@ for an example.
protectCodec :: Codec Bool
protectCodec =
  withCodecExamples [True] $
    describedCodec "Refuse a transaction that would leave coins on a shown key" bool

-- | What @POST \/transactions@ answers: the id of the transaction, what
-- the node said when it took it, which a transaction that the store has in
-- a block does not have, and whether the store checked the rules of
-- protection against key exposure.
data Published = Published
  { txid :: !TxHash,
    -- | what the node said, for an answer 202
    message :: !(Maybe Text),
    -- | whether the rules of @protect=true@ ran: 'False' without
    -- @protect@, for a transaction that the store already had, and from a
    -- store that does not know the parameter
    checked :: !Bool
  }
  deriving stock (Eq, Show)

-- | The JSON of t'Published', as the store writes it: @txid@, then
-- @message@ if there is one, then @"checked": true@ if the rules ran. No
-- @checked@ means no check.
publishedJson :: Json Published
publishedJson =
  jsonOf
    "Published"
    ( object
        [ field "txid" txHashSchema,
          optionalField "message" (described "What the node said of the transaction" string),
          optionalField
            "checked"
            (described "Present, and true, when the rules of protect=true ran; absent otherwise" boolean)
        ]
    )
    ( \p ->
        E.pairs $
          E.pair "txid" (A.toEncoding p.txid)
            <> maybe mempty (E.pair "message" . E.text) p.message
            <> (if p.checked then E.pair "checked" (E.bool True) else mempty)
    )
    ( A.withObject "Published" $ \o -> do
        h <- o .: "txid"
        hash <- maybe (fail "Not a transaction id") return (hexToTxHash h)
        msg <- o .:? "message"
        checked <- o .:? "checked"
        return (Published hash msg (checked == Just True))
    )

-- | The body of @POST \/transactions@: the transaction in hexadecimal,
-- white space ignored, in the format that the nodes of the network read
-- (without witnesses on a network without SegWit), and nothing after it;
-- of at most twice the largest transaction of the network and four
-- kilobytes, past which the store answers 413. The client refuses a
-- transaction with witnesses on a network without SegWit, which the store
-- would not read.
txBody :: forall n. (KnownNetwork n) => BodyCodec (Tx n)
txBody =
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
    net = network :: Network n
    readTx bytes = case decodeHex (T.pack (C.unpack bytes)) of
      Nothing -> Left "Failed to parse request body"
      Just raw -> either (const (Left "Failed to parse request body")) Right (runGetS whole raw)
    whole = do
      tx <- getNetworkTx
      done <- isEmpty
      if done then return tx else fail "Trailing bytes after transaction"

-- | A transaction id in the path, with its words and its example.
txid :: (KnownNetwork n) => proxy n -> (i -> TxHash) -> Request i TxHash
txid p sel = explained txidParamDoc (\c -> capture "txid" c sel) (txHashWithExample p)

-- | Transaction ids in the query, with their words and their example.
txids :: (KnownNetwork n) => proxy n -> (i -> [TxHash]) -> Request i [TxHash]
txids p sel = explained txidsParamDoc (\c -> required "txids" c sel) (txHashesWithExample p)

-- | A block hash in the path, with its words and its example.
block :: (KnownNetwork n) => proxy n -> (i -> BlockHash) -> Request i BlockHash
block p sel = explained blockParamDoc (\c -> capture "block" c sel) (blockHashWithExample p)
