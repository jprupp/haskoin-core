{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Mempool
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The endpoints of the mempool of the API of Haskoin Store, as values of
-- warpy: the ids of the transactions of the mempool, and the double-spend
-- proofs of Bitcoin Cash that the store keeps.
--
-- = Double-spend proofs
--
-- The store shows a proof as its node showed it, which is the node's JSON
-- and no type of haskoin-core, so its endpoint answers a JSON value, with
-- a schema of the fields that the nodes write and room for more.
-- "Haskoin.Store.WebCommon" has no request for proofs: their inputs are
-- t'DsProofs' and the text of an id, which the store reads in any case.
module Haskoin.Store.Api.Mempool
  ( getMempool,
    DsProofs (..),
    getDsProofs,
    getDsProof,
  )
where

import Data.Aeson (Value)
import Data.Text (Text)
import Haskoin.Store.Api.Common (listAnswer, utf8JsonAnswer, utf8ListAnswer)
import Haskoin.Store.Api.Docs (documented, explained)
import Haskoin.Store.Api.Docs.Native
import Haskoin.Store.Api.Json (hashSchema, txHashJson, txHashSchema)
import Haskoin.Store.Api.Params (limitCodec, offsetCodec)
import Haskoin.Store.WebCommon
import Haskoin.Transaction (TxHash)
import Warpy.Codec (textCodec)
import Warpy.Endpoint (Endpoint, get)
import Warpy.Json (Json, aeson)
import Warpy.Request (capture, defaulted, optional, segment)
import Warpy.Schema (array, field, integerBetween, named, openObject, optionalField)
import Warpy.Stream (Stream)

-- | @GET \/mempool@: the ids of the transactions of the mempool, newest
-- first, a page at a time.
getMempool :: Endpoint GetMempool (Stream TxHash)
getMempool =
  documented getMempoolDoc $
    get
      "The transactions of the mempool"
      ( segment "mempool"
          *> ( GetMempool
                 <$> explained limitParamDoc (\c -> optional "limit" c (\(GetMempool l _) -> l)) limitCodec
                 <*> explained
                   offsetParamDoc
                   (\c -> defaulted "offset" (OffsetParam 0) c (\(GetMempool _ o) -> o))
                   offsetCodec
             )
      )
      (listAnswer txHashJson)

-- | The request of @GET \/dsproof@, which has no parameters.
data DsProofs = DsProofs
  deriving stock (Eq, Show)

-- | @GET \/dsproof@: the ids of the double-spend proofs that the store
-- keeps. Written as @application\/json; charset=utf-8@, as the store writes
-- both endpoints of the proofs ('utf8ListAnswer').
getDsProofs :: Endpoint DsProofs (Stream Text)
getDsProofs =
  documented getDoubleSpendProofsDoc $
    get "The ids of the double-spend proofs" (DsProofs <$ segment "dsproof") (utf8ListAnswer proofIdJson)

-- | @GET \/dsproof\/:id@: a double-spend proof, by its id or by the id of
-- the transaction that it is attached to, as the node showed it. The store
-- reads the id in lowercase.
getDsProof :: Endpoint Text Value
getDsProof =
  documented getDoubleSpendProofDoc $
    get
      "A double-spend proof"
      (segment "dsproof" *> explained getDoubleSpendProofIdDoc (\c -> capture "id" c id) textCodec)
      (utf8JsonAnswer proofJson)

-- | The id of a proof.
proofIdJson :: Json Text
proofIdJson = aeson "DsProofId" hashSchema

-- | A proof, as Bitcoin Cash Node shows it with verbosity 3.
proofJson :: Json Value
proofJson =
  aeson "DsProof" . named "DsProof" $
    openObject
      [ optionalField "dspid" hashSchema,
        optionalField "txid" txHashSchema,
        optionalField "outpoint" $
          openObject [field "txid" txHashSchema, field "vout" (integerBetween (Just 0) Nothing)],
        optionalField "spenders" (array (openObject []))
      ]
