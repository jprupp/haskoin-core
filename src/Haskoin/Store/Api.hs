{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The API of Haskoin Store as values of warpy, in haskoin-core, so that a
-- program that calls the store never compiles haskoin-store: one value for
-- each endpoint, in the modules of its area, and the list of them all
-- ('storeApi'), from which 'storeOpenApi' makes the OpenAPI file.
--
-- = Where things are
--
-- * "Haskoin.Store.Api.Blocks", "Haskoin.Store.Api.Transactions",
--   "Haskoin.Store.Api.Addresses" (with the tokens),
--   "Haskoin.Store.Api.XPubs", "Haskoin.Store.Api.Mempool",
--   "Haskoin.Store.Api.Health" and "Haskoin.Store.Api.Events": the
--   endpoints of the native API.
-- * "Haskoin.Store.Api.Binfo": those that answer like Blockchain.info.
-- * "Haskoin.Store.Api.Errors": the one error type of the API.
-- * "Haskoin.Store.Api.Params" and "Haskoin.Store.Api.Json": the codecs of
--   the parameters and of the JSON.
-- * "Haskoin.Store.Api.Docs": the words of the documentation.
--
-- = The network and the limits
--
-- The endpoints whose codecs depend on the network are functions of it,
-- and those that give pages take the limits of the server, which only the
-- documentation uses (the type t'ApiLimits'). The list of the API takes both, and
-- whether the server answers the endpoints of Blockchain.info, which an
-- operator may turn off.
module Haskoin.Store.Api
  ( storeApi,
    storeOpenApi,
    ApiLimits (..),
    unknownLimits,
  )
where

import Data.Text (Text)
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Network.Data (Network)
import Haskoin.Store.Api.Addresses
import Haskoin.Store.Api.Binfo (binfoApi)
import Haskoin.Store.Api.Blocks
import Haskoin.Store.Api.Common (ApiLimits (..), unknownLimits)
import Haskoin.Store.Api.Docs (storeInfo)
import Haskoin.Store.Api.Errors (storeErrors)
import Haskoin.Store.Api.Events (eventsSocket, getEvents)
import Haskoin.Store.Api.Health (getDbStats, getHealth)
import Haskoin.Store.Api.Mempool (getDsProof, getDsProofs, getMempool)
import Haskoin.Store.Api.Transactions
import Haskoin.Store.Api.XPubs
import Warpy.OpenApi (Described, document, documentSocket, openApi)
import Warpy.Tree (Tree)

-- | Every endpoint of the API, for the documentation, in the order of the
-- store's documentation: the native API, then, unless it is turned off,
-- that of Blockchain.info.
storeApi :: (KnownNetwork n) => Network n -> ApiLimits -> Bool -> [Described]
storeApi net lims binfo =
  [ document getHealth,
    document (getAddrTxs net lims),
    document (getAddrTxsFull net lims),
    document (getAddrsTxs net lims),
    document (getAddrsTxsFull net lims),
    document (getAddrBalance net),
    document (getAddrsBalance net),
    document (getAddrUnspent net lims),
    document (getAddrsUnspent net lims),
    document (getBlockBest net),
    document (getBlockBestRaw net),
    document (getBlockLatest net),
    document (getBlock net),
    document (getBlockRaw net),
    document (getBlocks net),
    document (getBlockHeight net),
    document getBlockHeightRaw,
    document (getBlockTime net),
    document (getBlockTimeRaw net),
    document (getBlockMTP net),
    document (getBlockMTPRaw net),
    document (getBlockHeights net),
    document (getTx net),
    document (getTxRaw net),
    document (getTxAfter net),
    document (getTxs net),
    document (postTx net),
    document (getTxsBlock net),
    document (getTxsBlockRaw net),
    document (getTxsRaw net),
    document getMempool,
    document getDsProofs,
    document getDsProof,
    document (getEvents net),
    documentSocket (eventsSocket net),
    document (getAddrTokens net),
    document (getTokenHolders net),
    document (getTokenUnspent net lims),
    document (getTokenTxs lims),
    document (getXPub net),
    document (getXPubTxsFull net lims),
    document (getXPubTxs net lims),
    document (getXPubBalances net),
    document (getXPubUnspent net lims)
  ]
    <> (if binfo then binfoApi net else [])
    <> [document getDbStats]

-- | The OpenAPI file of the API, or what is wrong with it.
storeOpenApi :: (KnownNetwork n) => Network n -> ApiLimits -> Bool -> Either [Text] Tree
storeOpenApi net lims binfo = openApi storeInfo storeErrors (storeApi net lims binfo)
