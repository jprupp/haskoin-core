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
-- The network is the type @n@ of the endpoints, and its data is read from the
-- 'KnownNetwork' instance. The few that have no @n@ in their type take a
-- proxy for it, as does the list of the API. Those that give pages take the
-- limits of the server, which only the documentation uses (the type
-- t'ApiLimits'). The list also takes whether the server answers the
-- endpoints of Blockchain.info, which an operator may turn off.
module Haskoin.Store.Api
  ( storeApi,
    storeOpenApi,
    ApiLimits (..),
    unknownLimits,
  )
where

import Data.Text (Text)
import Haskoin.Network.Constants (KnownNetwork)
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
storeApi :: forall n proxy. (KnownNetwork n) => proxy n -> ApiLimits -> Bool -> [Described]
storeApi p lims binfo =
  [ document getHealth,
    document (getAddrTxs @n lims),
    document (getAddrTxsFull @n lims),
    document (getAddrsTxs @n lims),
    document (getAddrsTxsFull @n lims),
    document (getAddrBalance @n),
    document (getAddrsBalance @n),
    document (getAddrUnspent @n lims),
    document (getAddrsUnspent @n lims),
    document (getBlockBest @n),
    document (getBlockBestRaw p),
    document (getBlockLatest @n),
    document (getBlock @n),
    document (getBlockRaw p),
    document (getBlocks @n),
    document (getBlockHeight @n),
    document (getBlockHeightRaw @n),
    document (getBlockTime @n),
    document (getBlockTimeRaw p),
    document (getBlockMTP @n),
    document (getBlockMTPRaw p),
    document (getBlockHeights @n),
    document (getTx @n),
    document (getTxRaw @n),
    document (getTxAfter p),
    document (getTxs @n),
    document (postTx @n),
    document (getTxsBlock @n),
    document (getTxsBlockRaw @n),
    document (getTxsRaw @n),
    document getMempool,
    document getDsProofs,
    document getDsProof,
    document (getEvents @n),
    documentSocket (eventsSocket @n),
    document (getAddrTokens @n),
    document (getTokenHolders @n),
    document (getTokenUnspent @n lims),
    document (getTokenTxs lims),
    document (getXPub p),
    document (getXPubTxsFull @n lims),
    document (getXPubTxs p lims),
    document (getXPubBalances @n),
    document (getXPubUnspent @n lims)
  ]
    <> (if binfo then binfoApi p else [])
    <> [document getDbStats]

-- | The OpenAPI file of the API, or what is wrong with it.
storeOpenApi :: (KnownNetwork n) => proxy n -> ApiLimits -> Bool -> Either [Text] Tree
storeOpenApi p lims binfo = openApi storeInfo storeErrors (storeApi p lims binfo)
