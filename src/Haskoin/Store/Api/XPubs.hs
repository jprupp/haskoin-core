{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.XPubs
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The endpoints of extended public keys of the API of Haskoin Store, as
-- values of warpy: the summary, transactions, balances and unspent outputs
-- of the addresses of a key, and the removal of a key from the cache.
-- Their inputs are the request types of "Haskoin.Store.WebCommon".
--
-- = What the store reads
--
-- @derive@ is read as the store's routes read it: on a network without
-- SegWit every type reads as legacy, which is all such a network has
-- ('xPubDeriveCodec').
module Haskoin.Store.Api.XPubs
  ( getXPub,
    getXPubTxs,
    getXPubTxsFull,
    getXPubBalances,
    getXPubUnspent,
    delCachedXPub,
  )
where

import Haskoin.Crypto.Keys (XPubKey)
import Haskoin.Network.Data (Network)
import Haskoin.Store.Api.Common (ApiLimits (..), jsonAnswer, listAnswer, pageRequest, xPubDeriveCodec, xPubWithExample)
import Haskoin.Store.Api.Docs (documented, explained)
import Haskoin.Store.Api.Docs.Native
import Haskoin.Store.Api.Json
  ( genericResultJson,
    transactionJson,
    txRefJson,
    xPubBalJson,
    xPubSummaryJson,
    xPubUnspentJson,
  )
import Haskoin.Store.Data (DeriveType (..), GenericResult, Transaction, TxRef, XPubBal, XPubSummary, XPubUnspent)
import Haskoin.Store.WebCommon
import Warpy.Endpoint (Endpoint, delete, get)
import Warpy.Json (booleanJson)
import Warpy.Request (Request, capture, defaulted, segment, within)
import Warpy.Stream (Stream)

-- | @GET \/xpub\/:xpub@: what the addresses of an extended public key have
-- received, sent and hold, and how far they are used.
getXPub :: Network -> Endpoint GetXPub XPubSummary
getXPub net =
  documented getXPubSummaryDoc $
    get
      "The summary of an extended public key"
      ( segment "xpub"
          *> ( GetXPub
                 <$> key net (\(GetXPub k _) -> k)
                 <*> derive net (\(GetXPub _ d) -> d)
             )
      )
      (jsonAnswer xPubSummaryJson)

-- | @GET \/xpub\/:xpub\/transactions@: the transactions of the addresses
-- of an extended public key.
getXPubTxs :: Network -> ApiLimits -> Endpoint GetXPubTxs (Stream TxRef)
getXPubTxs net lims =
  documented getXPubTransactionsDoc $
    get
      "The transactions of an extended public key"
      ( segment "xpub"
          *> ( GetXPubTxs
                 <$> key net (\(GetXPubTxs k _ _) -> k)
                 <* segment "transactions"
                 <*> derive net (\(GetXPubTxs _ d _) -> d)
                 <*> within (\(GetXPubTxs _ _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer txRefJson)

-- | @GET \/xpub\/:xpub\/transactions\/full@: the transactions of an
-- extended public key, whole.
getXPubTxsFull :: Network -> ApiLimits -> Endpoint GetXPubTxsFull (Stream Transaction)
getXPubTxsFull net lims =
  documented getXPubTransactionsFullDoc $
    get
      "The transactions of an extended public key, whole"
      ( segment "xpub"
          *> ( GetXPubTxsFull
                 <$> key net (\(GetXPubTxsFull k _ _) -> k)
                 <* segment "transactions"
                 <* segment "full"
                 <*> derive net (\(GetXPubTxsFull _ d _) -> d)
                 <*> within (\(GetXPubTxsFull _ _ l) -> l) (pageRequest lims True)
             )
      )
      (listAnswer (transactionJson net))

-- | @GET \/xpub\/:xpub\/balances@: the balance of each used address of an
-- extended public key.
getXPubBalances :: Network -> Endpoint GetXPubBalances (Stream XPubBal)
getXPubBalances net =
  documented getXPubBalancesDoc $
    get
      "The balances of an extended public key"
      ( segment "xpub"
          *> ( GetXPubBalances
                 <$> key net (\(GetXPubBalances k _) -> k)
                 <* segment "balances"
                 <*> derive net (\(GetXPubBalances _ d) -> d)
             )
      )
      (listAnswer (xPubBalJson net))

-- | @GET \/xpub\/:xpub\/unspent@: the unspent outputs of an extended public
-- key.
getXPubUnspent :: Network -> ApiLimits -> Endpoint GetXPubUnspent (Stream XPubUnspent)
getXPubUnspent net lims =
  documented getXPubUnspentDoc $
    get
      "The unspent outputs of an extended public key"
      ( segment "xpub"
          *> ( GetXPubUnspent
                 <$> key net (\(GetXPubUnspent k _ _) -> k)
                 <* segment "unspent"
                 <*> derive net (\(GetXPubUnspent _ d _) -> d)
                 <*> within (\(GetXPubUnspent _ _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer (xPubUnspentJson net))

-- | @DELETE \/xpub\/:xpub@: take an extended public key out of the cache;
-- whether it was there.
delCachedXPub :: Network -> Endpoint DelCachedXPub (GenericResult Bool)
delCachedXPub net =
  documented deleteCachedXPubDoc $
    delete
      "Take an extended public key out of the cache"
      ( segment "xpub"
          *> ( DelCachedXPub
                 <$> key net (\(DelCachedXPub k _) -> k)
                 <*> derive net (\(DelCachedXPub _ d) -> d)
             )
      )
      (jsonAnswer (genericResultJson "BooleanResult" booleanJson))

-- | An extended public key in the path, with its words and its example.
key :: Network -> (i -> XPubKey) -> Request i XPubKey
key net sel = explained xpubParamDoc (\c -> capture "xpub" c sel) (xPubWithExample net)

-- | @derive@, legacy when left out, with its words.
derive :: Network -> (i -> DeriveType) -> Request i DeriveType
derive net sel = explained xpubDeriveDoc (\c -> defaulted "derive" DeriveNormal c sel) (xPubDeriveCodec net)
