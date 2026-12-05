{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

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
-- ('xPubDeriveCodec'). @nocache@ is taken and ignored, as the store does,
-- so that clients that still send it are not refused; the store's
-- documentation no longer names it. A wallet that is not in the cache yet
-- is answered 429 with @Retry-After@, and one whose reading failed 503
-- (the type t'Haskoin.Store.Api.Errors.ApiError').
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
import Haskoin.Store.Api.Common (ApiLimits (..), jsonAnswer, listAnswer, pageRequest, xPubDeriveCodec)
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
import Haskoin.Store.Api.Params (noCacheCodec, xPubCodec)
import Haskoin.Store.Data (DeriveType (..), GenericResult, Transaction, TxRef, XPubBal, XPubSummary, XPubUnspent)
import Haskoin.Store.WebCommon
import Network.HTTP.Types (status429, status503)
import Warpy.Endpoint (Endpoint, delete, errorsAt, get)
import Warpy.Json (booleanJson)
import Warpy.Request (Request, capture, defaulted, doc, segment, within)

-- | @GET \/xpub\/:xpub@: what the addresses of an extended public key have
-- received, sent and hold, and how far they are used.
getXPub :: Network -> Endpoint GetXPub XPubSummary
getXPub net =
  busy . documented getXPubSummaryDoc $
    get
      "The summary of an extended public key"
      ( segment "xpub"
          *> ( GetXPub
                 <$> key net (\(GetXPub k _ _) -> k)
                 <*> derive net (\(GetXPub _ d _) -> d)
                 <*> noCache (\(GetXPub _ _ n) -> n)
             )
      )
      (jsonAnswer xPubSummaryJson)

-- | @GET \/xpub\/:xpub\/transactions@: the transactions of the addresses
-- of an extended public key.
getXPubTxs :: Network -> ApiLimits -> Endpoint GetXPubTxs [TxRef]
getXPubTxs net lims =
  busy . documented getXPubTransactionsDoc $
    get
      "The transactions of an extended public key"
      ( segment "xpub"
          *> ( GetXPubTxs
                 <$> key net (\(GetXPubTxs k _ _ _) -> k)
                 <* segment "transactions"
                 <*> derive net (\(GetXPubTxs _ d _ _) -> d)
                 <*> within (\(GetXPubTxs _ _ l _) -> l) (pageRequest lims False)
                 <*> noCache (\(GetXPubTxs _ _ _ n) -> n)
             )
      )
      (listAnswer txRefJson)

-- | @GET \/xpub\/:xpub\/transactions\/full@: the transactions of an
-- extended public key, whole.
getXPubTxsFull :: Network -> ApiLimits -> Endpoint GetXPubTxsFull [Transaction]
getXPubTxsFull net lims =
  busy . documented getXPubTransactionsFullDoc $
    get
      "The transactions of an extended public key, whole"
      ( segment "xpub"
          *> ( GetXPubTxsFull
                 <$> key net (\(GetXPubTxsFull k _ _ _) -> k)
                 <* segment "transactions"
                 <* segment "full"
                 <*> derive net (\(GetXPubTxsFull _ d _ _) -> d)
                 <*> within (\(GetXPubTxsFull _ _ l _) -> l) (pageRequest lims True)
                 <*> noCache (\(GetXPubTxsFull _ _ _ n) -> n)
             )
      )
      (listAnswer (transactionJson net))

-- | @GET \/xpub\/:xpub\/balances@: the balance of each used address of an
-- extended public key.
getXPubBalances :: Network -> Endpoint GetXPubBalances [XPubBal]
getXPubBalances net =
  busy . documented getXPubBalancesDoc $
    get
      "The balances of an extended public key"
      ( segment "xpub"
          *> ( GetXPubBalances
                 <$> key net (\(GetXPubBalances k _ _) -> k)
                 <* segment "balances"
                 <*> derive net (\(GetXPubBalances _ d _) -> d)
                 <*> noCache (\(GetXPubBalances _ _ n) -> n)
             )
      )
      (listAnswer (xPubBalJson net))

-- | @GET \/xpub\/:xpub\/unspent@: the unspent outputs of an extended public
-- key.
getXPubUnspent :: Network -> ApiLimits -> Endpoint GetXPubUnspent [XPubUnspent]
getXPubUnspent net lims =
  busy . documented getXPubUnspentDoc $
    get
      "The unspent outputs of an extended public key"
      ( segment "xpub"
          *> ( GetXPubUnspent
                 <$> key net (\(GetXPubUnspent k _ _ _) -> k)
                 <* segment "unspent"
                 <*> derive net (\(GetXPubUnspent _ d _ _) -> d)
                 <*> within (\(GetXPubUnspent _ _ l _) -> l) (pageRequest lims False)
                 <*> noCache (\(GetXPubUnspent _ _ _ n) -> n)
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

-- | The errors of a wallet that is not ready: 429 and 503.
busy :: Endpoint i o -> Endpoint i o
busy = errorsAt [status429, status503]

-- | An extended public key in the path, with its words.
key :: Network -> (i -> XPubKey) -> Request i XPubKey
key net sel = explained xpubParamDoc (\c -> capture "xpub" c sel) (xPubCodec net)

-- | @derive@, legacy when left out, with its words.
derive :: Network -> (i -> DeriveType) -> Request i DeriveType
derive net sel = explained xpubDeriveDoc (\c -> defaulted "derive" DeriveNormal c sel) (xPubDeriveCodec net)

-- | @nocache@, which the store takes and ignores.
noCache :: (i -> NoCache) -> Request i NoCache
noCache sel =
  doc "Taken and ignored: the cache always answers. Older clients send it." $
    defaulted "nocache" (NoCache False) noCacheCodec sel
