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
  )
where

import Data.Proxy (Proxy (..))
import Haskoin.Crypto.Keys (XPubKey)
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Store.Api.Common (ApiLimits (..), jsonAnswer, listAnswer, pageRequest, xPubDeriveCodec, xPubWithExample)
import Haskoin.Store.Api.Docs (documented, explained)
import Haskoin.Store.Api.Docs.Native
import Haskoin.Store.Api.Json
  ( transactionJson,
    txRefJson,
    xPubBalJson,
    xPubSummaryJson,
    xPubUnspentJson,
  )
import Haskoin.Store.Data (DeriveType (..), Transaction, TxRef, XPubBal, XPubSummary, XPubUnspent)
import Haskoin.Store.WebCommon
import Warpy.Endpoint (Endpoint, get)
import Warpy.Request (Request, capture, defaulted, segment, within)
import Warpy.Stream (Stream)

-- | @GET \/xpub\/:xpub@: what the addresses of an extended public key have
-- received, sent and hold, and how far they are used.
getXPub :: (KnownNetwork n) => proxy n -> Endpoint GetXPub XPubSummary
getXPub p =
  documented getXPubSummaryDoc $
    get
      "The summary of an extended public key"
      ( segment "xpub"
          *> ( GetXPub
                 <$> key p (\(GetXPub k _) -> k)
                 <*> derive p (\(GetXPub _ d) -> d)
             )
      )
      (jsonAnswer xPubSummaryJson)

-- | @GET \/xpub\/:xpub\/transactions@: the transactions of the addresses
-- of an extended public key.
getXPubTxs :: (KnownNetwork n) => proxy n -> ApiLimits -> Endpoint GetXPubTxs (Stream TxRef)
getXPubTxs p lims =
  documented getXPubTransactionsDoc $
    get
      "The transactions of an extended public key"
      ( segment "xpub"
          *> ( GetXPubTxs
                 <$> key p (\(GetXPubTxs k _ _) -> k)
                 <* segment "transactions"
                 <*> derive p (\(GetXPubTxs _ d _) -> d)
                 <*> within (\(GetXPubTxs _ _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer txRefJson)

-- | @GET \/xpub\/:xpub\/transactions\/full@: the transactions of an
-- extended public key, whole.
getXPubTxsFull :: forall n. (KnownNetwork n) => ApiLimits -> Endpoint GetXPubTxsFull (Stream (Transaction n))
getXPubTxsFull lims =
  documented getXPubTransactionsFullDoc $
    get
      "The transactions of an extended public key, whole"
      ( segment "xpub"
          *> ( GetXPubTxsFull
                 <$> key (Proxy @n) (\(GetXPubTxsFull k _ _) -> k)
                 <* segment "transactions"
                 <* segment "full"
                 <*> derive (Proxy @n) (\(GetXPubTxsFull _ d _) -> d)
                 <*> within (\(GetXPubTxsFull _ _ l) -> l) (pageRequest lims True)
             )
      )
      (listAnswer transactionJson)

-- | @GET \/xpub\/:xpub\/balances@: the balance of each used address of an
-- extended public key.
getXPubBalances :: forall n. (KnownNetwork n) => Endpoint GetXPubBalances (Stream (XPubBal n))
getXPubBalances =
  documented getXPubBalancesDoc $
    get
      "The balances of an extended public key"
      ( segment "xpub"
          *> ( GetXPubBalances
                 <$> key (Proxy @n) (\(GetXPubBalances k _) -> k)
                 <* segment "balances"
                 <*> derive (Proxy @n) (\(GetXPubBalances _ d) -> d)
             )
      )
      (listAnswer xPubBalJson)

-- | @GET \/xpub\/:xpub\/unspent@: the unspent outputs of an extended public
-- key.
getXPubUnspent :: forall n. (KnownNetwork n) => ApiLimits -> Endpoint GetXPubUnspent (Stream (XPubUnspent n))
getXPubUnspent lims =
  documented getXPubUnspentDoc $
    get
      "The unspent outputs of an extended public key"
      ( segment "xpub"
          *> ( GetXPubUnspent
                 <$> key (Proxy @n) (\(GetXPubUnspent k _ _) -> k)
                 <* segment "unspent"
                 <*> derive (Proxy @n) (\(GetXPubUnspent _ d _) -> d)
                 <*> within (\(GetXPubUnspent _ _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer xPubUnspentJson)

-- | An extended public key in the path, with its words and its example.
key :: (KnownNetwork n) => proxy n -> (i -> XPubKey) -> Request i XPubKey
key p sel = explained xpubParamDoc (\c -> capture "xpub" c sel) (xPubWithExample p)

-- | @derive@, legacy when left out, with its words.
derive :: (KnownNetwork n) => proxy n -> (i -> DeriveType) -> Request i DeriveType
derive p sel = explained xpubDeriveDoc (\c -> defaulted "derive" DeriveNormal c sel) (xPubDeriveCodec p)
