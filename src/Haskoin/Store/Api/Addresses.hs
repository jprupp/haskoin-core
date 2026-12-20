{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Addresses
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The endpoints of addresses and of CashTokens of the API of Haskoin
-- Store, as values of warpy: the balances, transactions and unspent outputs
-- of one address or of several, the tokens that an address holds, and the
-- holders, transactions and unspent outputs of a category of tokens. Their
-- inputs are the request types of "Haskoin.Store.WebCommon".
--
-- Every endpoint here reads an address or writes one, so each is a
-- function of the network; those that give a page of results take the
-- limits of the server too (the type t'ApiLimits'), for their documentation. An
-- endpoint of several addresses is also answered under @POST@, with the
-- addresses in a form, as the store answers it.
module Haskoin.Store.Api.Addresses
  ( -- * One address
    getAddrTxs,
    getAddrTxsFull,
    getAddrBalance,
    getAddrUnspent,

    -- * Several addresses
    getAddrsTxs,
    getAddrsTxsFull,
    getAddrsBalance,
    getAddrsUnspent,

    -- * Tokens
    getAddrTokens,
    getTokenHolders,
    getTokenUnspent,
    getTokenTxs,
  )
where

import Haskoin.Address (Address)
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Network.Data (Network)
import Haskoin.Store.Api.Common
  ( ApiLimits (..),
    addressWithExample,
    addressesWithExample,
    jsonAnswer,
    listAnswer,
    pageRequest,
  )
import Haskoin.Store.Api.Docs (documented, explained)
import Haskoin.Store.Api.Docs.Native
import Haskoin.Store.Api.Json (balanceJson, tokenBalanceJson, transactionJson, txRefJson, unspentJson)
import Haskoin.Store.Api.Params (limitCodec, offsetCodec, txHashCodec)
import Haskoin.Store.Data (Balance, TokenBalance, Transaction, TxRef, Unspent)
import Haskoin.Store.WebCommon
import Haskoin.Transaction (TxHash)
import Warpy.Endpoint (Endpoint, alsoPost, get)
import Warpy.Request (Request, capture, defaulted, optional, path, required, segment, within)
import Warpy.Stream (Stream)

-- | @GET \/address\/:address\/transactions@: the transactions of an
-- address, newest first, a page at a time.
getAddrTxs :: (KnownNetwork n) => Network n -> ApiLimits -> Endpoint (GetAddrTxs n) (Stream TxRef)
getAddrTxs net lims =
  documented getAddressTxsDoc $
    get
      "The transactions of an address"
      ( segment "address"
          *> ( GetAddrTxs
                 <$> address net (\(GetAddrTxs a _) -> a)
                 <* segment "transactions"
                 <*> within (\(GetAddrTxs _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer txRefJson)

-- | @GET \/address\/:address\/transactions\/full@: the transactions of an
-- address, whole.
getAddrTxsFull :: (KnownNetwork n) => Network n -> ApiLimits -> Endpoint (GetAddrTxsFull n) (Stream (Transaction n))
getAddrTxsFull net lims =
  documented getAddressTxsFullDoc $
    get
      "The transactions of an address, whole"
      ( segment "address"
          *> ( GetAddrTxsFull
                 <$> address net (\(GetAddrTxsFull a _) -> a)
                 <* path "transactions/full"
                 <*> within (\(GetAddrTxsFull _ l) -> l) (pageRequest lims True)
             )
      )
      (listAnswer (transactionJson net))

-- | @GET \/address\/:address\/balance@: the balance of an address.
getAddrBalance :: (KnownNetwork n) => Network n -> Endpoint (GetAddrBalance n) (Balance n)
getAddrBalance net =
  documented getBalanceDoc $
    get
      "The balance of an address"
      (segment "address" *> (GetAddrBalance <$> address net (\(GetAddrBalance a) -> a)) <* segment "balance")
      (jsonAnswer (balanceJson net))

-- | @GET \/address\/:address\/unspent@: the unspent outputs of an address.
getAddrUnspent :: (KnownNetwork n) => Network n -> ApiLimits -> Endpoint (GetAddrUnspent n) (Stream (Unspent n))
getAddrUnspent net lims =
  documented getAddressUnspentDoc $
    get
      "The unspent outputs of an address"
      ( segment "address"
          *> ( GetAddrUnspent
                 <$> address net (\(GetAddrUnspent a _) -> a)
                 <* segment "unspent"
                 <*> within (\(GetAddrUnspent _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer (unspentJson net))

-- | @GET \/address\/transactions@: the transactions of several addresses.
getAddrsTxs :: (KnownNetwork n) => Network n -> ApiLimits -> Endpoint (GetAddrsTxs n) (Stream TxRef)
getAddrsTxs net lims =
  alsoPost . documented getMultipleAddressTxsDoc $
    get
      "The transactions of several addresses"
      ( path "address/transactions"
          *> ( GetAddrsTxs
                 <$> addresses net (\(GetAddrsTxs as _) -> as)
                 <*> within (\(GetAddrsTxs _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer txRefJson)

-- | @GET \/address\/transactions\/full@: the transactions of several
-- addresses, whole.
getAddrsTxsFull :: (KnownNetwork n) => Network n -> ApiLimits -> Endpoint (GetAddrsTxsFull n) (Stream (Transaction n))
getAddrsTxsFull net lims =
  alsoPost . documented getMultipleAddressTxsFullDoc $
    get
      "The transactions of several addresses, whole"
      ( path "address/transactions/full"
          *> ( GetAddrsTxsFull
                 <$> addresses net (\(GetAddrsTxsFull as _) -> as)
                 <*> within (\(GetAddrsTxsFull _ l) -> l) (pageRequest lims True)
             )
      )
      (listAnswer (transactionJson net))

-- | @GET \/address\/balances@: the balances of several addresses.
getAddrsBalance :: (KnownNetwork n) => Network n -> Endpoint (GetAddrsBalance n) (Stream (Balance n))
getAddrsBalance net =
  alsoPost . documented getMultipleAddressBalancesDoc $
    get
      "The balances of several addresses"
      (path "address/balances" *> (GetAddrsBalance <$> addresses net (\(GetAddrsBalance as) -> as)))
      (listAnswer (balanceJson net))

-- | @GET \/address\/unspent@: the unspent outputs of several addresses.
getAddrsUnspent :: (KnownNetwork n) => Network n -> ApiLimits -> Endpoint (GetAddrsUnspent n) (Stream (Unspent n))
getAddrsUnspent net lims =
  alsoPost . documented getMultipleAddressUnspentDoc $
    get
      "The unspent outputs of several addresses"
      ( path "address/unspent"
          *> ( GetAddrsUnspent
                 <$> addresses net (\(GetAddrsUnspent as _) -> as)
                 <*> within (\(GetAddrsUnspent _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer (unspentJson net))

-- | @GET \/address\/:address\/tokens@: the balances of the tokens that an
-- address holds, one for each category.
getAddrTokens :: (KnownNetwork n) => Network n -> Endpoint (GetAddrTokens n) (Stream (TokenBalance n))
getAddrTokens net =
  documented getAddressTokensDoc $
    get
      "The tokens of an address"
      (segment "address" *> (GetAddrTokens <$> address net (\(GetAddrTokens a) -> a)) <* segment "tokens")
      (listAnswer (tokenBalanceJson net))

-- | @GET \/token\/:category\/holders@: the addresses that hold tokens of a
-- category now. An address that once held the category and holds nothing of
-- it any more is not listed. It takes a limit and an offset, which count
-- holders, and no start.
getTokenHolders :: (KnownNetwork n) => Network n -> Endpoint GetTokenHolders (Stream (TokenBalance n))
getTokenHolders net =
  documented getTokenHoldersDoc $
    get
      "The holders of the tokens of a category"
      ( segment "token"
          *> ( GetTokenHolders
                 <$> category (\(GetTokenHolders c _ _) -> c)
                 <* segment "holders"
                 <*> explained limitParamDoc (\c -> optional "limit" c (\(GetTokenHolders _ l _) -> l)) limitCodec
                 <*> explained
                   offsetParamDoc
                   (\c -> defaulted "offset" (OffsetParam 0) c (\(GetTokenHolders _ _ o) -> o))
                   offsetCodec
             )
      )
      (listAnswer (tokenBalanceJson net))

-- | @GET \/token\/:category\/unspent@: the unspent outputs that hold tokens
-- of a category.
getTokenUnspent :: (KnownNetwork n) => Network n -> ApiLimits -> Endpoint GetTokenUnspent (Stream (Unspent n))
getTokenUnspent net lims =
  documented getTokenUnspentDoc $
    get
      "The unspent outputs of the tokens of a category"
      ( segment "token"
          *> ( GetTokenUnspent
                 <$> category (\(GetTokenUnspent c _) -> c)
                 <* segment "unspent"
                 <*> within (\(GetTokenUnspent _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer (unspentJson net))

-- | @GET \/token\/:category\/transactions@: the transactions of the tokens
-- of a category.
getTokenTxs :: ApiLimits -> Endpoint GetTokenTxs (Stream TxRef)
getTokenTxs lims =
  documented getTokenTransactionsDoc $
    get
      "The transactions of the tokens of a category"
      ( segment "token"
          *> ( GetTokenTxs
                 <$> category (\(GetTokenTxs c _) -> c)
                 <* segment "transactions"
                 <*> within (\(GetTokenTxs _ l) -> l) (pageRequest lims False)
             )
      )
      (listAnswer txRefJson)

-- | An address in the path, with its words.
address :: (KnownNetwork n) => Network n -> (i -> Address n) -> Request i (Address n)
address net sel = explained addressParamDoc (\c -> capture "address" c sel) (addressWithExample net)

-- | Addresses in the query, with their words.
addresses :: (KnownNetwork n) => Network n -> (i -> [Address n]) -> Request i [Address n]
addresses net sel = explained addressesParamDoc (\c -> required "addresses" c sel) (addressesWithExample net)

-- | The category of tokens in the path, with its words, and no example: no
-- category is on every network, and the reader types one.
category :: (i -> TxHash) -> Request i TxHash
category sel = explained categoryParamDoc (\c -> capture "category" c sel) txHashCodec
