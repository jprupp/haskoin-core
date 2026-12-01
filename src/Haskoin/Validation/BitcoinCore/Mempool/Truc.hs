{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Truc
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The rules of TRUC transactions (BIP 431, "topologically restricted until
-- confirmation"), as Bitcoin Core 32.1 has them in
-- @policy\/truc_policy.cpp@.
--
-- A transaction of version 3 promises a shape that makes it cheap and
-- safe to replace: while unconfirmed it has at most one parent and one
-- child, both of version 3, it is at most 10 000 virtual bytes, and a child
-- at most 1000. A wallet that pays with such a transaction knows that no one
-- can pin it under a large, cheap descendant, which is what makes the
-- replacement of a channel close or an anchor spend reliable. The rules
-- also forbid mixing: a transaction of another version may not spend an
-- unconfirmed one of version 3, nor the reverse.
--
-- One transaction alone is judged by 'singleTrucChecks', which may name a
-- sibling that the new child could replace ("sibling eviction"): the parent
-- has a child already, and the new one may take its place if it pays for
-- it under the rules of replacement. A package is judged by
-- 'packageTrucChecks'. A reorganisation may leave the pool with a shape
-- these rules forbid; the node does not apply them then, and neither does
-- "Haskoin.Validation.BitcoinCore.Mempool.Reorg".
module Haskoin.Validation.BitcoinCore.Mempool.Truc
  ( -- * Constants of the node
    trucDescendantLimit,
    trucAncestorLimit,
    trucChildMaxVSize,

    -- * Errors
    TrucError (..),
    trucMessage,

    -- * The rules
    singleTrucChecks,
    packageTrucChecks,
  )
where

import Data.Int (Int64)
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..), txHash, txHashToHex, txWitnessHash)
import Haskoin.Validation.BitcoinCore.Mempool.Interface
import Haskoin.Validation.BitcoinCore.Mempool.Pool (Entry (..))
import Haskoin.Validation.BitcoinCore.Policy (trucMaxVSize, trucVersion)

-- | @TRUC_DESCENDANT_LIMIT@
trucDescendantLimit :: Int
trucDescendantLimit = 2

-- | @TRUC_ANCESTOR_LIMIT@
trucAncestorLimit :: Int
trucAncestorLimit = 2

-- | @TRUC_CHILD_MAX_VSIZE@
trucChildMaxVSize :: Int64
trucChildMaxVSize = 1000

-- | Why a transaction breaks the TRUC rules. The reject string of each is
-- @TRUC-violation@; 'trucMessage' gives the debug message of the node,
-- which names the transactions by id and witness id.
data TrucError
  = -- | a transaction of version 3 over 'trucMaxVSize': its ids and size
    TrucTooBig !TxHash !TxHash !Int64
  | -- | a transaction of version 3 that would have more than one
    -- unconfirmed ancestor: its ids
    TrucTooManyAncestors !TxHash !TxHash
  | -- | a child of version 3 over 'trucChildMaxVSize': its ids and size
    TrucChildTooBig !TxHash !TxHash !Int64
  | -- | a transaction of version 3 that spends an unconfirmed one of
    -- another version: its ids, then those of the parent
    TrucSpendsNonTruc !TxHash !TxHash !TxHash !TxHash
  | -- | a transaction of another version that spends an unconfirmed one of
    -- version 3: its ids, then those of the parent
    NonTrucSpendsTruc !TxHash !TxHash !TxHash !TxHash
  | -- | the parent, of these ids, would have more than one child
    TrucDescendantLimit !TxHash !TxHash
  deriving (Eq, Show)

-- | The debug message of the node for a TRUC error.
trucMessage :: TrucError -> Text
trucMessage e = case e of
  TrucTooBig t w s ->
    T.concat
      ["version=3 tx ", hex t, " (wtxid=", hex w, ") is too big: ", num s, " > ", num trucMaxVSize, " virtual bytes"]
  TrucTooManyAncestors t w -> T.concat ["tx ", hex t, " (wtxid=", hex w, ") would have too many ancestors"]
  TrucChildTooBig t w s ->
    T.concat
      [ "version=3 child tx ",
        hex t,
        " (wtxid=",
        hex w,
        ") is too big: ",
        num s,
        " > ",
        num trucChildMaxVSize,
        " virtual bytes"
      ]
  TrucSpendsNonTruc t w pt pw ->
    T.concat
      [ "version=3 tx ",
        hex t,
        " (wtxid=",
        hex w,
        ") cannot spend from non-version=3 tx ",
        hex pt,
        " (wtxid=",
        hex pw,
        ")"
      ]
  NonTrucSpendsTruc t w pt pw ->
    T.concat
      [ "non-version=3 tx ",
        hex t,
        " (wtxid=",
        hex w,
        ") cannot spend from version=3 tx ",
        hex pt,
        " (wtxid=",
        hex pw,
        ")"
      ]
  TrucDescendantLimit pt pw -> T.concat ["tx ", hex pt, " (wtxid=", hex pw, ") would exceed descendant count limit"]
  where
    hex = txHashToHex
    num = T.pack . show

-- | @SingleTRUCChecks@: the TRUC rules for one transaction, given its
-- parents in the pool (in the order of their ids, as
-- 'txParents' gives them), the ids of the transactions of the pool it
-- spends the outputs of (its direct conflicts) and its virtual size.
--
-- With the error comes the sibling that the transaction may replace, when
-- the only fault is that its parent has another child, that child is its
-- only descendant, and it has no other ancestor: the caller may then judge
-- the transaction as a replacement of that sibling.
{-# INLINEABLE singleTrucChecks #-}
singleTrucChecks ::
  (MempoolEngine p) =>
  p ->
  Tx ->
  [Entry] ->
  Set TxHash ->
  Int64 ->
  Maybe (TrucError, Maybe Tx)
singleTrucChecks pool tx parents conflicts vsize =
  case [e | p <- parents, Just e <- [inheritance p]] of
    e : _ -> Just (e, Nothing)
    []
      | tx.version /= trucVersion -> Nothing
      | vsize > trucMaxVSize -> Just (TrucTooBig txid wtxid vsize, Nothing)
      | length parents + 1 > trucAncestorLimit -> Just (TrucTooManyAncestors txid wtxid, Nothing)
      | otherwise -> case parents of
          [] -> Nothing
          parent : _
            | length (ancestors parent pool) + 1 + 1 > trucAncestorLimit ->
                Just (TrucTooManyAncestors txid wtxid, Nothing)
            | vsize > trucChildMaxVSize -> Just (TrucChildTooBig txid wtxid vsize, Nothing)
            | otherwise -> descendantRule parent
  where
    txid = txHash tx
    wtxid = txWitnessHash tx
    inheritance :: Entry -> Maybe TrucError
    inheritance p
      | tx.version /= trucVersion && p.tx.version == trucVersion = Just (NonTrucSpendsTruc txid wtxid p.txid p.wtxid)
      | tx.version == trucVersion && p.tx.version /= trucVersion = Just (TrucSpendsNonTruc txid wtxid p.txid p.wtxid)
      | otherwise = Nothing
    descendantRule :: Entry -> Maybe (TrucError, Maybe Tx)
    descendantRule parent =
      let all' = Set.fromList (map (.txid) (descendants parent pool))
          others = Set.delete parent.txid all'
          childReplaced = any (`Set.member` conflicts) (Set.toList others)
          count = Set.size all'
       in if count + 1 > trucDescendantLimit && not childReplaced
            then
              let sibling = case Set.toAscList others of
                    first : _
                      | count == 2, Just e <- lookupTxid first pool, length (ancestors e pool) == 1 -> Just e.tx
                    _ -> Nothing
               in Just (TrucDescendantLimit parent.txid parent.wtxid, sibling)
            else Nothing

-- | @PackageTRUCChecks@: the TRUC rules for the transaction at this index
-- of a package, given its virtual size and its parents in the pool. The
-- package is sorted, so that the parents of a transaction in the package
-- come before it.
{-# INLINEABLE packageTrucChecks #-}
packageTrucChecks ::
  (MempoolEngine p) =>
  p ->
  [Tx] ->
  Int ->
  Int64 ->
  [Entry] ->
  Maybe TrucError
packageTrucChecks pool package index vsize parents = case drop index package of
  [] -> Nothing
  tx : _ -> check tx
  where
    check :: Tx -> Maybe TrucError
    check tx
      | tx.version == trucVersion = truc tx
      | otherwise = case [p | p <- parents, p.tx.version == trucVersion] of
          p : _ -> Just (NonTrucSpendsTruc (txHash tx) (txWitnessHash tx) p.txid p.wtxid)
          [] -> case [p | p <- inPackageParents tx, p.version == trucVersion] of
            p : _ -> Just (NonTrucSpendsTruc (txHash tx) (txWitnessHash tx) (txHash p) (txWitnessHash p))
            [] -> Nothing
    inPackageParents :: Tx -> [Tx]
    inPackageParents tx =
      let spent = Set.fromList [i.outpoint.hash | i <- tx.inputs]
       in [p | p <- take index package, Set.member (txHash p) spent]
    truc :: Tx -> Maybe TrucError
    truc tx
      | vsize > trucMaxVSize = Just (TrucTooBig txid wtxid vsize)
      | length parents + length packageParents + 1 > trucAncestorLimit = Just (TrucTooManyAncestors txid wtxid)
      | (p : _) <- parents,
        length (ancestors p pool) + 1 + length packageParents + 1 > trucAncestorLimit =
          Just (TrucTooManyAncestors txid wtxid)
      | null parents && null packageParents = Nothing
      | vsize > trucChildMaxVSize = Just (TrucChildTooBig txid wtxid vsize)
      | otherwise = case parentInfo of
          Nothing -> Nothing
          Just (ptxid, pwtxid, pversion, hasDescendant)
            | pversion /= trucVersion -> Just (TrucSpendsNonTruc txid wtxid ptxid pwtxid)
            | otherwise -> case siblingOrChild ptxid pwtxid of
                Just e -> Just e
                Nothing
                  | hasDescendant -> Just (TrucDescendantLimit ptxid pwtxid)
                  | otherwise -> Nothing
      where
        txid = txHash tx
        wtxid = txWitnessHash tx
        packageParents = inPackageParents tx
        parentInfo = case (parents, packageParents) of
          (p : _, _) -> Just (p.txid, p.wtxid, p.tx.version, length (descendants p pool) > 1)
          ([], p : _) -> Just (txHash p, txWitnessHash p, p.version, False)
          ([], []) -> Nothing
        -- another transaction of the package with the same parent, or a
        -- child of this one in the package, in the order of the package
        siblingOrChild :: TxHash -> TxHash -> Maybe TrucError
        siblingOrChild ptxid pwtxid =
          firstJust
            [ found
            | (j, other) <- zip [0 :: Int ..] package,
              j /= index,
              i <- other.inputs,
              Just found <-
                [ if i.outpoint.hash == ptxid
                    then Just (TrucDescendantLimit ptxid pwtxid)
                    else
                      if i.outpoint.hash == txid
                        then Just (TrucTooManyAncestors (txHash other) (txWitnessHash other))
                        else Nothing
                ]
            ]
    firstJust :: [a] -> Maybe a
    firstJust (x : _) = Just x
    firstJust [] = Nothing
