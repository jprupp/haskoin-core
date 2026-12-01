{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.UtxoMap
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- A set of unspent outputs held in memory, __for tests and small tools__:
-- a regtest chain, a handful of blocks, an example of how the pieces of
-- "Haskoin.Validation" fit together.
--
-- It is a 'Map' from outpoint to coin. The set of a main network holds
-- over a hundred million coins and does not fit in memory as such a map;
-- a program that follows a real chain keeps its coins in a database, reads
-- those a block spends into a view first, and writes the t'CoinChanges' of
-- the result back, as Haskoin Store does. That program needs nothing from
-- this module, and this module needs nothing from a database.
--
-- What it gives: a 'UtxoView' of the set, and the two operations that a
-- chain needs on it, connecting a block ('applyChanges') and undoing it
-- ('undoChanges'), so that a reorganisation can be followed and tested:
-- undo the blocks of the old branch from the tip down, then connect those
-- of the new one.
module Haskoin.Validation.UtxoMap
  ( UtxoMap,
    emptyUtxoMap,
    utxoMapFromList,
    utxoMapToList,
    utxoMapSize,
    utxoMapView,
    applyChanges,
    undoChanges,
  )
where

import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Haskoin.Transaction.Common (OutPoint)
import Haskoin.Validation.Common (CoinChanges (..), Utxo, UtxoView)

-- | The unspent outputs, by outpoint.
newtype UtxoMap = UtxoMap (Map OutPoint Utxo)
  deriving (Eq, Show)

-- | No coin at all: the set before the genesis block, and after it too,
-- since the coinbase of the genesis block cannot be spent.
emptyUtxoMap :: UtxoMap
emptyUtxoMap = UtxoMap Map.empty

-- | A set of these coins; a later coin of the same outpoint wins.
utxoMapFromList :: [(OutPoint, Utxo)] -> UtxoMap
utxoMapFromList = UtxoMap . Map.fromList

-- | The coins, in the order of their outpoints.
utxoMapToList :: UtxoMap -> [(OutPoint, Utxo)]
utxoMapToList (UtxoMap m) = Map.toList m

-- | The number of coins.
utxoMapSize :: UtxoMap -> Int
utxoMapSize (UtxoMap m) = Map.size m

-- | The view that validation asks: the coin of an outpoint, if unspent.
utxoMapView :: UtxoMap -> UtxoView
utxoMapView (UtxoMap m) op = Map.lookup op m

-- | Connect a block: remove the coins it spent, then add those it made,
-- replacing a coin of the same outpoint (see t'CoinChanges').
applyChanges :: CoinChanges -> UtxoMap -> UtxoMap
applyChanges changes (UtxoMap m) =
  UtxoMap (foldl' (\acc (op, u) -> Map.insert op u acc) removed changes.created)
  where
    removed = foldl' (\acc (op, _) -> Map.delete op acc) m changes.spent

-- | Undo a block that 'applyChanges' connected: remove the coins it made,
-- then put back those it spent. Undo the blocks of a branch in the reverse
-- order of their connection, from the tip down.
undoChanges :: CoinChanges -> UtxoMap -> UtxoMap
undoChanges changes (UtxoMap m) =
  UtxoMap (foldl' (\acc (op, u) -> Map.insert op u acc) removed changes.spent)
  where
    removed = foldl' (\acc (op, _) -> Map.delete op acc) m changes.created
