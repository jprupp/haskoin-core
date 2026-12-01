{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Rbf
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Replacement of transactions of the mempool, as Bitcoin Core 32.1 has it
-- (@policy\/rbf.cpp@).
--
-- Since version 28 the node replaces any transaction ("full RBF"): the
-- signal of BIP 125 in the sequence of an input is no longer asked for,
-- and 'signalsOptInRbf' only tells what a wallet shows. Since version 30,
-- with the cluster mempool, the rules that a replacement must meet are:
--
-- 1. it touches at most 100 clusters ('getEntriesForConflicts', rule 5 of
--    BIP 125 in its new form);
-- 2. it pays at least the fees of all it replaces, the descendants of the
--    conflicts included (rule 3), and on top of them the incremental relay
--    fee for its own size (rule 4) ('paysForRbf');
-- 3. it does not spend an output of what it replaces
--    ('entriesAndTxidsDisjoint');
-- 4. the feerate diagram of the clusters it touches is strictly better
--    after it than before ('improvesFeerateDiagram'): a miner gets more
--    fee for every size of block. This takes the place of the old rules on
--    the fee rates of the replaced transactions, and it is why a
--    replacement can no longer pay less per byte for a cluster it improves.
--
-- The comparison of two diagrams is
-- 'Haskoin.Validation.BitcoinCore.Mempool.FeeFrac.compareChunks'.
module Haskoin.Validation.BitcoinCore.Mempool.Rbf
  ( -- * Constants of the node
    maxReplacementCandidates,

    -- * The signal of BIP 125
    signalsOptInRbf,

    -- * The rules
    getEntriesForConflicts,
    entriesAndTxidsDisjoint,
    paysForRbf,
    improvesFeerateDiagram,
  )
where

import Data.Int (Int64)
import Data.Map.Strict qualified as Map
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Transaction.Common (Tx (..), TxHash, TxIn (..), txHashToHex)
import Haskoin.Validation.BitcoinCore.Mempool.Feerate (formatMoney)
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac (compareChunks)
import Haskoin.Validation.BitcoinCore.Mempool.Interface
import Haskoin.Validation.BitcoinCore.Mempool.Pool (Entry (..), PoolError (..))
import Haskoin.Validation.BitcoinCore.Policy (FeeRate, feeRateFee)

-- | @MAX_REPLACEMENT_CANDIDATES@: the clusters that one replacement may
-- touch
maxReplacementCandidates :: Int
maxReplacementCandidates = 100

-- | @SignalsOptInRBF@ of @util\/rbf.cpp@: an input with a sequence below
-- @0xfffffffe@. The node no longer asks for it.
signalsOptInRbf :: Tx -> Bool
signalsOptInRbf tx = any (\i -> i.sequence < 0xfffffffe) tx.inputs

-- | @GetEntriesForConflicts@: every transaction of the pool that a
-- transaction of this id would replace, its direct conflicts and all
-- their descendants, each once and in the order of their ids; or the
-- message of rule 5 if the conflicts are in more than
-- 'maxReplacementCandidates' clusters.
{-# INLINEABLE getEntriesForConflicts #-}
getEntriesForConflicts :: (MempoolEngine p) => p -> TxHash -> [Entry] -> Either Text [Entry]
getEntriesForConflicts pool txid conflicts
  | clusters > maxReplacementCandidates =
      Left $
        T.concat
          [ "rejecting replacement ",
            txHashToHex txid,
            "; too many conflicting clusters (",
            T.pack (show clusters),
            " > ",
            T.pack (show maxReplacementCandidates),
            ")"
          ]
  | otherwise = Right (Map.elems (Map.fromList [(d.txid, d) | c <- conflicts, d <- descendants c pool]))
  where
    clusters = uniqueClusterCount conflicts pool

-- | @EntriesAndTxidsDisjoint@: no ancestor of a transaction of this id is
-- one of its direct conflicts; the message names the first in the order
-- of the ids.
entriesAndTxidsDisjoint :: [Entry] -> Set TxHash -> TxHash -> Either Text ()
entriesAndTxidsDisjoint ancestorEntries conflicts txid =
  case filter (`Set.member` conflicts) (Set.toAscList (Set.fromList (map (.txid) ancestorEntries))) of
    a : _ -> Left (T.concat [txHashToHex txid, " spends conflicting transaction ", txHashToHex a])
    [] -> Right ()

-- | @PaysForRBF@: given the fees of what is replaced, the fees and the
-- virtual size of the replacement, the incremental relay fee rate and the
-- id that the message names. Rule 3, then rule 4.
paysForRbf :: Int64 -> Int64 -> Int64 -> FeeRate -> TxHash -> Either Text ()
paysForRbf originalFees replacementFees replacementVSize relayFee txid
  | replacementFees < originalFees =
      Left $
        T.concat
          [ "rejecting replacement ",
            txHashToHex txid,
            ", less fees than conflicting txs; ",
            formatMoney replacementFees,
            " < ",
            formatMoney originalFees
          ]
  | additional < needed =
      Left $
        T.concat
          [ "rejecting replacement ",
            txHashToHex txid,
            ", not enough additional fees to relay; ",
            formatMoney additional,
            " < ",
            formatMoney needed
          ]
  | otherwise = Right ()
  where
    additional = replacementFees - originalFees
    needed = feeRateFee relayFee replacementVSize

-- | @ImprovesFeerateDiagram@: the diagram of the pool after a staged
-- change is strictly better than before it. The message is the reason; the
-- node gives one for a diagram it cannot compute (which the checks of
-- cluster limits before it leave unreachable) and one for a diagram that
-- is not better. The change set comes back with the work the diagrams took.
{-# INLINEABLE improvesFeerateDiagram #-}
improvesFeerateDiagram :: (MempoolEngine p) => Staged p -> (Either Text (), Staged p)
improvesFeerateDiagram change = (verdict, change')
  where
    (diagrams, change') = chunksForRbf change
    verdict = case diagrams of
      Left ClusterLimitExceeded -> Left "cluster size limit exceeded"
      Left e -> Left (T.pack (show e))
      Right (old, new)
        | compareChunks new old == Just GT -> Right ()
        | otherwise -> Left "insufficient feerate: does not improve feerate diagram"
