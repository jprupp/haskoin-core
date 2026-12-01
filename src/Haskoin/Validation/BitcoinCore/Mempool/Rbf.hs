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
-- 'compareChunks' is @CompareChunks@ of @util\/feefrac.cpp@, the
-- comparison of two diagrams.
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
    compareChunks,
  )
where

import Data.Int (Int64)
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Transaction.Common (Tx (..), TxHash, TxIn (..), txHashToHex)
import Haskoin.Validation.BitcoinCore.Mempool.Feerate (formatMoney)
import Haskoin.Validation.BitcoinCore.Mempool.Interface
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
-- their descendants; or the message of rule 5 if the conflicts are in more
-- than 'maxReplacementCandidates' clusters.
getEntriesForConflicts :: (MempoolEngine p) => p -> TxHash -> Set TxHash -> Either Text (Set TxHash)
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
  | otherwise = Right (Set.unions (map (descendantsOf pool) (Set.toList conflicts)))
  where
    clusters = distinctClusters pool (Set.toList conflicts)

-- | @EntriesAndTxidsDisjoint@: no ancestor of a transaction of this id is
-- one of its direct conflicts; the message names the first in the order
-- of the ids.
entriesAndTxidsDisjoint :: Set TxHash -> Set TxHash -> TxHash -> Either Text ()
entriesAndTxidsDisjoint ancestors conflicts txid =
  case filter (`Set.member` conflicts) (Set.toAscList ancestors) of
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

-- | @ImprovesFeerateDiagram@: the diagram of the pool after a change is
-- strictly better than before it. The message is the reason; the node
-- gives one for a diagram it cannot compute (which the checks of cluster
-- limits before it leave unreachable) and one for a diagram that is not
-- better.
improvesFeerateDiagram :: (MempoolEngine p) => p -> ChangeSet -> Either Text ()
improvesFeerateDiagram pool change = case changeDiagrams pool change of
  Left why -> Left why
  Right (old, new)
    | compareChunks new old == Just GT -> Right ()
    | otherwise -> Left "insufficient feerate: does not improve feerate diagram"

-- | @CompareChunks@ of @util\/feefrac.cpp@: compare the diagrams of two
-- lists of chunks, each sorted by decreasing fee rate. A diagram starts at
-- nothing, goes through the sum of each chunk and those before it, and is
-- flat after the last. 'Just' 'GT' when the first is above the second
-- somewhere and below it nowhere; 'Nothing' when each is above the other
-- somewhere.
compareChunks :: [FeeFrac] -> [FeeFrac] -> Maybe Ordering
compareChunks chunks0 chunks1 = go chunks0 chunks1 zero zero False False
  where
    zero = FeeFrac 0 0
    add :: FeeFrac -> FeeFrac -> FeeFrac
    add a b = FeeFrac (a.fee + b.fee) (a.size + b.size)
    sub :: FeeFrac -> FeeFrac -> FeeFrac
    sub a b = FeeFrac (a.fee - b.fee) (a.size - b.size)
    -- the slopes as fractions, by cross products (@ByRatio@)
    cmpSlope :: FeeFrac -> FeeFrac -> Ordering
    cmpSlope a b = compare (toInteger a.fee * toInteger b.size) (toInteger b.fee * toInteger a.size)
    -- the rest of each diagram, the sum of what was passed on each, and
    -- where each is better; each step passes at least one chunk
    go :: [FeeFrac] -> [FeeFrac] -> FeeFrac -> FeeFrac -> Bool -> Bool -> Maybe Ordering
    go [] [] _ _ b0 b1 = Just (compare b0 b1)
    go c0 c1 acc0 acc1 b0 b1 =
      let unproc1 = case (c0, c1) of
            ([], _) -> True
            (_, []) -> False
            (x : _, y : _) -> (add x acc0).size > (add y acc1).size
       in if unproc1
            then step c1 c0 acc1 acc0 b1 b0 (\n1 n0 a1 a0 x1 x0 -> go n0 n1 a0 a1 x0 x1)
            else step c0 c1 acc0 acc1 b0 b1 go
    -- one comparison: P is the next point of side "a", A and B the points
    -- of the other side before and after it
    step ::
      [FeeFrac] ->
      [FeeFrac] ->
      FeeFrac ->
      FeeFrac ->
      Bool ->
      Bool ->
      ([FeeFrac] -> [FeeFrac] -> FeeFrac -> FeeFrac -> Bool -> Bool -> Maybe Ordering) ->
      Maybe Ordering
    step [] _ _ _ _ _ _ = Nothing
    step (p : restA) other accA accB betterA betterB k =
      let pointP = add p accA
          slopeAp = sub pointP accB
          (cmp, other', accB') = case other of
            [] -> (cmpSlope slopeAp (FeeFrac 0 1), other, accB)
            b : restB ->
              let pointB = add b accB
                  c = cmpSlope slopeAp (sub pointB accB)
               in if pointB.size == pointP.size then (c, restB, pointB) else (c, other, accB)
          betterA' = betterA || cmp == GT
          betterB' = betterB || cmp == LT
       in if betterA' && betterB'
            then Nothing
            else k restA other' pointP accB' betterA' betterB'
