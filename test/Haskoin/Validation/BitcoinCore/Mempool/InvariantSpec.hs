{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- | The invariants that the mempool of Bitcoin Core rests on, as
-- properties of its public functions: the orders of fee rates are orders
-- on the values the node gives them (a positive size), and never divide
-- by zero there; a position of a 'BitSet' is one of its 64; a change set
-- that is given up leaves the pool as it was, and one that is applied
-- gives the pool that adding without a change set gives.
--
-- That a linearization is a permutation of its cluster with parents first
-- is a property of "Haskoin.Validation.BitcoinCore.Mempool.LinearizeSpec".
module Haskoin.Validation.BitcoinCore.Mempool.InvariantSpec (spec) where

import Data.Bits (popCount)
import Data.ByteString qualified as B
import Data.Int (Int32, Int64)
import Data.List (sort)
import Data.Word (Word64)
import Haskoin.Crypto (sha256)
import Haskoin.Transaction.Common
import Haskoin.Validation.BitcoinCore.Mempool.BitSet qualified as BitSet
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
import Haskoin.Validation.BitcoinCore.Mempool.Pool
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

-- | A fee and a size as the node makes them: any fee of a transaction or
-- a chunk, and a positive size. Small ranges too, so that equal rates
-- come up.
genSized :: Gen FeeFrac
genSized =
  oneof
    [ FeeFrac <$> choose (-20, 20) <*> choose (1, 12),
      FeeFrac <$> choose (-0x300000000, 0x300000000) <*> choose (1, 4000000),
      FeeFrac <$> arbitrary <*> choose (1, maxBound)
    ]

-- | A transaction that spends a coin of its own and these outputs.
txOf :: Int -> [OutPoint] -> Tx
txOf n spent =
  Tx
    2
    [TxIn o B.empty 0xffffffff | o <- OutPoint (TxHash (sha256 (B.pack [0xab, fromIntegral n]))) 0 : spent]
    [TxOut 10000 (B.singleton 0x51), TxOut 10000 (B.singleton 0x51)]
    []
    0

-- | Transactions where each may spend an output of one before it that
-- nothing spends yet, and a fee for each.
genFamily :: Gen [(Tx, Int64)]
genFamily = do
  n <- choose (1, 12)
  go n [] []
  where
    go :: Int -> [OutPoint] -> [(Tx, Int64)] -> Gen [(Tx, Int64)]
    go 0 _ acc = pure (reverse acc)
    go k free acc = do
      spent <- if null free then pure [] else frequency [(1, pure []), (2, (: []) <$> elements free)]
      fee <- choose (100, 50000)
      let t = txOf (length acc) spent
          free' = [OutPoint (txHash t) 0, OutPoint (txHash t) 1] <> filter (`notElem` spent) free
      go (k - 1) free' ((t, fee) : acc)

entry :: Tx -> Int64 -> NewEntry
entry t fee = NewEntry t fee 0 100 0 False 0 (LockPoints 0 0 Nothing)

-- | What a pool holds and counts: the ids in mining order, the totals and
-- the memory. Two pools of the same view answer alike.
view :: Pool -> ([TxHash], Int, Int64, Word64)
view p = (map (\(e :: Entry) -> e.txid) (entryAll p), poolSize p, totalFee p, dynamicMemoryUsage (settle p))

-- | The transactions added one by one.
addAll :: Pool -> [(Tx, Int64)] -> Pool
addAll = foldl (\p (t, fee) -> either (const p) snd (addUnchecked (entry t fee) p))

spec :: Spec
spec = describe "Invariants of the mempool of Bitcoin Core" $ do
  describe "the orders of FeeFrac, on positive sizes" $ do
    prop "compareByRatio is antisymmetric and transitive" $
      forAll ((,,) <$> genSized <*> genSized <*> genSized) $ \(a, b, c) ->
        compareByRatio a b === compare EQ (compareByRatio b a)
          .&&. (compareByRatio a b /= GT && compareByRatio b c /= GT ==> compareByRatio a c /= GT)
    prop "compareByRatioNegSize is a total order: only equal values are EQ" $
      forAll ((,,) <$> genSized <*> genSized <*> genSized) $ \(a, b, c) ->
        compareByRatioNegSize a b === compare EQ (compareByRatioNegSize b a)
          .&&. ((compareByRatioNegSize a b == EQ) === (a == b))
          .&&. (compareByRatioNegSize a b /= GT && compareByRatioNegSize b c /= GT ==> compareByRatioNegSize a c /= GT)
    prop "a sort by either order is in that order" $
      forAll (listOf genSized) $ \xs ->
        let sorted = sortByOrder compareByRatioNegSize xs
         in and (zipWith (\a b -> compareByRatioNegSize a b /= GT) sorted (drop 1 sorted))
              .&&. and (zipWith (\a b -> compareByRatio a b /= GT) sorted (drop 1 sorted))
    prop "the fee for a size is defined, and its two roundings are one apart at most" $
      forAll ((,) <$> genSized <*> choose (0, maxBound :: Int32)) $ \(f, at) ->
        let down = toInteger (evaluateFeeDown f at)
            up = toInteger (evaluateFeeUp f at)
            exact = toInteger f.fee * toInteger at
         in fits exact (toInteger f.size) ==>
              down * toInteger f.size <= exact
                .&&. exact <= up * toInteger f.size
                .&&. (up - down) `elem` [0, 1]
  describe "the positions of a BitSet" $ do
    prop "are between 0 and 63, ascending, as many as its bits" $ \(w :: Word64) ->
      let ps = BitSet.toList (BitSet.BitSet w)
       in all (\p -> p >= 0 && p < BitSet.capacity) ps
            .&&. ps === sort ps
            .&&. length ps === popCount w
            .&&. BitSet.fromList ps === BitSet.BitSet w
    prop "any position given is taken as one of the 64" $ \(i :: Int) (w :: Word64) ->
      let s = BitSet.insert i (BitSet.BitSet w)
       in all (\p -> p >= 0 && p < BitSet.capacity) (BitSet.toList s)
            .&&. BitSet.member i s
            .&&. not (BitSet.member i (BitSet.delete i s))
  describe "change sets" $ do
    prop "a change set given up leaves the pool as it was" $
      forAll ((,,) <$> genFamily <*> choose (0, 12) <*> arbitrary) $ \(family, cut, adding) ->
        case newPool defaultPoolOptions of
          Left e -> counterexample (show e) False
          Right empty ->
            let pool = addAll empty (take cut family)
                stage c (t, fee) = either (const c) snd (stageAddition (entry t fee) c)
                -- additions, or the removal of a transaction and its descendants
                change
                  | adding = foldl stage (openChangeSet pool) (drop cut family)
                  | otherwise =
                      foldl (flip stageRemoval) (openChangeSet pool) $
                        concat [descendants e pool | e <- take 1 (entryAll pool)]
                judged = fst (chunksForRbf (snd (checkLimits change)))
             in judged `seq` view (basePool change) === view pool
    prop "a change set applied is the pool that adding one by one gives" $
      forAll ((,) <$> genFamily <*> choose (0, 12)) $ \(family, cut) -> case newPool defaultPoolOptions of
        Left e -> counterexample (show e) False
        Right empty ->
          let pool = addAll empty (take cut family)
              rest = drop cut family
              stage c (t, fee) = either (const c) snd (stageAddition (entry t fee) c)
              change = foldl stage (openChangeSet pool) rest
              applied = fst (applyChangeSet change)
           in view applied === view (addAll pool rest)
                -- and the same again: a change set is a value
                .&&. view (fst (applyChangeSet change)) === view applied
  where
    fits n d = abs (n `div` d) < 2 ^ (62 :: Int)
    sortByOrder :: (a -> a -> Ordering) -> [a] -> [a]
    sortByOrder cmp = foldr insertBy' []
      where
        insertBy' x [] = [x]
        insertBy' x (y : ys)
          | cmp x y == GT = y : insertBy' x ys
          | otherwise = x : y : ys
