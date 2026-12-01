{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- A fee together with the size it was paid for, as Bitcoin Core 32.1 keeps
-- them in @util\/feefrac.h@ and @util\/feefrac.cpp@. The mempool compares
-- fee rates all the time: of transactions, of chunks, of whole diagrams. A
-- fee rate as a rounded number of satoshi for each kilobyte loses the
-- order of two close rates, and a floating point number loses it for large
-- fees. So the node keeps the two integers and compares two rates by cross
-- multiplication, which is exact. This module does the same, with the
-- widths of the node: a fee of 64 bits and a size of 32 bits, both signed,
-- and products of 96 bits.
--
-- A t'FeeFrac' has no 'Ord' instance, on purpose, as in the node: the
-- natural order of the rates is not total (@1\/2@ and @2\/4@ are different
-- values of the same rate). Pick 'compareByRatio', which takes them for
-- equal, or 'compareByRatioNegSize', which is total and puts the larger
-- size first among equal rates.
--
-- The sums and differences wrap as the integers of the node do. The node
-- asks its callers to stay below @2^63@ satoshi and @2^31@ in size; nothing
-- here checks it.
module Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
  ( -- * Fee and size
    FeeFrac (..),
    emptyFeeFrac,
    isEmptyFeeFrac,
    addFeeFrac,
    subFeeFrac,

    -- * Orders
    compareByRatio,
    compareByRatioNegSize,
    ratioLT,
    ratioGT,
    ratioEQ,

    -- * The fee for a size
    evaluateFeeDown,
    evaluateFeeUp,

    -- * Diagrams
    compareChunks,

    -- * The arithmetic of the node, for its tests
    mul,
    divRound,
    mulFallback,
    divFallback,
  )
where

import Control.DeepSeq (NFData (..))
import Data.Bits (shiftL, shiftR)
import Data.Int (Int32, Int64)
import Data.Word (Word32, Word64)

-- | @FeeFrac@: a fee in satoshi and the size it is for. The unit of the
-- size is that of the caller: the mempool uses weight units inside the
-- transaction graph and virtual bytes for fee rates shown to users. The
-- size is zero only when the fee is zero too.
data FeeFrac = FeeFrac
  { fee :: {-# UNPACK #-} !Int64,
    size :: {-# UNPACK #-} !Int32
  }
  deriving (Eq, Show, Read)

instance NFData FeeFrac where
  rnf (FeeFrac _ _) = ()

-- | The default @FeeFrac@: no fee and no size. It has no rate.
emptyFeeFrac :: FeeFrac
emptyFeeFrac = FeeFrac 0 0

-- | @FeeFrac::IsEmpty@: whether the size is zero.
isEmptyFeeFrac :: FeeFrac -> Bool
isEmptyFeeFrac f = f.size == 0

-- | @operator+@: the sum of the fees and of the sizes.
addFeeFrac :: FeeFrac -> FeeFrac -> FeeFrac
addFeeFrac a b = FeeFrac (a.fee + b.fee) (a.size + b.size)
{-# INLINE addFeeFrac #-}

-- | @operator-@: the difference of the fees and of the sizes.
subFeeFrac :: FeeFrac -> FeeFrac -> FeeFrac
subFeeFrac a b = FeeFrac (a.fee - b.fee) (a.size - b.size)
{-# INLINE subFeeFrac #-}

-- | Compares @fa * sb@ with @fb * sa@, exactly. Fees under @2^31@ satoshi
-- take products of 64 bits; the others go through 'Integer'.
crossCompare :: Int64 -> Int32 -> Int64 -> Int32 -> Ordering
crossCompare fa sb fb sa
  | small fa && small fb = compare (fa * fromIntegral sb) (fb * fromIntegral sa)
  | otherwise = compare (mul fa sb) (mul fb sa)
  where
    small x = x > -0x80000000 && x < 0x80000000
{-# INLINE crossCompare #-}

-- | The order of @ByRatio@: by fee rate alone. Two values of the same rate
-- and different sizes are 'EQ'. An empty value is 'EQ' to everything, as
-- in the node, whose callers avoid it.
compareByRatio :: FeeFrac -> FeeFrac -> Ordering
compareByRatio a b = crossCompare a.fee b.size b.fee a.size
{-# INLINE compareByRatio #-}

-- | Whether the first rate is strictly lower (@ByRatio@, @operator<@).
ratioLT :: FeeFrac -> FeeFrac -> Bool
ratioLT a b = compareByRatio a b == LT
{-# INLINE ratioLT #-}

-- | Whether the first rate is strictly higher (@ByRatio@, @operator>@).
ratioGT :: FeeFrac -> FeeFrac -> Bool
ratioGT a b = compareByRatio a b == GT
{-# INLINE ratioGT #-}

-- | Whether the rates are equal (@ByRatio@, @operator==@).
ratioEQ :: FeeFrac -> FeeFrac -> Bool
ratioEQ a b = compareByRatio a b == EQ
{-# INLINE ratioEQ #-}

-- | The order of @ByRatioNegSize@: by fee rate, then the larger size first.
-- It is total on values with a size, and the empty value sorts last.
compareByRatioNegSize :: FeeFrac -> FeeFrac -> Ordering
compareByRatioNegSize a b =
  case compareByRatio a b of
    EQ -> compare b.size a.size
    o -> o
{-# INLINE compareByRatioNegSize #-}

-- | @FeeFrac::Mul@: the product of a fee and a size, which needs 96 bits.
mul :: Int64 -> Int32 -> Integer
mul a b = toInteger a * toInteger b

-- | @FeeFrac::Div@: a product of 'mul' divided by a strictly positive
-- size, rounded down ('True') or up ('False'), and cut to 64 bits as the
-- cast of the node does.
divRound :: Integer -> Int32 -> Bool -> Int64
divRound n d roundDown
  | d <= 0 = 0
  | otherwise = fromInteger (q + correction)
  where
    (q, m) = n `quotRem` toInteger d
    correction
      | roundDown = if m < 0 then -1 else 0
      | otherwise = if m > 0 then 1 else 0

-- | @FeeFrac::MulFallback@: the same product without a type of 128 bits,
-- as a pair that orders as the product does. The node keeps it for the
-- platforms that need it, and tests it against 'mul' everywhere.
mulFallback :: Int64 -> Int32 -> (Int64, Word32)
mulFallback a b = (high + (low `shiftR` 32), fromIntegral low)
  where
    low = fromIntegral (fromIntegral a :: Word32) * fromIntegral b :: Int64
    high = (a `shiftR` 32) * fromIntegral b

-- | @FeeFrac::DivFallback@: the division of 'divRound' on the pair of
-- 'mulFallback'.
divFallback :: (Int64, Word32) -> Int32 -> Bool -> Int64
divFallback (nHigh, nLow) d roundDown
  | d <= 0 = 0
  | otherwise = (quotHigh `shiftL` 32) + quotLow + correction
  where
    d' = fromIntegral d :: Int64
    quotHigh = nHigh `quot` d'
    low = ((nHigh `rem` d') `shiftL` 32) + fromIntegral nLow
    quotLow = low `quot` d'
    modLow = low `rem` d'
    correction = (if modLow > 0 then 1 else 0) - (if modLow /= 0 && roundDown then 1 else 0)

-- | @FeeFrac::EvaluateFee@.
evaluateFee :: Bool -> FeeFrac -> Int32 -> Int64
evaluateFee roundDown f atSize
  | f.size <= 0 = 0
  | f.fee >= 0 && f.fee < 0x200000000 =
      let n = (fromIntegral f.fee :: Word64) * fromIntegral atSize
          d = fromIntegral (fromIntegral f.size :: Word32) :: Word64
       in fromIntegral (if roundDown then n `quot` d else (n + d - 1) `quot` d)
  | otherwise = divRound (mul f.fee atSize) f.size roundDown

-- | @FeeFrac::EvaluateFeeDown@: the fee at this rate for a size, rounded
-- towards negative infinity. The size of the value must be positive (zero
-- is returned otherwise, where the node has undefined behaviour) and the
-- size asked for must not be negative.
evaluateFeeDown :: FeeFrac -> Int32 -> Int64
evaluateFeeDown = evaluateFee True

-- | @FeeFrac::EvaluateFeeUp@: the same, rounded towards positive infinity.
evaluateFeeUp :: FeeFrac -> Int32 -> Int64
evaluateFeeUp = evaluateFee False

-- | @CompareChunks@ of @util\/feefrac.cpp@: compares the fee rate diagrams
-- of two lists of chunks, each sorted from the best rate to the worst.
--
-- The diagram of a list starts at no size and no fee, has one point for
-- each chunk at the size and the fee of all chunks up to it, and goes on
-- flat after the last. The answer is 'Just' 'GT' when the first diagram is
-- nowhere under the second and somewhere over it, 'Just' 'LT' for the
-- reverse, 'Just' 'EQ' when they are the same line, and 'Nothing' when each
-- is over the other somewhere (@std::partial_ordering::unordered@).
-- Replacement by fee asks for 'Just' 'GT' between the mempool after and
-- before.
compareChunks :: [FeeFrac] -> [FeeFrac] -> Maybe Ordering
compareChunks = go emptyFeeFrac emptyFeeFrac False False
  where
    -- acc0, acc1: the last point passed on each diagram.
    -- b0, b1: whether each diagram was strictly over the other somewhere.
    go acc0 acc1 b0 b1 c0 c1 =
      case (c0, c1) of
        ([], []) -> Just (compare b0 b1)
        (p : ps, []) ->
          -- Only the first has points left: the other goes on flat.
          let point = addFeeFrac p acc0
              cmp = compareByRatio (subFeeFrac point acc1) (FeeFrac 0 1)
           in continue0 point acc1 (b0 || cmp == GT) (b1 || cmp == LT) ps []
        ([], p : ps) ->
          let point = addFeeFrac p acc1
              cmp = compareByRatio (subFeeFrac point acc0) (FeeFrac 0 1)
           in continue1 acc0 point (b0 || cmp == LT) (b1 || cmp == GT) [] ps
        (p0 : ps0, p1 : ps1) ->
          let next0 = addFeeFrac p0 acc0
              next1 = addFeeFrac p1 acc1
           in if next0.size > next1.size
                then
                  -- The next point P is on the second diagram; A and B are
                  -- the points around it on the first.
                  let cmp = compareByRatio (subFeeFrac next1 acc0) (subFeeFrac next0 acc0)
                   in continue1 acc0 next1 (b0 || cmp == LT) (b1 || cmp == GT) c0 ps1
                else
                  let cmp = compareByRatio (subFeeFrac next0 acc1) (subFeeFrac next1 acc1)
                      b0' = b0 || cmp == GT
                      b1' = b1 || cmp == LT
                   in if next1.size == next0.size
                        then
                          -- Both points are at the same size: pass both.
                          if b0' && b1' then Nothing else go next0 next1 b0' b1' ps0 ps1
                        else continue0 next0 acc1 b0' b1' ps0 c1
    continue0 acc0 acc1 b0 b1 c0 c1
      | b0 && b1 = Nothing
      | otherwise = go acc0 acc1 b0 b1 c0 c1
    continue1 = continue0
