{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Feerate
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The fee rate of a transaction or package as Bitcoin Core 32.1 keeps it:
-- @CFeeRate@ of @policy\/feerate.h@, which since version 30 holds the fee
-- and the size as they are (a fraction, @FeePerVSize@), not a rounded
-- amount for each thousand bytes. Two rates compare as fractions, so that a
-- package of 1001 satoshis in 1000 bytes pays more than one of 1000: the
-- rules of replacement and of packages compare rates that way, and
-- @testmempoolaccept@ shows the rate rounded down to a thousand bytes
-- ('feePerK').
--
-- "Haskoin.Validation.BitcoinCore.Policy" has t'Haskoin.Validation.BitcoinCore.Policy.FeeRate',
-- a rate for each thousand bytes, which is what a setting of the node
-- (@-minrelaytxfee@) is.
module Haskoin.Validation.BitcoinCore.Mempool.Feerate
  ( Feerate (..),
    feerate,
    feerateOfKvB,
    feerateFee,
    feePerK,
    feerateString,
    formatMoney,
  )
where

import Data.Int (Int32, Int64)
import Data.Text (Text)
import Data.Text qualified as T
import Text.Printf (printf)

-- | @CFeeRate@: a fee in satoshi over a size in virtual bytes. A rate of
-- no size (0 over 0) is the empty rate, which the node makes of any size
-- not above zero.
data Feerate = Feerate {fee :: !Int64, size :: !Int32}
  deriving (Show)

-- | @CFeeRate(fee, virtual_bytes)@: the rate of a fee over a size; the
-- empty rate for a size not above zero. The size is cut to 32 bits, as the
-- node passes it.
feerate :: Int64 -> Int64 -> Feerate
feerate fee size
  | s > 0 = Feerate fee s
  | otherwise = Feerate 0 0
  where
    s = fromIntegral size :: Int32

-- | @CFeeRate(amount_per_kvb)@: a rate for each thousand virtual bytes.
feerateOfKvB :: Int64 -> Feerate
feerateOfKvB kvb = Feerate kvb 1000

-- | Compared as fractions, by the products of each fee with the other
-- size (@ByRatio@): two rates of the same ratio are equal whatever their
-- sizes, and the empty rate is equal to every rate, as in the node.
instance Eq Feerate where
  a == b = compare a b == EQ

instance Ord Feerate where
  compare a b = compare (toInteger a.fee * toInteger b.size) (toInteger b.fee * toInteger a.size)

-- | @CFeeRate::GetFee@: the fee at this rate for a size, rounded up; 0 for
-- the empty rate; -1 for a negative rate that rounds to zero.
feerateFee :: Feerate -> Int64 -> Int64
feerateFee r at
  | r.size <= 0 = 0
  | fee == 0 && at /= 0 && r.fee < 0 = -1
  | otherwise = fromInteger fee
  where
    fee = negate (negate (toInteger r.fee * toInteger at) `div` toInteger r.size)

-- | @CFeeRate::GetFeePerK@: the fee for a thousand virtual bytes, rounded
-- down (towards minus infinity).
feePerK :: Feerate -> Int64
feePerK r
  | r.size <= 0 = 0
  | otherwise = fromInteger ((toInteger r.fee * 1000) `div` toInteger r.size)

-- | @CFeeRate::ToString@: the rate in bitcoin for each thousand virtual
-- bytes, with eight decimals, as the debug messages of the node print it:
-- @0.00001000 BTC\/kvB@.
feerateString :: Feerate -> Text
feerateString r =
  T.pack (printf "%s%d.%08d BTC/kvB" sign (abs (k `quot` 100000000)) (abs (k `rem` 100000000)))
  where
    k = feePerK r
    sign = if k < 0 then "-" else "" :: String

-- | @FormatMoney@ of @util\/moneystr.cpp@: an amount in bitcoin, with the
-- zeros at the end of its eight decimals left out but two.
formatMoney :: Int64 -> Text
formatMoney n = sign <> T.pack (trim (printf "%d.%08d" q r))
  where
    q = abs (n `quot` 100000000)
    r = abs (n `rem` 100000000)
    sign = if n < 0 then "-" else ""
    -- drop zeros at the end while the character two places before is a
    -- digit, which keeps two decimals
    trim :: String -> String
    trim s = reverse (go (reverse s))
      where
        go (c : rest@(_ : d : _)) | c == '0' && d >= '0' && d <= '9' = go rest
        go other = other
