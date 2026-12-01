
-- |
-- Module      : Haskoin.Validation.Amount
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Amounts of coins as both reference nodes check them: @MAX_MONEY@ and
-- @MoneyRange@ of @consensus\/amount.h@, the reading of the value of an
-- output as a signed 64-bit number, and the one conversion of a checked
-- amount back to the 'Word64' of a transaction.
--
-- = Why a module of its own
--
-- The rules of transactions and blocks add amounts as 'Integer', which
-- cannot overflow, and check the sums against 'moneyRange' where the node
-- checks them. What comes out is a fee, of a transaction or of a block,
-- stored as a 'Word64'. Converting an 'Integer' to a 'Word64' wraps around
-- silently when the number is negative or too large, so each such
-- conversion is only as good as the check before it. 'toMoney' joins the
-- two: it gives a 'Word64' only for an amount in range.
--
-- 'toMoney' returns an amount equal to its argument and between zero and
-- 'maxMoney'. Since 'maxMoney' is below 2^64, the conversion to 'Word64'
-- is exact: a fee that the rules return never wrapped around. A property
-- of the tests (@InvariantSpec@) checks both, on the whole 'Integer'
-- domain and at each bound. In 'signedAmount' a value of @2^63@ or more is
-- negative, as in the node.
--
-- The result stays a plain 'Word64', not a type of money that only this
-- module could build: the fees it makes are fields of public results
-- ('Word64', as in a transaction), so such a type would be unwrapped at
-- once, at each of the four places that call 'toMoney'.
module Haskoin.Validation.Amount
  ( maxMoney,
    moneyRange,
    signedAmount,
    toMoney,
  )
where

import Data.Int (Int64)
import Data.Word (Word64)

-- | @MAX_MONEY@: 21 million coins, in satoshis. No amount above it is
-- valid. It is a check of sanity, not the supply of coins.
maxMoney :: Integer
maxMoney = 2100000000000000

-- | @MoneyRange@: from zero to 'maxMoney'.
moneyRange :: Integer -> Bool
moneyRange v = v >= 0 && v <= maxMoney

-- | The value of an output as the node reads it: the 'Word64' of the
-- transaction taken as an @int64_t@, so that @0xffffffffffffffff@ is -1.
signedAmount :: Word64 -> Integer
signedAmount w = toInteger (fromIntegral w :: Int64)

-- | An amount in 'moneyRange' as a 'Word64', or 'Nothing' when it is out
-- of range. Use it for every amount that the rules give back as a
-- 'Word64', in place of 'fromInteger' after a check.
toMoney :: Integer -> Maybe Word64
toMoney n
  | moneyRange n = Just (fromInteger n)
  | otherwise = Nothing
