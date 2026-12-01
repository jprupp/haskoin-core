{-# LANGUAGE CPP #-}
{-# LANGUAGE ImportQualifiedPost #-}
-- GHC cannot see that the refinement of 'safeHead' leaves out the empty list,
-- and warns of the missing case. Liquid Haskell proves it unreachable, and
-- checks every pattern of this module with the flag @liquid@: a case written
-- for the empty list would hide what the example shows.
{-# OPTIONS_GHC -Wno-incomplete-patterns #-}
#ifdef LIQUID
{-# OPTIONS_GHC -fplugin=LiquidHaskell #-}
#endif

-- |
-- Module      : Haskoin.Util.Liquid
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- A few small functions whose safety Liquid Haskell proves when the library
-- is built with the flag @liquid@ (see @scripts\/liquid.sh@).
--
-- The refinements live in @{-\@ ... \@-}@ comments: an ordinary build ignores
-- them, so users and Stackage need neither Liquid Haskell nor z3. Built with
-- the flag, the plugin proves that no call can fail: 'safeHead' is never given
-- an empty list, 'byteAt' never reads past the end of its bytes, and each
-- function terminates. A call that the plugin cannot prove safe stops the
-- build, which is the point: the check runs at compile time, at no cost when
-- the program runs.
--
-- Each module asks for the check itself, with the pragma
-- @OPTIONS_GHC -fplugin=LiquidHaskell@ under @#ifdef LIQUID@, as this one
-- does; the flag defines @LIQUID@. The plugin then checks termination and
-- totality too. Most older modules of the library cannot be checked yet: the
-- plugin fails on fields of the same name in several records read with
-- @x.field@, and on a large type with a derived 'GHC.Generics.Generic'
-- instance it runs out of memory. A module is brought in by adding the pragma.
--
-- The module also serves as the reference for the syntax of the refinements
-- that work with this version of Liquid Haskell.
module Haskoin.Util.Liquid
  ( safeHead,
    byteAt,
    clampIndex,
    takeExactly,
  )
where

import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Word (Word8)

-- | The first element of a list that the plugin has proved not empty. No
-- case for the empty list is needed, and none can be reached.
{-@ safeHead :: {xs : [a] | len xs > 0} -> a @-}
safeHead :: [a] -> a
safeHead (x : _) = x

-- | The byte at a position that the plugin has proved inside the bytes.
{-@ byteAt :: bs : ByteString -> {i : Int | 0 <= i && i < bslen bs} -> Word8 @-}
byteAt :: ByteString -> Int -> Word8
byteAt = B.index

-- | A position brought inside the bytes, for callers that cannot prove one.
-- The result can be given to 'byteAt' with no further check.
{-@ clampIndex :: {bs : ByteString | bslen bs > 0} -> Int
               -> {i : Int | 0 <= i && i < bslen bs} @-}
clampIndex :: ByteString -> Int -> Int
clampIndex bs i
  | i < 0 = 0
  | i >= B.length bs = B.length bs - 1
  | otherwise = i

-- | The first @n@ bytes, or 'Nothing' when there are fewer. The refinement
-- of the result states its length, so a caller may index it up to @n - 1@.
{-@ takeExactly :: n : Nat -> ByteString
                -> Maybe {o : ByteString | bslen o == n} @-}
takeExactly :: Int -> ByteString -> Maybe ByteString
takeExactly n bs
  | B.length bs < n = Nothing
  | otherwise = Just (B.take n bs)
