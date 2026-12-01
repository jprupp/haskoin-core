{-# LANGUAGE CPP #-}
#ifdef LIQUID
{-# OPTIONS_GHC -fplugin=LiquidHaskell #-}
#endif

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Stack
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The stacks of the interpreter of Bitcoin Cash: a list of items, top
-- first, that knows its own depth.
--
-- The interpreter needs the depth of its stacks after every opcode, for
-- the limit of 1000 items (@MAX_STACK_SIZE@), and to run @OP_DEPTH@,
-- @OP_PICK@, @OP_ROLL@ and @OP_CHECKMULTISIG@. Counting a list costs its
-- length, so the depth is kept next to the list. The danger of a count
-- kept by hand is that it drifts from the list: an opcode that pushes or
-- pops without updating it would make @OP_DEPTH@ push a wrong number and
-- the limit count wrong, a consensus failure that no type would catch.
--
-- Here the count and the list live in one abstract type, t'Stack', whose
-- constructor is not exported, and Liquid Haskell checks every function of
-- this module (see @doc\/validation\/liquid-haskell.md@). The refinement of
-- the constructor states that the count is the length of the list, so
-- every t'Stack' that the interpreter can hold has 'depth' equal to the
-- number of its items. Each function also states how it changes the
-- depth: 'push' adds one, 'pop' takes one, 'dropN' takes as many as it is
-- asked and the stack has.
--
-- The functions that read an item ('top', 'itemAt', 'peekN', 'pop',
-- 'removeAt') return 'Nothing' when the stack is too shallow, so that a
-- pop never fails at run time; the interpreter turns 'Nothing' into the
-- error the node gives at that point.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Stack
  ( Stack,
    empty,
    fromList,
    toList,
    depth,
    push,
    pop,
    top,
    dropN,
    peekN,
    itemAt,
    removeAt,
  )
where

import Data.ByteString (ByteString)

-- | Items, top first, and how many there are.
data Stack = Stack !Int ![ByteString]

{-@ data Stack = Stack {stackDepth :: Nat, stackItems :: {v : [ByteString] | len v == stackDepth}} @-}

-- | No items.
{-@ empty :: {s : Stack | stackDepth s == 0} @-}
empty :: Stack
empty = Stack 0 []

-- | A stack of items given top first.
{-@ fromList :: xs : [ByteString] -> {s : Stack | stackDepth s == len xs} @-}
fromList :: [ByteString] -> Stack
fromList xs = Stack (length xs) xs

-- | The items, top first.
{-@ toList :: s : Stack -> {v : [ByteString] | len v == stackDepth s} @-}
toList :: Stack -> [ByteString]
toList (Stack _ xs) = xs

-- | How many items there are, in constant time.
{-@ depth :: s : Stack -> {v : Nat | v == stackDepth s} @-}
depth :: Stack -> Int
depth (Stack d _) = d
{-# INLINE depth #-}

-- | Put an item on top.
{-@ push :: ByteString -> s : Stack -> {t : Stack | stackDepth t == stackDepth s + 1} @-}
push :: ByteString -> Stack -> Stack
push x (Stack d xs) = Stack (d + 1) (x : xs)
{-# INLINE push #-}

-- | Take the top item off, when there is one.
{-@ pop :: s : Stack -> Maybe (ByteString, {t : Stack | stackDepth t == stackDepth s - 1}) @-}
pop :: Stack -> Maybe (ByteString, Stack)
pop (Stack d xs) = case xs of
  x : rest -> Just (x, Stack (d - 1) rest)
  [] -> Nothing

-- | The top item, when there is one.
{-@ top :: Stack -> Maybe ByteString @-}
top :: Stack -> Maybe ByteString
top (Stack _ xs) = case xs of
  x : _ -> Just x
  [] -> Nothing

-- | Take the top @n@ items off, or all of them when there are fewer;
-- nothing when @n@ is not positive.
{-@ dropN :: n : Int -> s : Stack
          -> {t : Stack | stackDepth t == (if n <= 0 then stackDepth s
                                           else (if n >= stackDepth s then 0 else stackDepth s - n))} @-}
dropN :: Int -> Stack -> Stack
dropN n s@(Stack d xs)
  | n <= 0 = s
  | n >= d = empty
  | otherwise = Stack (d - n) (dropList n xs)

-- | 'drop', with the length it leaves.
{-@ dropList :: n : Nat -> {xs : [a] | n <= len xs} -> {v : [a] | len v == len xs - n} / [n] @-}
dropList :: Int -> [a] -> [a]
dropList n xs
  | n <= 0 = xs
  | otherwise = case xs of
      _ : rest -> dropList (n - 1) rest
      [] -> []

-- | The top @n@ items, top first, when there are at least @n@.
{-@ peekN :: Int -> Stack -> Maybe [ByteString] @-}
peekN :: Int -> Stack -> Maybe [ByteString]
peekN n (Stack d xs)
  | d < n = Nothing
  | otherwise = Just (take n xs)

-- | The item at a depth, 1 being the top, when there is one.
{-@ itemAt :: Int -> Stack -> Maybe ByteString @-}
itemAt :: Int -> Stack -> Maybe ByteString
itemAt i (Stack _ xs)
  | i < 1 = Nothing
  | otherwise = case drop (i - 1) xs of
      x : _ -> Just x
      [] -> Nothing

-- | Take out the item with @i@ items above it, as @OP_ROLL@ does, when
-- there is one: the item, and the stack without it.
{-@ removeAt :: Int -> s : Stack
             -> Maybe (ByteString, {t : Stack | stackDepth t == stackDepth s - 1}) @-}
removeAt :: Int -> Stack -> Maybe (ByteString, Stack)
removeAt i (Stack d xs)
  | i < 0 = Nothing
  | otherwise = case removeList i xs of
      Just (x, rest) -> Just (x, Stack (d - 1) rest)
      Nothing -> Nothing

-- | The element at a position of a list, and the list without it.
{-@ removeList :: i : Nat -> xs : [a] -> Maybe (a, {v : [a] | len v == len xs - 1}) / [i] @-}
removeList :: Int -> [a] -> Maybe (a, [a])
removeList i xs = case xs of
  [] -> Nothing
  x : rest
    | i <= 0 -> Just (x, rest)
    | otherwise -> case removeList (i - 1) rest of
        Just (y, ys) -> Just (y, x : ys)
        Nothing -> Nothing
