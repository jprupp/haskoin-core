{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE RequiredTypeArguments #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeOperators #-}
-- The constraint @n <= 2147483647@ of 'idx' is its whole purpose, a check
-- made by the compiler, but the body never needs its evidence, so GHC calls
-- it redundant. This module holds nothing else, so that the warning stays on
-- everywhere else.
{-# OPTIONS_GHC -Wno-redundant-constraints #-}

-- |
-- Module      : Haskoin.Crypto.Keys.Extended.PathIndex
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The index of a step of a BIP-32 derivation path, which cannot be out of
-- range. The module is hidden: "Haskoin.Crypto.Keys.Extended" exports the
-- type without its constructor, and the generators of
-- "Haskoin.Util.Arbitrary.Keys" use the constructor.
module Haskoin.Crypto.Keys.Extended.PathIndex
  ( KeyIndex,
    PathIndex (..),
    idx,
    pathIndex,
    fromPathIndex,
    splitKeyIndex,
    hardKeyIndex,
  )
where

import Control.DeepSeq (NFData)
import Data.Bits (clearBit, setBit, testBit)
import Data.Hashable (Hashable)
import Data.Proxy (Proxy (..))
import Data.Word (Word32)
import GHC.TypeNats (KnownNat, natVal, type (<=))
import Text.Read
  ( Lexeme (Ident, Number),
    Read (readPrec),
    lexP,
    parens,
    pfail,
    prec,
    step,
  )
import Text.Read.Lex (numberToInteger)

-- | A BIP-32 child number: all 32 bits, with the hard bit (2^31) set for a
-- hardened child. It is what an extended key holds in its field @index@,
-- what the binary form of a key and of a path writes, and what @pathToList@
-- gives and @listToPath@ takes. Every value is valid, so a function that
-- reads one from outside has nothing to refuse.
--
-- The index of one step of a path, below 2^31 and without the hard bit, is a
-- t'PathIndex': a path step says whether it is hardened apart from its index.
type KeyIndex = Word32

-- | The index of a step of a derivation path: 0 to 2^31 - 1, without the hard
-- bit. Whether the step is hardened is said apart, by the step: @(:|)@
-- for a hardened step and @(:\/)@ for a soft one, so @m\/44'\/0@ is
-- @Deriv :| idx 44 :\/ idx 0@.
--
-- The constructor is not exported, so a value of this type is always in
-- range, and the functions that take one (the path builders, the
-- derivations of one step, @cycleIndex@) have no index to refuse. There are
-- three ways to get one:
--
-- * 'idx' for a constant, checked by the compiler: @idx 44@.
--
-- * 'pathIndex' for a number known at run time, with 'Nothing' when it is
--   2^31 or more.
--
-- * 'splitKeyIndex' for a 'KeyIndex', such as the field @index@ of an
--   extended key, which holds the hard bit apart.
--
-- 'fromPathIndex' gives the number back.
--
-- There is no 'Num' instance, on purpose. A bare literal such as @44@ of a
-- type of one's own goes through 'fromInteger' at run time, so the compiler
-- cannot check it: an index of 2^31 or more would have to throw, or wrap
-- around. A wrapped index is the worse of the two, as it silently names
-- another key, and a hardened index written with its hard bit, such as
-- @0x8000002c@ for @44'@, is an easy mistake to make. Without 'Num', every
-- constant goes through 'idx' and every run-time value through 'pathIndex',
-- and nothing throws. There is no 'Enum' instance either, whose 'succ' and
-- 'toEnum' throw.
--
-- 'Show' writes @idx 44@ and 'Read' reads it back, refusing an index out of
-- range.
newtype PathIndex = PathIndex Word32
  deriving stock (Eq, Ord)
  deriving newtype (NFData, Hashable)

-- | 0 to 2^31 - 1.
instance Bounded PathIndex where
  minBound = PathIndex 0
  maxBound = PathIndex 0x7fffffff

instance Show PathIndex where
  showsPrec d (PathIndex i) =
    showParen (d > 10) $ showString "idx " . shows i

instance Read PathIndex where
  readPrec = parens . prec 10 $ do
    Ident "idx" <- lexP
    Number n <- step lexP
    maybe pfail return $ do
      i <- numberToInteger n
      if i >= 0 && i < 0x80000000
        then Just (PathIndex (fromInteger i))
        else Nothing

-- | A constant index, checked by the compiler. The index is a type-level
-- number, given as a required type argument, so a call reads as a function
-- call with a literal:
--
-- > m :| idx 44 :| idx 0 :| idx 0 :/ idx 0 :/ idx 7
--
-- An index of 2^31 or more does not compile. GHC 9.12 says, for @idx
-- 2147483648@:
--
-- > • Cannot satisfy: 2147483648 <= 2147483647
-- > • In the expression: idx 2147483648
--
-- The caller needs no language extension, only GHC 9.10 or later, the
-- first to have required type arguments. The literal must be a literal or
-- a type-level number: a variable of the program is a value, not a type,
-- and goes through 'pathIndex'.
--
-- A program compiled with @-fdefer-type-errors@ gets no error at run time
-- for an index out of range: the check has no evidence that the result
-- needs. Do not build a program with that flag.
idx :: forall n -> (KnownNat n, n <= 2147483647) => PathIndex
idx n = PathIndex (fromIntegral (natVal (Proxy :: Proxy n)))

-- | An index known at run time, such as one read from a user or from a
-- file: 'Nothing' for 2^31 or more. A hardened index is given without its
-- hard bit: use 'splitKeyIndex' for a number that may hold it.
pathIndex :: Word32 -> Maybe PathIndex
pathIndex i
  | i < 0x80000000 = Just (PathIndex i)
  | otherwise = Nothing

-- | The number of an index, below 2^31.
fromPathIndex :: PathIndex -> Word32
fromPathIndex (PathIndex i) = i

-- | A child number split into whether it is hardened, its hard bit, and the
-- index without that bit. Every child number has one, so this never fails.
splitKeyIndex :: KeyIndex -> (Bool, PathIndex)
splitKeyIndex i = (testBit i 31, PathIndex (clearBit i 31))

-- | The child number of the hardened child at an index: the index with the
-- hard bit set.
hardKeyIndex :: PathIndex -> KeyIndex
hardKeyIndex (PathIndex i) = setBit i 31
