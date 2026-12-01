{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Crypto.MuHash
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- MuHash3072, the multiset hash of Bitcoin Core (@crypto\/muhash.cpp@), with
-- which its @gettxoutsetinfo muhash@ sums up the set of unspent outputs.
--
-- = A hash of a multiset
--
-- An ordinary hash digests a sequence: change the order and the digest
-- changes. A multiset hash digests a bag of items, in no order, and can be
-- updated one item at a time: add an item, remove an item, in any order,
-- and the same bag always gives the same digest. That is what a set of
-- coins needs. A block adds some coins and removes others; the hash of the
-- set after the block is the hash before it, updated with those coins
-- only, at a cost that grows with the block and not with the set.
--
-- MuHash3072 maps each item to a number modulo the prime
-- \(p = 2^{3072} - 1103717\) and takes their product: a product does not
-- care about the order of its factors, and removing an item divides by its
-- number. The number of an item is the ChaCha20 keystream of 384 bytes
-- whose key is the SHA-256 digest of the item, read as a little-endian
-- number. Finding two bags with the same product is believed to be as hard
-- as a discrete logarithm in that group.
--
-- = Cheap updates, one inverse at the end
--
-- A division modulo @p@ costs a modular inverse, a hundred times a
-- multiplication. As in the node, the state is a fraction: 'insert'
-- multiplies the numerator, 'remove' multiplies the denominator, and
-- 'finalize' alone computes the one inverse. Each update is one SHA-256,
-- one ChaCha20 keystream of six blocks and one multiplication of 3072-bit
-- numbers, which 'Integer' (GMP) does well enough: there is no need for
-- the limbs of the node.
--
-- Nothing here is secret: the items are public coins. The code makes no
-- attempt to run in constant time.
--
-- = The state as the node stores it
--
-- A state can be kept and resumed: 'Serial' writes it as the node writes
-- its @MuHash3072@ (in its index of coin statistics): the numerator and
-- then the denominator, each as 384 bytes, little-endian. A numerator or
-- denominator read from bytes may be @p@ or more, as in the node; it is
-- reduced modulo @p@.
module Haskoin.Crypto.MuHash
  ( -- * The state
    MuHash,
    emptyMuHash,
    muHashOf,
    insert,
    remove,
    divide,
    finalize,

    -- * Parts
    muHashModulus,
    muHashReduce,
    muHashElement,
    muHashFraction,
  )
where

import Control.DeepSeq (NFData (..))
import Crypto.Cipher.ChaCha qualified as ChaCha
import Crypto.Number.Serialize.LE qualified as LE
import Data.Bits (bit, shiftR, (.&.))
import Data.Binary (Binary (..))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (getByteString)
import Data.Bytes.Put (putByteString)
import Data.Bytes.Serial (Serial (..))
import Data.ByteString.Short (fromShort)
import Data.Serialize (Serialize (..))
import Haskoin.Crypto.Hash (Hash256 (..), sha256)
import Haskoin.Util.Helpers (encodeHex, integerToBS)

-- | The state of a MuHash3072: the hash of a multiset of byte strings, as a
-- fraction modulo 'muHashModulus' whose numerator holds the items added and
-- whose denominator holds those removed.
--
-- 'Eq' compares the multisets, not the fractions: @a \/ b@ and @c \/ d@ are
-- equal when @a·d = b·c@ modulo the prime, as their digests are. The
-- 'Semigroup' is the union of two multisets (@operator*=@ of the node), and
-- 'mempty' the empty one.
data MuHash = MuHash !Integer !Integer

instance Eq MuHash where
  MuHash a b == MuHash c d = (a * d - b * c) `mod` muHashModulus == 0

instance Show MuHash where
  showsPrec _ m = showString "MuHash " . shows (encodeHex (bytesOf m))

instance NFData MuHash where
  rnf (MuHash a b) = a `seq` b `seq` ()

instance Semigroup MuHash where
  MuHash a b <> MuHash c d = MuHash (mulMod a c) (mulMod b d)

instance Monoid MuHash where
  mempty = emptyMuHash

instance Serial MuHash where
  serialize = putByteString . bytesOf
  deserialize = do
    n <- getByteString byteSize
    d <- getByteString byteSize
    return (MuHash (fromLE n `mod` muHashModulus) (fromLE d `mod` muHashModulus))

instance Binary MuHash where
  put = serialize
  get = deserialize

instance Serialize MuHash where
  put = serialize
  get = deserialize

-- | The prime of MuHash3072: \(2^{3072} - 1103717\), the largest prime
-- below \(2^{3072}\).
muHashModulus :: Integer
muHashModulus = bit 3072 - muHashOffset

-- | Bytes of a number of 3072 bits.
byteSize :: Int
byteSize = 384

-- | The hash of the empty multiset (the fraction 1 \/ 1).
emptyMuHash :: MuHash
emptyMuHash = MuHash 1 1

-- | The hash of a multiset of one item (@MuHash3072(span)@ of the node).
muHashOf :: ByteString -> MuHash
muHashOf item = MuHash (muHashElement item) 1

-- | Add an item to the multiset (@Insert@): one multiplication.
insert :: ByteString -> MuHash -> MuHash
insert item (MuHash n d) = MuHash (mulMod n (muHashElement item)) d

-- | Remove an item from the multiset (@Remove@): one multiplication. An
-- item that was never added is removed all the same: the state is then
-- the hash of no multiset, and comes back to one when the item is added.
remove :: ByteString -> MuHash -> MuHash
remove item (MuHash n d) = MuHash n (mulMod d (muHashElement item))

-- | The first multiset less the second (@operator\/=@ of the node).
divide :: MuHash -> MuHash -> MuHash
divide (MuHash a b) (MuHash c d) = MuHash (mulMod a d) (mulMod b c)

-- | The digest of the multiset (@Finalize@): the numerator divided by the
-- denominator modulo the prime, as 384 bytes little-endian, hashed with
-- SHA-256. The digest is in the order of the bytes of SHA-256; the node
-- prints it reversed, as it prints every @uint256@.
finalize :: MuHash -> Hash256
finalize m = sha256 (toLE (muHashFraction m))

-- | The value of the fraction modulo the prime, between 0 and the prime
-- less one. A denominator that is a multiple of the prime has no inverse;
-- it would take an item whose number is zero, which nobody can find, and
-- it gives zero here.
muHashFraction :: MuHash -> Integer
muHashFraction (MuHash n d) = mulMod n (inverseMod d)

-- | The number of an item (@ToNum3072@): the ChaCha20 keystream of 384
-- bytes keyed by the SHA-256 digest of the item, with a nonce and a block
-- counter of zero, read as a little-endian number. The number is reduced
-- modulo the prime, which changes it with a chance of one in 2^3050.
muHashElement :: ByteString -> Integer
muHashElement item = muHashReduce (fromLE stream)
  where
    key = fromShort (sha256 item).get
    (stream, _) = ChaCha.generate (ChaCha.initialize 20 key (B.replicate 12 0)) byteSize :: (ByteString, ChaCha.State)

-- | The product modulo the prime, of two numbers of at least zero.
mulMod :: Integer -> Integer -> Integer
mulMod a b = muHashReduce (a * b)

-- | A number of at least zero modulo the prime ('mod' for a number of
-- at least zero), without a division: since
-- \(2^{3072} \equiv 1103717 \pmod p\), the bits above the 3072nd, times
-- 1103717 (@MAX_PRIME_DIFF@ of @crypto\/muhash.cpp@), are added to the bits
-- below, as @Num3072::Multiply@ of the node folds its high limbs. Each
-- step of the recursion is on a smaller number of at least zero (the high
-- part times 1103717 is less than the high part times 2^3072), and the
-- last subtraction is enough since \(2^{3072} < 2p\). It costs about half
-- of 'mod' on a product.
muHashReduce :: Integer -> Integer
muHashReduce x
  | x < muHashModulus = x
  | x < bound = x - muHashModulus
  | otherwise = muHashReduce ((x `shiftR` 3072) * muHashOffset + (x .&. (bound - 1)))
  where
    bound = bit 3072

-- | The prime is 2^3072 less this.
muHashOffset :: Integer
muHashOffset = 1103717

-- | The inverse modulo the prime, by the extended algorithm of Euclid; zero
-- for a multiple of the prime.
inverseMod :: Integer -> Integer
inverseMod a = go muHashModulus (a `mod` muHashModulus) 0 1
  where
    -- r1 > r2 >= 0, and r2 decreases at each step
    go :: Integer -> Integer -> Integer -> Integer -> Integer
    go r1 r2 t1 t2
      | r2 == 0 = if r1 == 1 then t1 `mod` muHashModulus else 0
      | otherwise =
          let (q, r) = r1 `quotRem` r2
           in go r2 r t2 (t1 - q * t2)

-- | The state as the node serializes it.
bytesOf :: MuHash -> ByteString
bytesOf (MuHash n d) = toLE n <> toLE d

-- | A number from its bytes, little-endian. The conversion of crypton
-- copies the bytes into the number at once: twenty times faster than a
-- conversion byte by byte, which took half of the time of 'insert'.
fromLE :: ByteString -> Integer
fromLE = LE.os2ip

-- | A number below 2^3072 as 384 bytes, little-endian.
toLE :: Integer -> ByteString
toLE x = B.reverse (B.replicate (byteSize - B.length be) 0 <> be)
  where
    be = integerToBS (fromInteger x)
