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
-- numbers modulo the prime.
--
-- = The arithmetic in C
--
-- A set of coins holds over a hundred million coins, and a program that
-- hashes them all from scratch does little else. The keystream and the
-- product modulo the prime are therefore a small kernel in C
-- (@cbits\/muhash.c@), compiled with the library, and the numerator and
-- the denominator are 384 bytes each, little-endian, as the kernel reads
-- them. An update allocates the 384 bytes of the new number and nothing
-- else; 'insertMany' and 'removeMany' allocate them once for each batch
-- of 256 items, and keep the number in the limbs of the kernel in
-- between. A batch is short, about half a millisecond, because the calls
-- are @unsafe@ in the sense of the FFI: while one runs, no garbage
-- collection can start on any core.
--
-- Before, the numbers were 'Integer's (GMP), and the keystream that of
-- crypton. A product of GMP alone is twice as fast as that of the kernel
-- (0.9 against 1.7 µs, measured in C), but the 'Integer' code allocated
-- around it: 3.3 kB for a product and its reduction, 2.7 kB for the
-- number of an item (keystream, conversion), against the 384 bytes of the
-- result now. On the release build, on a loaded machine, adding a coin
-- ('Haskoin.Validation.UtxoHash.addCoin', its bytes included) went from
-- 4.5 µs and 6.5 kB to 4 µs and 2 kB, and to 3.7 µs and 1 kB in the list
-- of a block ('insertMany'). Calling GMP from C would tie the library to
-- the GMP backend of GHC's bignum, which a build need not use.
--
-- The rare operations stay on 'Integer': the inverse of 'finalize', and
-- the reduction of a state read from bytes.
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
    insertMany,
    removeMany,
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
import Control.Monad (forM_)
import Crypto.Number.Serialize.LE qualified as LE
import Data.Bits (bit, shiftR, (.&.))
import Data.Binary (Binary (..))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short.Internal qualified as Short
import Data.Bytes.Get (getByteString)
import Data.Bytes.Put (putByteString)
import Data.Bytes.Serial (Serial (..))
import Data.Serialize (Serialize (..))
import Data.Word (Word8)
import Foreign.C.Types (CSize (..))
import Foreign.Ptr (Ptr, plusPtr)
import Haskoin.Crypto.Hash (Hash256 (..), sha256)
import Haskoin.Util.Helpers (encodeHex, integerToBS)

-- | The state of a MuHash3072: the hash of a multiset of byte strings, as a
-- fraction modulo 'muHashModulus' whose numerator holds the items added and
-- whose denominator holds those removed. Each is 384 bytes, little-endian,
-- below the prime.
--
-- 'Eq' compares the multisets, not the fractions: @a \/ b@ and @c \/ d@ are
-- equal when @a·d = b·c@ modulo the prime, as their digests are. The
-- 'Semigroup' is the union of two multisets (@operator*=@ of the node), and
-- 'mempty' the empty one.
data MuHash = MuHash !ByteString !ByteString

instance Eq MuHash where
  MuHash a b == MuHash c d = mulNum a d == mulNum b c

instance Show MuHash where
  showsPrec _ m = showString "MuHash " . shows (encodeHex (bytesOf m))

instance NFData MuHash where
  rnf (MuHash a b) = a `seq` b `seq` ()

instance Semigroup MuHash where
  MuHash a b <> MuHash c d = MuHash (mulNum a c) (mulNum b d)

instance Monoid MuHash where
  mempty = emptyMuHash

instance Serial MuHash where
  serialize = putByteString . bytesOf
  deserialize = do
    n <- getByteString byteSize
    d <- getByteString byteSize
    return (MuHash (reduceBytes n) (reduceBytes d))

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

-- | The number one, in 384 bytes.
one :: ByteString
one = B.cons 1 (B.replicate (byteSize - 1) 0)

-- | The hash of the empty multiset (the fraction 1 \/ 1).
emptyMuHash :: MuHash
emptyMuHash = MuHash one one

-- | The hash of a multiset of one item (@MuHash3072(span)@ of the node).
muHashOf :: ByteString -> MuHash
muHashOf item = MuHash (mulItems one [item]) one

-- | Add an item to the multiset (@Insert@): one multiplication.
insert :: ByteString -> MuHash -> MuHash
insert item (MuHash n d) = MuHash (mulItems n [item]) d

-- | Remove an item from the multiset (@Remove@): one multiplication. An
-- item that was never added is removed all the same: the state is then
-- the hash of no multiset, and comes back to one when the item is added.
remove :: ByteString -> MuHash -> MuHash
remove item (MuHash n d) = MuHash n (mulItems d [item])

-- | Add items to the multiset: the same as 'insert' of each, in one call
-- of the kernel for each batch of 256 items, which allocates the new
-- numerator once for the batch. For the coins of a block, or a chunk of a
-- set being loaded.
insertMany :: [ByteString] -> MuHash -> MuHash
insertMany items (MuHash n d) = MuHash (mulItems n items) d

-- | Remove items from the multiset: the same as 'remove' of each, in one
-- call of the kernel for each batch of 256 items.
removeMany :: [ByteString] -> MuHash -> MuHash
removeMany items (MuHash n d) = MuHash n (mulItems d items)

-- | The first multiset less the second (@operator\/=@ of the node).
divide :: MuHash -> MuHash -> MuHash
divide (MuHash a b) (MuHash c d) = MuHash (mulNum a d) (mulNum b c)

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
muHashFraction (MuHash n d) = muHashReduce (fromLE n * inverseMod (fromLE d))

-- | The number of an item (@ToNum3072@): the ChaCha20 keystream of 384
-- bytes keyed by the SHA-256 digest of the item, with a nonce and a block
-- counter of zero, read as a little-endian number. The number is reduced
-- modulo the prime, which changes it with a chance of one in 2^3050.
muHashElement :: ByteString -> Integer
muHashElement item = fromLE (mulItems one [item])

-- | The product of two numbers modulo the prime, by the kernel.
mulNum :: ByteString -> ByteString -> ByteString
mulNum a b =
  BA.allocAndFreeze byteSize $ \out ->
    BA.withByteArray a $ \pa ->
      BA.withByteArray b $ \pb ->
        c_muhash_mul out pa pb

-- | A number times the numbers of items, modulo the prime, by the kernel,
-- 'kernelBatch' items at a time.
mulItems :: ByteString -> [ByteString] -> ByteString
mulItems acc [] = acc
mulItems acc items =
  let (now, later) = splitAt kernelBatch items
      acc' = mulBatch acc now
   in acc' `seq` mulItems acc' later

-- | The most items in one call of the kernel: about half a millisecond of
-- work. A call is @unsafe@ in the sense of the FFI, and while it runs no
-- garbage collection can start, on any core: the whole list of a block in
-- one call (millions of coins in a block of Bitcoin Cash of 32 MB, two
-- microseconds each) would stop every thread of the program for seconds,
-- and lay all the digests in one buffer of 32 bytes per coin. A call per
-- item would cost a new number of 384 bytes for each.
kernelBatch :: Int
kernelBatch = 256

-- | A number times the numbers of a few items, modulo the prime, in one
-- call of the kernel: the digests of the items are laid end to end, and
-- the kernel derives the number of each from its digest and multiplies it
-- in.
mulBatch :: ByteString -> [ByteString] -> ByteString
mulBatch acc items =
  BA.allocAndFreeze byteSize $ \out ->
    BA.withByteArray acc $ \pa ->
      BA.withByteArray keys $ \pk ->
        c_muhash_mul_keys out pa pk (fromIntegral count)
  where
    count = length items
    keys :: ByteString
    keys = BA.allocAndFreeze (32 * count) $ \p ->
      forM_ (zip [0, 32 ..] items) $ \(at, item) ->
        Short.copyToPtr (sha256 item).get 0 (p `plusPtr` at) 32

-- The kernel of cbits/muhash.c. The calls are unsafe in the sense of the
-- FFI only: each is at most half a millisecond of arithmetic ('kernelBatch')
-- that never calls back into Haskell nor blocks, for which a safe call
-- would cost more than the work.

foreign import ccall unsafe "haskoin_muhash_mul"
  c_muhash_mul :: Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> IO ()

foreign import ccall unsafe "haskoin_muhash_mul_keys"
  c_muhash_mul_keys :: Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> CSize -> IO ()

-- | 384 bytes read from a state, reduced modulo the prime.
reduceBytes :: ByteString -> ByteString
reduceBytes = toLE . (`mod` muHashModulus) . fromLE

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
bytesOf (MuHash n d) = n <> d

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
