{-# LANGUAGE ImportQualifiedPost #-}

-- |
-- Module      : Haskoin.Crypto.Hash.Kernel
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- SHA-256, and the double SHA-256 that gives the ids of Bitcoin, from the
-- SHA-256 kernel in C of this package, @cbits\/haskoin_sha256.c@.
--
-- = Why a kernel of its own
--
-- Bitcoin hashes nearly everything with SHA-256, most of it twice: the id of
-- every transaction and block header, every node of a Merkle tree, every
-- signature hash. The @crypton@ library, which the rest of this package uses
-- for its other hashes, has only a portable implementation of SHA-256 in C.
-- Most x86-64 processors made since 2017 or so (AMD Zen, Intel from Ice Lake
-- and the Atoms before it) have instructions that compute SHA-256, and with
-- them a hash takes a fifth of the time or less. The kernel has an
-- implementation with those instructions, one in plain C, and one with AVX2
-- that hashes eight messages at once for a processor without the SHA
-- instructions. It asks the processor once, at the first hash, which it can
-- run.
--
-- The instructions are used through a function attribute, not a compiler
-- flag: the same program runs on any x86-64 processor, and takes the
-- portable implementation where the instructions are missing. On any other
-- architecture only the portable implementation is compiled. An
-- implementation for the SHA instructions of 64-bit ARM would be the next
-- step, and is not written yet.
--
-- 'Haskoin.Crypto.Hash.sha256', 'Haskoin.Crypto.Hash.doubleSHA256' and
-- 'Haskoin.Crypto.Hash.doubleSHA256Pair' hash with this kernel, so most
-- programs never need this module. It is for a program that hashes in bulk
-- and wants the bytes, a message in pieces or many messages in one call, and
-- for the tests of each implementation.
--
-- = The C interface
--
-- haskoin-core installs the header @haskoin_sha256.h@ and its library
-- carries the symbols @haskoin_sha256_*@, so that the C code of another
-- package that depends on haskoin-core can include the header and call the
-- kernel without a binding of its own. The header documents each function.
--
-- = Foreign calls and the garbage collector
--
-- The calls are @unsafe@ for messages under 'largeMessage' bytes: they cost a
-- few nanoseconds, where a @safe@ call hands the capability of the thread
-- over and back, which costs more than hashing a short message. While an
-- @unsafe@ call runs, the garbage collector cannot start, and every other
-- thread that needs it waits. A message of 'largeMessage' bytes or more, a
-- piece of that size, or a batch of messages that make that many bytes in
-- all, is hashed with a @safe@ call, which lets them go on: the wait is then
-- at most the time of one 'largeMessage' (about 30 microseconds with the SHA
-- instructions, 200 without), whatever the size of the message.
--
-- A @safe@ call needs the memory of the message not to move while it runs.
-- The memory of a strict 'ByteString' never moves, and neither does that of
-- the types of the @memory@ package that 'Haskoin.Crypto.Hash.sha256' also
-- takes: they are pinned, or are copied to pinned memory for the call.
module Haskoin.Crypto.Hash.Kernel
  ( -- * Hashes
    sha256,
    doubleSha256,
    sha256Pieces,
    doubleSha256Pieces,

    -- * Many messages at once
    -- $many
    doubleSha256Many,
    doubleSha256Pairs,

    -- * In memory
    -- $memory
    sha256Into,
    doubleSha256Into,
    doubleSha256PairsInto,
    largeMessage,

    -- * Choosing the implementation, for tests
    -- $choosing
    Implementation,
    implementations,
    bestImplementation,
    bestBatchImplementation,
    sha256With,
    doubleSha256With,
    sha256PiecesWith,
    doubleSha256PiecesWith,
    doubleSha256ManyWith,
    doubleSha256PairsWith,
  )
where

import Control.Monad (when, zipWithM_)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Internal qualified as BI
import Data.ByteString.Unsafe (unsafeUseAsCStringLen)
import Data.Word (Word8)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Marshal.Alloc (allocaBytesAligned)
import Foreign.Marshal.Utils (fillBytes)
import Foreign.Ptr (Ptr, castPtr, nullPtr, plusPtr)
import Foreign.Storable (pokeByteOff, sizeOf)
import System.IO.Unsafe (unsafeDupablePerformIO)

-- $many
-- Many short messages that do not depend on each other, such as the
-- transactions of a block or the nodes of one level of a Merkle tree, can go
-- through the compression function of SHA-256 together. A processor without
-- the SHA instructions but with AVX2 hashes eight of them at once, one in
-- each lane of its 256-bit registers, three to four times as fast as one
-- after the other. With the SHA instructions one message at a time is faster
-- still, and these functions then hash each message in turn, in one foreign
-- call for all of them.

-- $memory
-- The hashes of memory that a program holds itself, for a binding that
-- builds its own results, as "Haskoin.Crypto.Hash" does: it writes each
-- digest into memory held for the call and copies it once into a
-- t'Data.ByteString.Short.ShortByteString'.

-- $choosing
-- The functions above use the fastest implementation this processor can
-- run, 'bestImplementation'. The ones below take the implementation, so that
-- a test checks each of them on the same machine. They cannot be misused: an
-- 'Implementation' can only be taken from 'implementations', which holds
-- only those this processor runs, and choosing one changes nothing for any
-- other call, as there is no setting to switch. Choosing the slower one is
-- the worst that ordinary code can do with them.
--
-- Nothing makes the functions above take a slower implementation: no
-- setting, no variable of the environment. A program always hashes with the
-- fastest code its processor runs, and the tests and benchmarks of the
-- others call them here, by name.

-- | The SHA-256 of a message.
sha256 :: ByteString -> ByteString
sha256 message = whole sha256Into message
{-# INLINE sha256 #-}

-- | The SHA-256 of the SHA-256 of a message, as Bitcoin hashes its
-- transactions and blocks. The bytes are in the order of the hash, which
-- is the reverse of the order in which ids are shown.
doubleSha256 :: ByteString -> ByteString
doubleSha256 message = whole doubleSha256Into message
{-# INLINE doubleSha256 #-}

-- | The SHA-256 of the pieces, one after the other, as one message, without
-- copying them together: the id of a SegWit transaction is the double hash
-- of three ranges of its bytes, the version, the inputs and outputs, and the
-- lock time.
sha256Pieces :: [ByteString] -> ByteString
sha256Pieces = sha256PiecesWith bestImplementation

-- | The double SHA-256 of the pieces, one after the other, as one message.
doubleSha256Pieces :: [ByteString] -> ByteString
doubleSha256Pieces = doubleSha256PiecesWith bestImplementation

-- | The double SHA-256 of each message, in one foreign call for all of them.
doubleSha256Many :: [ByteString] -> [ByteString]
doubleSha256Many = doubleSha256ManyWith bestBatchImplementation

-- | The parents of the nodes of one level of a Merkle tree: the double
-- SHA-256 of each 64 bytes of the input, written one after the other, 32
-- bytes for each. The input is the hashes of the level, end to end, with
-- the last one written twice when there is an odd number of them. Throws an
-- 'error' when the length of the input is not a multiple of 64, which is
-- the mistake of a caller.
doubleSha256Pairs :: ByteString -> ByteString
doubleSha256Pairs = doubleSha256PairsWith bestBatchImplementation

-- | Writes the SHA-256 of that many bytes at the first pointer to the 32
-- bytes at the second, which may be the same memory. The memory of the
-- message must not move, as 'largeMessage' says.
sha256Into :: Ptr Word8 -> Int -> Ptr Word8 -> IO ()
sha256Into input size output
  | size < largeMessage = c_sha256 output input (fromIntegral size)
  | otherwise = c_sha256Safe output input (fromIntegral size)
{-# INLINE sha256Into #-}

-- | 'sha256Into' for the double SHA-256.
doubleSha256Into :: Ptr Word8 -> Int -> Ptr Word8 -> IO ()
doubleSha256Into input size output
  | size < largeMessage = c_sha256d output input (fromIntegral size)
  | otherwise = c_sha256dSafe output input (fromIntegral size)
{-# INLINE doubleSha256Into #-}

-- | 'doubleSha256Pairs' in memory: writes the double SHA-256 of each of
-- that many messages of 64 bytes, end to end at the first pointer, to the
-- 32 bytes for each at the second, which must not overlap the first. The
-- memory must not move, as 'largeMessage' says.
doubleSha256PairsInto :: Ptr Word8 -> Int -> Ptr Word8 -> IO ()
doubleSha256PairsInto input pairs output =
  checked "doubleSha256PairsInto" =<< pairsCall (code bestBatchImplementation) output input pairs

-- | The size from which a message, or a piece of one, is hashed with a
-- @safe@ foreign call, which lets the garbage collector run: 64 KiB. A
-- @safe@ call costs about 100 nanoseconds more than an @unsafe@ one, a
-- fraction of a percent of the hash of 64 KiB, and an @unsafe@ call of
-- that size holds up the other threads for a time that no program notices.
largeMessage :: Int
largeMessage = 65536

-- | An implementation of the compression function of SHA-256. 'show'
-- gives its name.
data Implementation
  = -- | the SHA instructions of x86-64
    ShaNi
  | -- | eight messages at once with AVX2, for 'doubleSha256ManyWith' and
    -- 'doubleSha256PairsWith'; one message at a time with it is plain C
    Avx2
  | -- | plain C, on every processor
    Portable
  deriving (Eq, Show)

-- | The implementations this processor can run, the fastest first. The
-- portable one is always there, last.
implementations :: [Implementation]
implementations = filter available [ShaNi, Avx2, Portable]

-- | The implementation that 'sha256' and the other functions of one message
-- without @With@ use: the SHA instructions when the processor has them,
-- else plain C.
bestImplementation :: Implementation
bestImplementation = fromCode c_best

-- | 'sha256' with the given implementation.
sha256With :: Implementation -> ByteString -> ByteString
sha256With impl message = sha256PiecesWith impl [message]

-- | 'doubleSha256' with the given implementation.
doubleSha256With :: Implementation -> ByteString -> ByteString
doubleSha256With impl message = doubleSha256PiecesWith impl [message]

-- | 'sha256Pieces' with the given implementation.
sha256PiecesWith :: Implementation -> [ByteString] -> ByteString
sha256PiecesWith = hashPieces c_final

-- | 'doubleSha256Pieces' with the given implementation.
doubleSha256PiecesWith :: Implementation -> [ByteString] -> ByteString
doubleSha256PiecesWith = hashPieces c_doubleFinal

-- | 'doubleSha256Many' with the given implementation.
--
-- The call takes the address of each message in an array of
-- @struct haskoin_sha256_message@, which it writes here: three ranges of a
-- pointer and a @size_t@ each, then the count of ranges used, which is
-- always 1. A pointer and a @size_t@ have the same size and alignment on
-- every platform that GHC supports, so the structure has no padding.
doubleSha256ManyWith :: Implementation -> [ByteString] -> [ByteString]
doubleSha256ManyWith _ [] = []
doubleSha256ManyWith impl messages =
  unsafeDupablePerformIO $
    withAll messages $ \ranges ->
      allocaBytesAligned (count * messageSize) word $ \array -> do
        -- the two ranges that each message leaves unused are zeros, though
        -- the kernel reads only as many as the count says
        fillBytes array 0 (count * messageSize)
        zipWithM_ (poke1 array) [0 ..] ranges
        digests <- BI.create (count * digestSize) $ \out ->
          checked "doubleSha256ManyWith"
            =<< manyCall (code impl) out array count (sum (map snd ranges))
        return [B.take digestSize (B.drop (i * digestSize) digests) | i <- [0 .. count - 1]]
  where
    count = length messages
    word = sizeOf nullPtr
    messageSize = 7 * word
    poke1 array i (ptr, size) = do
      let at = array `plusPtr` (i * messageSize)
      -- the first range is the message
      pokeByteOff at 0 ptr
      pokeByteOff at word (fromIntegral size :: CSize)
      pokeByteOff at (6 * word) (1 :: CSize)

-- | 'doubleSha256Pairs' with the given implementation.
doubleSha256PairsWith :: Implementation -> ByteString -> ByteString
doubleSha256PairsWith impl level
  | r /= 0 =
      error "Haskoin.Crypto.Hash.Kernel.doubleSha256Pairs: a length that is not a multiple of 64"
  | otherwise =
      unsafeDupablePerformIO $
        unsafeUseAsCStringLen level $ \(input, _) ->
          BI.create (pairs * digestSize) $ \out ->
            checked "doubleSha256PairsWith"
              =<< pairsCall (code impl) out (castPtr input) pairs
  where
    (pairs, r) = B.length level `divMod` 64

-- | @haskoin_sha256d_pairs_impl@, @safe@ when the pairs make 'largeMessage'
-- bytes or more.
pairsCall :: CInt -> Ptr Word8 -> Ptr Word8 -> Int -> IO CInt
pairsCall impl output input pairs
  | 64 * pairs < largeMessage = c_pairs impl output input (fromIntegral pairs)
  | otherwise = c_pairsSafe impl output input (fromIntegral pairs)

-- | @haskoin_sha256d_many_impl@, @safe@ when the messages make
-- 'largeMessage' bytes or more.
manyCall :: CInt -> Ptr Word8 -> Ptr () -> Int -> Int -> IO CInt
manyCall impl output array count bytes
  | bytes < largeMessage = c_many impl output array (fromIntegral count)
  | otherwise = c_manySafe impl output array (fromIntegral count)

-- | The implementation that 'doubleSha256Many' and 'doubleSha256Pairs' use:
-- that of 'bestImplementation', but AVX2 in place of plain C where the
-- processor has it.
bestBatchImplementation :: Implementation
bestBatchImplementation = fromCode c_bestBatchImplementation

-- | The digest of a message hashed in one call, into a new 'ByteString'.
whole :: (Ptr Word8 -> Int -> Ptr Word8 -> IO ()) -> ByteString -> ByteString
whole hashInto message =
  unsafeDupablePerformIO $
    unsafeUseAsCStringLen message $ \(input, size) ->
      BI.create digestSize (hashInto (castPtr input) size)
{-# INLINE whole #-}

-- | Hashes the pieces with a context of the kernel, which lives only for
-- this call. Running it twice by accident, which 'unsafeDupablePerformIO'
-- allows, gives each run a context of its own, so it is harmless.
hashPieces :: Finish -> Implementation -> [ByteString] -> ByteString
hashPieces finish impl pieces =
  unsafeDupablePerformIO $
    allocaBytesAligned (fromIntegral c_contextSize) contextAlignment $ \ctx -> do
      checked "the context of a hash" =<< c_init ctx (code impl)
      mapM_ (update ctx) pieces
      BI.create digestSize (finish ctx)
  where
    update ctx piece =
      unsafeUseAsCStringLen piece $ \(bytes, size) ->
        if size < largeMessage
          then c_update ctx (castPtr bytes) (fromIntegral size)
          else c_updateSafe ctx (castPtr bytes) (fromIntegral size)

-- | The addresses and sizes of the messages, kept alive for the action.
withAll :: [ByteString] -> ([(Ptr Word8, Int)] -> IO a) -> IO a
withAll messages action = go messages []
  where
    go [] acc = action (reverse acc)
    go (m : ms) acc =
      unsafeUseAsCStringLen m $ \(ptr, size) -> go ms ((castPtr ptr, size) : acc)

-- | Fails loudly when the kernel refused an implementation. It never does:
-- an 'Implementation' is one that this processor runs.
checked :: String -> CInt -> IO ()
checked what result =
  when (result == 0) $
    error ("Haskoin.Crypto.Hash.Kernel: the kernel refused an implementation for " <> what)

-- | Whether this processor can run the implementation.
available :: Implementation -> Bool
available impl = c_available (code impl) /= 0

-- | The number of the implementation in @enum haskoin_sha256_impl@ of the C
-- header.
code :: Implementation -> CInt
code Portable = 0
code ShaNi = 1
code Avx2 = 2

-- | The implementation of its number in the C header. The kernel answers
-- only with those three.
fromCode :: CInt -> Implementation
fromCode 0 = Portable
fromCode 1 = ShaNi
fromCode 2 = Avx2
fromCode n = error ("Haskoin.Crypto.Hash.Kernel: an unknown implementation " <> show n)

-- | Bytes of a digest.
digestSize :: Int
digestSize = 32

-- | The alignment of a context, which the C header promises is at most 16.
contextAlignment :: Int
contextAlignment = 16

-- | The context of a hash in C, @haskoin_sha256_ctx@, only ever seen
-- through a pointer.
data Context

-- | The last call of a hash: it writes the digest and spends the context.
type Finish = Ptr Context -> Ptr Word8 -> IO ()

-- | @haskoin_sha256_available@: 1 when the processor runs it. Pure, since
-- the processor does not change while the program runs.
foreign import ccall unsafe "haskoin_sha256_available"
  c_available :: CInt -> CInt

-- | @haskoin_sha256_best@: the implementation of one message. Pure, since
-- the processor does not change while the program runs.
foreign import ccall unsafe "haskoin_sha256_best"
  c_best :: CInt

-- | @haskoin_sha256_ctx_size@: the size of a context.
foreign import ccall unsafe "haskoin_sha256_ctx_size"
  c_contextSize :: CSize

-- | @haskoin_sha256_init_impl@: starts a hash.
foreign import ccall unsafe "haskoin_sha256_init_impl"
  c_init :: Ptr Context -> CInt -> IO CInt

-- | @haskoin_sha256_update@: adds bytes to the message.
foreign import ccall unsafe "haskoin_sha256_update"
  c_update :: Ptr Context -> Ptr Word8 -> CSize -> IO ()

-- | @haskoin_sha256_update@ for a large piece, as 'largeMessage' says.
foreign import ccall safe "haskoin_sha256_update"
  c_updateSafe :: Ptr Context -> Ptr Word8 -> CSize -> IO ()

-- | @haskoin_sha256_final@: writes the SHA-256.
foreign import ccall unsafe "haskoin_sha256_final"
  c_final :: Finish

-- | @haskoin_sha256d_final@: writes the double SHA-256.
foreign import ccall unsafe "haskoin_sha256d_final"
  c_doubleFinal :: Finish

-- | @haskoin_sha256@: the SHA-256 of a message, in one call.
foreign import ccall unsafe "haskoin_sha256"
  c_sha256 :: Ptr Word8 -> Ptr Word8 -> CSize -> IO ()

-- | @haskoin_sha256@ for a large message.
foreign import ccall safe "haskoin_sha256"
  c_sha256Safe :: Ptr Word8 -> Ptr Word8 -> CSize -> IO ()

-- | @haskoin_sha256d@: the double SHA-256 of a message, in one call.
foreign import ccall unsafe "haskoin_sha256d"
  c_sha256d :: Ptr Word8 -> Ptr Word8 -> CSize -> IO ()

-- | @haskoin_sha256d@ for a large message.
foreign import ccall safe "haskoin_sha256d"
  c_sha256dSafe :: Ptr Word8 -> Ptr Word8 -> CSize -> IO ()

-- | @haskoin_sha256_best_batch@: the implementation of many messages.
foreign import ccall unsafe "haskoin_sha256_best_batch"
  c_bestBatchImplementation :: CInt

-- | @haskoin_sha256d_many_impl@: the double SHA-256 of many messages.
foreign import ccall unsafe "haskoin_sha256d_many_impl"
  c_many :: CInt -> Ptr Word8 -> Ptr () -> CSize -> IO CInt

-- | @haskoin_sha256d_many_impl@ for many bytes in all.
foreign import ccall safe "haskoin_sha256d_many_impl"
  c_manySafe :: CInt -> Ptr Word8 -> Ptr () -> CSize -> IO CInt

-- | @haskoin_sha256d_pairs_impl@: the parents of the nodes of a level.
foreign import ccall unsafe "haskoin_sha256d_pairs_impl"
  c_pairs :: CInt -> Ptr Word8 -> Ptr Word8 -> CSize -> IO CInt

-- | @haskoin_sha256d_pairs_impl@ for a long level.
foreign import ccall safe "haskoin_sha256d_pairs_impl"
  c_pairsSafe :: CInt -> Ptr Word8 -> Ptr Word8 -> CSize -> IO CInt

