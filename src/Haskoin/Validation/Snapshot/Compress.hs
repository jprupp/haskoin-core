{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.Snapshot.Compress
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The compact forms in which both reference nodes write a coin to disk:
-- in their database of coins, in the snapshot files of Bitcoin Core
-- (@dumptxoutset@) and in the undo files (@rev*.dat@). A coin is its
-- height and coinbase flag in one variable-length number, then its amount
-- compressed, then its script compressed (@compressor.h@,
-- @compressor.cpp@ and @Coin::Serialize@ of @coins.h@, the same in Bitcoin
-- Core 32.1 and Bitcoin Cash Node 29.2.0 but for what a reader does with
-- a script over 10,000 bytes).
--
-- = Why a module of its own
--
-- The snapshot reader ("Haskoin.Validation.Snapshot") and the reader of
-- the undo files ("Haskoin.Validation.NodeFiles") read the same coins, and
-- the writer of snapshots writes them. Each function here is a port of one
-- function of the node, with its integer semantics: 'decompressAmount'
-- wraps around in 64 bits as the C++ does, and only the caller decides
-- whether the amount is in range, as @PopulateAndValidateSnapshot@ does.
--
-- = The variable-length number
--
-- Two encodings of numbers meet here. The compact size of the network
-- protocol (@VarInt@ of "Haskoin.Network.Common") counts items. The @VARINT@ of
-- the disk formats ('putDiskVarInt') is another one: base 128, most
-- significant digit first, with one subtracted from every digit but the
-- last so that each number has one encoding. It is used for the height
-- code, the compressed amount and the size of a script.
module Haskoin.Validation.Snapshot.Compress
  ( -- * The variable-length number of the disk formats
    putDiskVarInt,
    diskVarIntBytes,
    readDiskVarInt,
    DiskVarIntResult (..),

    -- * Amounts
    compressAmount,
    decompressAmount,

    -- * Scripts
    specialScripts,
    specialScriptSize,
    compressScript,
    decompressScript,
    putCompressedScript,

    -- * Reading bytes that may be incomplete
    Step (..),
    Parse,
    runParse,
    failParse,
    parseByte,
    parseBytes,
    parseSkip,
    parseWord16le,
    parseWord32le,
    parseWord32be,
    parseWord64le,
    parseHash256,
    parseCompactSize,
    maxSize,
    parseDiskVarInt,

    -- * Coins
    CoinScript (..),
    RawCoin (..),
    parseCoin,
    parseUndoCoin,
    putCoin,
    rawCoinUtxo,
    maxScriptSize,
  )
where

import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder (Builder, byteString, word8)
import Crypto.Secp256k1 (exportPubKey, importPubKey)
import Data.Maybe (fromMaybe, isJust)
import Data.Word (Word16, Word32, Word64, Word8)
import Data.Bytes.Get (runGetS)
import Data.Bytes.Serial (deserialize)
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Transaction.Common (TxOut (..))
import Haskoin.Validation.Common (Utxo (..))

-- | Write a number as the @VARINT@ of the disk formats (@WriteVarInt@ of
-- @serialize.h@): the digits of base 128, most significant first, the high
-- bit set on all but the last, and one less than its value on all but the
-- last.
putDiskVarInt :: Word64 -> Builder
putDiskVarInt n = mconcat (map word8 (diskVarIntDigits n))

-- | The bytes of 'putDiskVarInt'.
diskVarIntBytes :: Word64 -> ByteString
diskVarIntBytes = B.pack . diskVarIntDigits

-- | The bytes of a number, most significant first. At most 10 for a number
-- of 64 bits: the recursion divides by 128 each time.
diskVarIntDigits :: Word64 -> [Word8]
diskVarIntDigits n0 = go (n0 `shiftR` 7) [fromIntegral (n0 .&. 0x7f)]
  where
    go :: Word64 -> [Word8] -> [Word8]
    go 0 acc = acc
    go n acc = let m = n - 1 in go (m `shiftR` 7) ((fromIntegral (m .&. 0x7f) .|. 0x80) : acc)

-- | What 'readDiskVarInt' found.
data DiskVarIntResult
  = -- | the number, and the bytes it took
    DiskVarInt !Word64 !Int
  | -- | the bytes ended before the last digit
    DiskVarIntShort
  | -- | the number does not fit in its type (@ReadVarInt(): size too large@)
    DiskVarIntTooLarge
  deriving (Eq, Show)

-- | Read a @VARINT@ (@ReadVarInt@ of @serialize.h@) at an offset of the
-- bytes, for a type whose largest value is given (@0xffffffff@ for the
-- @uint32_t@ of a height code or a script size, @maxBound@ for the
-- @uint64_t@ of an amount). The checks of the node, in its order: before
-- each digit, the number so far must not exceed the largest value shifted
-- right by 7; after a digit that is not the last, it must not be the
-- largest value, before one is added. The recursion stops at the first
-- byte without the high bit, or when the bytes end.
readDiskVarInt :: Word64 -> ByteString -> Int -> DiskVarIntResult
readDiskVarInt limit bytes start = go 0 start
  where
    go :: Word64 -> Int -> DiskVarIntResult
    go n i = case B.indexMaybe bytes i of
      Nothing -> DiskVarIntShort
      Just b
        | n > limit `shiftR` 7 -> DiskVarIntTooLarge
        | otherwise ->
            let n' = (n `shiftL` 7) .|. fromIntegral (b .&. 0x7f)
             in if b .&. 0x80 /= 0
                  then if n' == limit then DiskVarIntTooLarge else go (n' + 1) (i + 1)
                  else DiskVarInt n' (i + 1 - start)

-- | @CompressAmount@ of @compressor.cpp@: 0 stays 0; otherwise the trailing
-- zeros of the decimal number (at most 9) are taken out as an exponent
-- @e@, and, below 9, the last digit @d@ that is left; the result is
-- @1 + 10 * (9 * n + d - 1) + e@, or @1 + 10 * (n - 1) + 9@. The node
-- defines it for amounts up to 21 million coins only, where nothing
-- overflows; above, the arithmetic wraps around in 64 bits as the C++
-- does.
compressAmount :: Word64 -> Word64
compressAmount 0 = 0
compressAmount n0 = finish (strip n0 0)
  where
    -- at most 9 steps: the exponent grows by one each time
    strip :: Word64 -> Int -> (Word64, Int)
    strip n e
      | n `mod` 10 == 0 && e < 9 = strip (n `div` 10) (e + 1)
      | otherwise = (n, e)
    finish (n, e)
      | e < 9 =
          let d = n `mod` 10
           in 1 + ((n `div` 10) * 9 + d - 1) * 10 + fromIntegral e
      | otherwise = 1 + (n - 1) * 10 + 9

-- | @DecompressAmount@ of @compressor.cpp@, the inverse of
-- 'compressAmount' on its range. Any number decodes: a large one wraps
-- around in 64 bits, as in the node, whose reader then refuses the amount
-- if it is not in the money range ("Haskoin.Validation.Snapshot").
decompressAmount :: Word64 -> Word64
decompressAmount 0 = 0
decompressAmount x0 = times (fromIntegral e) n
  where
    x = x0 - 1
    e = x `mod` 10
    q = x `div` 10
    n
      | e < 9 = (q `div` 9) * 10 + (q `mod` 9) + 1
      | otherwise = q + 1
    -- at most 9 steps
    times :: Int -> Word64 -> Word64
    times 0 v = v
    times k v = times (k - 1) (v * 10)

-- | @ScriptCompression::nSpecialScripts@: the sizes 0 to 5 name a special
-- form, so the size of any other script is written plus 6.
specialScripts :: Word64
specialScripts = 6

-- | @GetSpecialScriptSize@: the bytes that follow the number of a special
-- form, 20 for the hashes (0, 1) and 32 for the keys (2 to 5); 0 for a
-- number that is not one.
specialScriptSize :: Word64 -> Int
specialScriptSize n
  | n <= 1 = 20
  | n <= 5 = 32
  | otherwise = 0

-- | @CompressScript@ of @compressor.cpp@: the special form of a script, its
-- number and its bytes in one string, or 'Nothing' if it has none. Pay to
-- public key hash is 0 and the hash; pay to script hash (of 20 bytes) is 1
-- and the hash; pay to a compressed public key is its first byte (2 or 3)
-- and its 32 bytes of x; pay to an uncompressed public key is 4 or 5 (4
-- plus the parity of y) and x, but only for a key on the curve
-- (@IsFullyValid@, which the binding of libsecp256k1 answers), since only
-- such a key can be decompressed again.
--
-- Bitcoin Cash Node compresses the same forms (its pay to script hash is
-- the form of 20 bytes only), and never a script with a token prefix,
-- which starts with @0xef@ and so matches none.
compressScript :: ByteString -> Maybe ByteString
compressScript s
  | len == 25 && is 0 0x76 && is 1 0xa9 && is 2 20 && is 23 0x88 && is 24 0xac =
      Just (B.cons 0 (slice 3 20))
  | len == 23 && is 0 0xa9 && is 1 20 && is 22 0x87 =
      Just (B.cons 1 (slice 2 20))
  | len == 35 && is 0 33 && is 34 0xac, Just p <- at 1, p == 2 || p == 3 =
      Just (B.cons p (slice 2 32))
  | len == 67 && is 0 65 && is 66 0xac && is 1 4 && fullyValid, Just y <- at 65 =
      Just (B.cons (4 .|. (y .&. 1)) (slice 2 32))
  | otherwise = Nothing
  where
    len = B.length s
    -- a byte past the end is 'Nothing', which no test takes for a byte
    at = B.indexMaybe s
    is i b = at i == Just b
    slice i n = B.take n (B.drop i s)
    fullyValid = isJust (importPubKey (slice 1 65))

-- | @DecompressScript@ of @compressor.cpp@: the script of a special form,
-- from its number and its bytes (20 or 32 of them). 'Nothing' where the
-- node returns @false@: a number that is no form, or a form 4 or 5 whose x
-- is not on the curve. The readers of the node ignore that @false@ and
-- keep the script they had, which is empty; the callers here do the same.
decompressScript :: Word64 -> ByteString -> Maybe ByteString
decompressScript n bytes = case n of
  0 -> Just (B.pack [0x76, 0xa9, 20] <> bytes <> B.pack [0x88, 0xac])
  1 -> Just (B.pack [0xa9, 20] <> bytes <> B.singleton 0x87)
  2 -> Just (B.pack [33, 2] <> bytes <> B.singleton 0xac)
  3 -> Just (B.pack [33, 3] <> bytes <> B.singleton 0xac)
  _
    | n == 4 || n == 5 -> do
        key <- importPubKey (B.cons (fromIntegral n - 2) bytes)
        return (B.singleton 65 <> exportPubKey False key <> B.singleton 0xac)
    | otherwise -> Nothing

-- | @ScriptCompression::Ser@: the special form of the script if it has one,
-- else its size plus 'specialScripts' as a @VARINT@ and its bytes.
putCompressedScript :: ByteString -> Builder
putCompressedScript s = case compressScript s of
  Just c -> byteString c
  Nothing -> putDiskVarInt (fromIntegral (B.length s) + specialScripts) <> byteString s

-- | The result of reading at an offset of a buffer.
data Step a
  = -- | the value, and the offset after it
    Done !a !Int
  | -- | the buffer ends too early: the offset that it must reach at least
    -- before the read can succeed
    Short !Int
  | -- | the bytes are wrong, whatever follows
    Bad !String
  deriving (Eq, Show)

-- | A reader of bytes at an offset of a buffer that may hold only the start
-- of what is read. A caller that streams a file keeps the bytes of the
-- current item, reads it again when more bytes have come ('Short' says how
-- many it needs at least, so that it is read again only when it can go
-- further), and drops what the item took when it is 'Done'. The items of
-- the disk formats are small but for the rare large script, so reading one
-- again costs little.
newtype Parse a = Parse (ByteString -> Int -> Step a)

instance Functor Parse where
  fmap f (Parse p) = Parse $ \b i -> case p b i of
    Done a j -> Done (f a) j
    Short n -> Short n
    Bad e -> Bad e

instance Applicative Parse where
  pure a = Parse (\_ i -> Done a i)
  Parse pf <*> Parse pa = Parse $ \b i -> case pf b i of
    Done f j -> case pa b j of
      Done a k -> Done (f a) k
      Short n -> Short n
      Bad e -> Bad e
    Short n -> Short n
    Bad e -> Bad e

instance Monad Parse where
  Parse pa >>= f = Parse $ \b i -> case pa b i of
    Done a j -> let Parse pb = f a in pb b j
    Short n -> Short n
    Bad e -> Bad e

-- | Read at an offset of a buffer.
runParse :: Parse a -> ByteString -> Int -> Step a
runParse (Parse p) = p

-- | Bytes that are wrong.
failParse :: String -> Parse a
failParse e = Parse (\_ _ -> Bad e)

-- | One byte.
parseByte :: Parse Word8
parseByte = Parse $ \b i -> maybe (Short (i + 1)) (\w -> Done w (i + 1)) (B.indexMaybe b i)

-- | So many bytes.
parseBytes :: Int -> Parse ByteString
parseBytes n = Parse $ \b i ->
  if B.length b - i >= n then Done (B.take n (B.drop i b)) (i + n) else Short (i + n)

-- | Pass over so many bytes, which must be there.
parseSkip :: Int -> Parse ()
parseSkip n = Parse $ \b i -> if B.length b - i >= n then Done () (i + n) else Short (i + n)

-- | A number of so many bytes, least significant first.
littleEndian :: Int -> Parse Word64
littleEndian n = foldr (\w acc -> acc * 256 + fromIntegral w) 0 . B.unpack <$> parseBytes n

-- | Two bytes, least significant first, as the node writes the version of a
-- snapshot.
parseWord16le :: Parse Word16
parseWord16le = fromIntegral <$> littleEndian 2

-- | Four bytes, least significant first, as the node writes the size of a
-- record in its block and undo files.
parseWord32le :: Parse Word32
parseWord32le = fromIntegral <$> littleEndian 4

-- | Four bytes, most significant first, as the library holds the magic of a
-- network ('Haskoin.Network.Data.magic').
parseWord32be :: Parse Word32
parseWord32be = foldl (\acc w -> acc * 256 + fromIntegral w) 0 . B.unpack <$> parseBytes 4

-- | Eight bytes, least significant first, as the node writes the count of
-- coins of a snapshot.
parseWord64le :: Parse Word64
parseWord64le = littleEndian 8

-- | Thirty-two bytes, in their order.
parseHash256 :: Parse Hash256
parseHash256 = parseBytes 32 >>= either failParse return . runGetS deserialize

-- | @MAX_SIZE@ of @serialize.h@: the largest compact size the node reads,
-- 0x02000000.
maxSize :: Word64
maxSize = 0x02000000

-- | @ReadCompactSize@ of @serialize.h@ with its range check: a compact size
-- written in its shortest form, and at most 'maxSize'.
parseCompactSize :: Parse Word64
parseCompactSize = do
  first <- parseByte
  n <- case first of
    253 -> do
      v <- littleEndian 2
      if v < 253 then failParse "non-canonical ReadCompactSize()" else return v
    254 -> do
      v <- littleEndian 4
      if v < 0x10000 then failParse "non-canonical ReadCompactSize()" else return v
    255 -> do
      v <- littleEndian 8
      if v < 0x100000000 then failParse "non-canonical ReadCompactSize()" else return v
    _ -> return (fromIntegral first)
  if n > maxSize then failParse "ReadCompactSize(): size too large" else return n

-- | A @VARINT@ of a type whose largest value is given ('readDiskVarInt').
parseDiskVarInt :: Word64 -> Parse Word64
parseDiskVarInt limit = Parse $ \b i -> case readDiskVarInt limit b i of
  DiskVarInt n used -> Done n (i + used)
  DiskVarIntShort -> Short (i + 1 + max 0 (B.length b - i))
  DiskVarIntTooLarge -> Bad "ReadVarInt(): size too large"

-- | @MAX_SCRIPT_SIZE@: 10,000 bytes, on both chains.
maxScriptSize :: Int
maxScriptSize = 10000

-- | The script of a coin as read.
data CoinScript
  = -- | the script
    ScriptBytes !ByteString
  | -- | a script of Bitcoin Core over 10,000 bytes, which the reader of the
    -- node replaces with the one byte of @OP_RETURN@ after it has passed
    -- over its bytes (@ScriptCompression::Unser@): this many bytes are yet
    -- to pass over
    ScriptSkip !Word64
  deriving (Eq, Show)

-- | A coin as the disk formats hold it, before the checks of its reader.
data RawCoin = RawCoin
  { -- | the height shifted left by one, with the coinbase flag
    code :: !Word32,
    -- | the amount, decompressed, as the 64 bits of the node: above 2^63 it
    -- is a negative @CAmount@ there
    amount :: !Word64,
    script :: !CoinScript
  }
  deriving (Eq, Show)

-- | @Coin::Unserialize@ of @coins.h@: the code, the amount and the script.
--
-- A script over 10,000 bytes is read as each node reads it. Bitcoin Core
-- (@ScriptCompression::Unser@) passes over its bytes and keeps
-- @OP_RETURN@: with 'True' for the last argument the bytes must be in the
-- buffer, otherwise the result is 'ScriptSkip' and the caller passes over
-- them as they come. Bitcoin Cash Node (@TxOutCompression@) reads all of
-- them and replaces the script after the token prefix if that is over
-- 10,000 bytes; a caller of the chain that holds the script with its
-- prefix does that with the result. A script size over 'maxSize' is
-- refused on Bitcoin Cash, where the node would allocate it.
parseCoin :: Bool -> Bool -> Parse RawCoin
parseCoin cash inline = do
  code <- fromIntegral <$> parseDiskVarInt 0xffffffff
  amount <- decompressAmount <$> parseDiskVarInt maxBound
  RawCoin code amount <$> parseScript cash inline

-- | The compressed script of a coin.
parseScript :: Bool -> Bool -> Parse CoinScript
parseScript cash inline = do
  size <- parseDiskVarInt 0xffffffff
  if size < specialScripts
    then do
      bytes <- parseBytes (specialScriptSize size)
      -- the node ignores a failed decompression and keeps an empty script
      return (ScriptBytes (fromMaybe B.empty (decompressScript size bytes)))
    else do
      let n = size - specialScripts
      if
        | cash && n > maxSize -> failParse "script size too large"
        | cash || n <= fromIntegral maxScriptSize -> ScriptBytes <$> parseBytes (fromIntegral n)
        | inline -> ScriptBytes (B.singleton 0x6a) <$ parseSkip (fromIntegral n)
        | otherwise -> return (ScriptSkip n)

-- | @TxInUndoFormatter::Unser@ of @undo.h@ (the same in both nodes): the
-- code, then, for a height above zero, a dummy number where old versions
-- kept the version of the transaction, then the output compressed. The
-- script is read inline.
parseUndoCoin :: Bool -> Parse RawCoin
parseUndoCoin cash = do
  code <- fromIntegral <$> parseDiskVarInt 0xffffffff
  _ <- if code `shiftR` 1 > 0 then parseDiskVarInt 0xffffffff else return 0
  amount <- decompressAmount <$> parseDiskVarInt maxBound
  RawCoin code amount <$> parseScript cash True

-- | @Coin::Serialize@: the code of the height and coinbase flag, the
-- amount compressed and the script compressed.
putCoin :: Utxo -> Builder
putCoin u =
  putDiskVarInt (fromIntegral (u.height `shiftL` 1 .|. (if u.coinbase then 1 else 0)))
    <> putDiskVarInt (compressAmount u.output.value)
    <> putCompressedScript u.output.script

-- | The coin of a raw coin whose script was read whole.
rawCoinUtxo :: Word32 -> Word64 -> ByteString -> Utxo
rawCoinUtxo code amount s =
  Utxo {output = TxOut amount s, height = code `shiftR` 1, coinbase = code .&. 1 == 1}
