{-# LANGUAGE DataKinds #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE ExistentialQuantification #-}
{-# LANGUAGE TypeApplications #-}

-- |
-- Module      : Main
-- Description : Benchmarks of the hot paths of a server
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
--
-- A server that indexes the block chain writes hex, addresses and JSON for
-- every input and output that it shows, so those few functions decide how
-- fast it answers. This suite lets anyone check a claim about their speed,
-- and measures a rewrite before it is released.
--
-- The group @serial@ is about the other half of such a server: the bytes
-- that it keeps. It reads a transaction from its database for every one that
-- it returns, and writes and hashes every transaction of a block that it
-- imports. That group has no reference: it measures each type through every
-- way to its bytes, with the memory that each allocates.
--
-- Wherever it is possible, a function of the library is measured next to the
-- same work done by a plain method, copied into this file as a reference.
-- The reference is the benchmark named @reference@, and the function of the
-- library is the one named @now@, printed with the ratio between the two:
-- below 1 the library is faster than the reference.
--
-- Run it at both levels of optimisation. The package is built with @-O1@
-- unless the user asks otherwise, and code that is only fast with @-O2@ is
-- not fast for most users:
--
-- > stack bench
-- > stack bench --ghc-options -O2
--
-- The README says how to run a part of it and how to compare two runs.
module Main (main) where

import Control.DeepSeq (NFData (..))
import Control.Monad (unless, (<=<))
import Crypto.Hash (Context, RIPEMD160 (..), SHA256 (..), hashWith)
import Crypto.Hash.IO (hashInternalContextSize, hashInternalFinalize, hashInternalInit, hashInternalUpdate)
import Data.Aeson (ToJSON (toEncoding))
import Data.Aeson.Encoding (Encoding, encodingToLazyByteString, unsafeToEncoding)
import Data.Bits (shiftR, xor)
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder (Builder, char7, lazyByteStringHex, toLazyByteString, word8)
import Data.ByteString.Lazy qualified as L
import Data.ByteString.Short (ShortByteString)
import Data.ByteString.Short qualified as Short
import Data.ByteString.Short.Internal qualified as Short (copyToPtr)
import Data.Char (chr)
import Data.Either (isRight)
import Data.List (intercalate)
import Data.Maybe (fromMaybe)
import Data.Bytewise (Serial (..), encode, runGet, runPut, runPutLazy)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Data.Word (Word32, Word64, Word8)
import Foreign.Marshal.Alloc (allocaBytesAligned)
import Foreign.Ptr (Ptr, castPtr, plusPtr)
import Haskoin
import Haskoin.Crypto.Hash.Kernel qualified as Kernel
import IndexerAddressText qualified as Indexer
import Numeric (showIntAtBase)
import System.IO.Unsafe (unsafeDupablePerformIO)
import Test.Tasty.Bench

main :: IO ()
main =
  defaultMain
    [ bgroup "hex" hexBenchmarks,
      bgroup "address" addressBenchmarks,
      bgroup "addressText" addressTextBenchmarks,
      bgroup "json" jsonBenchmarks,
      bgroup "base58" base58Benchmarks,
      bgroup "serial" serialBenchmarks,
      bgroup "merkle" merkleBenchmarks,
      bgroup "sha256" sha256Benchmarks
    ]

-- | The benchmark of a function of the library, named @now@, after the same
-- work done by a plain method, named @reference@. The first
-- argument is the names of the groups that the pair is in, outermost first:
-- tasty-bench finds the reference by its full name, to print how many times
-- as long as the reference the library takes.
versus :: [String] -> String -> Benchmarkable -> Benchmarkable -> Benchmark
versus = versusNamed "reference"

-- | 'versus' with another name for the reference, such as @crypton@ for the
-- hashes that the library computed with crypton before its SHA-256 kernel.
versusNamed :: String -> [String] -> String -> Benchmarkable -> Benchmarkable -> Benchmark
versusNamed reference groups name old new =
  bgroup
    name
    [ bench reference old,
      bcompare (intercalate " && " (zipWith field [0 :: Int ..] path)) (bench "now" new)
    ]
  where
    path = reference : name : reverse groups
    field 0 s = "$NF == \"" <> s <> "\""
    field i s = "$(NF-" <> show i <> ") == \"" <> s <> "\""

-- | The input of a benchmark, once the function gives the expected result on
-- it, for 'env'. A function that fails at once on its input is timed as
-- fast, and nothing in the report would tell. So a wrong result stops the
-- run, with the name of the benchmark, before anything is timed. The check
-- runs once, outside of the timing.
expecting :: (Eq r) => String -> r -> (i -> r) -> i -> IO i
expecting name want f input
  | f input == want = return input
  | otherwise = fail ("Bench: " <> name <> " does not give the expected result")

-- Input

-- | Bytes that look random and are the same in every run: the output of a
-- SplitMix64 generator. Hex and Base58 read their input a byte at a time, so
-- bytes that are all alike would flatter a table lookup.
bytes :: Word64 -> Int -> ByteString
bytes seed n = fst (B.unfoldrN n (Just . next) seed)
  where
    next s =
      let s' = s + 0x9e3779b97f4a7c15
          a = (s' `xor` (s' `shiftR` 30)) * 0xbf58476d1ce4e5b9
          b = (a `xor` (a `shiftR` 27)) * 0x94d049bb133111eb
       in (fromIntegral (b `xor` (b `shiftR` 31)), s')

-- | Bytes from their hex. The input of this file is written by hand, so hex
-- that does not decode is a mistake here, not a case to handle.
hex :: Text -> ByteString
hex = fromMaybe (error "Bench: bad hex") . decodeHex

-- | The sizes that hex is measured on: a hash, a transaction of ordinary
-- size, a large script, and a block.
sizes :: [(String, Int)]
sizes = [("32 B", 32), ("250 B", 250), ("1 kB", 1000), ("1 MB", 1000000)]

-- | A megabyte in the chunks that serializing a block gives: the same bytes
-- written through a builder, as 'runPutL' does, which fills a first chunk of
-- about 4 kB and then chunks of about 32 kB.
megabyteSerialized :: L.ByteString
megabyteSerialized = toLazyByteString (B.foldr (\w b -> word8 w <> b) mempty (bytes 4 1000000))

-- | A megabyte in chunks of 100 bytes, as a list of scripts joined together
-- would be: many small chunks, where the other inputs are a few large ones.
megabyteSmallChunks :: L.ByteString
megabyteSmallChunks = L.fromChunks (pieces (bytes 5 1000000))
  where
    pieces b
      | B.null b = []
      | otherwise = let (h, t) = B.splitAt 100 b in h : pieces t

-- Hex

hexBenchmarks :: [Benchmark]
hexBenchmarks =
  [ bgroup "hexBuilder" $
      [ versus ["hex", "hexBuilder"] name (nf (toLazyByteString . hexBuilderPlain) input) $
          nf (toLazyByteString . hexBuilder) input
      | (name, input) <- lazyInputs
      ],
    bgroup "hexEncoding" $
      [ versus ["hex", "hexEncoding"] name (nf (encodingToLazyByteString . hexEncodingPlain) input) $
          nf (encodingToLazyByteString . hexEncoding) input
      | (name, input) <- lazyInputs
      ],
    -- No reference for these four: see "No reference" below.
    bgroup "encodeHex" $
      [bench name (nf encodeHex (bytes 1 size)) | (name, size) <- sizes],
    bgroup "encodeHexLazy" $
      [bench name (nf encodeHexLazy input) | (name, input) <- lazyInputs],
    bgroup "decodeHex" $
      [ env (expecting name (Just raw) decodeHex (encodeHex raw)) $ bench name . nf decodeHex
      | (name, size) <- sizes,
        let raw = bytes 1 size
      ],
    bgroup "decodeHexLazy" $
      [ env (expecting name (Just raw) decodeHexLazy (encodeHexLazy raw)) $ bench name . nf decodeHexLazy
      | (name, raw) <- lazyInputs
      ],
    bgroup "hash" $
      [ versus ["hex", "hash"] "txHashToHex" (nf txHashToHexPlain txid) (nf txHashToHex txid),
        versus ["hex", "hash"] "blockHashToHex" (nf blockHashToHexPlain blockid) (nf blockHashToHex blockid)
      ]
  ]
  where
    lazyInputs =
      [(name, L.fromStrict (bytes 2 size)) | (name, size) <- sizes]
        <> [ ("1 MB as serialized", megabyteSerialized),
             ("1 MB in chunks of 100 B", megabyteSmallChunks)
           ]

-- | 'hexBuilder' by a plain method: the hex of the builder of bytestring.
hexBuilderPlain :: L.ByteString -> Builder
hexBuilderPlain = lazyByteStringHex

-- | 'hexEncoding' by a plain method.
hexEncodingPlain :: L.ByteString -> Encoding
hexEncodingPlain b = unsafeToEncoding (char7 '"' <> hexBuilderPlain b <> char7 '"')

-- No reference: 'encodeHex', 'encodeHexLazy', 'decodeHex' and
-- 'decodeHexLazy' have no copy to compare with.

-- | 'txHashToHex' by a plain method: serialize the hash, reverse
-- it and write its hex. The hex is 'encodeHex', so
-- this measures what the serializing and the reversing cost.
txHashToHexPlain :: TxHash -> Text
txHashToHexPlain (TxHash h) = encodeHex (B.reverse (runPut (put h)))

-- | 'blockHashToHex' by a plain method.
blockHashToHexPlain :: BlockHash -> Text
blockHashToHexPlain (BlockHash h) = encodeHex (B.reverse (runPut (put h)))

txid :: TxHash
txid = TxHash (doubleSHA256 (bytes 6 250))

blockid :: BlockHash
blockid = BlockHash (doubleSHA256 (bytes 7 80))

-- Addresses

-- | The scripts of outputs that a server reads the address of. The first
-- four are the kinds that 'scriptToAddressBS' tells by their bytes. The
-- others are read by the script parser: Taproot and data carriers are a large
-- share of the outputs of Bitcoin today, so they are not a corner case.
scripts :: [(String, SomeNetwork, ByteString)]
scripts =
  [ ("P2PKH", SomeNetwork btc, hex "76a914" <> bytes 10 20 <> hex "88ac"),
    ("P2SH", SomeNetwork btc, hex "a914" <> bytes 11 20 <> hex "87"),
    ("P2WPKH", SomeNetwork btc, hex "0014" <> bytes 12 20),
    ("P2WSH", SomeNetwork btc, hex "0020" <> bytes 13 32),
    ("Taproot", SomeNetwork btc, hex "5120" <> bytes 14 32),
    ("witness version 2 with 20 bytes", SomeNetwork btc, hex "5214" <> bytes 15 20),
    ("OP_RETURN with 20 bytes", SomeNetwork btc, hex "6a14" <> bytes 16 20),
    ("OP_RETURN with 80 bytes", SomeNetwork btc, hex "6a4c50" <> bytes 17 80),
    ("pay to public key", SomeNetwork btc, hex "21" <> key1 <> hex "ac"),
    ("multisig 2 of 3", SomeNetwork btc, multisig),
    ("empty script", SomeNetwork btc, B.empty),
    ("non-standard script", SomeNetwork btc, hex "76a914" <> bytes 18 20 <> hex "88ad51"),
    ("P2SH32 on Bitcoin Cash", SomeNetwork bch, hex "aa20" <> bytes 19 32 <> hex "87"),
    ("P2PKH on Bitcoin Cash", SomeNetwork bch, hex "76a914" <> bytes 20 20 <> hex "88ac"),
    ("P2WPKH on Bitcoin Cash", SomeNetwork bch, hex "0014" <> bytes 21 20)
  ]
  where
    multisig = hex "5221" <> key1 <> hex "21" <> key2 <> hex "21" <> key3 <> hex "53ae"
    -- the generator of secp256k1, twice it and three times it
    key1 = hex "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    key2 = hex "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    key3 = hex "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"

-- | Results are forced whole, so a script that has no address is timed with
-- the text of its error. A caller that throws the error away pays less than
-- this for a script that fails to parse.
addressBenchmarks :: [Benchmark]
addressBenchmarks =
  [ bgroup "scriptToAddressBS" $
      [ withNetwork some $ \net ->
          env (expecting name (addressPlain net script) (eitherToMaybe . scriptToAddressBS' net) script) $ \s ->
            versus ["address", "scriptToAddressBS"] name (nf (scriptToAddressBSPlain net) s) $
              nf (scriptToAddressBS' net) s
      | (name, some, script) <- scripts
      ],
    -- the text of an address, which a server writes after reading it
    bgroup "addrToText" $
      [ withNetwork some $ \net -> bench name (nf addrToText (rightOr net script))
      | (name, some, script) <- scripts,
        withNetwork some $ \net -> isRight (scriptToAddressBS' net script)
      ]
  ]
  where
    -- The function and its reference give the same address, or both none.
    -- Their errors differ in their text.
    addressPlain net = eitherToMaybe . scriptToAddressBSPlain net
    rightOr :: (KnownNetwork n) => Network n -> ByteString -> Address n
    rightOr net script = either error id (scriptToAddressBS' net script)

-- | The text of an address of each kind, both ways: 'addrToText' next to
-- the encoder of haskoin-indexer (module "IndexerAddressText"), and
-- 'textToAddr'. Before anything is timed, the indexer must give the bytes
-- of 'addrToText', and 'textToAddr' the address back.
addressTextBenchmarks :: [Benchmark]
addressTextBenchmarks = [textGroup name address | Sample name address <- samples]
  where
    textGroup :: forall n. (KnownNetwork n) => String -> Address n -> Benchmark
    textGroup name address =
      env (expecting name (encodeUtf8 (addrToText address)) Indexer.addressText address) $ \a ->
        env (expecting name (Just a) (textToAddr @n) (addrToText a)) $ \text ->
          bgroup
            name
            [ bench "core addrToText" (nf addrToText a),
              bench "core addrToUtf8" (nf addrToUtf8 a),
              bench "core addrJsonBytes" (nf addrJsonBytes a),
              bench "indexer addressText" (nf Indexer.addressText a),
              bench "indexer addressJsonBytes" (nf Indexer.addressJsonBytes a),
              bench "core textToAddr" (nf (textToAddr @n) text)
            ]

-- | An address and the name of its kind, on its network.
data Sample = forall n. (KnownNetwork n) => Sample String (Address n)

-- | An address of every kind, on the main networks.
samples :: [Sample]
samples =
  [ Sample "P2PKH" (p2pkhAddr @'Btc h20),
    Sample "P2SH" (p2shAddr @'Btc h20),
    Sample "P2WPKH" (p2wpkhAddr @'Btc h20),
    Sample "P2WSH" (p2wshAddr @'Btc h32),
    Sample "P2TR" (witness 1 (bytes 72 32)),
    Sample "witness version 2 with 16 bytes" (witness 2 (bytes 73 16)),
    Sample "CashAddr P2PKH" (p2pkhAddr @'Bch h20),
    Sample "CashAddr P2SH" (p2shAddr @'Bch h20),
    Sample "CashAddr P2SH32" (script32Address @'Bch h32),
    Sample "CashAddr token-aware P2PKH" (tokenAware (p2pkhAddr @'Bch h20)),
    Sample "CashAddr token-aware P2SH32" (tokenAware (script32Address @'Bch h32))
  ]
  where
    h20 = ripemd160 (bytes 70 20)
    h32 = sha256 (bytes 71 32)
    witness v d = fromMaybe (error "Bench: bad witness address") (witnessAddress @'Btc v d)
    tokenAware = fromMaybe (error "Bench: no token-aware address") . tokenAwareAddress

-- | 'scriptToAddressBS' at the network that the argument names.
scriptToAddressBS' :: (KnownNetwork n) => Network n -> ByteString -> Either String (Address n)
scriptToAddressBS' _ = scriptToAddressBS

-- | 'scriptToAddressBS' by a plain method: parse the script whatever it
-- is, then decode the output, then find its address.
scriptToAddressBSPlain :: (KnownNetwork n) => Network n -> ByteString -> Either String (Address n)
scriptToAddressBSPlain _ =
  maybeToEither "Could not decode address" . outputAddress <=< unmarshalPlain

-- | A plain @unmarshal@ for a 'ScriptOutput': run a parser that is written
-- for any monad, through the dictionary of its class. The pragma keeps GHC
-- from making a copy of this function for the one type it is used at here,
-- which would measure a parser that the plain method does not have.
unmarshalPlain :: (Serial a) => ByteString -> Either String a
unmarshalPlain = runGet $ do
  value <- get
  done <- isEmpty
  unless done $ fail "unmarshal: bytes left over after the value"
  return value
{-# OPAQUE unmarshalPlain #-}

-- JSON

-- | Transactions with scripts of the usual shapes and sizes. The bytes of
-- the scripts are made up: writing JSON does not parse them.
transactions :: [(String, Tx 'Btc)]
transactions =
  [ ( "legacy transaction, 2 inputs and 2 outputs",
      Tx 1 [input 30 (bytes 31 107), input 32 (bytes 33 107)] outputs [] noLockTime
    ),
    ( "SegWit transaction, 2 inputs and 2 outputs",
      Tx 2 [input 34 B.empty, input 35 B.empty] outputs [witness 36, witness 37] noLockTime
    ),
    ( "transaction with 2 multisig inputs of 254 and 296 bytes",
      Tx 1 [input 38 (bytes 39 254), input 40 (bytes 41 296)] outputs [] noLockTime
    ),
    ( "transaction with 100 inputs and 100 outputs",
      Tx 1 [input k (bytes (k + 1000) 107) | k <- [100 .. 199]] (concat (replicate 50 outputs)) [] noLockTime
    )
  ]
  where
    input seed script = TxIn (OutPoint (TxHash (doubleSHA256 (bytes seed 32))) 1) script finalSequence
    outputs =
      [ TxOut (Satoshi 5000000000) (hex "76a914" <> bytes 42 20 <> hex "88ac"),
        TxOut (Satoshi 123456) (hex "0020" <> bytes 43 32)
      ]
    -- a signature and a public key
    witness seed = [bytes seed 72, bytes (seed + 100) 33]

jsonBenchmarks :: [Benchmark]
jsonBenchmarks =
  [ bgroup "toEncoding" $
      [bench name (nf encoded tx) | (name, tx) <- transactions]
        <> [ versus ["json", "toEncoding"] "TxHash" (nf (encodingToLazyByteString . txHashEncodingPlain) txid) $
               nf encoded txid,
             bench "BlockHash" (nf encoded blockid),
             bench "BlockHeader" (nf encoded header)
           ]
  ]
  where
    encoded :: (ToJSON a) => a -> L.ByteString
    encoded = encodingToLazyByteString . toEncoding
    header = blockHeader

-- | The JSON encoding of 'TxHash' by a plain method.
txHashEncodingPlain :: TxHash -> Encoding
txHashEncodingPlain = hexEncodingPlain . L.reverse . runPutLazy . put

-- Base58

base58Benchmarks :: [Benchmark]
base58Benchmarks =
  [ bgroup "encodeBase58" $
      [ versus ["base58", "encodeBase58"] name (nf encodeBase58Plain input) (nf encodeBase58 input)
      | (name, size) <- lengths,
        let input = bytes 60 size
      ],
    bench "encodeBase58Check of 21 B" (nf encodeBase58Check (bytes 61 21)),
    env (expecting decodeName (Just address) decodeBase58Check (encodeBase58Check address)) $
      bench decodeName . nf decodeBase58Check,
    bench "decodeBase58 of an address" (nf decodeBase58 (encodeBase58Check address))
  ]
  where
    decodeName = "decodeBase58Check of an address"
    address = bytes 62 21
    -- an address with its checksum, an extended key with its checksum, and
    -- lengths that nothing in Bitcoin has, where the cost grows with the
    -- square of the length
    lengths = [("25 B", 25), ("82 B", 82), ("2 kB", 2000), ("20 kB", 20000)]

-- | 'encodeBase58' by a plain method: the bytes as one 'Integer',
-- divided by 58 a digit at a time into a list of characters.
encodeBase58Plain :: ByteString -> Text
encodeBase58Plain bs = T.replicate (B.length zeros) "1" <> digits
  where
    (zeros, rest) = B.span (== 0) bs
    digits
      | B.null rest = T.empty
      | otherwise = T.pack (showIntAtBase 58 (chr . fromIntegral . B.index alphabet) (bsToInteger rest) "")
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

-- Binary encoding

-- | The binary form of the types that a server reads and writes most. A
-- server that indexes the chain decodes every transaction it returns from
-- its database, writes a key of a hash or an outpoint for every input and
-- output of a block that it imports, and hashes every transaction of that
-- block. The time and the memory of these few encoders decide how fast it
-- imports a block.
--
-- Each type is measured through the entry points that such a server calls:
-- 'runPut' with 'put', 'encode' and 'runGet' with 'get' of bytewise, and 'encodeSerial'
-- and 'decodeSerial' of the library. They give the same bytes, but they
-- reach the code of the library by different doors, and one may be fast
-- while the other is not.
--
-- Run these with @+RTS -T@ to see the memory allocated by each: the time
-- of an encoder of a few bytes is mostly the time that it takes to allocate.
serialBenchmarks :: [Benchmark]
serialBenchmarks =
  [ codec "TxHash" txid,
    codec "BlockHash" blockid,
    codec "Hash256" (doubleSHA256 (bytes 70 32)),
    codec "Hash160" (addressHash (bytes 71 33)),
    codec "VarInt of 1 byte" (VarInt 107),
    codec "VarInt of 3 bytes" (VarInt 3000),
    codec "OutPoint" outpoint,
    codec "TxOut" (TxOut (Satoshi 123456) (hex "0020" <> bytes 43 32)),
    codec "TxIn" (TxIn outpoint (bytes 72 107) finalSequence),
    codec "BlockHeader" blockHeader,
    codec "Address, P2PKH" (PubKeyAddress (addressHash (bytes 73 33)) :: Address 'Btc),
    codec "Address, P2WSH" (WitnessScriptAddress (sha256 (bytes 74 33)) :: Address 'Btc),
    bgroup "Tx" $
      [ bgroup name (codecs tx)
      | (name, tx) <- take 2 transactions
      ],
    codec ("Block of " <> show blockSize <> " transactions") block,
    bgroup "hash" $
      [ bgroup
          name
          [ bench "txHash" (nf txHash tx),
            bench "txWitnessHash" (nf txWitnessHash tx),
            bench "txWeight" (nf txWeight tx),
            -- what is left of the two above once the bytes are written
            bench "doubleSHA256 of its bytes" (nf doubleSHA256 (runPut (put tx)))
          ]
      | (name, tx) <- take 2 transactions
      ]
        <> [ bench "headerHash" (nf headerHash blockHeader),
             bench ("txHash of " <> show blockSize <> " transactions") (nf (map txHash) blockTransactions)
           ]
  ]
  where
    outpoint = OutPoint txid 1

-- | A value written and read through bytewise.
codec :: (Serial a, NFData a, Eq a) => String -> a -> Benchmark
codec name x = bgroup name (codecs x)
{-# INLINE codec #-}

-- | The benchmarks of 'codec'. The pragma makes a copy of them for every
-- type that they are used at, so that each one calls the library as a
-- program that names the type does, not through a dictionary that only this
-- file would have.
--
-- Each decoder is first checked to read the value back: see 'expecting'.
codecs :: forall a. (Serial a, NFData a, Eq a) => a -> [Benchmark]
codecs x =
  [ bench "runPut put" (nf (runPut . put) x),
    bench "encode" (nf encode x),
    decoder "runGet get" (runGet get),
    bench "encodeSerial" (nf encodeSerial x),
    decoder "decodeSerial" decodeSerial
  ]
  where
    decoder :: String -> (ByteString -> Either String a) -> Benchmark
    decoder name decode = env (expecting name (Right x) decode encoded) (bench name . nf decode)
    encoded = runPut (put x)
{-# INLINE codecs #-}

blockHeader :: BlockHeader
blockHeader = BlockHeader 1 blockid (doubleSHA256 (bytes 50 64)) 1231006505 0x1d00ffff 2083236893

-- | The number of transactions of 'block': about as many as a full block of
-- Bitcoin has.
blockSize :: Int
blockSize = 3000

-- | A block of about 1.1 MB, of transactions that differ in their bytes, in
-- their numbers of inputs and outputs, and in whether they have a witness:
-- two in three do, as in a block of Bitcoin today.
block :: Block 'Btc
block = Block blockHeader blockTransactions

-- | The transactions of 'block'.
blockTransactions :: [Tx 'Btc]
blockTransactions = map transaction [1 .. fromIntegral blockSize]
  where
    transaction :: Word64 -> Tx 'Btc
    transaction k
      | k `mod` 3 == 0 = Tx 1 (map (input 107) (seeds k)) (outputs k) [] noLockTime
      | otherwise = Tx 2 (map (input 0) (seeds k)) (outputs k) (map witness (seeds k)) (LockTime (fromIntegral k))
    -- one to three seeds, all different from those of every other transaction
    seeds k = [1000 * k + i | i <- [1 .. 1 + k `mod` 3]]
    input size seed =
      TxIn
        (OutPoint (TxHash (doubleSHA256 (bytes seed 32))) (index seed))
        (bytes (seed + 500) size)
        (Sequence 0xfffffffd)
    index :: Word64 -> Word32
    index seed = fromIntegral (seed `mod` 4)
    outputs k = concat (replicate (fromIntegral (1 + k `mod` 2)) (pair k))
    pair k =
      [ TxOut (Satoshi (1000 + k)) (hex "0014" <> bytes (k + 1) 20),
        TxOut (Satoshi (5000000 + k)) (hex "5120" <> bytes (k + 2) 32)
      ]
    witness seed = [bytes (seed + 600) 72, bytes (seed + 700) 33]

-- | The Merkle root of a block, which a program computes to check that a
-- block holds the transactions its header names, and the hash of a pair of
-- nodes that it is made of. The reference writes the pair through
-- 'runPutS' and allocates a buffer of the
-- default size for 64 bytes.
merkleBenchmarks :: [Benchmark]
merkleBenchmarks =
  [ versus ["merkle"] "doubleSHA256Pair" (nf (uncurry hashPairAsInPlain) pair) (nf (uncurry doubleSHA256Pair) pair),
    bench "buildMerkleRoot of 2,000 txids" (nf buildMerkleRoot txids)
  ]
  where
    pair = (sha256 (B.pack [1]), sha256 (B.pack [2]))
    txids = [TxHash (sha256 (B.pack [fromIntegral i, fromIntegral (i `shiftR` 8)])) | i <- [0 .. 1999 :: Int]]
    hashPairAsInPlain a b = doubleSHA256 (runPut (put a) <> runPut (put b))

-- SHA-256

-- | SHA-256 on the sizes that Bitcoin hashes most: a hash (the second round
-- of a double hash, a key), a pair of nodes of a Merkle tree, a block
-- header, a transaction of ordinary size, and a megabyte, against the C code
-- of crypton that the library used before its own kernel
-- (@cbits\/haskoin_sha256.c@). The reference, named @crypton@, is a copy of
-- the functions of the library before the kernel: crypton's C over memory
-- held for the call, which allocates only the result.
--
-- The functions of the library take the fastest implementation of the
-- kernel that the processor runs. The group @implementations@ times each
-- implementation that it runs by name, through the functions of
-- "Haskoin.Crypto.Hash.Kernel" that take one, so that one machine with the
-- SHA instructions also shows what a processor without them runs.
sha256Benchmarks :: [Benchmark]
sha256Benchmarks =
  [ bgroup
      name
      [ versusNamed "crypton" ["sha256", name] "sha256" (nf sha256Crypton input) (nf sha256 input),
        versusNamed "crypton" ["sha256", name] "doubleSHA256" (nf doubleSha256Crypton input) (nf doubleSHA256 input)
      ]
  | (name, size) <- [("32 B", 32), ("64 B", 64), ("80 B", 80), ("250 B", 250), ("1 MB", 1000000)],
    let input = bytes 80 size
  ]
    <> [ versusNamed
           "crypton"
           ["sha256"]
           "doubleSHA256Pair"
           (nf (uncurry pairCrypton) pair)
           (nf (uncurry doubleSHA256Pair) pair),
         versusNamed "crypton" ["sha256"] "addressHash" (nf addressHashCrypton key) (nf addressHash key),
         bgroup "implementations" (map implementationBenchmarks Kernel.implementations)
       ]
  where
    pair = (sha256 (B.pack [1]), sha256 (B.pack [2]))
    key = bytes 81 33

-- | The hashes of the kernel with one implementation: one message of the
-- sizes of a pair of nodes and of a megabyte, the double hash of a block
-- header, and a level of 2,000 nodes of a Merkle tree, which the eight lanes
-- of AVX2 hash eight pairs at a time.
implementationBenchmarks :: Kernel.Implementation -> Benchmark
implementationBenchmarks impl =
  bgroup
    (show impl)
    [ bench "sha256, 64 B" (nf (Kernel.sha256With impl) (bytes 82 64)),
      bench "sha256, 1 MB" (nf (Kernel.sha256With impl) (bytes 83 1000000)),
      bench "doubleSha256, 80 B" (nf (Kernel.doubleSha256With impl) (bytes 84 80)),
      bench "doubleSha256Pairs, 2,000 nodes" (nf (Kernel.doubleSha256PairsWith impl) (bytes 85 64000))
    ]

-- | 'sha256' before the kernel.
sha256Crypton :: ByteString -> ShortByteString
sha256Crypton b =
  unsafeDupablePerformIO . BA.withByteArray b $ \input ->
    withSHA256 $ \context digest -> do
      hashSHA256 context input (B.length b) digest
      Short.packCStringLen (castPtr digest, 32)

-- | 'doubleSHA256' before the kernel.
doubleSha256Crypton :: ByteString -> ShortByteString
doubleSha256Crypton b =
  unsafeDupablePerformIO . BA.withByteArray b $ \input ->
    withSHA256 $ \context digest -> do
      hashSHA256 context input (B.length b) digest
      hashSHA256 context digest 32 digest
      Short.packCStringLen (castPtr digest, 32)

-- | 'doubleSHA256Pair' before the kernel.
pairCrypton :: Hash256 -> Hash256 -> ShortByteString
pairCrypton a b =
  unsafeDupablePerformIO $
    allocaBytesAligned (size + 64) 16 $ \context -> do
      let input = context `plusPtr` size
      Short.copyToPtr a.get 0 input 32
      Short.copyToPtr b.get 0 (input `plusPtr` 32) 32
      hashSHA256 context input 64 input
      hashSHA256 context input 32 input
      Short.packCStringLen (castPtr input, 32)
  where
    size = hashInternalContextSize SHA256

-- | 'addressHash' before the kernel: the pure interface of crypton.
addressHashCrypton :: ByteString -> ByteString
addressHashCrypton = BA.convert . hashWith RIPEMD160 . hashWith SHA256

-- | Memory for a SHA-256 context of crypton and a digest after it.
withSHA256 :: (Ptr (Context SHA256) -> Ptr Word8 -> IO a) -> IO a
withSHA256 action =
  allocaBytesAligned (size + 32) 16 $ \context -> action context (context `plusPtr` size)
  where
    size = hashInternalContextSize SHA256

-- | One SHA-256 with crypton's context, into the digest.
hashSHA256 :: Ptr (Context SHA256) -> Ptr Word8 -> Int -> Ptr Word8 -> IO ()
hashSHA256 context input len digest = do
  hashInternalInit context
  hashInternalUpdate context input (fromIntegral len)
  hashInternalFinalize context (castPtr digest)
