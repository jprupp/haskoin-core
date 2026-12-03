{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- |
-- Module      : Main
-- Description : Benchmarks of the hot paths of a server
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
--
-- A server that indexes the block chain writes hex, addresses and JSON for
-- every input and output that it shows, so those few functions decide how
-- fast it answers. Releases 1.6.3 and 1.6.4 rewrote them for speed. Some of
-- the rewrites were slower than what they replaced, and some of the figures
-- quoted for them held only at @-O2@, or not at all. The package had no
-- benchmark to check them with. This suite is here so that a claim about
-- speed can be checked by anyone, and so that the next rewrite is measured
-- before it is released.
--
-- The group @serial@ is about the other half of such a server: the bytes
-- that it keeps. It reads a transaction from its database for every one that
-- it returns, and writes and hashes every transaction of a block that it
-- imports. That group has no reference from 1.6.0: it measures each type
-- through every way to its bytes, with the memory that each allocates, and
-- is compared with a run of the release before.
--
-- Wherever it is possible, a function of the library is measured next to the
-- same work done the way haskoin-core 1.6.0 did it, copied into this file as
-- a reference. The reference is the benchmark named @as in 1.6.0@, and the
-- function of the library is the one named @now@, printed with the ratio
-- between the two: below 1 the library is faster than the reference. A
-- reference is a copy compiled here, not the old library, so it shows what
-- the old method costs, not exactly what the old release cost.
--
-- Run it at both levels of optimisation. The package is built with @-O1@
-- unless the user asks otherwise, and code that is only fast with @-O2@ is
-- not fast for most users:
--
-- > stack bench
-- > stack bench --ghc-options -O2
--
-- The group @validation@ validates whole blocks of the main network with
-- every script, as a node does when it connects a block: the time per block,
-- and, divided by the number of inputs that the suite prints for it, per
-- input.
--
-- The README says how to run a part of it and how to compare two runs.
module Main (main) where

import Control.DeepSeq (NFData (..))
import Control.Monad (unless, (<=<))
import Data.Aeson (FromJSON (..), ToJSON (toEncoding), withObject, (.:))
-- Validation of Bitcoin Cash: see bchnValidationBenchmarks at the end
import Data.Aeson qualified as BchnJson
import Data.Aeson.Encoding (Encoding, encodingToLazyByteString, unsafeToEncoding)
import Data.Aeson.Types qualified as BchnJson
import Data.Base16.Types (extractBase16)
import Data.Binary qualified as Binary
import Data.Bits (shiftR, xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Base16 (encodeBase16)
import Data.ByteString.Builder (Builder, char7, lazyByteStringHex, toLazyByteString, word8)
import Data.ByteString.Lazy qualified as L
import Data.ByteString.Lazy.Base16 qualified as L16
import Data.Bytes.Get (isEmpty, runGetS)
import Data.Bytes.Put (runPutL, runPutS)
import Data.Bytes.Serial (Serial (deserialize, serialize))
import Data.Char (chr)
import Data.List (intercalate)
-- The commitment to the coins: see utxoHashBenchmarks at the end

-- Snapshots of the coin set: see snapshotBenchmarks at the end
import Data.List qualified as SnapList
import Data.Map.Strict qualified as BchnMap
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, listToMaybe)
import Data.Serialize qualified as Cereal
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Lazy qualified as LT
import Data.Word (Word32, Word64)
import Haskoin
import Haskoin.Validation.BitcoinCashNode.Abla qualified as BchnAbla
import Haskoin.Validation.BitcoinCashNode.Block qualified as BchnBlock
-- The mempool of Bitcoin Cash Node: see mempoolBenchmarks at the end
import Haskoin.Validation.BitcoinCashNode.Mempool.Pool qualified as Mempool
import Haskoin.Validation.BitcoinCore.Block (validateBlock)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import Haskoin.Validation.Common qualified as Validation
import Haskoin.Validation.Snapshot qualified as Snapshot
import Haskoin.Validation.UtxoHash qualified as UtxoHash
import Haskoin.Crypto.MuHash qualified as MuHash
import Numeric (showIntAtBase)
-- The cluster mempool
import Haskoin.Validation.BitcoinCore.Mempool.Accept qualified as CoreAccept
import Haskoin.Validation.BitcoinCore.Mempool.BitSet qualified as MempoolSet
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac qualified as MempoolFee
import Haskoin.Validation.BitcoinCore.Mempool.Linearize qualified as MempoolLin
import Haskoin.Validation.BitcoinCore.Mempool.Pool qualified as CorePool
import Haskoin.Validation.BitcoinCore.Policy qualified as CorePolicy
import Test.Tasty.Bench

main :: IO ()
main =
  defaultMain
    [ bgroup "hex" hexBenchmarks,
      bgroup "address" addressBenchmarks,
      bgroup "json" jsonBenchmarks,
      bgroup "base58" base58Benchmarks,
      bgroup "serial" serialBenchmarks,
      bgroup "headers" headerBenchmarks,
      bgroup "validation" validationBenchmarks,
      bgroup "bchn-validation" bchnValidationBenchmarks,
      bgroup "utxo-hash" utxoHashBenchmarks,
      bgroup "snapshot" snapshotBenchmarks,
      bgroup "bchn-mempool" mempoolBenchmarks,
      bgroup "mempool" coreMempoolBenchmarks,
      bgroup "merkle" merkleBenchmarks,
      bgroup "framing" framingBenchmarks
    ]

-- | The benchmark of a function of the library, named @now@, after the same
-- work done as haskoin-core 1.6.0 did it, named @as in 1.6.0@. The first
-- argument is the names of the groups that the pair is in, outermost first:
-- tasty-bench finds the reference by its full name, to print how many times
-- as long as the reference the library takes.
versus :: [String] -> String -> Benchmarkable -> Benchmarkable -> Benchmark
versus groups name old new =
  bgroup
    name
    [ bench reference old,
      bcompare (intercalate " && " (zipWith field [0 :: Int ..] path)) (bench "now" new)
    ]
  where
    reference = "as in 1.6.0"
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
-- would be. haskoin-core 1.6.4 treated chunks under 256 bytes differently
-- from longer ones, so both sides of that line are measured.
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
      [ versus ["hex", "hexBuilder"] name (nf (toLazyByteString . hexBuilder160) input) $
          nf (toLazyByteString . hexBuilder) input
      | (name, input) <- lazyInputs
      ],
    bgroup "hexEncoding" $
      [ versus ["hex", "hexEncoding"] name (nf (encodingToLazyByteString . hexEncoding160) input) $
          nf (encodingToLazyByteString . hexEncoding) input
      | (name, input) <- lazyInputs
      ],
    bgroup "encodeHex" $
      [ versus ["hex", "encodeHex"] name (nf encodeHex160 input) (nf encodeHex input)
      | (name, size) <- sizes,
        let input = bytes 1 size
      ],
    bgroup "encodeHexLazy" $
      [ versus ["hex", "encodeHexLazy"] name (nf encodeHexLazy160 input) (nf encodeHexLazy input)
      | (name, input) <- lazyInputs
      ],
    bgroup "hash" $
      [ versus ["hex", "hash"] "txHashToHex" (nf txHashToHex160 txid) (nf txHashToHex txid),
        versus ["hex", "hash"] "blockHashToHex" (nf blockHashToHex160 blockid) (nf blockHashToHex blockid)
      ]
  ]
  where
    lazyInputs =
      [(name, L.fromStrict (bytes 2 size)) | (name, size) <- sizes]
        <> [ ("1 MB as serialized", megabyteSerialized),
             ("1 MB in chunks of 100 B", megabyteSmallChunks)
           ]

-- | 'hexBuilder' of haskoin-core 1.6.0: the hex of the builder of bytestring.
hexBuilder160 :: L.ByteString -> Builder
hexBuilder160 = lazyByteStringHex

-- | 'hexEncoding' of haskoin-core 1.6.0.
hexEncoding160 :: L.ByteString -> Encoding
hexEncoding160 b = unsafeToEncoding (char7 '"' <> hexBuilder160 b <> char7 '"')

-- | 'encodeHex' of haskoin-core 1.6.0: the encoder of the base16 package.
encodeHex160 :: ByteString -> Text
encodeHex160 = extractBase16 . encodeBase16

-- | 'encodeHexLazy' of haskoin-core 1.6.0.
encodeHexLazy160 :: L.ByteString -> LT.Text
encodeHexLazy160 = extractBase16 . L16.encodeBase16

-- | 'txHashToHex' of haskoin-core 1.6.0: serialize the hash, reverse it and
-- write its hex.
txHashToHex160 :: TxHash -> Text
txHashToHex160 (TxHash h) = encodeHex160 (B.reverse (runPutS (serialize h)))

-- | 'blockHashToHex' of haskoin-core 1.6.0.
blockHashToHex160 :: BlockHash -> Text
blockHashToHex160 (BlockHash h) = encodeHex160 (B.reverse (runPutS (serialize h)))

txid :: TxHash
txid = TxHash (doubleSHA256 (bytes 6 250))

blockid :: BlockHash
blockid = BlockHash (doubleSHA256 (bytes 7 80))

-- Addresses

-- | The scripts of outputs that a server reads the address of. The first
-- four are the kinds that 'scriptToAddressBS' tells by their bytes. The
-- others are read by the script parser: Taproot and data carriers are a large
-- share of the outputs of Bitcoin today, so they are not a corner case.
scripts :: [(String, Network, ByteString)]
scripts =
  [ ("P2PKH", btc, hex "76a914" <> bytes 10 20 <> hex "88ac"),
    ("P2SH", btc, hex "a914" <> bytes 11 20 <> hex "87"),
    ("P2WPKH", btc, hex "0014" <> bytes 12 20),
    ("P2WSH", btc, hex "0020" <> bytes 13 32),
    ("Taproot", btc, hex "5120" <> bytes 14 32),
    ("witness version 2 with 20 bytes", btc, hex "5214" <> bytes 15 20),
    ("OP_RETURN with 20 bytes", btc, hex "6a14" <> bytes 16 20),
    ("OP_RETURN with 80 bytes", btc, hex "6a4c50" <> bytes 17 80),
    ("pay to public key", btc, hex "21" <> key1 <> hex "ac"),
    ("multisig 2 of 3", btc, multisig),
    ("empty script", btc, B.empty),
    ("non-standard script", btc, hex "76a914" <> bytes 18 20 <> hex "88ad51"),
    ("P2SH32 on Bitcoin Cash", bch, hex "aa20" <> bytes 19 32 <> hex "87"),
    ("P2PKH on Bitcoin Cash", bch, hex "76a914" <> bytes 20 20 <> hex "88ac"),
    ("P2WPKH on Bitcoin Cash", bch, hex "0014" <> bytes 21 20)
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
      [ env (expecting name (address160 net script) (eitherToMaybe . scriptToAddressBS net) script) $ \s ->
          versus ["address", "scriptToAddressBS"] name (nf (scriptToAddressBS160 net) s) $
            nf (scriptToAddressBS net) s
      | (name, net, script) <- scripts
      ],
    -- the text of an address, which a server writes after reading it
    bgroup "addrToText" $
      [ bench name (nf (addrToText net) address)
      | (name, net, script) <- scripts,
        Right address <- [scriptToAddressBS net script]
      ]
  ]
  where
    -- The function and its reference give the same address, or both none.
    -- Their errors differ in their text.
    address160 net = eitherToMaybe . scriptToAddressBS160 net

-- | 'scriptToAddressBS' of haskoin-core 1.6.0: parse the script whatever it
-- is, then decode the output, then find its address.
scriptToAddressBS160 :: Network -> ByteString -> Either String Address
scriptToAddressBS160 net =
  maybeToEither "Could not decode address" . outputAddress net <=< unmarshal160

-- | What @unmarshal@ did for a 'ScriptOutput' in haskoin-core 1.6.0: run a
-- parser that is written for any monad, through the dictionary of its
-- class. The library called it that way, and that is why parsing a script of
-- 34 bytes took most of a microsecond. The pragma keeps GHC from making a
-- copy of this function for the one type it is used at here, which would
-- measure a parser that 1.6.0 did not have. With it, this reference takes
-- as long as @scriptToAddressBS@ of 1.6.0 built from its tag, or up to a
-- tenth less.
unmarshal160 :: (Serial a) => ByteString -> Either String a
unmarshal160 = runGetS $ do
  value <- deserialize
  done <- isEmpty
  unless done $ fail "unmarshal: bytes left over after the value"
  return value
{-# OPAQUE unmarshal160 #-}

-- JSON

-- | Transactions with scripts of the usual shapes and sizes. The bytes of
-- the scripts are made up: writing JSON does not parse them.
transactions :: [(String, Tx)]
transactions =
  [ ( "legacy transaction, 2 inputs and 2 outputs",
      Tx 1 [input 30 (bytes 31 107), input 32 (bytes 33 107)] outputs [] 0
    ),
    ( "SegWit transaction, 2 inputs and 2 outputs",
      Tx 2 [input 34 B.empty, input 35 B.empty] outputs [witness 36, witness 37] 0
    ),
    ( "transaction with 2 multisig inputs of 254 and 296 bytes",
      Tx 1 [input 38 (bytes 39 254), input 40 (bytes 41 296)] outputs [] 0
    ),
    ( "transaction with 100 inputs and 100 outputs",
      Tx 1 [input k (bytes (k + 1000) 107) | k <- [100 .. 199]] (concat (replicate 50 outputs)) [] 0
    )
  ]
  where
    input seed script = TxIn (OutPoint (TxHash (doubleSHA256 (bytes seed 32))) 1) script 0xffffffff
    outputs =
      [ TxOut 5000000000 (hex "76a914" <> bytes 42 20 <> hex "88ac"),
        TxOut 123456 (hex "0020" <> bytes 43 32)
      ]
    -- a signature and a public key
    witness seed = [bytes seed 72, bytes (seed + 100) 33]

jsonBenchmarks :: [Benchmark]
jsonBenchmarks =
  [ bgroup "toEncoding" $
      [bench name (nf encoded tx) | (name, tx) <- transactions]
        <> [ versus ["json", "toEncoding"] "TxHash" (nf (encodingToLazyByteString . txHashEncoding160) txid) $
               nf encoded txid,
             bench "BlockHash" (nf encoded blockid),
             bench "BlockHeader" (nf encoded header)
           ]
  ]
  where
    encoded :: (ToJSON a) => a -> L.ByteString
    encoded = encodingToLazyByteString . toEncoding
    header = blockHeader

-- | The JSON encoding of 'TxHash' of haskoin-core 1.6.0.
txHashEncoding160 :: TxHash -> Encoding
txHashEncoding160 = hexEncoding160 . L.reverse . runPutL . serialize

-- Base58

base58Benchmarks :: [Benchmark]
base58Benchmarks =
  [ bgroup "encodeBase58" $
      [ versus ["base58", "encodeBase58"] name (nf encodeBase58160 input) (nf encodeBase58 input)
      | (name, size) <- lengths,
        let input = bytes 60 size
      ],
    bench "encodeBase58Check of 21 B" (nf encodeBase58Check (bytes 61 21)),
    env (expecting decodeName (Just address) decodeBase58Check (encodeBase58Check address)) $
      bench decodeName . nf decodeBase58Check
  ]
  where
    decodeName = "decodeBase58Check of an address"
    address = bytes 62 21
    -- an address with its checksum, an extended key with its checksum, and
    -- lengths that nothing in Bitcoin has, where the cost grows with the
    -- square of the length
    lengths = [("25 B", 25), ("82 B", 82), ("2 kB", 2000), ("20 kB", 20000)]

-- | 'encodeBase58' of haskoin-core 1.6.0: the bytes as one 'Integer',
-- divided by 58 a digit at a time into a list of characters.
encodeBase58160 :: ByteString -> Text
encodeBase58160 bs = T.replicate (B.length zeros) "1" <> digits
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
-- @encode@ and @decode@ of cereal, and 'runPutS' with 'serialize' and
-- 'runGetS' with 'deserialize' of the bytes package. They give the same
-- bytes, but they reach the code of the library by different doors, and one
-- may be fast while the other is not. A transaction is measured through
-- binary too.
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
    codec "TxOut" (TxOut 123456 (hex "0020" <> bytes 43 32)),
    codec "TxIn" (TxIn outpoint (bytes 72 107) 0xffffffff),
    codec "BlockHeader" blockHeader,
    codec "Address, P2PKH" (PubKeyAddress (addressHash (bytes 73 33))),
    codec "Address, P2WSH" (WitnessScriptAddress (sha256 (bytes 74 33))),
    bgroup "Tx" $
      [ bgroup name (codecs tx <> binaryCodecs tx)
      | (name, tx) <- take 2 transactions
      ],
    codec ("Block of " <> show blockSize <> " transactions") block,
    -- a block as a node gets it from a peer and sends it to one; half of
    -- the time is the checksum of the payload
    bgroup
      ("Message with a block of " <> show blockSize <> " transactions")
      [ bench "putMessage" (nf (runPutS . putMessage btc) message),
        env (expecting "getMessage" (Right message) getBlock (runPutS (putMessage btc message))) $
          bench "getMessage" . nf getBlock
      ],
    bgroup "hash" $
      [ bgroup
          name
          [ bench "txHash" (nf txHash tx),
            bench "txWitnessHash" (nf txWitnessHash tx),
            bench "txWeight" (nf txWeight tx),
            -- what is left of the two above once the bytes are written
            bench "doubleSHA256 of its bytes" (nf doubleSHA256 (runPutS (serialize tx)))
          ]
      | (name, tx) <- take 2 transactions
      ]
        <> [ bench "headerHash" (nf headerHash blockHeader),
             bench ("txHash of " <> show blockSize <> " transactions") (nf (map txHash) blockTransactions)
           ]
  ]
  where
    outpoint = OutPoint txid 1
    message = MBlock block
    getBlock = runGetS (getMessage btc)

-- | A value written and read through cereal and through the bytes package.
codec :: (Serial a, Cereal.Serialize a, NFData a, Eq a) => String -> a -> Benchmark
codec name x = bgroup name (codecs x)
{-# INLINE codec #-}

-- | The benchmarks of 'codec'. The pragma makes a copy of them for every
-- type that they are used at, so that each one calls the library as a
-- program that names the type does, not through a dictionary that only this
-- file would have.
--
-- Each decoder is first checked to read the value back: see 'expecting'.
codecs :: forall a. (Serial a, Cereal.Serialize a, NFData a, Eq a) => a -> [Benchmark]
codecs x =
  [ bench "cereal encode" (nf Cereal.encode x),
    decoder "cereal decode" Cereal.decode,
    bench "runPutS serialize" (nf (runPutS . serialize) x),
    decoder "runGetS deserialize" (runGetS deserialize),
    bench "encodeSerial" (nf encodeSerial x),
    decoder "decodeSerial" decodeSerial
  ]
  where
    decoder :: String -> (ByteString -> Either String a) -> Benchmark
    decoder name decode = env (expecting name (Right x) decode encoded) (bench name . nf decode)
    encoded = runPutS (serialize x)
{-# INLINE codecs #-}

-- | A value written and read through binary, which works on lazy bytes.
binaryCodecs :: forall a. (Binary.Binary a, NFData a, Eq a) => a -> [Benchmark]
binaryCodecs x =
  [ bench "binary encode" (nf Binary.encode x),
    env (expecting "binary decode" x Binary.decode (Binary.encode x)) $
      bench "binary decode" . nf (Binary.decode :: L.ByteString -> a)
  ]
{-# INLINE binaryCodecs #-}

blockHeader :: BlockHeader
blockHeader = BlockHeader 1 blockid (doubleSHA256 (bytes 50 64)) 1231006505 0x1d00ffff 2083236893

-- | The number of transactions of 'block': about as many as a full block of
-- Bitcoin has.
blockSize :: Int
blockSize = 3000

-- | A block of about 1.1 MB, of transactions that differ in their bytes, in
-- their numbers of inputs and outputs, and in whether they have a witness:
-- two in three do, as in a block of Bitcoin today.
block :: Block
block = Block blockHeader blockTransactions

-- | The transactions of 'block'.
blockTransactions :: [Tx]
blockTransactions = map transaction [1 .. fromIntegral blockSize]
  where
    transaction :: Word64 -> Tx
    transaction k
      | k `mod` 3 == 0 = Tx 1 (map (input 107) (seeds k)) (outputs k) [] 0
      | otherwise = Tx 2 (map (input 0) (seeds k)) (outputs k) (map witness (seeds k)) (fromIntegral k)
    -- one to three seeds, all different from those of every other transaction
    seeds k = [1000 * k + i | i <- [1 .. 1 + k `mod` 3]]
    input size seed =
      TxIn (OutPoint (TxHash (doubleSHA256 (bytes seed 32))) (index seed)) (bytes (seed + 500) size) 0xfffffffd
    index :: Word64 -> Word32
    index seed = fromIntegral (seed `mod` 4)
    outputs k = concat (replicate (fromIntegral (1 + k `mod` 2)) (pair k))
    pair k =
      [ TxOut (1000 + k) (hex "0014" <> bytes (k + 1) 20),
        TxOut (5000000 + k) (hex "5120" <> bytes (k + 2) 32)
      ]
    witness seed = [bytes (seed + 600) 72, bytes (seed + 700) 33]

-- | Connecting a batch of 2,000 headers, the most a peer sends in one
-- @headers@ message, on top of a chain of 100,000 headers that already uses
-- the aserti3-2d difficulty algorithm of Bitcoin Cash. That algorithm needs
-- the anchor block of the chain, which is far below the tip, and a node
-- syncing headers spends its time here. The headers are mined at the easiest
-- target of a test network, so that the chain can be built in a moment, and
-- kept in the memory store of the library, so that the figure is the cost of
-- the validation and not of a database.
--
-- The network is regtest, which has no 'asertAnchorBlock', so 'connectBlocks'
-- searches for the anchor once. 'connectBlock' of a single header is timed
-- twice: on that network, where it searches, and with the anchor set as on
-- mainnet, where it walks to it.
--
-- Each case is run once before it is timed, and the suite stops if its headers
-- do not connect: a failure that came early would otherwise look fast.
headerBenchmarks :: [Benchmark]
headerBenchmarks =
  [ env (checked (connectBlocks net now batch) (length batch)) $ \ ~(mem, hs) ->
      bench "connectBlocks 2000 at 100000" $
        nf (\hs' -> fst (runHeaderMemory (connectBlocks net now hs') mem)) hs,
    env (checked (fmap pure <$> connectBlock net now next) 1) $ \ ~(mem, _) ->
      bench "connectBlock 1 at 100000, anchor searched" $
        nf (\h -> fst (runHeaderMemory (connectBlock net now h) mem)) next,
    env (checked (fmap pure <$> connectBlock anchorNet now next) 1) $ \ ~(mem, _) ->
      bench "connectBlock 1 at 100000, anchor known" $
        nf (\h -> fst (runHeaderMemory (connectBlock anchorNet now h) mem)) next
  ]
  where
    base = 100000
    (old, batch) =
      splitAt base . fromMaybe (error "Bench: no nonce") $
        appendBlocks net 0 net.genesisHeader (base + 2000)
    next = case batch of
      h : _ -> h
      [] -> error "Bench: no header to connect"
    now = net.genesisHeader.timestamp + 600 * fromIntegral (base + 3000)
    net =
      bchRegTest
        { powNoRetarget = False,
          minDiffBlocks = False,
          edaHeight = Nothing,
          daaHeight = Nothing,
          asertActivationTime = Just (net.genesisHeader.timestamp + 600 * 20),
          checkpoints = []
        }
    -- The same network with the anchor of this chain set, as on mainnet.
    anchorNet = (net :: Network) {asertAnchorBlock = Just (anchor.height, headerHash anchor.header)}
    anchor =
      either error (fromMaybe (error "Bench: no anchor")) $
        fst (runHeaderMemory (asertAnchor net chain.best) chain)
    -- The store and the batch, once the given connection gave the number of
    -- headers expected.
    checked :: HeaderState (Either String [BlockNode]) -> Int -> IO (HeaderMemory, [BlockHeader])
    checked run n = case fst (runHeaderMemory run chain) of
      Right nodes
        | length nodes == n -> return (chain, batch)
        | otherwise -> fail ("Bench: connected " <> show (length nodes) <> " headers instead of " <> show n)
      Left err -> fail ("Bench: the headers do not connect: " <> err)
    -- The store holding the first headers, built directly, without
    -- validation, so that building it is quick.
    chain = foldl' add (initialChain net) old
    add :: HeaderMemory -> BlockHeader -> HeaderMemory
    add mem bh =
      let par = mem.best
          h = par.height + 1
          sk = fromMaybe (error "no skip") (fst (runHeaderMemory (getAncestor (skipHeight h) par) mem))
          node = BlockNode bh h (par.work + headerWork bh) (headerHash sk.header)
       in snd (runHeaderMemory (addBlockHeader node >> setBestBlockHeader node) mem)

-- | One block of @data/core_mainnet_blocks.json@ (see
-- @scripts/fetch-core-blocks.py@), as it is written.
data MainnetEntry = MainnetEntry
  { entryHeight :: !Word32,
    entryParentMtp :: !Word32,
    entryMtps :: !(Map.Map Text Word32),
    entryBlock :: !Text,
    entrySpent :: ![Maybe (Word64, Text, Word32, Bool)]
  }

instance FromJSON MainnetEntry where
  parseJSON = withObject "block" $ \o ->
    MainnetEntry <$> o .: "height" <*> o .: "parentMtp" <*> o .: "mtps" <*> o .: "block" <*> o .: "spent"

-- | Validating each block of the file in full, with the scripts of every
-- input ('validateBlock'), one after the other on one core. The suite
-- prints the number of inputs of each block when it loads it. The block is
-- checked once before it is timed, and the suite stops if it does not
-- pass.
validationBenchmarks :: [Benchmark]
validationBenchmarks =
  [ env (load i) $ \ ~(validate, blk) -> bench ("validateBlock, mainnet block " <> show i) (whnf validate blk)
  | i <- [0 .. 3 :: Int]
  ]
  where
    -- the validation as a function of the block, so that each run of the
    -- benchmark validates it again
    load :: Int -> IO (Block -> Bool, Block)
    load i = do
      entries <- readTestFile "core_mainnet_blocks.json" :: IO [MainnetEntry]
      e <- case drop i entries of
        e : _ -> return e
        [] -> fail "Bench: no such block"
      blk <- either fail return (maybe (Left "bad hex") Right (decodeHex (entryBlock e)) >>= runGetS deserialize)
      let inputs = [inp.outpoint | t <- drop 1 blk.txs, inp <- t.inputs]
          coins =
            Map.fromList
              [ (o, Utxo (TxOut v (fromMaybe B.empty (decodeHex s))) h cb)
              | (o, Just (v, s, h, cb)) <- zip inputs (entrySpent e)
              ]
          ctx = ChainContext (entryHeight e) (entryParentMtp e) (\h -> Map.lookup (T.pack (show h)) (entryMtps e))
          validate b = either (const False) (const True) (validateBlock btc ctx (`Map.lookup` coins) b)
      unless (validate blk) $ fail ("Bench: block " <> show (entryHeight e) <> " does not pass")
      putStrLn ("block " <> show i <> ": height " <> show (entryHeight e) <> ", " <> show (length inputs) <> " inputs")
      return (validate, blk)

-- * Validation of Bitcoin Cash

-- | 'BchnBlock.validateBlock' of real blocks of the main network, mined
-- under the rules of May 2026, with every coin they spend
-- (@data/bchn_mainnet_blocks.json@): all the rules of the node, and the
-- script of every input with the flags of a block, on one core. Block
-- 951276 has 47 transactions and 190 inputs; 951300 has 55 and 152.
bchnValidationBenchmarks :: [Benchmark]
bchnValidationBenchmarks =
  [ env (bchnMainnetBlock 951276) $ \b ->
      bench "validateBlock 951276 (190 inputs)" (whnf bchnValidate b),
    env (bchnMainnetBlock 951300) $ \b ->
      bench "validateBlock 951300 (152 inputs)" (whnf bchnValidate b)
  ]

-- | A mainnet block with what its validation needs: its height, the median
-- time past of its parent, the state of ABLA after its parent, the block,
-- and the coins it spends.
data BchnMainnet = BchnMainnet !Word32 !Word32 !BchnAbla.AblaState !Block !(BchnMap.Map OutPoint Validation.Utxo)

instance NFData BchnMainnet where
  rnf (BchnMainnet h t a b c) = h `seq` t `seq` a `seq` rnf b `seq` rnf (BchnMap.size c)

-- | The signature checks of the block, or -1 if it is not valid: forcing
-- it runs every rule and every script.
bchnValidate :: BchnMainnet -> Int
bchnValidate (BchnMainnet h t a b coins) =
  either (const (-1)) (.sigChecks) $
    BchnBlock.validateBlock bch ctx (Just a) (`BchnMap.lookup` coins) b
  where
    ctx = Validation.ChainContext h t (const Nothing)

-- | Read a block of @data/bchn_mainnet_blocks.json@.
bchnMainnetBlock :: Word32 -> IO BchnMainnet
bchnMainnetBlock want = do
  values <- either fail return =<< BchnJson.eitherDecodeFileStrict' "data/bchn_mainnet_blocks.json"
  found <- either fail return (mapM (BchnJson.parseEither parse) values)
  case [x | x@(BchnMainnet h _ _ _ _) <- found, h == want] of
    x : _ | bchnValidate x >= 0 -> return x
    _ -> fail ("Bench: block " <> show want <> " missing or not valid")
  where
    parse = BchnJson.withObject "block" $ \o -> do
      h <- o .: "height"
      t <- o .: "medianTimePast"
      a <-
        o .: "parentAbla"
          >>= BchnJson.withObject
            "abla"
            (\x -> BchnAbla.AblaState <$> x .: "blockSize" <*> x .: "controlBlockSize" <*> x .: "elasticBufferSize")
      b <- o .: "block" >>= fromHex
      cs <- o .: "coins" >>= mapM coin
      return (BchnMainnet h t a b (BchnMap.fromList cs))
    coin = BchnJson.withObject "coin" $ \c -> do
      hexId <- c .: "txid"
      index <- c .: "index"
      output <- c .: "output" >>= fromHex
      h <- c .: "height"
      cb <- c .: "coinbase"
      op <- maybe (fail "txid") (\x -> return (OutPoint x index)) (hexToTxHash hexId)
      return (op, Validation.Utxo output h cb)
    fromHex :: (Serial a) => Text -> BchnJson.Parser a
    fromHex x = either fail return (runGetS deserialize (fromMaybe B.empty (decodeHex x)))

-- The commitment to the coins

-- | The cost of the commitment to a set of coins: adding 100 coins to an
-- empty state, for each hash (divide by 100 for the cost of a coin, which
-- is also that of removing one), and the commitment of a state, which for
-- MuHash3072 costs a modular inverse.
utxoHashBenchmarks :: [Benchmark]
utxoHashBenchmarks =
  [ bench "MuHash3072, 100 coins" $ nf (addAll UtxoHash.UtxoMuHash) utxoHashCoins,
    bench "EC multiset hash, 100 coins" $ nf (addAll UtxoHash.UtxoEcmh) utxoHashCoins,
    -- the same coins as made by one block, in one call of each hash
    bench "MuHash3072, 100 coins of a block" $ nf (connect UtxoHash.UtxoMuHash) utxoHashCoins,
    bench "EC multiset hash, 100 coins of a block" $ nf (connect UtxoHash.UtxoEcmh) utxoHashCoins,
    bench "MuHash3072, commitment" $ nf (commit UtxoHash.UtxoMuHash) (take 1 utxoHashCoins),
    bench "EC multiset hash, commitment" $ nf (commit UtxoHash.UtxoEcmh) (take 1 utxoHashCoins),
    -- the parts of the cost of a coin for MuHash3072, 100 coins each
    bench "MuHash3072 parts, bytes of 100 coins" $ nf (map (coinBytes UtxoHash.UtxoMuHash)) utxoHashCoins,
    bench "MuHash3072 parts, 100 elements" $ nf (map MuHash.muHashElement) muHashItems,
    bench "MuHash3072 parts, 100 products" $ nf (foldl (<>) mempty) muHashSingles
  ]
  where
    coinBytes kind (op, c) = UtxoHash.utxoHashBytes kind op c
    muHashItems = map (coinBytes UtxoHash.UtxoMuHash) utxoHashCoins
    muHashSingles = map MuHash.muHashOf muHashItems
    commit kind = UtxoHash.utxoCommitment . addAll kind
    connect kind cs = UtxoHash.connectCoins 1 blockid (Validation.CoinChanges [] cs) (UtxoHash.emptyUtxoHashOf kind)
    addAll kind = foldl (\h (op, c) -> UtxoHash.addCoin op c h) (UtxoHash.emptyUtxoHashOf kind)

-- | 100 coins of pay to public key hash, each of its own transaction.
utxoHashCoins :: [(OutPoint, Utxo)]
utxoHashCoins =
  [ (OutPoint (TxHash (sha256 (B.pack [i]))) (fromIntegral i), Utxo (TxOut 100000 script) 800000 False)
  | i <- [0 .. 99]
  ]
  where
    script = B.pack ([0x76, 0xa9, 0x14] <> replicate 20 0xab <> [0x88, 0xac])

-- Snapshots of the coin set

-- | The reader of snapshot files ("Haskoin.Validation.Snapshot") on a file
-- of 100,000 coins of pay to public key hash made in memory and read in
-- chunks of 1 MB, as from a file: without the running hash (the parse and
-- @hash_serialized_3@ only), with MuHash3072 on one core, and with the EC
-- multiset hash of Bitcoin Cash. Divide 100,000 by the time for the coins
-- a second; a snapshot of the main network of Bitcoin has about 180
-- million.
snapshotBenchmarks :: [Benchmark]
snapshotBenchmarks =
  [ env (return (snapshotFile btcRegTest)) $ \file ->
      bench "read 100,000 coins, hash_serialized_3 only" $ nf (readCount btcRegTest False) file,
    env (return (snapshotFile btcRegTest)) $ \file ->
      bench "read 100,000 coins, with MuHash3072" $ nf (readCount btcRegTest True) file,
    env (return (snapshotFile bchRegTest)) $ \file ->
      bench "read 100,000 coins, with the EC multiset hash" $ nf (readCount bchRegTest True) file
  ]
  where
    readCount net hashing file =
      let opts = Snapshot.ReadOptions (Snapshot.givenBase 800000) hashing 0
       in either
            (error . show)
            (\(n, s) -> (n :: Int, fmap UtxoHash.utxoCommitment s.utxoHash))
            (Snapshot.foldSnapshot net opts (\n _ -> n + 1) 0 (chunks file))
    chunks b
      | B.null b = []
      | otherwise = B.take 1048576 b : chunks (B.drop 1048576 b)

-- | A snapshot of 100,000 coins of pay to public key hash, one or two to a
-- transaction, in the order of the node.
snapshotFile :: Network -> ByteString
snapshotFile net = header <> L.toStrict (toLazyByteString (body <> end))
  where
    coins =
      SnapList.sortOn
        (\(op, _) -> (op.hash, op.index))
        [ (OutPoint (coinTxid i) j, Utxo (TxOut (fromIntegral i * 1000) (p2pkh i)) 700000 False)
        | i <- [1 .. 66667],
          j <- if even i then [0, 1] else [0],
          i < 66667 || j == 0
        ]
    coinTxid i = TxHash (sha256 (runPutS (serialize (i :: Word32))))
    p2pkh i = B.pack [0x76, 0xa9, 0x14] <> B.take 20 (runPutS (serialize (sha256 (runPutS (serialize i))))) <> end'
    end' = B.pack [0x88, 0xac]
    base = "0000000000000000000000000000000000000000000000000000000000000001"
    meta = Snapshot.snapshotMetadata net base (fromIntegral (length coins)) Nothing
    end = either (error . show) id (Snapshot.finishSnapshotWriter w1)
    (w0, header) = Snapshot.newSnapshotWriter net 800000 meta
    step (w, acc) c = either (error . show) (\(w', b) -> (w', acc <> b)) (Snapshot.writeSnapshotCoin w c)
    (w1, body) = foldl step (w0, mempty) coins

-- | The mempool of Bitcoin Cash Node with 250,000 transactions, about 220
-- MB as the node counts its memory: adding 1,000 more, removing 1,000 for a
-- block, evicting a tenth of the memory by fee rate, and building a block
-- template. Each transaction spends one coin and pays two; one in ten
-- spends the one before it. The pool is built once, outside the timings,
-- and its memory as the node counts it is printed.
mempoolBenchmarks :: [Benchmark]
mempoolBenchmarks =
  [ env built $ \p ->
      bgroup
        "250,000 transactions"
        [ bench "add 1,000" $ nf (Mempool.poolSize . flip (foldl (flip addOne)) extra) p,
          bench "remove 1,000 in a block" $ nf (Mempool.poolSize . snd . Mempool.removeForBlock 1 mined) p,
          bench "trim a tenth" $ nf trimTenth p,
          bench "block template" $ nf (length . Mempool.blockTemplate Mempool.defaultTemplateOptions (const True)) p
        ]
  ]
  where
    built = do
      let p = mempoolOf 250000
      putStrLn ("bchn-mempool: the pool uses " <> show (Mempool.dynamicMemoryUsage p) <> " bytes as the node counts")
      return p
    extra = map mempoolTx [300000 .. 300999]
    mined = map mempoolTx [1000 .. 1999]
    addOne t = snd . Mempool.addUnchecked (mempoolEntry t)
    trimTenth x =
      let (_, _, y) = Mempool.trimToSize 1 (Mempool.dynamicMemoryUsage x * 9 `div` 10) x
       in Mempool.poolSize y

-- | A pool of the first n transactions of 'mempoolTx'.
mempoolOf :: Int -> Mempool.Pool
mempoolOf n = foldl step (Mempool.emptyPool 0 0) [0 .. n - 1]
  where
    step p i = snd (Mempool.addUnchecked (mempoolEntry (mempoolTx i)) p)

mempoolEntry :: Tx -> Mempool.Entry
mempoolEntry t = Mempool.newEntry 50 t fee 0 False 1 Mempool.noLockPoints
  where
    size = B.length (runPutS (serialize t))
    -- one to two satoshis a byte, by the value of the first output
    fee = fromIntegral size + maybe 0 (\o -> fromIntegral o.value `mod` 997) (listToMaybe t.outputs)

-- | Transaction number i: it spends a coin of its own, or, one time in
-- ten, the first output of the one before.
mempoolTx :: Int -> Tx
mempoolTx i =
  Tx
    2
    [TxIn prev (B.replicate 107 (fromIntegral i)) 0xffffffff]
    [TxOut (fromIntegral (1000 + i `mod` 997)) p2pkh, TxOut 5000 p2pkh]
    []
    0
  where
    prev
      | i `mod` 10 == 9 = OutPoint (txHash (mempoolTx (i - 1))) 0
      | otherwise = OutPoint (TxHash (sha256 (runPutS (serialize (fromIntegral i :: Word32))))) 7
    p2pkh = B.pack [0x76, 0xa9, 0x14] <> B.replicate 20 (fromIntegral (i `mod` 251)) <> B.pack [0x88, 0xac]
-- The mempool of Bitcoin Core

-- | The cluster mempool ("Haskoin.Validation.BitcoinCore.CorePool.Pool"):
-- the order of one cluster of 64 transactions, which is the work that
-- every change of a cluster asks for, and the operations of a node on a
-- pool of 2,000 and of 200,000 transactions. The second is a pool of
-- about 300 MB as the node counts it. A change touches the clusters it
-- names and the indexes of the pool, so the two sizes should differ by
-- the logarithm of their ratio and no more: that is what the pairs of
-- lines show. Building the larger pool takes some seconds, which the
-- timings leave out.
coreMempoolBenchmarks :: [Benchmark]
coreMempoolBenchmarks =
  [ bench "linearize a cluster of 64, to the best order" $
      nf (\g -> MempoolLin.linearize g 100000000 7 compare [] True) corePoolCluster,
    bench "linearize a cluster of 64, within the budget of the node" $
      nf (\g -> MempoolLin.linearize g CorePool.acceptableCost 7 compare [] True) corePoolCluster,
    env (return (MempoolBox (corePoolOf 2000))) $ \box -> bgroup "pool of 2,000" (corePoolOps box),
    env (return (MempoolBox (corePoolOf 200000))) $ \box -> bgroup "pool of 200,000" (corePoolOps box),
    env (return (MempoolBox (corePoolOf 200000))) $ \box -> bgroup "acceptance into a pool of 200,000" (acceptOps box)
  ]

-- | A pool, forced by ordering all of it.
newtype MempoolBox = MempoolBox CorePool.Pool

instance NFData MempoolBox where
  rnf (MempoolBox p) = rnf (CorePool.dynamicMemoryUsage (CorePool.settle p))

corePoolOps :: MempoolBox -> [Benchmark]
corePoolOps ~(MempoolBox p) =
  [ bench "add a transaction with a parent" $ whnf (added child) p,
    bench "add a transaction alone" $ whnf (added (corePoolTx 9000001 [] 5000)) p,
    bench "remove a transaction and its descendants" $ whnf removed p,
    bench "replace a transaction: stage, compare the diagrams, apply" $ whnf replaced p,
    bench "evict the worst chunk" $ whnf evicted p,
    bench "minimum fee, with the memory of the pool" $ whnf (fst . CorePool.getMinFee 100) p,
    bench "a block template of 4,000,000 weight units" $
      whnf (length . CorePool.assembleBlock CorePool.defaultBlockOptions (const True)) p,
    bench "remove the 1,000 best transactions for a block" $ whnf mined p
  ]
  where
    -- The root of the first cluster of 15, and a child for its last leaf.
    parent = corePoolTreeTx 15 0
    child = corePoolTx 9000000 [OutPoint (txHash (corePoolTreeTx 15 14)) 0] 9000
    entry t f = CorePool.NewEntry t f 0 1 0 False 0 (CorePool.LockPoints 0 0 Nothing)
    added t q = case CorePool.addUnchecked (entry t 9000) q of
      Right (e, q') -> (CorePool.chunkFeerate e q').fee + fromIntegral (CorePool.poolSize q')
      Left _ -> 0
    removed q = CorePool.dynamicMemoryUsage (fst (CorePool.removeRecursive parent CorePool.Conflict q))
    evicted q =
      let (q', _, _) = CorePool.trimToSize (fromIntegral (CorePool.dynamicMemoryUsage q) - 1) q
       in CorePool.poolSize q'
    mined q =
      let best = map (.tx) (take 1000 (CorePool.entryAll q))
       in CorePool.poolSize (fst (CorePool.removeForBlock 0 best q))
    replaced q = fromMaybe 0 $ do
      victim <- CorePool.lookupTxid (txHash parent) q
      let new = entry (corePoolTx 9000002 [] 0) 900000
      (_, c0) <- either (const Nothing) Just (CorePool.stageAddition new (CorePool.openChangeSet q))
      let c1 = foldl (flip CorePool.stageRemoval) c0 (CorePool.descendants victim q)
          (diagrams, c2) = CorePool.chunksForRbf c1
      (old, better) <- either (const Nothing) Just diagrams
      improves <- MempoolFee.compareChunks better old
      Just (CorePool.poolSize (fst (CorePool.applyChangeSet c2)) + fromEnum improves)

-- | A transaction of the benchmark by number: it spends a coin of its own
-- and the outpoints given, and has two outputs.
corePoolTx :: Int -> [OutPoint] -> Word64 -> Tx
corePoolTx n spent pad =
  Tx
    2
    [TxIn o B.empty 0xffffffff | o <- OutPoint own 0 : spent]
    [TxOut (100000 + pad) (B.pack [0x51]), TxOut 100000 (B.pack [0x51])]
    []
    0
  where
    own = TxHash (sha256 (runPutS (serialize (fromIntegral n :: Word64))))

-- | Transaction @k@ of the cluster that starts at a number: it spends an
-- output of transaction @(k - 1) / 2@ of that cluster, so that a cluster
-- is a binary tree.
corePoolTreeTx :: Int -> Int -> Tx
corePoolTreeTx base k
  | k <= 0 = corePoolTx base [] 0
  | otherwise = corePoolTx (base + k) [OutPoint (txHash parent) (fromIntegral ((k - 1) `mod` 2))] 0
  where
    parent = corePoolTreeTx base ((k - 1) `div` 2)

-- | A pool of that many transactions, in clusters of 1 to 63: most are of
-- one transaction, as in the pool of a node.
corePoolOf :: Int -> CorePool.Pool
corePoolOf count = go 0 (cycle clusterSizes) pool0
  where
    pool0 = either (error . show) id (CorePool.newPool CorePool.defaultPoolOptions)
    clusterSizes = [1, 1, 3, 1, 1, 7, 1, 15, 1, 1, 1, 2, 31, 1, 1, 4, 1, 63, 1, 1, 1, 5, 1, 1]
    go _ [] p = p
    go n (size : rest) p
      | n >= count = p
      | otherwise = go (n + size) rest (foldl (addOne n) p [0 .. size - 1])
    addOne base p k =
      let i = base + k
          fee = 200 + fromIntegral ((i * 7919) `mod` 20000)
          lock = CorePool.LockPoints 0 0 Nothing
          new = CorePool.NewEntry (corePoolTreeTx base k) fee (fromIntegral i) 1 0 False 0 lock
       in either (error . show) snd (CorePool.addUnchecked new p)

-- | A cluster of 64 transactions where each spends one or two of the
-- eight before it, with fees and sizes that do not follow that order.
corePoolCluster :: MempoolLin.DepGraph
corePoolCluster = foldl link added [1 .. 63]
  where
    rnd i = (i * 2654435761 + 12345) `mod` 1000003
    feeOf i = MempoolFee.FeeFrac (fromIntegral (rnd i `mod` 5000)) (fromIntegral (100 + rnd (i + 100) `mod` 900))
    added = foldl (\g i -> snd (MempoolLin.addTransaction (feeOf i) g)) MempoolLin.emptyDepGraph [0 .. 63 :: Int]
    link g i =
      let a = i - 1 - rnd (i + 200) `mod` min i 8
          b = i - 1 - rnd (i + 300) `mod` min i 8
       in MempoolLin.addDependencies (MempoolSet.fromList [a, b]) i g

-- | The relay rules on the pool ("Haskoin.Validation.BitcoinCore.Mempool.Accept"):
-- what a node does for each transaction that reaches it, scripts included,
-- into a pool of 200,000. The first line divided by 1,000 is the time of
-- one transaction, and its inverse the transactions taken in a second.
acceptOps :: MempoolBox -> [Benchmark]
acceptOps ~(MempoolBox p) =
  [ bench "accept 1,000 transactions, one by one" $ whnf (singles 1000 (map single [0 .. 999])) p,
    bench "accept a replacement" $ whnf (singles 0 [acceptTx 0 [] 90000]) p,
    bench "accept a package of a parent and the child that pays for it" $ whnf package p
  ]
  where
    opts = CorePolicy.defaultPolicy
    single k = acceptTx (9000000 + k) [] 99000
    accepted r = case r of
      CoreAccept.Accepted {} -> 1 :: Int
      _ -> 0
    -- A benchmark of refusals would be fast and worthless: each line
    -- fails unless that many were accepted and the pool grew by that many.
    expect wanted grown count q0 q1
      | count == wanted && CorePool.poolSize q1 == CorePool.poolSize q0 + grown = count
      | otherwise = error ("acceptance benchmark: accepted " <> show count <> ", wanted " <> show wanted)
    singles grown ts q0 =
      let step (n, q) t =
            let (r, q') = CoreAccept.acceptToMemoryPool opts acceptContext False False q t
             in (n + accepted r, q')
          (count, q1) = foldl step (0, q0) ts
       in expect (length ts) grown count q0 q1
    (parent, child) = acceptPackage
    package q0 =
      let (r, q1) = CoreAccept.processNewPackage opts acceptContext False Nothing q0 [parent, child]
       in expect 2 2 (sum (map accepted (Map.elems r.results))) q0 q1

-- | Pay to script hash of @OP_TRUE@, which the relay rules take as
-- standard, and its input script.
acceptScript :: ByteString
acceptScript = B.concat [B.pack [0xa9, 0x14], runPutS (serialize (addressHash (B.singleton 0x51))), B.singleton 0x87]

-- | As 'corePoolTx', with scripts that the relay rules take: it spends a
-- coin of its own of 300,000 satoshi and the outpoints given.
acceptTx :: Int -> [OutPoint] -> Word64 -> Tx
acceptTx n spent pad =
  Tx
    2
    [TxIn o (B.pack [1, 0x51]) 0xfffffffd | o <- OutPoint own 0 : spent]
    [TxOut (100000 + pad) acceptScript, TxOut 100000 acceptScript]
    []
    0
  where
    own = TxHash (sha256 (runPutS (serialize (fromIntegral n :: Word64))))

-- | A chain at height 200 where every output 0 that no transaction of the
-- pool made is a coin of 300,000 satoshi. The time is just after the entry
-- of the last transaction of 'corePoolOf', so that nothing expires. The
-- outputs of the package are not coins: a transaction whose output is in
-- the chain is one the node knows already.
acceptContext :: CoreAccept.AcceptContext
acceptContext =
  CoreAccept.AcceptContext
    (ChainContext 201 1700000000 (const (Just 1700000000)))
    (\o -> if o.index == 0 && o.hash `notElem` made then Just (Utxo (TxOut 300000 acceptScript) 1 False) else Nothing)
    (const Nothing)
    300000
    False
  where
    made = [txHash (fst acceptPackage), txHash (snd acceptPackage)]

-- | A parent that pays no fee and the child that pays for both.
acceptPackage :: (Tx, Tx)
acceptPackage = (parent, acceptTx 9100001 [OutPoint (txHash parent) 1] 195000)
  where
    parent = acceptTx 9100000 [] 100000

-- | The Merkle root of a block, which a node computes for every block that
-- it downloads, and the hash of a pair of nodes that it is made of. The
-- reference writes the pair through 'runPutS', as haskoin-core 1.6.0 did,
-- and allocates a buffer of the default size for 64 bytes.
merkleBenchmarks :: [Benchmark]
merkleBenchmarks =
  [ versus ["merkle"] "hash2" (nf (uncurry hashPairAsIn160) pair) (nf (uncurry hash2) pair),
    bench "buildMerkleRoot of 2,000 txids" (nf buildMerkleRoot txids)
  ]
  where
    pair = (sha256 (B.pack [1]), sha256 (B.pack [2]))
    txids = [TxHash (sha256 (B.pack [fromIntegral i, fromIntegral (i `shiftR` 8)])) | i <- [0 .. 1999 :: Int]]
    hashPairAsIn160 a b = doubleSHA256 (runPutS (serialize a) <> runPutS (serialize b))

-- Framing

-- | The work of a node for each message it sends or receives: the frame of a
-- small message, which a builder made cost kilobytes whatever its size, the
-- frame of a block of about 200 kB, the id of a transaction, and the read of
-- a block of about 1.1 MB from its message.
framingBenchmarks :: [Benchmark]
framingBenchmarks =
  [ bench "putMessage of a getdata of 16" (nf (runPutS . putMessage btc) getData),
    bench "messagePayload of a getdata of 16" (nf (snd . messagePayload btc) getData),
    bench "encodeMessage of a getdata of 16" (nf (encodeMessage btc) getData),
    bench "encodeMessage of a block of 200 kB" (nf (encodeMessage btc) smallBlock),
    bench "putMessage of a block of 200 kB" (nf (runPutS . putMessage btc) smallBlock),
    bench "txHash of a typical transaction" (nf txHash typical),
    bench "getMessage of a block of 1.1 MB" (nf (runGetS (getMessage btc)) blockMessage)
  ]
  where
    getData = MGetData (GetData [InvVector InvBlock (doubleSHA256 (bytes i 32)) | i <- [1 .. 16]])
    smallBlock = MBlock (Block blockHeader (take 550 blockTransactions))
    typical = blockTransactions !! 1
    blockMessage = runPutS (putMessage btc (MBlock block))
