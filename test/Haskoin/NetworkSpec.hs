{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# OPTIONS_GHC -Wno-deprecations #-}

module Haskoin.NetworkSpec (spec) where

import Control.Monad (forM_)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Default (def)
import Data.List (isInfixOf, nub)
import Data.Maybe (fromJust, isJust)
import Data.Sequence qualified as S
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Address
import Haskoin.Block
import Haskoin.Crypto hiding (msg)
import Haskoin.Network
import Haskoin.Script
import Haskoin.Transaction
import Haskoin.Util
import Haskoin.Util.Arbitrary
import Test.Hspec hiding (after)

-- Helpers -------------------------------------------------------------------

-- | Bytes of a hex string.
hex :: Text -> ByteString
hex = fromJust . decodeHex

-- | Hex of the serialization of a value.
hexOf :: (Serial a) => a -> Text
hexOf = encodeHex . runPutS . serialize

-- | Parse bytes as a value.
parse :: (Serial a) => ByteString -> Either String a
parse = runGetS deserialize

-- | The parse must fail and the error must mention the given words.
failsWith :: (Show a) => Either String a -> String -> Expectation
failsWith result msg =
  case result of
    Left e | msg `isInfixOf` e -> return ()
    _ ->
      expectationFailure $
        "expected a failure mentioning " ++ show msg ++ ", got " ++ show result

h1Hex :: Text
h1Hex = T.replicate 32 "11"

-- | Pay-to-pubkey-hash output script for the hash
-- 03f47604ea2736334151081e13265b4fe38e6fa8.
p2pkhHash :: ByteString
p2pkhHash = hex "03f47604ea2736334151081e13265b4fe38e6fa8"

p2pkhScript :: ByteString
p2pkhScript = hex "76a914" <> p2pkhHash <> hex "88ac"

-- | A transaction with one input and the given output scripts, each paying
-- 1000 satoshi.
txPaying :: [ByteString] -> Tx
txPaying scripts =
  Tx
    { version = 1,
      inputs =
        [ TxIn
            { outpoint = OutPoint "35fe9017b7e3af592920b56fa06ac02faf0c52cdb19dcb416129ac71c95d060e" 1,
              script = B.empty,
              sequence = 0xffffffff
            }
        ],
      outputs = [TxOut {value = 1000, script = s} | s <- scripts],
      witness = [],
      locktime = 0
    }

-- | The bytes of the outpoint of an output of a transaction, as inserted in
-- a bloom filter.
outpointBytes :: Tx -> Word32 -> ByteString
outpointBytes tx i = runPutS $ serialize $ OutPoint (txHash tx) i

-- Identity tests --------------------------------------------------------------

identityTests :: IdentityTests
identityTests =
  def
    { readTests =
        [ ReadBox arbitraryVarInt,
          ReadBox arbitraryVarString,
          ReadBox arbitraryBloomFlags,
          ReadBox arbitraryBloomFilter
        ],
      serialTests =
        [ SerialBox arbitraryVarInt,
          SerialBox arbitraryVarString,
          SerialBox arbitraryBloomFlags,
          SerialBox arbitraryBloomFilter
        ]
    }

spec :: Spec
spec = do
  testIdentity identityTests
  varIntSpec
  listSpec
  bloomSpec
  constantsSpec
  witnessFormatSpec
  bloomMatchSpec
  bloomCashSpec

-- VarInt ----------------------------------------------------------------------

varIntSpec :: Spec
varIntSpec = describe "VarInt" $ do
  it "writes the shortest encoding at every boundary" $ do
    hexOf (VarInt 0) `shouldBe` "00"
    hexOf (VarInt 0xfc) `shouldBe` "fc"
    hexOf (VarInt 0xfd) `shouldBe` "fdfd00"
    hexOf (VarInt 0xffff) `shouldBe` "fdffff"
    hexOf (VarInt 0x10000) `shouldBe` "fe00000100"
    hexOf (VarInt 0xffffffff) `shouldBe` "feffffffff"
    hexOf (VarInt 0x100000000) `shouldBe` "ff0000000001000000"
    hexOf (VarInt 0xffffffffffffffff) `shouldBe` "ffffffffffffffffff"
  it "reads each encoding back" $ do
    parse (hex "00") `shouldBe` Right (VarInt 0)
    parse (hex "fc") `shouldBe` Right (VarInt 0xfc)
    parse (hex "fdfd00") `shouldBe` Right (VarInt 0xfd)
    parse (hex "fdffff") `shouldBe` Right (VarInt 0xffff)
    parse (hex "fe00000100") `shouldBe` Right (VarInt 0x10000)
    parse (hex "feffffffff") `shouldBe` Right (VarInt 0xffffffff)
    parse (hex "ff0000000001000000") `shouldBe` Right (VarInt 0x100000000)
    parse (hex "ffffffffffffffffff") `shouldBe` Right (VarInt 0xffffffffffffffff)
  it "refuses a three-byte encoding of a value below 253" $
    (parse (hex "fd0100") :: Either String VarInt) `failsWith` "non-canonical"
  it "refuses a five-byte encoding of a value below 0x10000" $
    (parse (hex "fe01000000") :: Either String VarInt) `failsWith` "non-canonical"
  it "refuses a nine-byte encoding of a value below 0x100000000" $
    (parse (hex "ff0100000000000000") :: Either String VarInt) `failsWith` "non-canonical"
  it "writes an Int with putVarInt like a VarInt" $
    encodeHex (runPutS (putVarInt (300 :: Int))) `shouldBe` "fd2c01"

-- Lists and byte strings -----------------------------------------------------

listSpec :: Spec
listSpec = describe "lists and byte strings" $ do
  it "limits counts to the MAX_SIZE of Bitcoin Core" $
    maxListSize `shouldBe` 33554432
  it "writes a byte string with its length in front" $ do
    hexOf (VarString "abc") `shouldBe` "03616263"
    hexOf (VarString "") `shouldBe` "00"
  it "reads a byte string" $
    parse (hex "03616263") `shouldBe` Right (VarString "abc")
  it "refuses a byte count above the limit" $
    -- 0x02000001 is one above the limit
    (parse (hex "fe01000002") :: Either String VarString) `failsWith` "Byte count too large"
  it "writes bytes with their count" $
    encodeHex (runPutS (putVarIntBytes "abc")) `shouldBe` "03616263"
  it "reads a list with its count" $
    runGetS (getVarIntList getWord8) (hex "020102") `shouldBe` Right [1, 2]
  it "writes a list with its count" $
    encodeHex (runPutS (putVarIntList putWord8 [1, 2])) `shouldBe` "020102"
  it "writes the count of a list of 253 elements in three bytes" $
    -- 253 = 0xfd is the first count that does not fit one byte
    B.take 4 (runPutS (putVarIntList putWord8 (replicate 253 7))) `shouldBe` hex "fdfd0007"
  it "reads a list of 253 elements" $
    fmap length (runGetS (getVarIntList getWord8) (hex "fdfd00" <> B.replicate 253 7)) `shouldBe` Right 253
  it "refuses a list count above the limit" $
    runGetS (getVarIntList getWord8) (hex "fe01000002") `failsWith` "List count too large"

-- Bloom filters ---------------------------------------------------------------

bloomSpec :: Spec
bloomSpec = describe "bloom filters" $ do
  describe "test vectors of Bitcoin Core" $ do
    it "bloom filter vector 1" bloomFilter1
    it "bloom filter vector 2" bloomFilter2
    it "bloom filter vector 3" $ bloomFilter3
  describe "bloomCreate" $ do
    it "sizes the filter for the elements and false positive rate" $ do
      -- 3 elements at 1%: 3 bytes and 5 hash functions, as in the vectors
      let f = bloomCreate 3 0.01 0 BloomUpdateAll
      S.length f.array `shouldBe` 3
      f.functions `shouldBe` 5
      -- 20000 elements at 0.1%: 20000 * 6.9078 / 0.48045 = 287552 bits,
      -- 35943 bytes; 35943 * 8 / 20000 * 0.6931 = 9.97, so 9 functions
      let g = bloomCreate 20000 0.001 0 BloomUpdateAll
      S.length g.array `shouldBe` 35943
      g.functions `shouldBe` 9
    it "caps the size at 36000 bytes and the hash functions at 50" $ do
      let f = bloomCreate 100000 0.01 0 BloomUpdateAll
      S.length f.array `shouldBe` 36000
      -- 36000 * 8 / 100000 * 0.6931 = 1.99, so 1 function
      f.functions `shouldBe` 1
      -- 1 element at 1e-20: 46.05 / 0.48045 = 95.85 bits, 11 bytes;
      -- 11 * 8 * 0.6931 = 60.99, capped at 50 functions
      let g = bloomCreate 1 1e-20 0 BloomUpdateAll
      S.length g.array `shouldBe` 11
      g.functions `shouldBe` 50
    it "gives zero hash functions when the elements outnumber the capped size" $
      -- 36000 * 8 / 1000000 * 0.6931 = 0.19
      (bloomCreate 1000000 0.01 0 BloomUpdateAll).functions `shouldBe` 0
    it "makes an empty filter for zero elements" $ do
      let f = bloomCreate 0 0.01 0 BloomUpdateAll
      S.length f.array `shouldBe` 0
      f.functions `shouldBe` 0
    it "keeps the tweak and flags" $ do
      let f = bloomCreate 3 0.01 7 BloomUpdateP2PubKeyOnly
      f.tweak `shouldBe` 7
      f.flags `shouldBe` BloomUpdateP2PubKeyOnly
    describe "arguments without sense" $ do
      let shape count rate =
            let f = bloomCreate count rate 0 BloomUpdateNone
             in (S.length f.array, f.functions)
      it "gives the filter of no bytes for a rate of 1 or more" $
        map (shape 10) [1, 2, 1 / 0] `shouldBe` [(0, 0), (0, 0), (0, 0)]
      it "gives the filter of no bytes for a count below 0" $ do
        shape (-5) 0.01 `shouldBe` (0, 0)
        shape minBound 0.5 `shouldBe` (0, 0)
      it "gives the filter of no bytes for a count below 0 and a rate above 1" $
        shape (-1000) 2 `shouldBe` (0, 0)
      it "keeps the largest filter for a rate of 0 or less, or one that is no number" $
        -- 36000 * 8 / 10 * 0.6931 = 19962, capped at 50 functions
        map (shape 10) [0, -1, 0 / 0] `shouldBe` [(36000, 50), (36000, 50), (36000, 50)]
  describe "bloomContains and bloomInsert" $ do
    it "does not match data that was not inserted" $
      bloomContains (bloomCreate 3 0.01 0 BloomUpdateAll) "abc" `shouldBe` False
    it "matches everything with no hash functions" $
      bloomContains (BloomFilter (S.replicate 10 0xaa) 0 0 BloomUpdateAll) "abc" `shouldBe` True
    it "changes nothing when inserting with no hash functions" $
      bloomInsert (BloomFilter (S.replicate 2 0) 0 0 BloomUpdateAll) "abc"
        `shouldBe` BloomFilter (S.replicate 2 0) 0 0 BloomUpdateAll
    it "matches everything with an empty filter" $
      bloomContains (BloomFilter S.empty 5 0 BloomUpdateAll) "abc" `shouldBe` True
    it "changes nothing when inserting into an empty filter" $
      bloomInsert (BloomFilter S.empty 5 0 BloomUpdateAll) "abc"
        `shouldBe` BloomFilter S.empty 5 0 BloomUpdateAll
    it "matches everything when every bit is set" $
      bloomContains (BloomFilter (S.replicate 3 0xff) 5 0 BloomUpdateAll) "abc" `shouldBe` True
  describe "serialization" $ do
    it "writes the bytes with their count, then functions, tweak and flags" $
      -- the first vector of Bitcoin Core after inserting its three elements
      hexOf (BloomFilter (S.fromList [0x61, 0x4e, 0x9b]) 5 0 BloomUpdateAll)
        `shouldBe` "03614e9b" <> "05000000" <> "00000000" <> "01"
    it "reads a filter" $
      parse (hex ("03614e9b" <> "05000000" <> "00000000" <> "01"))
        `shouldBe` Right (BloomFilter (S.fromList [0x61, 0x4e, 0x9b]) 5 0 BloomUpdateAll)
    it "writes the flags as one byte" $
      map hexOf [BloomUpdateNone, BloomUpdateAll, BloomUpdateP2PubKeyOnly] `shouldBe` ["00", "01", "02"]
    it "reads only the two low bits of the flags, as Bitcoin Core does" $ do
      parse (hex "03") `shouldBe` Right BloomUpdateNone
      parse (hex "81") `shouldBe` Right BloomUpdateAll
      parse (hex "82") `shouldBe` Right BloomUpdateP2PubKeyOnly
    it "accepts the largest filter a node takes" $
      -- 36000 bytes and 50 hash functions. Only sizes are compared: showing
      -- two filters of this size in a failure report needs gigabytes.
      let f = BloomFilter (S.replicate 36000 0x55) 50 0 BloomUpdateAll
          result = parse (runPutS (serialize f)) :: Either String BloomFilter
       in do
            fmap (\g -> (S.length g.array, g.functions, g.tweak, g.flags)) result
              `shouldBe` Right (36000, 50, 0, BloomUpdateAll)
            fmap (== f) result `shouldBe` Right True
    it "refuses a filter of 36001 bytes" $
      (parse (runPutS (serialize (BloomFilter (S.replicate 36001 0) 1 0 BloomUpdateAll))) :: Either String BloomFilter)
        `failsWith` "too large"
    it "refuses a filter with 51 hash functions" $
      (parse (runPutS (serialize (BloomFilter (S.replicate 1 0) 51 0 BloomUpdateAll))) :: Either String BloomFilter)
        `failsWith` "too many"
    it "refuses a filter that announces 2^64 - 1 bytes" $
      -- the count is above the 36000 bytes a filter may have
      (parse (hex ("ffffffffffffffffff" <> "01000000" <> "00000000" <> "01")) :: Either String BloomFilter)
        `failsWith` "too large"
  describe "limits" $ do
    it "knows the limits of BIP 37" $ do
      maxBloomSize `shouldBe` 36000
      maxHashFuncs `shouldBe` 50
      maxFilterAddSize `shouldBe` 520
    it "isBloomValid accepts the limits and refuses one more" $ do
      isBloomValid (BloomFilter (S.replicate 36000 0) 50 0 BloomUpdateAll) `shouldBe` True
      isBloomValid (BloomFilter (S.replicate 36001 0) 50 0 BloomUpdateAll) `shouldBe` False
      isBloomValid (BloomFilter (S.replicate 36000 0) 51 0 BloomUpdateAll) `shouldBe` False
    it "isBloomEmpty is true for all-zero bytes" $ do
      isBloomEmpty (BloomFilter (S.fromList [0, 0]) 1 0 BloomUpdateAll) `shouldBe` True
      isBloomEmpty (BloomFilter (S.fromList [0, 1]) 1 0 BloomUpdateAll) `shouldBe` False
    it "isBloomFull is true for all-0xff bytes" $ do
      isBloomFull (BloomFilter (S.fromList [0xff, 0xff]) 1 0 BloomUpdateAll) `shouldBe` True
      isBloomFull (BloomFilter (S.fromList [0xff, 0xfe]) 1 0 BloomUpdateAll) `shouldBe` False
    it "isBloomEmpty and isBloomFull are both true for a filter of no bytes" $ do
      isBloomEmpty (BloomFilter S.empty 1 0 BloomUpdateAll) `shouldBe` True
      isBloomFull (BloomFilter S.empty 1 0 BloomUpdateAll) `shouldBe` True
  describe "scriptPushData" $ do
    it "lists the data pushed by a pay-to-pubkey-hash script" $
      scriptPushData p2pkhScript `shouldBe` [p2pkhHash]
    it "lists nothing for a script without pushes" $
      scriptPushData (hex "51") `shouldBe` []
    it "lists every push of an OP_RETURN script" $
      scriptPushData (hex "6a" <> hex "0111" <> hex "022233") `shouldBe` [hex "11", hex "2233"]
    it "leaves out empty pushes" $
      scriptPushData (hex "00" <> hex "0111") `shouldBe` [hex "11"]
    it "leaves out an empty push written with OP_PUSHDATA1" $
      scriptPushData (hex "4c00" <> hex "0111") `shouldBe` [hex "11"]
    it "keeps the pushes before a truncated one" $
      -- a two-byte push, then OP_PUSHDATA1 with no length byte
      scriptPushData (hex "02aabb" <> hex "4c") `shouldBe` [hex "aabb"]
  describe "bloomRelevantUpdate" $ do
    it "inserts the outpoint of a matching output under BloomUpdateAll" relevantOutputUpdated
    it "gives Nothing for a transaction with no matching output" irrelevantOutputNotUpdated
    it "leaves the filter as it is for a matching pay-to-pubkey-hash output under BloomUpdateP2PubKeyOnly" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateP2PubKeyOnly) p2pkhHash
      bloomRelevantUpdate btc bf (txPaying [p2pkhScript]) `shouldBe` Just bf
    it "inserts the outpoint of a matching pay-to-pubkey output under BloomUpdateP2PubKeyOnly" $ do
      let k = fromJust $ fromWif btc "5Kg1gnAjaLfKiwhhPpGS3QfRg2m6awQvaj98JCZBZQ5SuS2F15C"
          p = derivePublicKey k
          bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateP2PubKeyOnly) (encodeSerial p)
          tx = txPaying [encodeSerial (PayPK p)]
      fmap (`bloomContains` outpointBytes tx 0) (bloomRelevantUpdate btc bf tx) `shouldBe` Just True
    it "leaves the filter as it is under BloomUpdateNone" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateNone) p2pkhHash
      bloomRelevantUpdate btc bf (txPaying [p2pkhScript]) `shouldBe` Just bf
    it "scans a non-standard output script without failing" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateAll) p2pkhHash
      bloomRelevantUpdate btc bf (txPaying [hex "51"]) `shouldBe` Nothing
    it "matches a push inside a non-standard output script" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateAll) p2pkhHash
          -- push the hash, drop it, then OP_TRUE
          tx = txPaying [hex "14" <> p2pkhHash <> hex "7551"]
      fmap (`bloomContains` outpointBytes tx 0) (bloomRelevantUpdate btc bf tx) `shouldBe` Just True
    it "still finds the matching output next to a non-standard one" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateAll) p2pkhHash
          tx = txPaying [hex "51", p2pkhScript]
      fmap (`bloomContains` outpointBytes tx 1) (bloomRelevantUpdate btc bf tx) `shouldBe` Just True
    it "matches every output with an empty filter and changes nothing" $ do
      let bf = BloomFilter S.empty 0 0 BloomUpdateAll
      bloomRelevantUpdate btc bf (txPaying [hex "51"]) `shouldBe` Just bf
    it "does not insert the outpoint of an output that does not match" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateAll) p2pkhHash
          tx = txPaying [p2pkhScript, hex "76a914" <> B.replicate 20 0x42 <> hex "88ac"]
      fmap (`bloomContains` outpointBytes tx 1) (bloomRelevantUpdate btc bf tx) `shouldBe` Just False

bloomFilter :: Word32 -> Text -> Expectation
bloomFilter n x = do
  bloomContains f1 v1 `shouldBe` True
  bloomContains f1 v2 `shouldBe` False
  bloomContains f3 v3 `shouldBe` True
  bloomContains f4 v4 `shouldBe` True
  runPutS (serialize f4) `shouldBe` bs
  where
    f0 = bloomCreate 3 0.01 n BloomUpdateAll
    f1 = bloomInsert f0 v1
    f3 = bloomInsert f1 v3
    f4 = bloomInsert f3 v4
    v1 = hex "99108ad8ed9bb6274d3980bab5a85c048f0950c8"
    v2 = hex "19108ad8ed9bb6274d3980bab5a85c048f0950c8"
    v3 = hex "b5a2c786d9ef4658287ced5914b37a1b4aa32eee"
    v4 = hex "b9300670b4c5366e95b2699e8b18bc75e5f729c5"
    bs = hex x

bloomFilter1 :: Expectation
bloomFilter1 = bloomFilter 0 "03614e9b050000000000000001"

bloomFilter2 :: Expectation
bloomFilter2 = bloomFilter 2147483649 "03ce4299050000000100008001"

bloomFilter3 :: Expectation
bloomFilter3 =
  runPutS (serialize f2) `shouldBe` bs
  where
    f0 = bloomCreate 2 0.001 0 BloomUpdateAll
    f1 = bloomInsert f0 $ encodeSerial p
    f2 = bloomInsert f1 $ runPutS $ serialize $ fromJust $ addressHash160 $ pubKeyAddr p
    k = fromJust $ fromWif btc "5Kg1gnAjaLfKiwhhPpGS3QfRg2m6awQvaj98JCZBZQ5SuS2F15C"
    p = derivePublicKey k
    bs = hex "038fc16b080000000000000001"

-- | The first output of 'relevantTx' pays the hash in the filter. Its
-- outpoint, which 'spendRelevantTx' spends with its first input, must be in
-- the updated filter. The second output pays somewhere else and its outpoint
-- must not be.
relevantOutputUpdated :: Expectation
relevantOutputUpdated = do
  bloomContains bf2 (outpoint <> hex "00000000") `shouldBe` True
  bloomContains bf2 (outpoint <> hex "01000000") `shouldBe` False
  where
    bf0 = bloomCreate 10 0.000001 0 BloomUpdateAll
    bf1 = bloomInsert bf0 p2pkhHash
    bf2 = fromJust $ bloomRelevantUpdate btc bf1 relevantTx
    -- txid 57dc904f32ad4daab7b321dd469e8791ad09df784cdd273a73985150a4f225e9
    -- in internal byte order
    outpoint = hex "e925f2a4505198733a27dd4c78df09ad91879e46dd21b3b7aa4dad324f90dc57"

irrelevantOutputNotUpdated :: Expectation
irrelevantOutputNotUpdated = bloomRelevantUpdate btc bf1 unrelatedTx `shouldBe` Nothing
  where
    bf0 = bloomCreate 10 0.000001 0 BloomUpdateAll
    bf1 = bloomInsert bf0 p2pkhHash

-- Random transaction (57dc904f32ad4daab7b321dd469e8791ad09df784cdd273a73985150a4f225e9)
relevantTx :: Tx
relevantTx =
  Tx
    { version = 1,
      inputs =
        [ TxIn
            { outpoint = OutPoint "35fe9017b7e3af592920b56fa06ac02faf0c52cdb19dcb416129ac71c95d060e" 1,
              script = fromJust $ decodeHex "473044022032fc8eef299b7e94b9a986a6aa2dcb9733ab804bef80df995e443b9c1f8c604202203335df7a2e2b4789451cdb4b2b05a786a81c51519eb6a567fd6fe8cd7b2d33fe014104272502dc63a512dad1473cb82a71be9baf4f4303abd1ff6028fc8a78e1f3aec1218907119dec14f07354850758ff0948e88a904fa411c4df7d5444414ec64ad6",
              sequence = 4294967295
            }
        ],
      outputs =
        [ TxOut {value = 100000000, script = fromJust $ decodeHex "76a91403f47604ea2736334151081e13265b4fe38e6fa888ac"},
          TxOut {value = 107980000, script = fromJust $ decodeHex "76a91481cc186a2f4a69f633ed4bf10ef4a78be13effdd88ac"}
        ],
      witness = [],
      locktime = 0
    }

-- This random transaction is unrelated to the others
unrelatedTx :: Tx
unrelatedTx =
  Tx
    { version = 1,
      inputs =
        [ TxIn
            { outpoint = OutPoint "3ec3a71431c68e5d978a5fb4a0a1081d8bee8384d8aa4c06b1fbaf9413e2214f" 20,
              script = fromJust $ decodeHex "483045022100ec9c202c9d3140b973aca9d7f21a82138aa4cfa43fddc5419098ac5e26a6f152022010848fd688f290ae010fb5cb493410caa03145fc12445900ec1ad2bde33aecd9012102c7445e72d723f99a0064526c28269d07f47c8fd81531a94a8d3bf5ebd5e23ef1",
              sequence = 4294967295
            }
        ],
      outputs =
        [ TxOut {value = 12600000, script = fromJust $ decodeHex "76a9148fef3b7051de8cc44e966159e7ea37f4520187e888ac"}
        ],
      witness = [],
      locktime = 0
    }

-- Compact blocks --------------------------------------------------------------

-- Block filters ---------------------------------------------------------------

-- Constants -------------------------------------------------------------------

constantsSpec :: Spec
constantsSpec = describe "network constants" $ do
  it "lists nine networks with distinct names, and magics distinct but for chipnet's" $ do
    map (.name) allNets
      `shouldBe` ["btc", "bch", "btctest", "btctest4", "bchtest4", "bchchip", "bchtest3", "btcreg", "bchreg"]
    length (nub (map (.name) allNets)) `shouldBe` 9
    -- chipnet began as a fork of testnet4: same magic, same genesis block
    length (nub (map (.magic) allNets)) `shouldBe` 8
    bchChip.magic `shouldBe` bchTest4.magic
  it "finds every network by name" $
    forM_ allNets $
      \n -> netByName n.name `shouldBe` Just n
  it "finds nothing for an unknown name" $
    netByName "ltc" `shouldBe` Nothing
  it "uses the magic bytes of each network" $
    map (.magic) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchChip, bchRegTest]
      `shouldBe` [ 0xf9beb4d9,
                   0x0b110907,
                   0x1c163f28,
                   0xfabfb5da,
                   0xe3e1f3e8,
                   0xf4e5f3f4,
                   0xe2b7daaf,
                   0xe2b7daaf,
                   0xdab5bffa
                 ]
  it "uses the default port of each network" $
    map (.defaultPort) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchChip, bchRegTest]
      `shouldBe` [8333, 18333, 48333, 18444, 8333, 18333, 28333, 48333, 18444]
  it "has the genesis block of each network" $
    map
      (headerHash . (.genesisHeader))
      [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchChip, bchRegTest]
      `shouldBe` [ "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
                   "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
                   "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
                   "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
                   "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
                   "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
                   "000000001dd410c49a788668ce26751718cc797474d3152a5fc073dd44fd9f7b",
                   "000000001dd410c49a788668ce26751718cc797474d3152a5fc073dd44fd9f7b",
                   "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
                 ]
  it "uses the BIP44 coin type of each network" $
    map (.bip44Coin) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchChip, bchRegTest]
      `shouldBe` [0, 1, 1, 1, 145, 1, 1, 1, 1]
  -- The specs run a behaviour on btc and bch only (test/Chains.hs): these
  -- two examples are what lets them leave the six other networks out.
  it "gives Bitcoin its switches and Bitcoin Cash its own" $ do
    switches btc `shouldBe` (Bitcoin, True, True, False, Nothing, False, 2100000000000000)
    switches bch `shouldBe` (BitcoinCash, False, False, True, Just 0, True, 2100000000000000)
  it "gives every network the switches of the main network of its chain" $
    forM_ allNets $ \n ->
      (n.name, switches n) `shouldBe` (n.name, switches (if n.chain == Bitcoin then btc else bch))
  where
    -- what the code branches on: the chain, SegWit, a Bech32 prefix, a
    -- CashAddr prefix, the fork id, the one-minute blocks, and the coins
    switches :: Network -> (ChainFamily, Bool, Bool, Bool, Maybe Word32, Bool, Word64)
    switches n =
      ( n.chain,
        n.segWit,
        isJust n.bech32Prefix,
        isJust n.cashAddrPrefix,
        n.sigHashForkId,
        isJust n.fasterBlocksTime,
        n.maxSatoshi
      )

-- SegWit format on networks without SegWit -------------------------------------------

witnessFormatSpec :: Spec
witnessFormatSpec = describe "transaction format per network" $ do
  -- A transaction in the extended format of BIP 144: version, marker 00,
  -- flag 01, one input, one output, one witness stack with the item ab, lock
  -- time. The outpoint hash is 32 bytes of 0x11.
  let witnessTx =
        hex $
          "01000000"
            <> "0001"
            <> "01"
            <> h1Hex
            <> "00000000"
            <> "00"
            <> "ffffffff"
            <> "01"
            <> "e803000000000000"
            <> "0151"
            <> "0101ab"
            <> "00000000"
  it "reads a transaction in the old format only on a network without SegWit" $ do
    fmap (\t -> (length t.inputs, t.witness)) (runGetS (getNetworkTx btc) witnessTx) `shouldBe` Right (1, [[hex "ab"]])
    fmap (\t -> (length t.inputs, t.witness)) (runGetS (getNetworkTx bch) witnessTx) `shouldBe` Right (0, [])
  it "reads an empty witness item as an empty byte string" $
    -- one input with a witness stack of three empty items
    let tx3 =
          hex $
            "01000000"
              <> "0001"
              <> "01"
              <> h1Hex
              <> "00000000"
              <> "00"
              <> "ffffffff"
              <> "01"
              <> "e803000000000000"
              <> "0151"
              <> "03000000"
              <> "00000000"
     in fmap (.witness) (parse tx3 :: Either String Tx) `shouldBe` Right [["", "", ""]]

-- Bloom filter matching -----------------------------------------------------------

-- | The transaction of the bloom_match case of Bitcoin Core
-- (src/test/bloom_tests.cpp),
-- b4749f017444b051c44dfd2720e88f314ff94f3dd6d56d40ef65854fcd7fff6b.
bloomMatchTx :: Tx
bloomMatchTx =
  either error id . parse . hex $
    "01000000010b26e9b7735eb6aabdf358bab62f9816a21ba9ebdb719d5299e88607d722c190000000008b4830450220070aca44506c5cef3a16ed519d7c3c39f8aab192c4e1c90d065f37b8a4af6141022100a8e160b856c2d43d27d8fba71e5aef6405b8643ac4cb7cb3c462aced7f14711a0141046d11fee51b0e60666d5049a9101a72741df480b96ee26488a4d3466b95c9a40ac5eeef87e10a5cd336c19a84565f80fa6c547957b7700ff4dfbdefe76036c339ffffffff021bff3d11000000001976a91404943fdd508053c75000106d3bc6e2754dbcff1988ac2f15de00000000001976a914a266436d2965547608b9e15d9032a7b9d64fa43188ac00000000"

-- | The transaction that spends output 0 of 'bloomMatchTx' in the same case,
-- e2769b09e784f32f62ef849763d4f45b98e07ba658647343b915ff832b110436.
bloomSpendingTx :: Tx
bloomSpendingTx =
  either error id . parse . hex $
    "01000000016bff7fcd4f8565ef406dd5d63d4ff94f318fe82027fd4dc451b04474019f74b4000000008c493046022100da0dc6aecefe1e06efdf05773757deb168820930e3b0d03f46f5fcf150bf990c022100d25b5c87040076e4f253f8262e763e2dd51e7ff0be157727c4bc42807f17bd39014104e6c26ef67dc610d2cd192484789a6cf9aea9930b944b7e2db5342b9d9e5b9ff79aff9a2ee1978dd7fd01dfc522ee02283d3b06a9d03acf8096968d7dbb0f9178ffffffff028ba7940e000000001976a914badeecfdef0507247fc8f74241d73bc039972d7b88ac4094a802000000001976a914c10932483fec93ed51f5fe95e72559f2cc7043f988ac00000000"

bloomMatchSpec :: Spec
bloomMatchSpec = describe "bloom filter matching, the bloom_match case of Bitcoin Core" $ do
  let fresh = bloomCreate 10 0.000001 0 BloomUpdateAll
      matches element = bloomRelevantUpdate btc (bloomInsert fresh element) bloomMatchTx /= Nothing
      -- the outpoint 90c122d7...260b:n that the transaction spends
      spent n = hex "0b26e9b7735eb6aabdf358bab62f9816a21ba9ebdb719d5299e88607d722c190" <> hex n
  it "matches the transaction hash" $
    -- the hash in internal byte order
    matches (hex "6bff7fcd4f8565ef406dd5d63d4ff94f318fe82027fd4dc451b04474019f74b4") `shouldBe` True
  it "matches the signature of an input" $
    matches (hex "30450220070aca44506c5cef3a16ed519d7c3c39f8aab192c4e1c90d065f37b8a4af6141022100a8e160b856c2d43d27d8fba71e5aef6405b8643ac4cb7cb3c462aced7f14711a01") `shouldBe` True
  it "matches the public key of an input" $
    matches (hex "046d11fee51b0e60666d5049a9101a72741df480b96ee26488a4d3466b95c9a40ac5eeef87e10a5cd336c19a84565f80fa6c547957b7700ff4dfbdefe76036c339") `shouldBe` True
  it "matches the address of each output" $ do
    matches (hex "04943fdd508053c75000106d3bc6e2754dbcff19") `shouldBe` True
    matches (hex "a266436d2965547608b9e15d9032a7b9d64fa431") `shouldBe` True
  it "matches the outpoint that an input spends" $
    matches (spent "00000000") `shouldBe` True
  it "does not match another transaction hash" $
    matches (hex "36041132b83ff15b9143736458a67be0985bf4d4639784ef622ff384e7090000") `shouldBe` False
  it "does not match another address" $
    matches (hex "0000006d2965547608b9e15d9032a7b9d64fa431") `shouldBe` False
  it "does not match another output of the spent transaction" $
    matches (spent "01000000") `shouldBe` False
  it "matches the transaction that spends a matched output" $
    -- "Simple Bloom filter didn't add output" in Bitcoin Core
    let address = bloomInsert fresh (hex "04943fdd508053c75000106d3bc6e2754dbcff19")
        updated = bloomRelevantUpdate btc address bloomMatchTx
     in fmap (\f -> bloomRelevantUpdate btc f bloomSpendingTx /= Nothing) updated `shouldBe` Just True
  it "leaves the filter as it is when only the transaction hash matches" $
    let f = bloomInsert fresh (hex "6bff7fcd4f8565ef406dd5d63d4ff94f318fe82027fd4dc451b04474019f74b4")
     in bloomRelevantUpdate btc f bloomMatchTx `shouldBe` Just f
  describe "pay-to-pubkey test of BloomUpdateP2PubKeyOnly, as Solver in Bitcoin Core" $ do
    -- Solver checks the size and the first byte of a key, not the curve.
    let hybridKey = hex "06" <> B.replicate 64 0x11
        offCurveKey = hex "02" <> B.replicate 32 0xff
        g = hex "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        k2 = hex "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        -- 65 bytes that are no key: the first byte of a key of that size is
        -- 04, 06 or 07
        long05 = hex "05" <> B.replicate 64 0x11
        long02 = hex "02" <> B.replicate 64 0x11
        -- a number of direct pushes of the key k2
        pushes n = B.concat (replicate n (hex "21" <> k2))
        insertedOn net key script =
          let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateP2PubKeyOnly) key
              tx = txPaying [script]
           in fmap (`bloomContains` outpointBytes tx 0) (bloomRelevantUpdate net bf tx)
        inserted = insertedOn btc
    it "inserts the outpoint of a pay-to-pubkey output with a hybrid key" $
      inserted hybridKey (hex "41" <> hybridKey <> hex "ac") `shouldBe` Just True
    it "inserts the outpoint of a pay-to-pubkey output whose key is not on the curve" $
      inserted offCurveKey (hex "21" <> offCurveKey <> hex "ac") `shouldBe` Just True
    it "inserts the outpoint of a bare multisig output with a key that is not on the curve" $
      inserted g (hex "51" <> hex "21" <> g <> hex "21" <> offCurveKey <> hex "52ae") `shouldBe` Just True
    it "inserts the outpoint of a bare 1-of-2 multisig output" $
      inserted g (hex "51" <> hex "21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just True
    it "inserts the outpoint of a bare multisig output of 17 keys, the count written as the push 01 11" $
      inserted g (hex "51" <> hex "21" <> g <> pushes 16 <> hex "0111ae") `shouldBe` Just True
    it "inserts the outpoint of a bare multisig output of 20 keys" $
      inserted g (hex "51" <> hex "21" <> g <> pushes 19 <> hex "0114ae") `shouldBe` Just True
    it "does not insert the outpoint of a multisig output of 21 keys" $
      inserted g (hex "51" <> hex "21" <> g <> pushes 20 <> hex "0115ae") `shouldBe` Just False
    it "inserts the outpoint of a multisig output with a key pushed by OP_PUSHDATA1" $
      inserted g (hex "51" <> hex "4c21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just True
    it "does not insert the outpoint of a multisig output whose count is not its number of keys" $ do
      -- one key and the count 2, then two keys and the count 1
      inserted g (hex "51" <> hex "21" <> g <> hex "52ae") `shouldBe` Just False
      inserted g (hex "51" <> hex "21" <> g <> hex "21" <> k2 <> hex "51ae") `shouldBe` Just False
    it "does not insert the outpoint of a multisig output with a number below 17 written as a push" $ do
      -- the count as 01 02, then the signatures asked for as 01 01
      inserted g (hex "51" <> hex "21" <> g <> hex "21" <> k2 <> hex "0102ae") `shouldBe` Just False
      inserted g (hex "0101" <> hex "21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just False
    it "does not insert the outpoint of a multisig output that asks for no signature" $
      inserted g (hex "00" <> hex "21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just False
    it "does not insert the outpoint of a multisig output that asks for more signatures than it has keys" $
      inserted g (hex "52" <> hex "21" <> g <> hex "51ae") `shouldBe` Just False
    it "does not take 65 bytes that start with 05 for a key" $ do
      inserted long05 (hex "41" <> long05 <> hex "ac") `shouldBe` Just False
      inserted g (hex "51" <> hex "21" <> g <> hex "41" <> long05 <> hex "52ae") `shouldBe` Just False
    it "does not take 65 bytes that start with 02 for a key" $ do
      inserted long02 (hex "41" <> long02 <> hex "ac") `shouldBe` Just False
      inserted g (hex "51" <> hex "21" <> g <> hex "41" <> long02 <> hex "52ae") `shouldBe` Just False
    it "does not insert the outpoint of a pay-to-pubkey-hash output" $
      inserted p2pkhHash p2pkhScript `shouldBe` Just False
    it "does not insert the outpoint of a script that only starts like pay-to-pubkey" $
      -- a 33-byte push and OP_CHECKSIG followed by OP_NOP
      inserted g (hex "21" <> g <> hex "ac61") `shouldBe` Just False
    describe "on Bitcoin Cash, as Solver in Bitcoin Cash Node" $ do
      -- The node inserted the outpoint of the first three shapes and of none
      -- of the others, on regtest.
      let insertedCash = insertedOn bch
      it "inserts the outpoint of a pay-to-pubkey output" $
        insertedCash g (hex "21" <> g <> hex "ac") `shouldBe` Just True
      it "inserts the outpoint of a bare 1-of-2 multisig output" $
        insertedCash g (hex "51" <> hex "21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just True
      it "inserts the outpoint of a bare multisig output of 16 keys" $
        insertedCash g (hex "51" <> hex "21" <> g <> pushes 15 <> hex "60ae") `shouldBe` Just True
      it "does not insert the outpoint of a multisig output of 17 keys" $
        insertedCash g (hex "51" <> hex "21" <> g <> pushes 16 <> hex "0111ae") `shouldBe` Just False
      it "does not insert the outpoint of a multisig output of 20 keys" $
        insertedCash g (hex "51" <> hex "21" <> g <> pushes 19 <> hex "0114ae") `shouldBe` Just False
      it "does not insert the outpoint of a multisig output with a key pushed by OP_PUSHDATA1" $ do
        insertedCash g (hex "51" <> hex "4c21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just False
        insertedCash g (hex "51" <> hex "21" <> g <> hex "4c21" <> k2 <> hex "52ae") `shouldBe` Just False
      it "does not insert the outpoint of a pay-to-pubkey-hash output" $
        insertedCash p2pkhHash p2pkhScript `shouldBe` Just False
  it "reads the flags byte 05 as update-all, since only the two low bits count" $
    (parse (hex "05") :: Either String BloomFlags) `shouldBe` Right BloomUpdateAll
  it "picks the number of hash functions with the integer division of Bitcoin Core" $
    -- 5 elements at a rate of 0.08: -1 / ln(2)^2 * 5 * ln(0.08) = 26.2 bits,
    -- 3 bytes. Then 3 * 8 / 5 = 4 in integers, and 4 * ln(2) = 2.77, so 2.
    let f = bloomCreate 5 0.08 0 BloomUpdateNone
     in (S.length f.array, f.functions) `shouldBe` (3, 2)

-- Bloom filter matching on Bitcoin Cash, and of a whole block ---------------------

bloomCashSpec :: Spec
bloomCashSpec = describe "bloom filter matching on Bitcoin Cash" $ do
  let -- the filter that the node was given: 10 elements, tweak 5
      filterOf flags = bloomInsert (bloomCreate 10 0.000000001 5 flags)
  describe "an output of Bitcoin Cash that carries tokens, as Bitcoin Cash Node reads it" $ do
    -- The two outputs of a transaction that the node matched on regtest:
    -- the prefix byte, the category, the flags byte 10 for an amount alone,
    -- the amount (1000 and 500), then the locking script.
    let category = hex "7aff1e87eb474ad897975e133d665ed15e2c905827e3ed72d77b15f89b8f7284"
        hash2 = hex "531260aa2a199e228c537dfa42c82bea2c7c1f4d"
        key3 = hex "023c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1"
        tx =
          txPaying
            [ hex "ef" <> category <> hex "10fde803" <> hex "76a914" <> hash2 <> hex "88ac",
              hex "ef" <> category <> hex "10fdf401" <> hex "21" <> key3 <> hex "ac"
            ]
        matches flags element = bloomRelevantUpdate bch (filterOf flags element) tx /= Nothing
    it "matches the hash that the locking script pays" $
      matches BloomUpdateNone hash2 `shouldBe` True
    it "matches the key that the locking script pays" $
      matches BloomUpdateNone key3 `shouldBe` True
    it "inserts the outpoint of a pay-to-pubkey output" $
      fmap (`bloomContains` outpointBytes tx 1) (bloomRelevantUpdate bch (filterOf BloomUpdateP2PubKeyOnly key3) tx)
        `shouldBe` Just True
    it "does not match the category of the tokens" $
      matches BloomUpdateNone category `shouldBe` False
    it "is read as it stands on Bitcoin, which has no tokens" $
      -- Read as a script, the field pushes 29 bytes of the category with the
      -- flags byte, then 76a914, then 18 bytes of the hash: never the hash.
      bloomRelevantUpdate btc (filterOf BloomUpdateNone hash2) tx `shouldBe` Nothing
    it "reads a field whose token prefix is not well formed as a locking script" $
      -- the prefix byte, then a push of 20 bytes: too short for a category
      let pushed = B.replicate 20 0xa1
          oddOne = txPaying [hex "ef14" <> pushed]
       in bloomRelevantUpdate bch (filterOf BloomUpdateNone pushed) oddOne /= Nothing `shouldBe` True
