{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# OPTIONS_GHC -Wno-deprecations #-}

module Haskoin.BlockSpec
  ( spec,
  )
where

import Control.Monad
import Data.Aeson (Value, decode, encode, object, toJSON, (.=))
import qualified Data.ByteString as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Default (def)
import Data.Either (isLeft)
import Data.Maybe (fromJust)
import Data.String (fromString)
import Data.String.Conversions (cs)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word64)
import Haskoin.Block
import Haskoin.Crypto hiding (msg, (:|))
import Haskoin.Network.Constants
import Haskoin.Network.Data
import Haskoin.Network.Ticks (blockSubsidy)
import Haskoin.Transaction
import Haskoin.Util
import Haskoin.Util.Arbitrary
import Test.HUnit hiding (State, path)
import Test.Hspec
import Test.Hspec.QuickCheck
import Test.QuickCheck hiding (again)

identityTests :: IdentityTests
identityTests =
  def
    { readTests =
        [ ReadBox (arbitraryBlock btc),
          ReadBox arbitraryBlockHash,
          ReadBox arbitraryBlockHeader
        ],
      jsonTests =
        [ JsonBox (arbitraryBlock btc),
          JsonBox arbitraryBlockHash,
          JsonBox arbitraryBlockHeader
        ],
      serialTests =
        [ SerialBox (arbitraryBlock btc),
          SerialBox arbitraryBlockHash,
          SerialBox arbitraryBlockHeader
        ]
    }

genesisHash :: BlockHash
genesisHash = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

-- Three distinct transaction hashes for Merkle tree tests.
txA, txB, txC :: TxHash
txA = TxHash (sha256 ("a" :: B.ByteString))
txB = TxHash (sha256 ("b" :: B.ByteString))
txC = TxHash (sha256 ("c" :: B.ByteString))

readBlock :: FilePath -> IO Block
readBlock path = do
  hex <- T.strip . cs <$> B.readFile path
  either error return $ runGetS deserialize $ fromJust $ decodeHex hex

displayTxHash :: Text -> TxHash
displayTxHash = fromJust . hexToTxHash

spec :: Spec
spec = do
  testIdentity $ identityTests
  blockHashSpec
  blockHeaderSpec
  compactSpec
  serializationLimitSpec
  genesisSpec
  merkleSpec
  chainConstantsSpec
  describe "block subsidy" $ do
    it "computes bitcoin block subsidy correctly" (testSubsidy btc)
    it "computes regtest block subsidy correctly" (testSubsidy btcRegTest)

blockHashSpec :: Spec
blockHashSpec = describe "block hash" $ do
  prop "encodes and decodes block hash" $
    forAll arbitraryBlockHash $ \h ->
      hexToBlockHash (blockHashToHex h) == Just h
  prop "from string block hash" $
    forAll arbitraryBlockHash $ \h ->
      fromString (cs $ blockHashToHex h) == h
  it "hashes the genesis header" $
    headerHash btc.genesisHeader `shouldBe` genesisHash
  it "shows a block hash in display order" $
    blockHashToHex genesisHash
      `shouldBe` "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
  it "serializes a block hash in internal byte order" $
    encodeHex (runPutS (serialize genesisHash))
      `shouldBe` "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
  it "encodes a block hash to JSON in display order" $
    encode genesisHash
      `shouldBe` "\"000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f\""
  it "rejects hex that is not 32 bytes" $ do
    hexToBlockHash (T.replicate 31 "00") `shouldBe` Nothing
    hexToBlockHash (T.replicate 33 "00") `shouldBe` Nothing
    hexToBlockHash ("ff" <> T.replicate 32 "00") `shouldBe` Nothing
    hexToBlockHash (T.replicate 32 "zz") `shouldBe` Nothing
    hexToBlockHash "" `shouldBe` Nothing

blockHeaderSpec :: Spec
blockHeaderSpec = describe "block header" $ do
  it "serializes the genesis header" $
    encodeHex (runPutS (serialize btc.genesisHeader))
      `shouldBe` "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c"
  it "encodes the genesis header to JSON like the getblockheader RPC" $
    toJSON btc.genesisHeader `shouldBe` genesisHeaderJson
  it "encodes the same JSON with the streaming encoder" $
    decode (encode btc.genesisHeader) `shouldBe` Just genesisHeaderJson
  it "decodes the genesis header from JSON" $
    decode (encode genesisHeaderJson) `shouldBe` Just btc.genesisHeader
  it "rejects a merkle root that is not 32 bytes in JSON" $
    (decode (encode (object [("version", toJSON (1 :: Int)), ("prevblock", toJSON (T.replicate 64 "0")), ("merkleroot", toJSON (T.replicate 66 "0")), ("timestamp", toJSON (0 :: Int)), ("bits", toJSON (0 :: Int)), ("nonce", toJSON (0 :: Int))])) :: Maybe BlockHeader)
      `shouldBe` Nothing
  where
    genesisHeaderJson :: Value
    genesisHeaderJson =
      object
        [ "version" .= (1 :: Int),
          "prevblock" .= ("0000000000000000000000000000000000000000000000000000000000000000" :: Text),
          "merkleroot" .= ("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b" :: Text),
          "timestamp" .= (1231006505 :: Int),
          "bits" .= (486604799 :: Int),
          "nonce" .= (2083236893 :: Int)
        ]

compactSpec :: Spec
compactSpec = describe "compact number" $ do
  it "compact number local vectors" testCompact
  it "compact number imported vectors" testCompactBitcoinCore
  it "refuses a number wider than 255 bytes" $
    encodeCompact (2 ^ (2048 :: Int)) `shouldBe` Nothing
  it "refuses the largest 255-byte number" $
    -- 255 bytes of 0xff: the top byte has the sign bit set, so the mantissa
    -- shifts down one byte and the exponent becomes 256, which cannot be
    -- represented either
    encodeCompact (2 ^ (2040 :: Int) - 1) `shouldBe` Nothing
  it "flags a number of 2^256, written with a size of 33, 34 or 35 bytes" $
    -- 0x010000 * 2^240, 0x000100 * 2^248 and 0x000001 * 2^256 are all 2^256,
    -- one more than 256 bits can hold
    map (snd . decodeCompact) [0x21010000, 0x22000100, 0x23000001] `shouldBe` [True, True, True]
  it "does not flag the largest numbers that 256 bits can hold" $ do
    -- 0x00ff00 * 2^240 and 0x0000ff * 2^248 are both 0xff * 2^248
    decodeCompact 0x2100ff00
      `shouldBe` (0xff00000000000000000000000000000000000000000000000000000000000000, False)
    decodeCompact 0x220000ff
      `shouldBe` (0xff00000000000000000000000000000000000000000000000000000000000000, False)
    -- 0x00ffff * 2^240: the largest mantissa that a size of 33 bytes takes
    decodeCompact 0x2100ffff
      `shouldBe` (0xffff000000000000000000000000000000000000000000000000000000000000, False)
  it "does not flag a zero, whatever its size" $
    map decodeCompact [0x23000000, 0xff000000] `shouldBe` [(0, False), (0, False)]

serializationLimitSpec :: Spec
serializationLimitSpec = describe "serialization limits" $ do
  it "refuses a block whose transaction count wraps around" $
    -- count 0xffffffffffffffff would become -1 as an Int and read as no transactions
    (runGetS deserialize (genesisHeaderBytes <> B.pack (0xff : replicate 8 0xff)) :: Either String Block)
      `shouldSatisfy` isLeft
  it "reads a block with no transactions when the count is zero" $
    (runGetS deserialize (genesisHeaderBytes <> B.pack [0]) :: Either String Block)
      `shouldBe` Right (Block btc.genesisHeader [])
  where
    genesisHeaderBytes = runPutS (serialize btc.genesisHeader)

genesisSpec :: Spec
genesisSpec = describe "genesis blocks" $ do
  it "has the BIP94 genesis block" $
    headerHash btcTest4.genesisHeader
      `shouldBe` "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
  it "has the Bitcoin Cash testnet4 genesis block" $
    headerHash bchTest4.genesisHeader
      `shouldBe` "000000001dd410c49a788668ce26751718cc797474d3152a5fc073dd44fd9f7b"
  it "has the genesis block of testnet4 on the Bitcoin Cash chipnet, which forked from it" $
    headerHash bchChip.genesisHeader `shouldBe` headerHash bchTest4.genesisHeader
  it "serializes the mainnet coinbase" $
    encodeHex (runPutS (serialize mainnetGenesisTx))
      `shouldBe` "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
  it "serializes the testnet4 coinbase" $
    encodeHex (runPutS (serialize testnet4GenesisTx))
      `shouldBe` "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff5504ffff001d01044c4c30332f4d61792f323032342030303030303030303030303030303030303030303165626435386332343439373062336161396437383362623030313031316662653865613865393865303065ffffffff0100f2052a010000002321000000000000000000000000000000000000000000000000000000000000000000ac00000000"
  it "hashes the testnet4 coinbase to its merkle root" $
    txHashToHex (txHash testnet4GenesisTx)
      `shouldBe` "7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e"
  it "pairs every network's genesis header with its coinbase" $
    forM_ allNets $ \net ->
      (net.name, (txHash net.genesisTx).get) `shouldBe` (net.name, net.genesisHeader.merkle)
  it "builds the genesis block of every network" $
    forM_ allNets $ \net ->
      genesisBlock net `shouldBe` Block net.genesisHeader [net.genesisTx]

-- | Distinct transaction hashes, for the leaves of a tree.
merkleLeaves :: [TxHash]
merkleLeaves = [TxHash (sha256 (B.pack [fromIntegral i, fromIntegral (i `div` 256)])) | i <- [0 :: Int ..]]

-- | The result of 'buildMerkleRoot' computed one level at a time, from a list
-- of the levels: each level is checked for equal siblings and then paired,
-- the last node of an odd level with itself.
referenceMerkleRoot :: [Hash256] -> Either String Hash256
referenceMerkleRoot = go False
  where
    go _ [] = Left "buildMerkleRoot: a block needs at least one transaction"
    go mutated [h]
      | mutated = Left "buildMerkleRoot: duplicate transaction hashes (mutated tree)"
      | otherwise = Right h
    go mutated level = go (mutated || equalPair level) (parents level)
    equalPair (a : b : rest) = a == b || equalPair rest
    equalPair _ = False
    parents (a : b : rest) = hashPair a b : parents rest
    parents [a] = [hashPair a a]
    parents [] = []
    hashPair a b = doubleSHA256 (runPutS (serialize a) <> runPutS (serialize b))

merkleSpec :: Spec
merkleSpec = describe "merkle trees" $ do
  it "merkle root test vectors" $ mapM_ runMerkleVector merkleVectors
  prop "hashes a pair as the double SHA-256 of their bytes" $
    forAll ((,) <$> arbitraryHash256 <*> arbitraryHash256) $ \(a, b) ->
      doubleSHA256Pair a b `shouldBe` doubleSHA256 (runPutS (serialize a) <> runPutS (serialize b))
  prop "computes the root and the mutation of a tree level by level" $
    -- leaves drawn from a few hashes, so that equal siblings are common
    forAll (sized $ \n -> choose (1, n + 1) >>= \k -> vectorOf k (elements (take 3 merkleLeaves))) $ \leaves ->
      buildMerkleRoot leaves `shouldBe` referenceMerkleRoot (map (.get) leaves)
  it "computes the root and the mutation of every tree of up to eight leaves of two hashes, level by level" $
    -- every shape of up to three levels, and every place of an equal pair
    forM_ [1 .. 8] $ \k -> forM_ (replicateM k (take 2 merkleLeaves)) $ \leaves ->
      buildMerkleRoot leaves `shouldBe` referenceMerkleRoot (map (.get) leaves)
  it "computes the root of a tree of distinct leaves level by level, for each count of leaves up to 300" $
    -- each count of leaves is a shape of tree: odd levels at each height
    forM_ [1 .. 300] $ \k ->
      (k, buildMerkleRoot (take k merkleLeaves)) `shouldBe` (k, referenceMerkleRoot (map (.get) (take k merkleLeaves)))
  it "refuses to build a root without transactions" $
    buildMerkleRoot [] `shouldBe` Left "buildMerkleRoot: a block needs at least one transaction"
  it "refuses a mutated tree with duplicate siblings" $ do
    buildMerkleRoot [txA, txA] `shouldBe` Left "buildMerkleRoot: duplicate transaction hashes (mutated tree)"
    buildMerkleRoot [txA, txB, txC, txC] `shouldBe` Left "buildMerkleRoot: duplicate transaction hashes (mutated tree)"
  it "pairs the last odd transaction with itself without counting it as a duplicate" $
    buildMerkleRoot [txA, txB, txC] `shouldSatisfy` either (const False) (const True)
  it "uses the transaction hash as the root of a single transaction" $
    buildMerkleRoot [txA] `shouldBe` Right txA.get
  describe "block 100000" $ do
    let txids =
          map
            displayTxHash
            [ "8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87",
              "fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4",
              "6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236ec4",
              "e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1d"
            ]
        root = (displayTxHash "f3e94742aca4b5ef85488dc37c06c3282295ffec960994b2c0d5ac2a25a95766").get
        rightNode = (displayTxHash "8e30899078ca1813be036a073bbf80b86cdddde1c96e9e9c99e9e3782df4ae49").get
    it "parses the block" $ do
      blk <- readBlock "data/block_100000.hex"
      headerHash blk.header `shouldBe` "000000000003ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e506"
      map txHash blk.txs `shouldBe` txids
      blk.header.merkle `shouldBe` root
    it "builds its merkle root" $
      buildMerkleRoot txids `shouldBe` Right root
    it "hashes a pair of nodes" $
      doubleSHA256Pair (txids !! 2).get (txids !! 3).get `shouldBe` rightNode

testCompact :: Assertion
testCompact = do
  assertEqual "vector 1" (Just 0x05123456) (encodeCompact 0x1234560000)
  assertEqual "vector 2" (0x1234560000, False) (decodeCompact 0x05123456)
  assertEqual "vector 3" (Just 0x0600c0de) (encodeCompact 0xc0de000000)
  assertEqual "vector 4" (0xc0de000000, False) (decodeCompact 0x0600c0de)
  assertEqual "vector 5" (Just 0x05c0de00) (encodeCompact (-0x40de000000))
  assertEqual "vector 6" (-0x40de000000, False) (decodeCompact 0x05c0de00)

testCompactBitcoinCore :: Assertion
testCompactBitcoinCore = do
  assertEqual "zero" (0, False) (decodeCompact 0x00000000)
  assertEqual
    "zero (encode · decode)"
    (Just 0x00000000)
    (encodeCompact . fst $ decodeCompact 0x00000000)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x00123456)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x01003456)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x02000056)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x03000000)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x04000000)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x00923456)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x01803456)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x02800056)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x03800000)
  assertEqual "rounds to zero" (0, False) (decodeCompact 0x04800000)
  assertEqual "vector 1 (decode)" (0x12, False) (decodeCompact 0x01123456)
  assertEqual
    "vector 1 (encode · decode)"
    (Just 0x01120000)
    (encodeCompact . fst $ decodeCompact 0x01123456)
  assertEqual "0x80 bit set" (Just 0x02008000) (encodeCompact 0x80)
  assertEqual
    "vector 2 (negative) (decode)"
    (-0x7e, False)
    (decodeCompact 0x01fedcba)
  assertEqual
    "vector 2 (negative) (encode · decode)"
    (Just 0x01fe0000)
    (encodeCompact . fst $ decodeCompact 0x01fedcba)
  assertEqual "vector 3 (decode)" (0x1234, False) (decodeCompact 0x02123456)
  assertEqual
    "vector 3 (encode · decode)"
    (Just 0x02123400)
    (encodeCompact . fst $ decodeCompact 0x02123456)
  assertEqual "vector 4 (decode)" (0x123456, False) (decodeCompact 0x03123456)
  assertEqual
    "vector 4 (encode · decode)"
    (Just 0x03123456)
    (encodeCompact . fst $ decodeCompact 0x03123456)
  assertEqual
    "vector 5 (decode)"
    (0x12345600, False)
    (decodeCompact 0x04123456)
  assertEqual
    "vector 5 (encode · decode)"
    (Just 0x04123456)
    (encodeCompact . fst $ decodeCompact 0x04123456)
  assertEqual
    "vector 6 (decode)"
    (-0x12345600, False)
    (decodeCompact 0x04923456)
  assertEqual
    "vector 6 (encode · decode)"
    (Just 0x04923456)
    (encodeCompact . fst $ decodeCompact 0x04923456)
  assertEqual
    "vector 7 (decode)"
    (0x92340000, False)
    (decodeCompact 0x05009234)
  assertEqual
    "vector 7 (encode · decode)"
    (Just 0x05009234)
    (encodeCompact . fst $ decodeCompact 0x05009234)
  assertEqual
    "vector 8 (decode)"
    ( 0x1234560000000000000000000000000000000000000000000000000000000000,
      False
    )
    (decodeCompact 0x20123456)
  assertEqual
    "vector 8 (encode · decode)"
    (Just 0x20123456)
    (encodeCompact . fst $ decodeCompact 0x20123456)
  assertBool "vector 9 (decode) (overflow)" (snd $ decodeCompact 0xff123456)
  assertBool
    "vector 9 (decode) (positive)"
    ((> 0) . fst $ decodeCompact 0xff123456)

runMerkleVector :: (Text, [Text]) -> Assertion
runMerkleVector (r, hs) =
  assertEqual "merkle vector" (Right (f r).get) (buildMerkleRoot (map f hs))
  where
    f = fromJust . hexToTxHash

merkleVectors :: [(Text, [Text])]
merkleVectors =
  -- Block 000000000000cd7e8cf6510303dde76121a1a791c15dba0be4be7022b07cf9e1
  [ ( "fb6698ac95b754256c5e71b4fbe07638cb6ca83ee67f44e181b91727f09f4b1f",
      [ "dd96fdcfaec994bf583af650ff6022980ee0ba1686d84d0a3a2d24eabf34bc52",
        "1bc216f786a564378710ae589916fc8e092ddfb9f24fe6c47b733550d476d5d9",
        "a1db0b0194426064b067899ff2d975fb277fd52dbb1a38370800c76dd6503d41",
        "d69f7fb0e668fbd437d1bf5211cc34d7eb8746f50cfddf705fe10bc2f8f7035f",
        "5b4057cd80be7df5ed2ac42b776897ed3c26e3a01e4072075b8129c587094ef6",
        "ed6dabcfba0ef43c50d89a8a0e4b236b1bc6585d4c3bbf49728b55f44312d6bc",
        "056aaa9a3c635909c794e9b0acc7dccb0456c59a84c6b08417335bee4515e3d3",
        "05bae5f1d1c874171692e1fc06f664e63eb143d3f096601ef938e4a9012eee66",
        "b5e48e94e3f2fba197b3f591e01f47e185d7834d669529d44078e41c671aab0f",
        "3b56aeadfc0c5484fd507bc89f13f2e5f61c42e0a4ae9062eda9a9aeef7db6a4",
        "2affa187e1ebb94a2a86578b9f64951e854ff3d346fef259acfb6d0f5212e0d3"
      ]
    ),
    -- Block 00000000000007cc4b6f07bfed72bccc1ed8dd031a93969a4c22211f784457d4

    ( "886fea311d2dc64c315519f2d647e43998d780d2170f77e53dc0d85bf2ee680c",
      [ "c9c9e5211512629fd111cc071d745b8c79bf486b4ea95489eb5de08b5d786b8e",
        "20beb0ee30dfd323ade790ce9a46ae7a174f9ea44ce22a17c4d4eb23b7016f51",
        "d4cb7dd741e78a8f57e12f6c8ddb0361ff2a5bf9365bd7d7df761060847daf9a",
        "ddbfa6fdd29d4b47aeaadf82a4bf0a93d58cd7d8401fabf860a1ae8eeb51f42e",
        "9d82bafe44abee248b968c86f165051c8413482c232659795335c52922dab471",
        "86035372d31b53efd848cea7231aa9738c209aff64d3c59b1619341afb5b6ba3",
        "11e7a7393d9658813dfaebc04fa6d4b73bac8d641bffa7067da879523d43d030",
        "2f676b9aa5bc0ebf3395032c84c466e40cac29f80434cd1138e31c2d0fcc5c13",
        "37567d559fbfae07fda9a90de0ce30b202128bc8ebdfef5ad2b53e865a3478c2",
        "0b8e6c1200c454361e94e261738429e9c9b8dcffd85ec8511bbf5dc7e2e0ada8"
      ]
    ),
    -- Block 00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048

    ( "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098",
      ["0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098"]
    ),
    -- Block 000000000004d160ac1f7b775d7c1823345aeadd5fcb29ca2ad2403bb7babd4c

    ( "aae018650f513fc42d55b2210ec3ceeeb194fb1261d37989de07451fc0cbac5c",
      [ "a4454f22831acd7904a9902c5070a3ee4bf4c2b13bc6b2dc66735dd3c4414028",
        "45297f334278885108dd38a0b689ed95a4373dd3f7e4413e6aebdc2654fb771b"
      ]
    ),
    -- Block 000000000001d1b13a7e86ddb20da178f20d6da5cd037a29c2a15b8b84cc774e

    ( "ca3580505feb87544760ac14a5859659e23be05f765bbed9f86a3c9aad1a5d0c",
      [ "60702384c6e9d34ff03c2b3e726bdc649befe603216815bd0a2974921d0d9549",
        "11f40f58941d2a81a1616a3b84b7dd8b9d07e68750827de488c11a18f54220bb",
        "d78e82527aa8cf16e375010bc666362c0258d3c0da1885a1871121706da8b633"
      ]
    ),
    -- Block 0000000000000630a4e2266a31776e952a19b7c99a6387917d9de9032f608021

    ( "dcce8be0a9a41e7bb726c5b49d957d90b5308e3dc5dce070ccbc8996e265a6c2",
      [ "c0f58ff12cd1023b05f8f7035cc62bf50958ddb216a4e0eb5471deb7ef25fe81",
        "24e5bbf9008641b8fcf3d076fef66c28c695362ba9f6a6042f8275a98414ee92",
        "e8e1f72abad5e34dabc0f6de46a484b17a9af857d1c41de19482fadf6f7f4b27",
        "540e4d34d9fd9e5ec02853054be7ad9260379bc23388489049cca1b0f7cf518a",
        "324444835c5fe0545f98c4240011b75e6ea1bb76f41829e4cfbe7f75b6cee924",
        "e7d31437ac21bceb0c222a82b2723e2b8a7654147e33397679f041537022a4b2",
        "a8b5768d8b33525ee89d546a6a6897f8e42ba9d56a2c5e871a5d2ab40258dc95",
        "7ba712b31bae8d45810a5cda3838c7e7fb9abd6e88bb4b3ee79be9ea2f714bb4",
        "2ae1c4d927b06edaa626b230976ad8062bbae24da9378d1de2409da5ab08a26d",
        "3c417dc8087d6878003624b74431e17fec9ca761389034b1b1e0f32cbfb11f4f",
        "de6de7beae8d8c98c7d46b4409d5460e58e3204d8b4caed256c7471998595909",
        "c7c3c211402b7c4379f7b01fadc67260ee58d11e8d0bcce3d68cb45f3467e99d",
        "77aa2717e727a096d81074bd46ae59462692d20a1acc1a01b2535518ae5aeb53",
        "4859a710bb673aca46208bbd59d1000ae990dafff5f70b56f0853aeeaea3948b",
        "38deca6991988e461b83aa0d49ffef0f304c4b760371682d152eeb8c56a48174",
        "648f4f50dada3574e2dfe2dc68956b01dd97d543859a3540bbe1ef5418d0e494",
        "9cd7be42c2f0cd8bf38738c162cd05108e213ec7958bf2571cb627872963f5c4",
        "6740e0dd8b97e23864af41839fc197238d2f0dbefce9a82c657556be65c465fa",
        "f75c2e4b70db4b0aabc44b77af1ae75d305340fcf6e7b5f806ddcba4aa42b55d",
        "e125c488636749da68e6696b97525a77146c0777c7946927e37afd513d74a4e6",
        "c20526f119aea10880af631eba7f0b60385a22e0b0c402fe8508d41952e58be9",
        "6456c023c7e245f5c57a168633a23f57f4fadb651115f807694a6bed14ae3b55",
        "98b26e364e2888c9f264e4b5e13103c89608609774eb07ce933d8a2a45d19776",
        "2efaa4f167bb65ba5684f8076cd9279fd67fd9c67388c8862809bab5542e637d",
        "ec44eeb84d8d976d77079a822710b4dfdb11a2d9a03d8cc00bab0ae424e84666",
        "410730d9f807d81ac48b8eafac6f1d36642c1c370241b367a35f0bac6ac7c05f",
        "e95a7d0d477fd3db22756a3fd390a50c7bc48dc9e946fea9d24bd0866b3bb0e9",
        "a72fec99d14939216628aaf7a0afc4c017113bcae964e777e6b508864eeaacc4",
        "8548433310fcf75dbbc042121e8318c678e0a017534786dd322a91cebe8d213f"
      ]
    )
  ]

-- | The subsidy of a block on a chain that did not switch to faster blocks.
plainSubsidy :: Network -> BlockHeight -> Word64
plainSubsidy net = blockSubsidy net Nothing

testSubsidy :: Network -> Assertion
testSubsidy net = go (2 * 50 * 100 * 1000 * 1000) 0
  where
    go previous_subsidy halvings = do
      let height = halvings * net.halvingInterval
          subsidy = plainSubsidy net height
      if halvings >= 64
        then subsidy `shouldBe` 0
        else do
          subsidy `shouldBe` (previous_subsidy `div` 2)
          go subsidy (halvings + 1)

chainConstantsSpec :: Spec
chainConstantsSpec = describe "chain parameters of the reference nodes" $ do
  it "halves the subsidy every 210000 blocks, and every 150 on regtest" $ do
    map (.halvingInterval) [btc, btcTest, btcTest4, bch, bchTest3, bchTest4, bchChip] `shouldBe` replicate 7 210000
    map (.halvingInterval) [btcRegTest, bchRegTest] `shouldBe` [150, 150]
  it "pays 50 coins before block 210000 and 25 from it" $ do
    plainSubsidy btc 209999 `shouldBe` 5000000000
    plainSubsidy btc 210000 `shouldBe` 2500000000
    plainSubsidy btc 420000 `shouldBe` 1250000000
    plainSubsidy btcRegTest 149 `shouldBe` 5000000000
    plainSubsidy btcRegTest 150 `shouldBe` 2500000000
  it "pays one satoshi until block 6929999 and nothing from block 6930000" $ do
    -- 33 halvings: 5000000000 shifted right by 32 is 1, by 33 is 0
    plainSubsidy btc 6929999 `shouldBe` 1
    plainSubsidy btc 6930000 `shouldBe` 0
  it "names the chain of each network" $ do
    map (.chain) [btc, btcTest, btcTest4, btcRegTest] `shouldBe` replicate 4 Bitcoin
    map (.chain) [bch, bchTest3, bchTest4, bchChip, bchRegTest] `shouldBe` replicate 5 BitcoinCash
