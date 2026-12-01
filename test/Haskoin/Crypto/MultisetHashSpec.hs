{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The two multiset hashes, "Haskoin.Crypto.MuHash" and
-- "Haskoin.Crypto.EcMultiset": the test vectors of the nodes, with their
-- exact bytes, and the laws that make them multiset hashes.
--
-- The vectors are those of @muhash_tests@ in @src\/test\/crypto_tests.cpp@
-- of Bitcoin Core 32.1 (and @test_muhash@ of its Python framework, the same
-- value), of @test_testvectors@ and @test_serialize@ in
-- @src\/secp256k1\/src\/modules\/multiset\/tests_impl.h@ of Bitcoin Cash
-- Node 29.2.0, and of its @src\/test\/ec_multiset_tests.cpp@.
module Haskoin.Crypto.MultisetHashSpec (spec) where

import Crypto.Cipher.ChaCha qualified as ChaCha
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.List (permutations)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Haskoin.Crypto.EcMultiset (EcMultiset, emptyEcMultiset, isEmpty)
import Haskoin.Crypto.EcMultiset qualified as Ecmh
import Haskoin.Crypto.Hash (Hash256 (..), sha256)
import Haskoin.Crypto.MuHash (MuHash, emptyMuHash, muHashModulus)
import Haskoin.Crypto.MuHash qualified as MuHash
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

hex :: Text -> ByteString
hex = fromMaybe (error "bad hex in a test vector") . decodeHex

-- | A digest in the order of its bytes.
raw :: Hash256 -> Text
raw h = encodeHex (fromShort h.get)

-- | A digest as a @uint256@ of the nodes prints it: reversed.
printed :: Hash256 -> Text
printed h = encodeHex (B.reverse (fromShort h.get))

-- | @FromInt@ of @crypto_tests.cpp@: the multiset of the 32 bytes @i, 0, ...@.
fromInt :: Int -> MuHash
fromInt i = MuHash.muHashOf (fromIntegral i `B.cons` B.replicate 31 0)

items :: Gen [ByteString]
items = listOf (B.pack <$> arbitrary)

spec :: Spec
spec = describe "Haskoin.Crypto multiset hashes" $ do
  muHashSpec
  ecMultisetSpec

muHashSpec :: Spec
muHashSpec = describe "MuHash3072" $ do
  describe "the vectors of Bitcoin Core" $ do
    -- the expected values are written as uint256 literals: reversed
    it "FromInt(0) * FromInt(1) / FromInt(2)" $
      printed (MuHash.finalize ((fromInt 0 <> fromInt 1) `MuHash.divide` fromInt 2))
        `shouldBe` "10d312b100cbd32ada024a6646e40d3482fcff103668d2625f10002a607d5863"
    it "FromInt(0), then Insert of {1, 0...} and Remove of {2, 0...}" $
      printed
        ( MuHash.finalize
            (MuHash.remove (B.cons 2 (B.replicate 31 0)) (MuHash.insert (B.cons 1 (B.replicate 31 0)) (fromInt 0)))
        )
        `shouldBe` "10d312b100cbd32ada024a6646e40d3482fcff103668d2625f10002a607d5863"
    it "serializes FromInt(1) * FromInt(2)" $
      encodeHex (runPutS (serialize (fromInt 1 <> fromInt 2))) `shouldBe` serExp
    it "deserializes it to the same digest" $
      fmap MuHash.finalize (runGetS deserialize (hex serExp))
        `shouldBe` Right (MuHash.finalize (fromInt 1 <> fromInt 2))
    it "reads a numerator above the prime" $
      fmap (raw . MuHash.finalize) (runGetS deserialize (hex overflowState) :: Either String MuHash)
        `shouldBe` Right "3a31e6903aff0de9f62f9a9f7f8b861de76ce2cda09822b90014319ae5dc2271"
    it "the same digest whatever the order of products and quotients" $
      -- the loop of muhash_tests over every table of four steps: here every
      -- order of each of a few tables
      let step :: Int -> MuHash -> MuHash
          step t acc = if t >= 4 then acc `MuHash.divide` fromInt (t - 4) else acc <> fromInt t
          digests table = map (MuHash.finalize . foldl' (flip step) emptyMuHash) (permutations table)
       in mapM_ (\table -> length (uniq (digests table)) `shouldBe` 1) [[0, 5, 2, 7], [1, 1, 6, 3], [7, 4, 0, 0]]
    it "x * y / (y * x) is the empty set" $
      MuHash.finalize (((emptyMuHash <> fromInt 3) <> fromInt 9) `MuHash.divide` (fromInt 9 <> fromInt 3))
        `shouldBe` MuHash.finalize emptyMuHash
  describe "parts" $ do
    it "the prime is 2^3072 - 1103717" $
      muHashModulus `shouldBe` 2 ^ (3072 :: Int) - 1103717
    it "the state is 768 bytes" $
      B.length (runPutS (serialize emptyMuHash)) `shouldBe` 768
    it "the empty set is 1/1, little-endian" $
      runPutS (serialize emptyMuHash) `shouldBe` B.concat [B.cons 1 (B.replicate 383 0), B.cons 1 (B.replicate 383 0)]
    it "reduces modulo the prime at each edge of its steps" $ do
      let p = muHashModulus
          top = 2 ^ (3072 :: Int)
          edges = [0, 1, p - 1, p, p + 1, top - 1, top, top + 1, 2 * top, (p - 1) * (p - 1), top * top - 1]
      map MuHash.muHashReduce edges `shouldBe` map (`mod` p) edges
    prop "reduces any number of at least zero as mod does" $
      forAll (listOf1 (chooseInteger (0, 2 ^ (64 :: Int) - 1))) $ \limbs ->
        let x = foldr (\w acc -> acc * 2 ^ (64 :: Int) + w) 0 (take 96 limbs)
         in MuHash.muHashReduce x === x `mod` muHashModulus
    prop "the number of an item is its ChaCha20 stream, little-endian, modulo the prime" $
      \a ->
        let key = fromShort (sha256 (B.pack a)).get
            (stream, _) =
              ChaCha.generate (ChaCha.initialize 20 key (B.replicate 12 0)) 384 :: (ByteString, ChaCha.State)
            number = B.foldr (\byte acc -> acc * 256 + toInteger byte) 0 stream
         in MuHash.muHashElement (B.pack a) === number `mod` muHashModulus
    prop "the product of the kernel is the product modulo the prime" $
      forAll (vectorOf 4 numbers) $ \ns ->
        let states = [stateOf a b | (a, b) <- pairs ns]
            fractions = map MuHash.muHashFraction states
         in MuHash.muHashFraction (mconcat states) === foldl' (\x y -> x * y `mod` muHashModulus) 1 fractions
    it "the product of the kernel at the edges of the prime" $ do
      let p = muHashModulus
          edges = [0, 1, 2, p - 2, p - 1, 2 ^ (3071 :: Int), 2 ^ (64 :: Int) - 1, 2 ^ (3008 :: Int) * 3]
      sequence_
        [ MuHash.muHashFraction (stateOf a 1 <> stateOf b 1) `shouldBe` a * b `mod` p
        | a <- edges,
          b <- edges
        ]
    it "a state that is too short is refused" $
      (runGetS deserialize (B.replicate 767 0) :: Either String MuHash)
        `shouldSatisfy` either (const True) (const False)
  describe "laws" $ do
    prop "the order of the items does not matter" $
      forAll items $ \xs -> forAll (shuffle xs) $ \ys ->
        MuHash.finalize (foldr MuHash.insert emptyMuHash xs) === MuHash.finalize (foldr MuHash.insert emptyMuHash ys)
    prop "removing what was added gives the state before" $
      forAll items $ \xs -> forAll items $ \ys ->
        let start = foldr MuHash.insert emptyMuHash xs
         in foldr MuHash.remove (foldr MuHash.insert start ys) ys === start
    prop "a removal before the addition comes to the same" $
      forAll items $ \xs -> forAll items $ \ys ->
        MuHash.finalize (foldr MuHash.insert (foldr MuHash.remove emptyMuHash ys) (xs <> ys))
          === MuHash.finalize (foldr MuHash.insert emptyMuHash xs)
    prop "the union of two states is the state of the union" $
      forAll items $ \xs -> forAll items $ \ys ->
        MuHash.finalize (foldr MuHash.insert emptyMuHash xs <> foldr MuHash.insert emptyMuHash ys)
          === MuHash.finalize (foldr MuHash.insert emptyMuHash (xs <> ys))
    prop "a state read back is the same state, digest included" $
      forAll items $ \xs -> forAll items $ \ys ->
        let m = foldr MuHash.remove (foldr MuHash.insert emptyMuHash xs) ys
         in fmap MuHash.finalize (runGetS deserialize (runPutS (serialize m))) === Right (MuHash.finalize m)
    prop "insertMany and removeMany are insert and remove of each item" $
      forAll items $ \xs -> forAll items $ \ys ->
        let one = foldr MuHash.remove (foldr MuHash.insert emptyMuHash xs) ys
            many = MuHash.removeMany ys (MuHash.insertMany xs emptyMuHash)
         in runPutS (serialize many) === runPutS (serialize one)
    it "insertMany and removeMany over several batches of the kernel" $ do
      -- 256 items in each call of the kernel: lists across that edge
      let xs = [B.pack [fromIntegral (i `div` 256), fromIntegral i] | i <- [0 .. 600 :: Int]]
          check n = do
            let ys = take n xs
                one = foldl' (flip MuHash.insert) emptyMuHash ys
                gone = foldl' (flip MuHash.remove) emptyMuHash ys
            runPutS (serialize (MuHash.insertMany ys emptyMuHash)) `shouldBe` runPutS (serialize one)
            runPutS (serialize (MuHash.removeMany ys emptyMuHash)) `shouldBe` runPutS (serialize gone)
      mapM_ check [255, 256, 257, 512, 513, 601]
    prop "a different item gives a different digest" $
      \a b -> a /= b ==> MuHash.finalize (MuHash.muHashOf (B.pack a)) =/= MuHash.finalize (MuHash.muHashOf (B.pack b))
  where
    uniq :: [Hash256] -> [Hash256]
    uniq = foldr (\x acc -> if x `elem` acc then acc else x : acc) []

-- | Numbers below 2^3072: any, and some near the prime.
numbers :: Gen Integer
numbers =
  oneof
    [ chooseInteger (0, 2 ^ (3072 :: Int) - 1),
      (muHashModulus -) <$> chooseInteger (1, 2 ^ (64 :: Int)),
      chooseInteger (0, 2 ^ (64 :: Int))
    ]

-- | The state of the fraction @a \/ b@, read from its bytes.
stateOf :: Integer -> Integer -> MuHash
stateOf a b = either error id (runGetS deserialize (le a <> le b))
  where
    le x = B.pack [fromIntegral (x `div` (256 ^ i)) | i <- [0 .. 383 :: Int]]

pairs :: [a] -> [(a, a)]
pairs (a : b : rest) = (a, b) : pairs rest
pairs _ = []

ecOf :: [ByteString] -> EcMultiset
ecOf = foldl' (flip Ecmh.insert) emptyEcMultiset

ecMultisetSpec :: Spec
ecMultisetSpec = describe "EC multiset hash" $ do
  describe "the vectors of the multiset module of libsecp256k1" $ do
    let r1 = ecOf [hex multisetD1]
        r2 = ecOf [hex multisetD2]
        r3 = ecOf [hex multisetD3]
    it "the empty set" $ raw (Ecmh.finalize emptyEcMultiset) `shouldBe` B.foldr (const ("00" <>)) "" (B.replicate 32 0)
    it "d1" $ raw (Ecmh.finalize r1) `shouldBe` multisetExpm1
    it "d2" $ raw (Ecmh.finalize r2) `shouldBe` multisetExpm2
    it "d3" $ raw (Ecmh.finalize r3) `shouldBe` multisetExpm3
    it "d1 combined with d2" $ raw (Ecmh.finalize (r1 <> r2)) `shouldBe` multisetExpm1m2
    it "d1 combined with d2 and d3" $ raw (Ecmh.finalize (r1 <> r2 <> r3)) `shouldBe` multisetExpm1m2m3
  describe "the vectors of ec_multiset_tests" $ do
    let d1 = hex ecmD1
        d2 = hex ecmD2
        d3 = hex ecmD3
    it "should_be_an_empty_hash_if_empty" $ isEmpty emptyEcMultiset `shouldBe` True
    it "should_calculate_multiset_hash_1" $
      raw (Ecmh.finalize (ecOf [d1])) `shouldBe` "f883195933a687170c34fa1adec66fe2861889279fb12c03a3fb0ca68ad87893"
    it "should_calculate_multiset_hash_2" $
      raw (Ecmh.finalize (ecOf [d2])) `shouldBe` "ef85d123a15da95d8aff92623ad1e1c9fcda3baa801bd40bc567a83a6fdcf3e2"
    it "should_calculate_multiset_hash_3" $
      raw (Ecmh.finalize (ecOf [d3])) `shouldBe` "cfadf40fc017faff5e04ccc0a2fae0fd616e4226dd7c03b1334a7a610468edff"
    it "should_calculate_merged_multiset_hash_of_d1_and_d2" $
      raw (Ecmh.finalize (ecOf [d1] <> ecOf [d2])) `shouldBe` d12
    it "should_calculate_multiset_hash_of_d1_and_d2" $
      raw (Ecmh.finalize (ecOf [d1, d2])) `shouldBe` d12
    it "should_calculate_merged_multiset_hash_of_d1_d2_and_d3" $
      raw (Ecmh.finalize (ecOf [d1] <> ecOf [d2] <> Ecmh.ecMultisetOf d3)) `shouldBe` d123
    it "should_calculate_multiset_hash_of_d1_d2_and_d3" $
      raw (Ecmh.finalize (ecOf [d1, d2, d3])) `shouldBe` d123
    it "should_calculate_multiset_hash_of_d1_d2_after_adding_and_removing_d3" $
      raw (Ecmh.finalize (Ecmh.remove d3 (ecOf [d1, d2, d3]))) `shouldBe` d12
    it "should_calculate_merged_multiset_hash_of_d1p_d2p_and_d3p" $ do
      let viaBytes d = Ecmh.ecMultisetFromBytes (Ecmh.ecMultisetBytes (ecOf [d]))
          combined = mconcat <$> mapM viaBytes [d1, d2, d3]
      fmap (raw . Ecmh.finalize) combined `shouldBe` Just d123
      fmap Ecmh.ecMultisetBytes (combined >>= Ecmh.ecMultisetFromBytes . Ecmh.ecMultisetBytes)
        `shouldBe` Just (Ecmh.ecMultisetBytes (ecOf [d1, d2, d3]))
    it "should_noop_when_adding_two_empty_sets" $ do
      let e = emptyEcMultiset <> emptyEcMultiset
      raw (Ecmh.finalize e) `shouldBe` raw (Ecmh.finalize emptyEcMultiset)
      Ecmh.ecMultisetBytes e `shouldBe` B.replicate 33 0
      isEmpty e `shouldBe` True
    it "should_noop_when_adding_empty_pk" $
      fmap (emptyEcMultiset <>) (Ecmh.ecMultisetFromBytes (B.replicate 33 0)) `shouldBe` Just emptyEcMultiset
    it "unserialize_zeroes_should_work" $
      Ecmh.ecMultisetFromBytes (B.replicate 33 0) `shouldBe` Just emptyEcMultiset
    it "unserialize_zero_prefix_but_nonzero_everything_else_should_not_work" $
      Ecmh.ecMultisetFromBytes (B.pack ([0, 1, 2, 3, 4, 5, 6] <> replicate 26 0)) `shouldBe` Nothing
  describe "parts" $ do
    it "removing the only item gives the empty set" $ do
      let e = Ecmh.remove "a" (ecOf ["a"])
      isEmpty e `shouldBe` True
      e `shouldBe` emptyEcMultiset
    it "the point of an item and its opposite differ in the prefix only" $ do
      let bytesOf = fmap (Ecmh.ecMultisetBytes) . Ecmh.ecMultisetFromBytes . Ecmh.ecMultisetBytes
          added = Ecmh.ecMultisetBytes (ecOf ["item"])
          removed = Ecmh.ecMultisetBytes (Ecmh.remove "item" emptyEcMultiset)
      (B.take 1 added, B.take 1 removed) `shouldBe` (B.singleton 2, B.singleton 3)
      B.drop 1 added `shouldBe` B.drop 1 removed
      bytesOf (ecOf ["item"]) `shouldBe` Just added
    it "refuses bytes of the wrong length or prefix, or off the curve" $ do
      Ecmh.ecMultisetFromBytes (B.replicate 32 0) `shouldBe` Nothing
      Ecmh.ecMultisetFromBytes (B.replicate 34 0) `shouldBe` Nothing
      Ecmh.ecMultisetFromBytes (B.cons 4 (B.replicate 32 1)) `shouldBe` Nothing
      -- x = 5 is not on the curve: 5^3 + 7 = 132 is not a square modulo p
      Ecmh.ecMultisetFromBytes (B.cons 2 (B.replicate 31 0 <> B.singleton 5)) `shouldBe` Nothing
      -- x above the order of the field
      Ecmh.ecMultisetFromBytes (B.cons 2 (B.replicate 32 0xff)) `shouldBe` Nothing
    it "reads its state through Serial" $
      runGetS deserialize (runPutS (serialize (ecOf ["x", "y"]))) `shouldBe` Right (ecOf ["x", "y"])
  describe "laws" $ do
    prop "the order of the items does not matter" $
      forAll items $ \xs -> forAll (shuffle xs) $ \ys -> ecOf xs === ecOf ys
    prop "removing what was added gives the state before" $
      forAll items $ \xs -> forAll items $ \ys ->
        foldr Ecmh.remove (foldl' (flip Ecmh.insert) (ecOf xs) ys) ys === ecOf xs
    prop "the union of two states is the state of the union" $
      forAll items $ \xs -> forAll items $ \ys -> ecOf xs <> ecOf ys === ecOf (xs <> ys)
    prop "a state read back is the same state" $
      forAll items $ \xs -> forAll items $ \ys ->
        let m = foldr Ecmh.remove (ecOf xs) ys
         in Ecmh.ecMultisetFromBytes (Ecmh.ecMultisetBytes m) === Just m
    prop "insertMany and removeMany are insert and remove of each item" $
      forAll items $ \xs -> forAll items $ \ys ->
        let one = foldr MuHash.remove (foldr MuHash.insert emptyMuHash xs) ys
            many = MuHash.removeMany ys (MuHash.insertMany xs emptyMuHash)
         in runPutS (serialize many) === runPutS (serialize one)
    prop "a different item gives a different digest" $
      \a b -> a /= b ==> Ecmh.finalize (ecOf [B.pack a]) =/= Ecmh.finalize (ecOf [B.pack b])
    prop "changeItems adds and removes as insert and remove one by one" $
      forAll items $ \xs -> forAll items $ \ys ->
        Ecmh.changeItems xs ys === foldr Ecmh.remove (ecOf xs) ys
    it "changeItems of nothing, and of items that cancel, is the empty set" $ do
      isEmpty (Ecmh.changeItems [] []) `shouldBe` True
      isEmpty (Ecmh.changeItems ["x", "y"] ["y", "x"]) `shouldBe` True
  where
    d12 = "fabafd38d07370982a34547daf5b57b8a4398696d6fd2294788abda07b1faaaf"
    d123 = "1cbccda23d7ce8c5a8b008008e1738e6bf9cffb1d5b86a92a4e62b5394a636e2"

-- The literal vectors, cut in pieces of equal width.

multisetD1 :: Text
multisetD1 =
  "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e000000000300f2052a01000000434104\
  \96b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e622\
  \94721166bf621e73a82cbf2342c858eeac"

multisetD2 :: Text
multisetD2 =
  "d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9b000000000500f2052a01000000434104\
  \7211a824f55b505228e4c3d5194c1fcfaa15a456abdf37f9b9d97a4040afc073dee6c89064984f03385237d92167c13e\
  \236446b417ab79a0fcae412ae3316b77ac"

multisetD3 :: Text
multisetD3 =
  "44f672226090d85db9a9f2fbfe5f0f9609b387af7be5b7fbb7a1767c831c9e99000000000700f2052a01000000434104\
  \94b9d3e76c5b1629ecf97fff95d7a4bbdac87cc26099ada28066c6ff1eb9191223cd897194a08d0c2726c5747f1db49e\
  \8cf90e75dc3e3550ae9b30086f3cd5aaac"

multisetExpm1 :: Text
multisetExpm1 =
  "5e294984c0b6ff1c897bdbb6f7cf3ef801e2f13bc73428aacdf8cb8d3bd2f0e5"

multisetExpm2 :: Text
multisetExpm2 =
  "937080b66c2b372d353988d6c09222788f88a5130a1332ebc1495aa3a7fab4fb"

multisetExpm3 :: Text
multisetExpm3 =
  "ddbf2f18afe0afa887285793a482a07fc22a462848367873d79d72a7330a9615"

multisetExpm1m2 :: Text
multisetExpm1m2 =
  "48098f4ca9bb5dac273e56316db6412369ed1fa8beb579570532d16347fefccc"

multisetExpm1m2m3 :: Text
multisetExpm1m2m3 =
  "47fbdff4767c32a4ea74ca4386590f6222ee8396b8b4f00ef56e9b4943f42493"

serExp :: Text
serExp =
  "1fa093295ea30a6a3acdc7b3f770fa538eff537528e990e2910e40bbcfd7f6696b1256901929094694b56316de342f59\
  \3303dd12ac43e06dce1be1ff8301c845beb15468fff0ef002dbf80c29f26e6452bccc91b5cb9437ad410d2a67ea84788\
  \7fa3c6a6553309946880fe20db2c73fe0641adbd4e86edfee0d9f8cd0ee1230898873dc13ed8ddcaf045c80faa082774\
  \279007a2253f8922ee3ef361d378a6af3ddaf180b190ac97e556888c36b3d1fb1c85aab9ccd46e3deaeb7b7cf5db067a\
  \7e9ff86b658cf3acd6662bbcce37232daa753c48b794356c020090c831a8304416e2aa7ad633c0ddb2f11be1be316a81\
  \be7f7e472071c042cb68faef549c221ebff209273638b741aba5a81675c45a5fa92fea4ca821d7a324cb1e1a2ccd3b76\
  \c4228ec8066dad2a5df6e1bd0de45c7dd5de8070bdb46db6c554cf9aefc9b7b2bbf9f75b1864d9f95005314593905c01\
  \09b71f703d49944ae94477b51dac10a816bb6d1c700bafabc8bd86fac8df24be519a2f2836b16392e18036cb13e48c5c\
  \010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

overflowState :: Text
overflowState =
  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
  \ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
  \ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
  \ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
  \ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
  \ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
  \ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
  \ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
  \010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
  \000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

ecmD1 :: Text
ecmD1 =
  "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e00000000010000000100f2052a010000\
  \0043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f814\
  \1781e62294721166bf621e73a82cbf2342c858eeac"

ecmD2 :: Text
ecmD2 =
  "d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9b00000000020000000100f2052a010000\
  \004341047211a824f55b505228e4c3d5194c1fcfaa15a456abdf37f9b9d97a4040afc073dee6c89064984f03385237d9\
  \2167c13e236446b417ab79a0fcae412ae3316b77ac"

ecmD3 :: Text
ecmD3 =
  "44f672226090d85db9a9f2fbfe5f0f9609b387af7be5b7fbb7a1767c831c9e9900000000030000000100f2052a010000\
  \0043410494b9d3e76c5b1629ecf97fff95d7a4bbdac87cc26099ada28066c6ff1eb9191223cd897194a08d0c2726c574\
  \7f1db49e8cf90e75dc3e3550ae9b30086f3cd5aaac"

