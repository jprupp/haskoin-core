{-# LANGUAGE ImportQualifiedPost #-}

-- | The rolling Bloom filter against the test of Bitcoin Cash Node 29.2.0
-- (@rolling_bloom@ of @src\/test\/bloom_tests.cpp@), with its exact counts
-- of false positives. The node draws its data from ChaCha20 with a zero key
-- (@FastRandomContext(true)@, 32 bytes at a time) and its tweak from the
-- same source ('deterministicTweak'); the test draws the same stream.
module Haskoin.Network.Bloom.RollingSpec (spec) where

import Crypto.Cipher.ChaCha qualified as ChaCha
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Haskoin.Network.Bloom.Rolling
import Test.Hspec

-- | The keystream of ChaCha20 with a zero key and a zero nonce of 8 bytes,
-- in pieces of 32 bytes: @InsecureRand256@ of the node's deterministic
-- context.
randomData :: [ByteString]
randomData = go (ChaCha.initialize 20 (B.replicate 32 0) (B.replicate 8 0))
  where
    go st = let (b, st') = ChaCha.generate st 32 in b : go st'

spec :: Spec
spec = describe "rolling Bloom filter (bloom_tests.cpp, rolling_bloom)" $ do
  let (dat, rest0) = splitAt 399 randomData
      rb0 = rollingBloom 100 0.01 deterministicTweak
      rb1 = foldl' (flip rollingInsert) rb0 dat
      (queries, rest1) = splitAt 10000 rest0
  it "has the tweak of the node's deterministic random source" $
    deterministicTweak `shouldBe` 0xade0b876
  it "remembers the last 100 of 399 entries" $
    all (`rollingContains` rb1) (drop 299 dat) `shouldBe` True
  it "gives 75 false positives in 10,000 random keys" $
    length (filter (`rollingContains` rb1) queries) `shouldBe` 75
  it "forgets everything after a reset" $ do
    rollingContains (last' dat) rb1 `shouldBe` True
    rollingContains (last' dat) (rollingReset deterministicTweak rb1) `shouldBe` False
  it "always remembers the last 100 while rolling through the data" $ do
    let step (ok, rb) (i, d) =
          let kept = i < 100 || rollingContains (dat !! (i - 100)) rb
              rb' = rollingInsert d rb
           in (ok && kept && rollingContains d rb', rb')
        (good, rb2) = foldl' step (True, rollingReset deterministicTweak rb1) (zip [0 :: Int ..] dat)
        (more, _) = splitAt 999 rest1
        step2 (ok, rb) d = let rb' = rollingInsert d rb in (ok && rollingContains d rb', rb')
        (good2, rb3) = foldl' step2 (True, rb2) more
    good `shouldBe` True
    good2 `shouldBe` True
    length (filter (`rollingContains` rb3) dat) `shouldBe` 6
  it "has room for 399 entries in a filter of 1,000" $ do
    let rb = foldl' (flip rollingInsert) (rollingBloom 1000 0.001 deterministicTweak) dat
    all (`rollingContains` rb) dat `shouldBe` True
  it "takes hashes of 32 and 20 bytes" $ do
    let rb = rollingReset deterministicTweak (rollingBloom 1000 0.001 deterministicTweak)
        h256 = head' dat
        h160 = B.take 20 (dat !! 1)
        rb' = rollingInsert h160 (rollingInsert h256 rb)
    (rollingContains h256 rb, rollingContains h160 rb) `shouldBe` (False, False)
    (rollingContains h256 rb', rollingContains h160 rb') `shouldBe` (True, True)
  it "sizes a filter as the node does" $ do
    let rb = rollingBloom 120000 0.000001 0
    (rollingHashFuncs rb, rollingWords rb) `shouldBe` (20, 161750)
  where
    last' xs = case reverse xs of
      x : _ -> x
      [] -> B.empty
    head' xs = case xs of
      x : _ -> x
      [] -> B.empty
