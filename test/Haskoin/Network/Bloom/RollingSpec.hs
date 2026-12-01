{-# LANGUAGE ImportQualifiedPost #-}

-- | The rolling Bloom filter against the tests of Bitcoin Cash Node 29.2.0
-- and Bitcoin Core 32.1 (@rolling_bloom@ of @src\/test\/bloom_tests.cpp@
-- in each), with their exact counts of false positives. Both nodes draw
-- their data from ChaCha20 seeded with zeros, but differently: Bitcoin Cash
-- Node reads the stream of a zero key ('deterministicTweak' is its first
-- word); Bitcoin Core keys a new ChaCha20 with each 32 bytes of that stream
-- ('coreRandom'). The tests draw the same streams, so the counts are the
-- nodes' own.
module Haskoin.Network.Bloom.RollingSpec (spec) where

import Crypto.Cipher.ChaCha qualified as ChaCha
import Data.ByteString (ByteString)
import Data.Bits (shiftL, (.|.))
import Data.ByteString qualified as B
import Data.Word (Word32)
import Haskoin.Network.Bloom.Rolling
import Test.Hspec

-- | The keystream of ChaCha20 with a zero key and a zero nonce of 8 bytes,
-- in pieces of 32 bytes: @InsecureRand256@ of the node's deterministic
-- context.
randomData :: [ByteString]
randomData = go (ChaCha.initialize 20 (B.replicate 32 0) (B.replicate 8 0))
  where
    go st = let (b, st') = ChaCha.generate st 32 in b : go st'

-- | The 32-byte pieces of the keystream of ChaCha20 with this key and a
-- zero nonce: what @FastRandomContext::rand256@ of Bitcoin Core returns
-- from a context keyed so.
chachaPieces :: ByteString -> [ByteString]
chachaPieces key = go (ChaCha.initialize 20 key (B.replicate 12 0))
  where
    go st = let (b, st') = ChaCha.generate st 32 in b : go st'

-- | The random sources of Bitcoin Core's test after
-- @SeedRandomForTest(SeedRand::ZEROS)@ (@src\/random.cpp@): the global
-- generator is ChaCha20 with a zero key, and each @GetRandHash@ takes its
-- next 32 bytes. The first of them re-keys the test's own context
-- (@m_rng.Reseed@), whose @rand256@ gives the data; each later one keys
-- the fresh @FastRandomContext@ that a filter's @reset@ draws its tweak
-- from. Returns the data and the tweaks, in the order the test asks for
-- them.
coreRandom :: ([ByteString], [Word32])
coreRandom = case chachaPieces (B.replicate 32 0) of
  seed : later -> (chachaPieces seed, map firstWord later)
  [] -> ([], [])
  where
    -- @rand<unsigned int>@: the low 32 bits of the first @rand64@, which
    -- reads 8 bytes of the stream as little-endian.
    firstWord key = case chachaPieces key of
      p : _ -> littleEndian32 (B.take 4 p)
      [] -> 0
    littleEndian32 = B.foldr (\b acc -> acc `shiftL` 8 .|. fromIntegral b) 0

spec :: Spec
spec = do
  bchnSpec
  coreSpec

-- | Bitcoin Core 32.1: the same steps as Bitcoin Cash Node's test, with
-- Core's random sources ('coreRandom') and its counts, 71 and 3.
coreSpec :: Spec
coreSpec = describe "rolling Bloom filter of Bitcoin Core 32.1 (bloom_tests.cpp, rolling_bloom)" $ do
  let (stream, tweaks) = coreRandom
      (tw1, twReset, tw2) = case tweaks of
        a : b : c : _ -> (a, b, c)
        _ -> (0, 0, 0)
      (dat, rest0) = splitAt 399 stream
      (queries, rest1) = splitAt 10000 rest0
      more = take 999 rest1
      rb1 = foldl' (flip rollingInsert) (rollingBloom 100 0.01 tw1) dat
      rbReset = rollingReset twReset rb1
  it "remembers the last 100 of 399 entries" $
    all (`rollingContains` rb1) (drop 299 dat) `shouldBe` True
  it "gives 71 false positives in 10,000 random keys" $
    length (filter (`rollingContains` rb1) queries) `shouldBe` 71
  it "forgets everything after a reset" $
    map (`rollingContains` rb1) (drop 398 dat) <> map (`rollingContains` rbReset) (drop 398 dat)
      `shouldBe` [True, False]
  it "always remembers the last 100 while rolling through the data, then gives 3 false positives" $ do
    let step (ok, rb) (old, d) =
          let kept = maybe True (`rollingContains` rb) old
              rb' = rollingInsert d rb
           in (ok && kept && rollingContains d rb', rb')
        olds = replicate 100 Nothing <> map Just dat
        (good, rb2) = foldl' step (True, rbReset) (zip olds dat)
        (good2, rb3) = foldl' step (True, rb2) (zip (repeat Nothing) more)
    (good, good2) `shouldBe` (True, True)
    length (filter (`rollingContains` rb3) dat) `shouldBe` 3
  it "has room for 399 entries in a filter of 1,000" $ do
    let rb = foldl' (flip rollingInsert) (rollingBloom 1000 0.001 tw2) dat
    all (`rollingContains` rb) dat `shouldBe` True

-- | Bitcoin Cash Node 29.2.0.
bchnSpec :: Spec
bchnSpec = describe "rolling Bloom filter (bloom_tests.cpp, rolling_bloom)" $ do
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
