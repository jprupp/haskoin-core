{-# LANGUAGE ImportQualifiedPost #-}

-- | The index of hashes ("Haskoin.Validation.NodeFiles.HashIndex") on a few
-- made-up hashes. Ported from the spec of haskoin-indexer.
module Haskoin.Validation.NodeFiles.HashIndexSpec (spec) where

import Control.Exception (evaluate)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Haskoin.Validation.NodeFiles.HashIndex
import Test.Hspec

spec :: Spec
spec = do
  describe "firstRow" $ do
    it "finds each of three hashes at its row" $ do
      let index = indexHashes (hash 0xaa <> hash 0xbb <> hash 0xcc)
      map (firstRow index) [hash 0xaa, hash 0xbb, hash 0xcc] `shouldBe` [Just 0, Just 1, Just 2]
    it "finds no row for a hash that is not there" $
      firstRow (indexHashes (hash 0xaa <> hash 0xbb)) (hash 0xcc) `shouldBe` Nothing
    it "finds no row when there is no hash at all" $
      firstRow (indexHashes B.empty) (hash 0xaa) `shouldBe` Nothing
    it "finds a hash that is there twice at its first row" $
      firstRow (indexHashes (hash 0xaa <> hash 0xbb <> hash 0xaa)) (hash 0xaa) `shouldBe` Just 0
    it "tells apart three hashes with the same first 8 bytes, and finds no row for a fourth" $ do
      let sameStart byte = B.replicate 8 0xff <> B.replicate 24 byte
          index = indexHashes (sameStart 1 <> sameStart 2 <> sameStart 3)
      map (firstRow index . sameStart) [1, 2, 3, 4] `shouldBe` [Just 0, Just 1, Just 2, Nothing]
    it "finds each of 1,000 hashes at its row" $ do
      let numbered :: Int -> ByteString
          numbered k = B.pack [fromIntegral (k `div` 256), fromIntegral (k `mod` 256)] <> B.replicate 30 0
          index = indexHashes (B.concat (map numbered [0 .. 999]))
      map (firstRow index . numbered) [0 .. 999] `shouldBe` map Just [0 .. 999]
    it "does not take the 31 bytes after the last whole hash for a hash" $
      firstRow (indexHashes (hash 0xaa <> B.replicate 31 0xbb)) (B.replicate 31 0xbb) `shouldBe` Nothing
    it "finds nothing for a key that is not 32 bytes" $
      firstRow (indexHashes (hash 0xaa)) (B.take 31 (hash 0xaa)) `shouldBe` Nothing
  describe "hashAt" $ do
    it "gives the 32 bytes of the hash of a row" $
      hashAt (indexHashes (hash 0xaa <> hash 0xbb <> hash 0xcc)) 1 `shouldBe` hash 0xbb
    it "raises an error for a row out of the index" $ do
      let index = indexHashes (hash 0xaa)
      hashCount index `shouldBe` 1
      evaluate (hashAt index (-1)) `shouldThrow` anyErrorCall
      evaluate (hashAt index 1) `shouldThrow` anyErrorCall

-- | A made-up hash: 32 times this byte.
hash :: Int -> ByteString
hash = B.replicate 32 . fromIntegral
