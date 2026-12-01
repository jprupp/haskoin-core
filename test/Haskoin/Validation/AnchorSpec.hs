{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The state of the adaptive block size limit after the parent of the
-- anchor ("Haskoin.Validation.Anchor"), replayed with the functions of the
-- library from the sizes of @data/bchn_abla_anchor_sizes.txt@.
--
-- = Why a short list of sizes is enough
--
-- The state after a block is its size, the control size and the elastic
-- buffer; the control size and the buffer after a block depend on the state
-- after its parent, the size of the parent included, and not on the size of
-- the block itself. When the control size and the buffer of a state are at
-- their floors and its size is at most 1.5 times smaller than the control
-- size (10,666,667 bytes on the main network), the next state is at the
-- floors again, whatever the size of the next block: nothing grows, and the
-- floors stop the decay. So the size of a block matters only when the state
-- after it is off its floors or the block is over that threshold, and for
-- the last block, whose size the state keeps. The file holds the size of
-- those blocks, as @scripts/abla-anchor-state.py@ found them among the
-- sizes of every block since the activation; every other block is replayed
-- here with size zero, which gives the same states.
module Haskoin.Validation.AnchorSpec (spec) where

import Data.Map.Strict qualified as Map
import Data.Word (Word32, Word64)
import Haskoin.Network.Constants (bch, bchRegTest, bchTest3, bchTest4, btc)
import Haskoin.Network.Data (Network (..))
import Haskoin.Validation.Anchor
import Haskoin.Validation.BitcoinCashNode.Abla
import Test.Hspec

-- | The sizes of the file, for one network.
sizesOf :: String -> [String] -> Map.Map Word32 Word64
sizesOf name ls = Map.fromList [(read h, read s) | l <- ls, [n, h, s] <- [words l], n == name]

-- | The state after the parent of the anchor, replayed from the activation
-- block with these sizes, zero for the others.
replay :: Network -> Map.Map Word32 Word64 -> Maybe AblaState
replay net sizes = do
  activation <- ablaActivationHeight net
  let parent = anchorHeight net - 1
      size h = Map.findWithDefault 0 h sizes
      start = initialState (ablaConfig net) (size activation)
  return (foldl' (\s h -> nextBlockState (ablaConfig net) (size h) s) start [activation + 1 .. parent])

spec :: Spec
spec = describe "the anchor" $ do
  ls <- runIO (lines <$> readFile "data/bchn_abla_anchor_sizes.txt")
  it "knows its height and hash on each network" $ do
    anchorHeight btc `shouldBe` 709632
    anchorHash bch `shouldBe` "000000000000000000f64dbed68370486f945097ba90b17e30d7bf5c43df7a60"
    isBelowAnchor bch 951144 `shouldBe` True
    isBelowAnchor bch 951145 `shouldBe` False
    isBelowAnchor bchRegTest 0 `shouldBe` False
  it "replays the state of the main network of Bitcoin Cash after 951144" $
    replay bch (sizesOf "bch" ls) `shouldBe` Just bchAnchorAblaState
  it "replays the state of test network 4 of Bitcoin Cash after 305847" $
    replay bchTest4 (sizesOf "bchtest4" ls) `shouldBe` Just bchTest4AnchorAblaState
  it "holds the blocks of the main network that left the floors" $ do
    let sizes = sizesOf "bch" ls
        over = Map.filter (> 10666667) sizes
    Map.size over `shouldBe` 80
    Map.lookupMax over `shouldBe` Just (912251, 10831640)
    Map.lookup 951144 sizes `shouldBe` Just 92287
  it "is off its floors after a large block, so that the list is needed" $ do
    let sizes = sizesOf "bch" ls
        upTo h = replay bch {anchor = (h + 1, anchorHash bch)} sizes
    fmap (.controlBlockSize) (upTo 858929) `shouldSatisfy` maybe False (> 16000000)
    fmap (.elasticBufferSize) (upTo 858929) `shouldSatisfy` maybe False (> 16000000)
  it "keeps the floors of a fixed algorithm on test network 3" $ do
    isFixedSize (ablaConfig bchTest3) `shouldBe` True
    let c = ablaConfig bchTest3
        s = foldl' (\st size -> nextBlockState c size st) (initialState c 0) [32000000, 32000000, 482]
    s `shouldBe` bchTest3AnchorAblaState
  it "gives the state of the three public networks of Bitcoin Cash only" $ do
    map anchorAblaState [bch, bchTest3, bchTest4]
      `shouldBe` map Just [bchAnchorAblaState, bchTest3AnchorAblaState, bchTest4AnchorAblaState]
    map anchorAblaState [btc, bchRegTest] `shouldBe` [Nothing, Nothing]
