{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

module Haskoin.Validation.BitcoinCashNode.AblaSpec (spec) where

import Control.Monad (forM_, unless, when)
import Data.Aeson (Value (..), eitherDecodeFileStrict')
import Data.Aeson.Key qualified as K
import Data.Aeson.KeyMap qualified as KM
import Data.Foldable (toList)
import Data.Maybe (fromMaybe)
import Data.Scientific (toBoundedInteger)
import Data.Text qualified as T
import Data.Word (Word64)
import Haskoin.Network.Constants (bch, bchRegTest, bchTest3, bchTest4)
import Haskoin.Validation.BitcoinCashNode.Abla
import Test.HUnit (assertFailure)
import Test.Hspec

spec :: Spec
spec = describe "ABLA" $ do
  vectorSpec
  networkSpec

-- | A field of a JSON object as a number, written as a string or a number.
field :: KM.KeyMap Value -> T.Text -> Word64
field o k = case KM.lookup (K.fromText k) o of
  Just (String s) -> read (T.unpack s)
  Just (Number n) -> fromMaybe (error "not a number") (toBoundedInteger n)
  _ -> error ("missing field " <> T.unpack k)

obj :: Value -> KM.KeyMap Value
obj (Object o) = o
obj _ = error "not an object"

at :: KM.KeyMap Value -> T.Text -> Value
at o k = fromMaybe (error ("missing " <> T.unpack k)) (KM.lookup (K.fromText k) o)

vectorSpec :: Spec
vectorSpec = do
  tests <- runIO $ either error id <$> eitherDecodeFileStrict' "data/bchn_abla_test_vectors.json"
  it "has the 40 files of vectors of the node" $ length (tests :: [Value]) `shouldBe` 40
  forM_ tests $ \t -> do
    let o = obj t
        name = case at o "file" of
          String s -> T.unpack s
          _ -> "?"
    it name (runVector o)

-- | @RunTest@ of @abla_test_vectors.cpp@.
runVector :: KM.KeyMap Value -> IO ()
runVector o = do
  let conf = obj (at o "ABLAConfig")
      config =
        setMax
          AblaConfig
            { epsilon0 = field conf "epsilon0",
              beta0 = field conf "beta0",
              zetaXB7 = field conf "zeta",
              gammaReciprocal = field conf "gammaReciprocal",
              delta = field conf "delta",
              thetaReciprocal = field conf "thetaReciprocal",
              epsilonMax = 0,
              betaMax = 0
            }
      n0 = field conf "n0"
      disable = case KM.lookup "options" conf of
        Just (String s) -> "-disable2GBLimit" `T.isInfixOf` s
        _ -> False
      initial = obj (at o "ABLAStateInitial")
      initialLimit = field o "blocksizeLimitInitial"
      vectors = case at o "testVector" of
        Array a -> map obj (toList a)
        _ -> []
  configValid config `shouldBe` Right ()
  let state0 = AblaState 0 (field initial "epsilon") (field initial "beta")
  stateValid config state0 `shouldBe` Right ()
  case vectors of
    [v] | Just _ <- KM.lookup "lookahead" v -> do
      let lookahead = field v "lookahead"
          finalLimit = field v "blocksizeLimitForLookaheadBlock"
          final = obj (at v "ABLAStateForLookaheadBlock")
          n = max n0 (field initial "n")
      blockSizeLimit disable state0 `shouldBe` initialLimit
      field initial "n" + lookahead `shouldBe` field final "n"
      when (n < field final "n") $ do
        let s = AblaState initialLimit (field initial "epsilon") (field initial "beta")
        lookaheadBlockSizeLimit config (fromIntegral (field final "n" - n)) disable s
          `shouldBe` finalLimit
    _ -> walk config n0 disable initialLimit (field initial "n") initial state0 initialLimit vectors

-- | The regular vectors: one block after the other.
walk ::
  AblaConfig ->
  Word64 ->
  Bool ->
  Word64 ->
  Word64 ->
  KM.KeyMap Value ->
  AblaState ->
  Word64 ->
  [KM.KeyMap Value] ->
  IO ()
walk config n0 disable initialLimit = go
  where
    go n expected state limit vs = do
      unless (n == field expected "n") $ assertFailure "height out of step"
      let (size, next, rest) = case vs of
            v : more -> (field v "blocksize", Just v, more)
            [] -> (0, Nothing, [])
          s = state {blockSize = size}
      blockSizeLimit disable s `shouldBe` limit
      s.controlBlockSize `shouldBe` field expected "epsilon"
      s.elasticBufferSize `shouldBe` field expected "beta"
      let nextLimit = maybe 0 (`field` "blocksizeLimitForNextBlock") next
      s' <-
        if n >= n0
          then do
            forM_ next $ \_ -> nextBlockSizeLimit config disable s `shouldBe` nextLimit
            return (nextBlockState config size s)
          else do
            forM_ next $ \_ -> initialLimit `shouldBe` nextLimit
            return s
      stateValid config s' `shouldBe` Right ()
      forM_ next $ \v ->
        go (n + 1) (obj (at v "ABLAStateForNextBlock")) s' nextLimit rest

networkSpec :: Spec
networkSpec = describe "networks" $ do
  it "starts at 16 MB and 16 MB on the main network, for a limit of 32 MB" $ do
    let c = ablaConfig bch
        s = initialState c 1000
    configValid c `shouldBe` Right ()
    blockSizeLimit False s `shouldBe` 32000000
    nextBlockLimit bch (Just s) `shouldBe` 32000000
    nextBlockLimit bch Nothing `shouldBe` 32000000
  it "stays at its floor for blocks of 10,666,667 bytes, and grows above" $ do
    let c = ablaConfig bch
        s0 = initialState c 10666667
        s1 = nextBlockState c 10666667 s0
        t1 = nextBlockState c 0 (initialState c 10666668)
    s1 `shouldBe` initialState c 10666667
    t1.controlBlockSize `shouldSatisfy` (>= c.epsilon0)
    -- 16,000,002 - 16,000,000 is under the forget factor: still no change
    t1 `shouldBe` initialState c 0
    let big = nextBlockState c 0 (initialState c 32000000)
    big.controlBlockSize `shouldSatisfy` (> c.epsilon0)
    nextBlockLimit bch (Just (initialState c 32000000)) `shouldSatisfy` (> 32000000)
  it "is fixed on the test networks 3 and 4" $ do
    isFixedSize (ablaConfig bchTest3) `shouldBe` True
    isFixedSize (ablaConfig bchTest4) `shouldBe` True
    isFixedSize (ablaConfig bch) `shouldBe` False
    let c = ablaConfig bchTest4
    nextBlockLimit bchTest4 (Just (nextBlockState c 2000000 (initialState c 2000000)))
      `shouldBe` 2000000
  it "activates at the heights of the node" $ do
    ablaActivationHeight bch `shouldBe` Just 845890
    ablaActivationHeight bchRegTest `shouldBe` Just 0
  it "caps the limit at 2 GB unless told not to" $ do
    let s = AblaState 0 1500000000 1500000000
    blockSizeLimit False s `shouldBe` maxConsensusBlockSize
    blockSizeLimit True s `shouldBe` 3000000000
