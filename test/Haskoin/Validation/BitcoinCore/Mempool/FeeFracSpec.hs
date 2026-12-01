{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- | Fees over sizes, against @feefrac_tests.cpp@ of Bitcoin Core 32.1 with
-- its values, and the invariants of its fuzz targets (@fuzz\/feefrac.cpp@,
-- @fuzz\/feeratediagram.cpp@) as properties.
module Haskoin.Validation.BitcoinCore.Mempool.FeeFracSpec (spec) where

import Data.Int (Int32, Int64)
import Data.List (sortBy)
import Data.Word (Word32)
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

int32Max :: Int32
int32Max = maxBound

genFee :: Gen Int64
genFee = oneof [arbitrary, choose (-1000, 1000), choose (-0x300000000, 0x300000000)]

genSize :: Gen Int32
genSize = oneof [arbitrary, choose (-100, 100), choose (1, 4000000)]

genFeeFrac :: Gen FeeFrac
genFeeFrac = do
  s <- genSize
  f <- if s == 0 then pure 0 else genFee
  pure (FeeFrac f s)

-- | Chunks as a linearization gives them: positive sizes, rates that do
-- not increase.
genChunks :: Gen [FeeFrac]
genChunks = do
  n <- choose (0, 12)
  cs <- vectorOf n (FeeFrac <$> choose (-50, 400) <*> choose (1, 60))
  pure (sortBy (flip compareByRatioNegSize) cs)

-- | The diagram of chunks: its points, from the origin.
diagram :: [FeeFrac] -> [FeeFrac]
diagram = scanl addFeeFrac emptyFeeFrac

-- | The fee of a diagram at a size, as an exact fraction over a common
-- denominator: @EvaluateDiagram@ of the fuzz target, in rationals.
evalDiagram :: [FeeFrac] -> Int32 -> Rational
evalDiagram points at = go points
  where
    go :: [FeeFrac] -> Rational
    go (a : rest@(b : _))
      | at <= b.size =
          fromIntegral a.fee
            + fromIntegral (b.fee - a.fee) * fromIntegral (at - a.size) / fromIntegral (b.size - a.size)
      | otherwise = go rest
    go [a] = fromIntegral a.fee
    go [] = 0

spec :: Spec
spec = describe "FeeFrac" $ do
  describe "feefrac_operators (feefrac_tests.cpp)" $ do
    let p1 = FeeFrac 1000 100
        p2 = FeeFrac 500 300
        p3 = FeeFrac 2000 200
        p4 = FeeFrac 3000 300
        zeroFee = FeeFrac 0 1
        neg = FeeFrac (-1001) 100
        over1 = FeeFrac 4611686000000 4000000
        over2 = FeeFrac 184467440000000 100000
        maxFee = FeeFrac 2100000000000000 int32Max
        gt a b = compareByRatioNegSize a b == GT
        ge a b = compareByRatioNegSize a b /= LT
        lt a b = compareByRatioNegSize a b == LT
        le a b = compareByRatioNegSize a b /= GT
    it "evaluates a zero fee" $ do
      map (evaluateFeeDown zeroFee) [0, 1, 1000000, 0x7fffffff] `shouldBe` [0, 0, 0, 0]
      map (evaluateFeeUp zeroFee) [0, 1, 1000000, 0x7fffffff] `shouldBe` [0, 0, 0, 0]
    it "evaluates a positive fee" $ do
      map (evaluateFeeDown p1) [0, 1, 100000000, 0x7fffffff]
        `shouldBe` [0, 10, 1000000000, 0x7fffffff * 10]
      map (evaluateFeeUp p1) [0, 1, 100000000, 0x7fffffff]
        `shouldBe` [0, 10, 1000000000, 0x7fffffff * 10]
    it "evaluates a negative fee" $ do
      map (evaluateFeeDown neg) [0, 1, 2, 3, 100, 101, 100000000, 100000001, 0x7fffffff]
        `shouldBe` [0, -11, -21, -31, -1001, -1012, -1001000000, -1001000011, -21496311307]
      map (evaluateFeeUp neg) [0, 1, 2, 3, 100, 101, 100000000, 100000001, 0x7fffffff]
        `shouldBe` [0, -10, -20, -30, -1001, -1011, -1001000000, -1001000010, -21496311306]
    it "adds and subtracts" $ do
      emptyFeeFrac `shouldBe` FeeFrac 0 0
      addFeeFrac p1 p2 `shouldBe` FeeFrac 1500 400
      subFeeFrac p1 p2 `shouldBe` FeeFrac 500 (-200)
      p1 `shouldNotBe` p3
      p2 `shouldNotBe` p3
      subFeeFrac p4 p3 `shouldBe` p1
      addFeeFrac p1 p3 `shouldBe` p4
    it "compares fee rates" $ do
      gt p1 p2 `shouldBe` True
      ge p1 p2 `shouldBe` True
      ge p1 (subFeeFrac p4 p3) `shouldBe` True
      ratioGT p1 p3 `shouldBe` False
      ratioGT p1 p2 `shouldBe` True
      lt p2 p1 `shouldBe` True
      le p2 p1 `shouldBe` True
      le p1 (subFeeFrac p4 p3) `shouldBe` True
      ratioLT p3 p1 `shouldBe` False
      ratioLT p2 p1 `shouldBe` True
    it "compares with the empty value" $ do
      ratioGT p1 emptyFeeFrac `shouldBe` False
      ratioLT p1 emptyFeeFrac `shouldBe` False
      ratioGT emptyFeeFrac emptyFeeFrac `shouldBe` False
      ratioLT emptyFeeFrac emptyFeeFrac `shouldBe` False
      map (gt emptyFeeFrac) [p1, p2, p3] `shouldBe` [True, True, True]
      map (ge emptyFeeFrac) [p1, p2, p3] `shouldBe` [True, True, True]
    it "compares the largest values" $ do
      lt over1 over2 `shouldBe` True
      le over1 over2 `shouldBe` True
      ratioLT over1 over2 `shouldBe` True
      compareByRatioNegSize over1 over2 `shouldNotBe` EQ
      map (evaluateFeeDown over1) [0, 1, 2, 1548031267] `shouldBe` [0, 1152921, 2305843, 1784758530396540]
      map (evaluateFeeUp over1) [0, 1, 2, 1548031267] `shouldBe` [0, 1152922, 2305843, 1784758530396541]
    it "evaluates at the threshold of the wide arithmetic" $ do
      map (\f -> evaluateFeeDown (FeeFrac f 123456789) 98765432) [0x1ffffffff, 0x200000000, 0x200000001]
        `shouldBe` [6871947728, 6871947729, 6871947730]
      map (\f -> evaluateFeeUp (FeeFrac f 123456789) 98765432) [0x1ffffffff, 0x200000000, 0x200000001]
        `shouldBe` [6871947729, 6871947730, 6871947731]
    it "compares and evaluates the largest fee" $ do
      let busted = FeeFrac (fromIntegral int32Max + 1) int32Max
      lt busted busted `shouldBe` False
      (lt maxFee maxFee, gt maxFee maxFee, le maxFee maxFee, ge maxFee maxFee)
        `shouldBe` (False, False, True, True)
      map (evaluateFeeDown maxFee) [0, 1, 2, 3, 1256796054, int32Max]
        `shouldBe` [0, 977888, 1955777, 2933666, 1229006664189047, 2100000000000000]
      map (evaluateFeeUp maxFee) [0, 1, 2, 3, 1256796054, int32Max]
        `shouldBe` [0, 977889, 1955778, 2933667, 1229006664189048, 2100000000000000]
      ge maxFee (FeeFrac 1 1) `shouldBe` True
    it "does not overflow (issue 32294)" $
      evaluateFeeDown (FeeFrac 0x7ffffffdfffffffb 0x7ffffffd) 0x7fffffff `shouldBe` 0x7fffffffffffffff

  describe "orders (fuzz target feefrac)" $ do
    prop "match the exact products" $
      forAll ((,) <$> genFeeFrac <*> genFeeFrac) $ \(a, b) ->
        let exact = compare (toInteger a.fee * toInteger b.size) (toInteger b.fee * toInteger a.size)
            whole = if exact == EQ then compare b.size a.size else exact
         in conjoin
              [ compareByRatio a b === exact,
                ratioLT a b === (exact == LT),
                ratioGT a b === (exact == GT),
                ratioEQ a b === (exact == EQ),
                compare (mul a.fee b.size) (mul b.fee a.size) === exact,
                compare (mulFallback a.fee b.size) (mulFallback b.fee a.size) === exact,
                compareByRatioNegSize a b === whole,
                isEmptyFeeFrac a === (a.size == 0)
              ]

  describe "division (fuzz targets feefrac_div_fallback, feefrac_mul_div)" $ do
    prop "the fallback division rounds as asked" $
      forAll ((,,,) <$> arbitrary <*> arbitrary <*> choose (1, int32Max) <*> arbitrary) $
        \(high :: Int64, low :: Word32, den, roundDown) ->
          let n = toInteger high * 4294967296 + toInteger low
              expected = roundedDiv n (toInteger den) roundDown
           in fitsInt64 expected ==> toInteger (divFallback (high, low) den roundDown) === expected
    prop "the two multiplications and divisions agree, and with EvaluateFee" $
      forAll ((,,,) <$> arbitrary <*> genFee <*> choose (1, int32Max) <*> arbitrary) $
        \(m32 :: Int32, m64, den, roundDown) ->
          let expected = roundedDiv (toInteger m32 * toInteger m64) (toInteger den) roundDown
              res = divRound (mul m64 m32) den roundDown
           in fitsInt64 expected ==>
                conjoin
                  [ toInteger res === expected,
                    divFallback (mulFallback m64 m32) den roundDown === res,
                    m32 >= 0 ==>
                      (if roundDown then evaluateFeeDown else evaluateFeeUp) (FeeFrac m64 den) m32 === res
                  ]

  describe "compareChunks (fuzz target build_and_compare_feerate_diagram)" $ do
    it "orders the plain cases" $ do
      compareChunks [] [] `shouldBe` Just EQ
      compareChunks [FeeFrac 10 1] [] `shouldBe` Just GT
      compareChunks [] [FeeFrac 10 1] `shouldBe` Just LT
      compareChunks [FeeFrac (-10) 1] [] `shouldBe` Just LT
      compareChunks [FeeFrac 10 1] [FeeFrac 10 1] `shouldBe` Just EQ
      compareChunks [FeeFrac 20 2] [FeeFrac 10 1, FeeFrac 10 1] `shouldBe` Just EQ
      compareChunks [FeeFrac 10 1, FeeFrac 1 10] [FeeFrac 12 5] `shouldBe` Nothing
    prop "agrees with the diagrams evaluated at every size" $
      forAll ((,) <$> genChunks <*> genChunks) $ \(c0, c1) ->
        let d0 = diagram c0
            d1 = diagram c1
            sizes = map (.size) (d0 ++ d1)
            cmps = [compare (evalDiagram d0 s) (evalDiagram d1 s) | s <- sizes]
            expected
              | GT `elem` cmps && LT `elem` cmps = Nothing
              | GT `elem` cmps = Just GT
              | LT `elem` cmps = Just LT
              | otherwise = Just EQ
         in compareChunks c0 c1 === expected
    prop "is antisymmetric" $
      forAll ((,) <$> genChunks <*> genChunks) $ \(c0, c1) ->
        fmap (compare EQ) (compareChunks c0 c1) === compareChunks c1 c0
  where
    fitsInt64 x = x >= toInteger (minBound :: Int64) && x <= toInteger (maxBound :: Int64)
    roundedDiv n d roundDown = if roundDown then n `div` d else negate (negate n `div` d)
