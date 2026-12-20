{-# LANGUAGE DataKinds #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE TypeOperators #-}

-- | The ticks of a chain and the subsidy they give ("Haskoin.Network.Ticks"),
-- against the vectors of the specification, CHIP-2025-03 \"Faster Blocks\"
-- version 1.3.1 (commit 70aefe86 of its repository): @data/faster_blocks_ticks.json@
-- is its @tests/ticks/ticks.json@ and @data/faster_blocks_subsidy.json@ its
-- @tests/subsidy/subsidy.json@, copied whole. The tests take the rows of the
-- schedules that one switch to one-minute blocks describes, at a height
-- that fits a t'BlockHeight', and the subsidy of every row from its tick
-- and its target time.
module Haskoin.Network.TicksSpec (spec) where

import Chains
import Control.Monad (forM, forM_)
import Data.Aeson (Value)
import Data.Aeson.Types (Parser, withObject, withText, (.:))
import Data.Bits (shiftR)
import Data.Functor.Identity (runIdentity)
import Data.List.NonEmpty (NonEmpty (..))
import Data.Maybe (fromJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Block.Common (BlockHeader (..), BlockHeight)
import Haskoin.Network.Constants
import Haskoin.Network.Data
import Haskoin.Network.Ticks
import Haskoin.Util.Arbitrary.Util (readTestFileParser)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

spec :: Spec
spec = do
  activationSpec
  ticksSpec
  subsidySpec
  heightSpec

-- | The schedules of the vectors that one switch from 600 to 60 ticks
-- describes, by name, with the height of the block that switched.
switches :: [(Text, Maybe BlockHeight)]
switches =
  [ ("empty", Nothing),
    ("chip_activation", Just 1003670),
    ("height_zero_entry", Just 0),
    ("activation_1M", Just 1000000),
    ("tau60_0", Just 0)
  ]

-- | A number of the vectors, which writes each as a string of decimals.
number :: (Read a) => Value -> Parser a
number = withText "number" $ \t -> case reads (T.unpack t) of
  [(n, "")] -> pure n
  _ -> fail ("not a number: " <> T.unpack t)

activationSpec :: Spec
activationSpec = describe "the switch of each network" $ do
  it "is at the median time past of Bitcoin Cash Node 29.2.0 on Bitcoin Cash, and nowhere on Bitcoin" $ do
    [(n.name, n.fasterBlocksTime) | n <- allNets, n.chain == BitcoinCash]
      `shouldBe` [ ("bch", Just 1810382400),
                   ("bchtest4", Just 1810382400),
                   ("bchchip", Just 1794744000),
                   ("bchtest3", Just 1810382400),
                   ("bchreg", Just 1810382400)
                 ]
    [n.fasterBlocksTime | n <- allNets, n.chain == Bitcoin] `shouldBe` replicate 4 Nothing

-- | A query of @ticks.json@: the accessor, its argument and its answer.
data Query = Query Text Integer Integer

ticksSpec :: Spec
ticksSpec = describe "the ticks of a block" $ do
  it "are those of the vectors, on every schedule of one switch" $ do
    schedules <-
      readTestFileParser (withObject "ticks" (\o -> o .: "schedules" >>= mapM schedule)) "faster_blocks_ticks.json"
    let used = [(a, qs) | (name, qs) <- schedules, Just a <- [lookup name switches]]
    length used `shouldBe` 3
    forM_ used $ \(activation, queries) -> do
      let fits n = n < toInteger (maxBound :: BlockHeight)
          height = fromInteger :: Integer -> BlockHeight
          checked =
            [ (op, arg, actual, expected)
            | Query op arg expected <- queries,
              fits arg,
              Just actual <- [answer activation op (height arg)]
            ]
      -- every schedule has rows of the three accessors
      length checked `shouldSatisfy` (>= 5)
      forM_ checked $ \(op, arg, actual, expected) ->
        (op, arg, actual) `shouldBe` (op, arg, expected)
  it "add 600 a block up to the switch and 60 after it" $
    property $ \(Positive a) (NonNegative k) -> do
      let switched = Just (a :: BlockHeight)
          h = a + fromIntegral (k `mod` 1000 :: Int)
      blockTicks bch switched h `shouldBe` 600 * fromIntegral a + 60 * fromIntegral (h - a)
      blockTicks bch switched a `shouldBe` blockTicks bch Nothing a
  -- A network of Bitcoin Cash has the upgrade in its parameters: a network
  -- of that chain without it cannot be built, so only Bitcoin is a network
  -- without the upgrade.
  prop "ignore the height given on a network without the upgrade" $
    \a h -> do
      blockTicks btc (Just a) h `shouldBe` 600 * fromIntegral h
      blockInterval btc (Just a) h `shouldBe` 600
      blockTicks btcRegTest (Just a) h `shouldBe` 600 * fromIntegral h
      blockInterval btcRegTest (Just a) h `shouldBe` 600
  it "ignore the height given on Bitcoin" $ do
    blockTicks btc (Just 0) 1 `shouldBe` 600
    blockInterval btc (Just 0) 1 `shouldBe` 600
  prop "agree with the subsidy, on every network" $
    \a h -> forM_ allNets $ \sn -> withNetwork sn $ \p -> do
      let net = networkOf p
      blockSubsidy net a h `shouldBe` tickSubsidy net (blockTicks net a h) (blockInterval net a h)
  where
    schedule :: Value -> Parser (Text, [Query])
    schedule = withObject "schedule" $ \o -> do
      name <- o .: "name"
      queries <- o .: "queries" >>= mapM query
      pure (name, queries)
    query = withObject "query" $ \o ->
      Query <$> o .: "op" <*> (o .: "arg" >>= number) <*> (o .: "expected" >>= number)
    answer :: Maybe BlockHeight -> Text -> BlockHeight -> Maybe Integer
    answer a op h = case op of
      "GetBlockIntervalTime" -> Just (toInteger (blockInterval bch a h))
      "GetNextBlockIntervalTime" | h < maxBound -> Just (toInteger (blockInterval bch a (h + 1)))
      "HeightToTick" -> Just (toInteger (blockTicks bch a h))
      _ -> Nothing

-- | A block of @subsidy.json@: its schedule, the chunks of an era, its
-- height, tick and target time, and its subsidy.
data Row = Row Text Word32 BlockHeight Word64 Word32 Word64
  deriving (Eq, Show)

subsidySpec :: Spec
subsidySpec = describe "the subsidy of a block" $ do
  it "is that of every block of the vectors, from its tick and its target time" $ do
    rows <- subsidyRows
    length rows `shouldBe` 155
    forM_ rows $ \row@(Row _ chunks _ tick interval subsidy) ->
      withEra chunks (\net -> (row, tickSubsidy net tick interval) `shouldBe` (row, subsidy))
  it "is that of every block of the vectors, from its height, on every schedule of one switch" $ do
    rows <- subsidyRows
    let used = [(row, a) | row@(Row name _ _ _ _ _) <- rows, Just a <- [lookup name switches]]
    length used `shouldBe` 141
    forM_ used $ \(row@(Row _ chunks h tick interval subsidy), a) -> do
      withEra chunks $ \net ->
        (row, blockTicks net a h, blockInterval net a h, blockSubsidy net a h)
          `shouldBe` (row, tick, interval, subsidy)
  it "makes the totals of the vectors, era by era, before and after a switch at block 1,000,000" $ do
    totals <- readTestFileParser totalRows "faster_blocks_subsidy.json"
    eras <- readTestFileParser eraRows "faster_blocks_subsidy.json"
    forM_ [("empty", Nothing), ("activation_1M", Just 1000000)] $ \(name, a) -> do
      let ours = [e | e@(n, _, _, _, _, _) <- eras, n == name]
      length ours `shouldBe` 34
      forM_ ours $ \(_, first, lastH, count, (firstPaid, lastPaid), eraTotal) -> do
        toInteger (lastH - first + 1) `shouldBe` count
        (blockSubsidy bch a first, blockSubsidy bch a lastH) `shouldBe` (firstPaid, lastPaid)
        -- an era pays one subsidy to each of its blocks on each side of
        -- the switch
        let pieces = case a of
              Just s | first <= s && s < lastH -> [(first, s), (s + 1, lastH)]
              _ -> [(first, lastH)]
        sum [toInteger (to - from + 1) * toInteger (blockSubsidy bch a from) | (from, to) <- pieces]
          `shouldBe` eraTotal
        forM_ pieces $ \(from, to) -> blockSubsidy bch a to `shouldBe` blockSubsidy bch a from
      Just (sum [t | (_, _, _, _, _, t) <- ours]) `shouldBe` lookup name totals
  prop "is that of the height alone on a chain that has not switched, on each chain" $
    \(NonNegative h) -> sequence_ (chains (\net -> blockSubsidy net Nothing h `shouldBe` halved net h))
  -- A network of Bitcoin Cash has the upgrade in its parameters: only Bitcoin
  -- is a network without it.
  prop "ignores the activation height given on a network without the upgrade" $
    \a h -> do
      blockSubsidy btc (Just a) h `shouldBe` blockSubsidy btc Nothing h
      blockSubsidy btcRegTest (Just a) h `shouldBe` blockSubsidy btcRegTest Nothing h
  it "ignores the activation height given on Bitcoin" $
    blockSubsidy btc (Just 0) 1 `shouldBe` blockSubsidy btc Nothing 1
  where
    -- 50 coins, halved every 'halvingInterval' blocks, nothing after 64 halvings
    halved :: Network n -> BlockHeight -> Word64
    halved net h =
      let n = h `div` net.halvingInterval
       in if n >= 64 then 0 else (50 * 100 * 1000 * 1000) `shiftR` fromIntegral n
    -- The network of Bitcoin Cash that halves every so many chunks of ten
    -- minutes, with the switch time of Bitcoin Cash: the vectors have the
    -- halving intervals of Bitcoin Cash and of its regtest
    withEra :: Word32 -> (forall n. (KnownNetwork n, ChainOf n ~ 'BitcoinCash) => Network n -> r) -> r
    withEra chunks f = case (chunks, bch.fasterBlocksTime) of
      (210000, _) -> f bch
      (150, Just time) -> f (setFasterBlocksTime time bchRegTest)
      _ -> error ("No network of Bitcoin Cash halves every " <> show chunks <> " chunks")
    totalRows = withObject "subsidy" $ \o ->
      o .: "totals" >>= mapM (withObject "total" (\t -> (,) <$> t .: "schedule" <*> (t .: "totalSats" >>= number)))
    eraRows = withObject "subsidy" $ \o -> do
      legacy <- o .: "erasLegacy"
      later <- o .: "erasActivation"
      forM (legacy <> later) . withObject "era" $ \e ->
        (,,,,,)
          <$> (e .: "schedule" :: Parser Text)
          <*> (e .: "firstHeight" >>= number)
          <*> (e .: "lastHeight" >>= number)
          <*> (e .: "blockCount" >>= number)
          <*> ((,) <$> (e .: "subsidyFirstBlockSats" >>= number) <*> (e .: "subsidyLastBlockSats" >>= number))
          <*> (e .: "eraTotalSats" >>= number)

-- | Every block of @subsidy.json@ that has its tick and its subsidy: the
-- spot checks, and the blocks on both sides of each halving.
subsidyRows :: IO [Row]
subsidyRows = readTestFileParser rows "faster_blocks_subsidy.json"
  where
    rows = withObject "subsidy" $ \o -> do
      spots <- o .: "blockSpotChecks" >>= mapM spot
      halvings <-
        forM ["halvingsLegacy", "halvingsActivation", "halvingSpotChecks"] $ \k ->
          concat <$> (o .: k >>= mapM halving :: Parser [[Row]])
      pure (spots <> concat halvings)
    spot = withObject "spot" $ \s -> do
      name <- s .: "schedule"
      chunks <- s .: "chunksPerEra" >>= number
      block name chunks s
    halving = withObject "halving" $ \hv -> do
      name <- hv .: "schedule"
      below <- hv .: "before" >>= withObject "before" (block name 210000)
      at <- hv .: "at" >>= withObject "at" (block name 210000)
      pure [below, at]
    block name chunks b =
      Row name chunks
        <$> (b .: "height" >>= number)
        <*> (b .: "tick" >>= number)
        <*> (b .: "tau" >>= number)
        <*> (b .: "subsidySats" >>= number)

heightSpec :: Spec
heightSpec = describe "the height at which a chain switched" $ do
  let net = switchedAt 1300000000 bchRegTest
      genesis = bchRegTest.genesisHeader.timestamp
  it "is the first block whose median time past reached the time, of the eleven up to it" $ do
    -- blocks ten minutes apart: the median time past of a block is the
    -- time of the fifth block before it
    let times = [genesis + 600 * fromIntegral h | h <- [0 .. 10000 :: Int]]
        first = length (takeWhile (< 1300000000) times)
    runIdentity (fasterBlocksHeight net (pure . (times !!) . fromIntegral) 10000)
      `shouldBe` Just (fromIntegral first + 5)
  it "is nothing until a block reaches the time, and nothing on Bitcoin, which reads no time" $ do
    let times = [genesis + 600 * fromIntegral h | h <- [0 .. 100 :: Int]]
    runIdentity (fasterBlocksHeight net (pure . (times !!) . fromIntegral) 100) `shouldBe` Nothing
    fasterBlocksHeight btcRegTest (const Nothing) 100 `shouldBe` Just Nothing
  prop "is the first block whose median time past reached the time, on a chain of any times that it allows" $
    forAll chainTimes $ \times -> forAll (choose (0, length times - 1)) $ \tip -> do
      let at h = times !! fromIntegral h
          mtp h = medianTimePast (at h :| [at (h - k) | k <- [1 .. min h 10]])
          time = fromJust net.fasterBlocksTime
          expected = case [h | h <- [0 .. fromIntegral tip], mtp h >= time] of
            h : _ -> Just h
            [] -> Nothing
      runIdentity (fasterBlocksHeight net (pure . at) (fromIntegral tip)) `shouldBe` expected
  it "takes the median of the times as the nodes do, the later of the two middle ones" $ do
    medianTimePast (5 :| [1, 3]) `shouldBe` 3
    medianTimePast (4 :| [1, 3, 2]) `shouldBe` 3
    medianTimePast (7 :| []) `shouldBe` 7
  where
    -- times around the switch, each later than the median time past of the
    -- block before, as the rules of both chains have them
    chainTimes = do
      n <- choose (1, 60)
      let go acc 0 = pure (reverse acc)
          go acc k = do
            let parents = take 11 acc
                floor' = case parents of
                  [] -> 1299990000
                  p : ps -> medianTimePast (p :| ps) + 1
            step <- choose (0, 1800)
            go ((floor' + step) : acc) (k - 1 :: Int)
      go [] n

-- | A network of Bitcoin Cash with another median time past for its switch.
switchedAt :: (ChainOf n ~ 'BitcoinCash) => Word32 -> Network n -> Network n
switchedAt = setFasterBlocksTime
