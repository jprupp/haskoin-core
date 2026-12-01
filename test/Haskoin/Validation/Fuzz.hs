{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The driver of the differential fuzzer of validation: it generates cases
-- from a seed, hands them in batches to a target that asks both the library
-- and a real node, counts the answers, and shrinks every case where they
-- differ to a smaller one that still differs.
--
-- What a target is (a chain and a kind of case: a transaction for the
-- mempool, a transaction in a block, a whole block) is in the modules of
-- each chain, "Haskoin.Validation.BitcoinCore.Fuzz" and
-- "Haskoin.Validation.BitcoinCashNode.Fuzz". This module knows nothing of
-- Bitcoin: it only runs generators, compares two texts, and keeps count.
--
-- Why not the runner of QuickCheck: a case costs a call to a node, and
-- calls are cheap only in batches of hundreds, which a property of one case
-- at a time cannot make. The generators are still those of QuickCheck, and
-- each case has a seed of its own (that of the run and its number), so that
-- one case can be run again alone, and shrinking uses the shrinkers of each
-- target, as QuickCheck would.
--
-- The documentation of the fuzzer, with the rules that exclude a
-- difference and why, is @doc/validation/fuzzing.md@.
module Haskoin.Validation.Fuzz
  ( -- * Settings
    Config (..),
    readConfig,

    -- * Targets
    Target (..),
    Compared (..),
    agrees,
    caseGen,

    -- * Running
    Report (..),
    runTarget,
    reportLines,

    -- * Pieces of scripts
    scriptNum,
    pushMinimal,
    pushWith,
    PushStyle (..),

    -- * Generators of values at their edges
    edgeNumber,
    edgeLength,
    bytesOf,
    hexText,
  )
where

import Control.Monad (foldM, forM_, when)
import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.IORef (IORef, modifyIORef', newIORef, readIORef)
import Data.List (sortOn)
import Data.Map.Strict qualified as Map
import Data.Ord (Down (..))
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.IO qualified as T
import Data.Time.Clock (diffUTCTime, getCurrentTime)
import Haskoin.Util (encodeHex)
import System.Environment (lookupEnv)
import System.IO (Handle, IOMode (..), hFlush, stdout, withFile)
import Test.QuickCheck (Gen, choose, elements, frequency, vectorOf)
import Test.QuickCheck.Gen (unGen)
import Test.QuickCheck.Random (mkQCGen)
import Text.Read (readMaybe)

-- | How much to run, and from where.
data Config = Config
  { -- | the seed of the run; case @n@ is generated from it and @n@ alone
    seed :: !Int,
    -- | the number of the first case
    from :: !Int,
    -- | how many cases
    cases :: !Int,
    -- | how many cases to a batch: one funding block and one request of
    -- calls to the node
    batch :: !Int,
    -- | how many rounds of shrinking a difference gets at most
    shrinkRounds :: !Int,
    -- | a file to write the progress and every difference to, as well as
    -- the screen
    logFile :: !(Maybe FilePath)
  }
  deriving (Show)

-- | The settings of a run, from the environment, with the defaults of the
-- short run of the test suite: a fixed seed, so that the suite runs the same
-- cases every time.
--
-- * @HASKOIN_FUZZ_SEED@: the seed (default 1)
-- * @HASKOIN_FUZZ_FROM@: the number of the first case (default 0)
-- * @HASKOIN_FUZZ_CASES@: how many cases for each kind (default as given)
-- * @HASKOIN_FUZZ_BATCH@: the cases of a batch (default 250)
-- * @HASKOIN_FUZZ_SHRINK@: the rounds of shrinking (default 40)
-- * @HASKOIN_FUZZ_LOG@: a file for the log
readConfig :: Int -> IO Config
readConfig defaultCases = do
  seed <- number "HASKOIN_FUZZ_SEED" 1
  from <- number "HASKOIN_FUZZ_FROM" 0
  cases <- number "HASKOIN_FUZZ_CASES" defaultCases
  batch <- number "HASKOIN_FUZZ_BATCH" 250
  shrinkRounds <- number "HASKOIN_FUZZ_SHRINK" 40
  logFile <- lookupEnv "HASKOIN_FUZZ_LOG"
  return Config {seed, from, cases, batch = max 1 batch, shrinkRounds, logFile}
  where
    number name def = do
      v <- lookupEnv name
      case v of
        Nothing -> return def
        Just t -> maybe (fail ("not a number: " <> name <> "=" <> t)) return (readMaybe t)

-- | What the two sides answered for one case.
data Compared = Compared
  { -- | the answer of the node: empty for a case it takes, else its reject
    -- reason (and what more the target compares)
    node :: !Text,
    -- | the answer of the library, in the same form
    library :: !Text,
    -- | the rule that excludes a difference, when the two differ for a
    -- reason outside the library (see @doc/validation/fuzzing.md@); nothing
    -- when they agree, or differ for no known reason
    excluded :: !(Maybe Text),
    -- | the case as the node got it, in hex, to reproduce it by hand
    raw :: !Text
  }
  deriving (Show)

-- | Whether the two answers are the same.
agrees :: Compared -> Bool
agrees c = c.node == c.library

-- | One chain and one kind of case.
data Target c = Target
  { -- | the name in the report
    name :: !Text,
    -- | a case, from its own seed and a size
    generate :: Gen c,
    -- | smaller cases, simplest first
    shrinkCase :: c -> [c],
    -- | both answers for each of a batch of cases, in their order; this
    -- funds the coins the cases spend, so it changes the chain of the node
    evaluate :: [c] -> IO [Compared],
    -- | the case, to read
    describeCase :: c -> Text
  }

-- | The generator of case @n@ of a run of seed @s@: its own seed, and a size
-- that goes from 0 to 99 and again, as QuickCheck sizes its cases.
caseGen :: Int -> Int -> Gen c -> c
caseGen s n g = unGen g (mkQCGen (mix s n)) (n `mod` 100)
  where
    mix a b = (a * 0x9E3779B1) `xor` (b `shiftL` 1) `xor` (b * 0x85EBCA77)

-- | What a run found.
data Report = Report
  { target :: !Text,
    seed :: !Int,
    ran :: !Int,
    -- | the cases both sides take
    accepted :: !Int,
    -- | the count of each answer the two gave alike: the reasons met
    reasons :: !(Map.Map Text Int),
    -- | the count of each rule that excluded a difference
    exclusions :: !(Map.Map Text Int),
    -- | each difference that no rule excludes: the number of the case, the
    -- case shrunk, and the answers for the shrunk case
    mismatches :: ![(Int, Text, Compared)],
    seconds :: !Double
  }

-- | Run a target over the cases of a configuration, in batches, and shrink
-- each difference that no rule excludes.
runTarget :: forall c. Config -> Target c -> IO Report
runTarget cfg t = withLog cfg.logFile $ \say -> do
  start <- getCurrentTime
  found <- newIORef []
  let numbers = [cfg.from .. cfg.from + cfg.cases - 1]
      batches = chunks cfg.batch numbers
      emptyReport = Report t.name cfg.seed 0 0 Map.empty Map.empty [] 0
  say
    ( "fuzz "
        <> t.name
        <> ": seed "
        <> tshow cfg.seed
        <> ", cases "
        <> tshow cfg.from
        <> " to "
        <> tshow (cfg.from + cfg.cases - 1)
    )
  report <- foldM (runBatch say found) emptyReport batches
  end <- getCurrentTime
  ms <- reverse <$> readIORef found
  let done = report {mismatches = ms, seconds = realToFrac (diffUTCTime end start)}
  mapM_ say (reportLines done)
  return done
  where
    runBatch :: (Text -> IO ()) -> IORef [(Int, Text, Compared)] -> Report -> [Int] -> IO Report
    runBatch say found r ns = do
      let cs = [(n, caseGen cfg.seed n t.generate) | n <- ns]
      results <- t.evaluate (map snd cs)
      let r' = foldl count r results
      forM_ (zip cs results) $ \((n, c), res) ->
        when (not (agrees res) && res.excluded == Nothing) $ do
          say ("DIFFERENCE in case " <> tshow n <> " of seed " <> tshow cfg.seed)
          say ("  case: " <> t.describeCase c)
          say ("  node: " <> res.node <> "\n  library: " <> res.library <> "\n  hex: " <> res.raw)
          (small, smallRes) <- shrinkLoop say cfg.shrinkRounds c res
          say ("  shrunk: " <> t.describeCase small)
          say ("  node: " <> smallRes.node <> "\n  library: " <> smallRes.library <> "\n  hex: " <> smallRes.raw)
          modifyIORef' found ((n, t.describeCase small, smallRes) :)
      say
        ( t.name
            <> ": "
            <> tshow r'.ran
            <> " cases, "
            <> tshow r'.accepted
            <> " taken by both, "
            <> tshow (sum r'.exclusions)
            <> " excluded"
        )
      return r'
    count r res =
      r
        { ran = r.ran + 1,
          accepted = r.accepted + (if agrees res && T.null res.node then 1 else 0),
          reasons = if agrees res then Map.insertWith (+) (reasonKey res.node) 1 r.reasons else r.reasons,
          exclusions = maybe r.exclusions (\e -> Map.insertWith (+) e 1 r.exclusions) (exclusionOf res)
        }
    exclusionOf res = if agrees res then Nothing else res.excluded
    -- the reason without the details after it, so that the counts group
    reasonKey v = if T.null v then "(taken)" else fst (T.breakOn " | " v)
    -- Each round tries the shrinks of the case as one batch, and keeps the
    -- first that still differs with no rule to exclude it.
    shrinkLoop :: (Text -> IO ()) -> Int -> c -> Compared -> IO (c, Compared)
    shrinkLoop say rounds c res
      | rounds <= 0 = return (c, res)
      | otherwise = do
          let candidates = take 60 (t.shrinkCase c)
          if null candidates
            then return (c, res)
            else do
              results <- t.evaluate candidates
              case [(c', r') | (c', r') <- zip candidates results, not (agrees r'), r'.excluded == Nothing] of
                (c', r') : _ -> do
                  say ("  shrinking, " <> tshow rounds <> " rounds left")
                  shrinkLoop say (rounds - 1) c' r'
                [] -> return (c, res)

-- | The lines of a report: the counts, then each difference.
reportLines :: Report -> [Text]
reportLines r =
  [ "== "
      <> r.target
      <> ", seed "
      <> tshow r.seed
      <> ": "
      <> tshow r.ran
      <> " cases in "
      <> tshow (round r.seconds :: Int)
      <> " s, "
      <> tshow r.accepted
      <> " taken by both, "
      <> tshow (length r.mismatches)
      <> " differences, "
      <> tshow (sum r.exclusions)
      <> " excluded",
    "  answers alike:"
  ]
    <> ["    " <> tshow n <> "  " <> k | (k, n) <- sortOn (Down . snd) (Map.toList r.reasons)]
    <> ["  excluded:"]
    <> ["    " <> tshow n <> "  " <> k | (k, n) <- sortOn (Down . snd) (Map.toList r.exclusions)]
    <> concat
      [ ["  difference in case " <> tshow n <> ": " <> d, "    node: " <> c.node, "    library: " <> c.library]
      | (n, d, c) <- r.mismatches
      ]

-- | Without a file, the run says nothing: the short run of the test suite
-- reports only through its result.
withLog :: Maybe FilePath -> ((Text -> IO ()) -> IO a) -> IO a
withLog Nothing act = act (const (return ()))
withLog (Just f) act = withFile f AppendMode $ \h -> act (both h)
  where
    both :: Handle -> Text -> IO ()
    both h l = do
      T.hPutStrLn h l
      hFlush h
      T.putStrLn l
      hFlush stdout

chunks :: Int -> [a] -> [[a]]
chunks n xs = case splitAt n xs of
  ([], _) -> []
  (a, rest) -> a : chunks n rest

tshow :: (Show a) => a -> Text
tshow = T.pack . show

{- Pieces of scripts, the same on both chains -}

-- | A number as the interpreters of both nodes write it: little endian,
-- the sign in the top bit of the last byte, and nothing for zero
-- (@CScriptNum::serialize@), of any size.
scriptNum :: Integer -> ByteString
scriptNum 0 = B.empty
scriptNum n = case B.unsnoc digits of
  Just (rest, top)
    | top .&. 0x80 /= 0 -> B.snoc digits (if n < 0 then 0x80 else 0x00)
    | n < 0 -> B.snoc rest (top .|. 0x80)
    | otherwise -> digits
  Nothing -> B.empty
  where
    digits = B.unfoldr step (abs n)
    step 0 = Nothing
    step m = Just (fromIntegral (m .&. 0xff), m `shiftR` 8)

-- | The push of some data in its smallest form, as @CScript() <<@ writes
-- it: @OP_0@ for nothing, @OP_1@ to @OP_16@ and @OP_1NEGATE@ for a byte
-- that is one of those numbers, then the push opcodes by size.
pushMinimal :: ByteString -> ByteString
pushMinimal d = case B.unpack d of
  [] -> B.singleton 0x00
  [b] | b >= 1 && b <= 16 -> B.singleton (0x50 + b)
  [0x81] -> B.singleton 0x4f
  _ -> pushWith PushShortest d

-- | How a push is written: in its smallest form, or with an opcode larger
-- than it needs, which the rule of minimal pushes refuses.
data PushStyle = PushShortest | PushData1 | PushData2 | PushData4
  deriving (Eq, Show)

-- | The push of some data with a style. A style too small for the data
-- gives the next one that fits.
pushWith :: PushStyle -> ByteString -> ByteString
pushWith style d = case style of
  PushShortest
    | n < 0x4c -> B.cons (fromIntegral n) d
    | n <= 0xff -> pushWith PushData1 d
    | n <= 0xffff -> pushWith PushData2 d
    | otherwise -> pushWith PushData4 d
  PushData1 | n <= 0xff -> B.pack [0x4c, fromIntegral n] <> d
  PushData1 -> pushWith PushData2 d
  PushData2 | n <= 0xffff -> B.pack [0x4d, fromIntegral n, fromIntegral (n `shiftR` 8)] <> d
  PushData2 -> pushWith PushData4 d
  PushData4 -> B.pack (0x4e : [fromIntegral (n `shiftR` (8 * i)) | i <- [0 .. 3]]) <> d
  where
    n = B.length d

{- Generators -}

-- | A number near one of the edges that the rules of both chains have: the
-- sizes of numbers in scripts (1 to 8 bytes), the threshold of lock times,
-- the flags of sequences, and small numbers.
edgeNumber :: Gen Integer
edgeNumber = do
  base <-
    elements
      ( [0, 1, 16, 17, 75, 76, 127, 128, 255, 256, 520, 32767, 32768, 65535, 65536]
          <> [2 ^ (8 * k - 1 :: Int) | k <- [3 .. 8 :: Int]]
          <> [2 ^ (8 * k :: Int) | k <- [3 .. 8 :: Int]]
          <> [500000000, 2 ^ (22 :: Int), 2 ^ (31 :: Int), 2 ^ (32 :: Int), 0xffff]
      )
  delta <- frequency [(3, pure 0), (2, pure (-1)), (2, pure 1), (1, choose (-3, 3))]
  sign <- frequency [(4, pure 1), (1, pure (-1))]
  return (sign * (base + delta))

-- | A length near the edges of pushes and of the limits of items.
edgeLength :: Gen Int
edgeLength =
  frequency
    [ (6, choose (0, 40)),
      (2, elements [74, 75, 76, 79, 80, 81, 255, 256]),
      (1, elements [519, 520, 521])
    ]

-- | Some bytes, of a length.
bytesOf :: Int -> Gen ByteString
bytesOf n = B.pack <$> vectorOf n (choose (0, 255))

-- | Bytes in hex, to print.
hexText :: ByteString -> Text
hexText = encodeHex
