{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The differential fuzzer of "Haskoin.Validation.BitcoinCore.Fuzz", in
-- the test suite: a short run of each kind of case, from a fixed seed,
-- against a regtest node of Bitcoin Core 32.1 of its own. A difference that
-- no rule of @doc/validation/fuzzing.md@ excludes fails the test, which
-- names the case, shrunk.
--
-- The same spec is the long run, with the settings of
-- 'Haskoin.Validation.Fuzz.readConfig' in the environment
-- (@scripts/fuzz.sh@ sets them).
module Haskoin.Validation.BitcoinCore.FuzzSpec (spec) where

import BitcoinCore (aroundNodeWith)
import Haskoin.Validation.BitcoinCore.Fuzz
import Haskoin.Validation.BitcoinCore.MempoolFuzz
import Haskoin.Validation.Fuzz
import Test.Hspec

-- | The cases of each kind in the short run.
shortRun :: Int
shortRun = 1000

-- | The cases of the blocks at the limits in the short run: a block of
-- 4,000,000 of weight costs a second or so.
limitsRun :: Int
limitsRun = 40

spec :: Spec
spec = do
  group' "transactions in the mempool" Relay
  group' "transactions in a block" InBlock
  group' "blocks" WholeBlock
  -- megabytes a case: a short run of its own
  describe "Bitcoin Core fuzzer, blocks at the limits" $
    aroundNodeWith ["-par=4", "-maxmempool=5"] startHarness $
      it "answers every case as the node does" $ \h -> do
        cfg <- readConfig limitsRun
        report <- runTarget cfg {batch = min cfg.batch 10} (coreTarget h Limits)
        [(n, d) | (n, d, _) <- report.mismatches] `shouldBe` []
  -- the mempool, step by step: a case is a scenario of steps
  describe "Bitcoin Core fuzzer, the mempool step by step" $
    aroundNodeWith [] startCoreMempoolHarness $
      it "answers every step as the node does" $ \h -> do
        -- a scenario costs seconds here: five in the short run
        cfg <- readConfig 5
        report <- runTarget cfg {batch = min cfg.batch 20} (coreMempoolTarget h)
        [(n, d) | (n, d, _) <- report.mismatches] `shouldBe` []
  where
    -- each kind against a node of its own, which checks the scripts of a
    -- block on several threads, as a node with several cores does
    group' name kind =
      describe ("Bitcoin Core fuzzer, " <> name) $
        aroundNodeWith ["-par=4", "-maxmempool=5"] startHarness $
          it "answers every case as the node does" $ \h -> do
            cfg <- readConfig shortRun
            report <- runTarget cfg (coreTarget h kind)
            [(n, d) | (n, d, _) <- report.mismatches] `shouldBe` []
