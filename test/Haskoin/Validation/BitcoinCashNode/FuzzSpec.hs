{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The differential fuzzer of "Haskoin.Validation.BitcoinCashNode.Fuzz", in
-- the test suite: a short run of each kind of case, from a fixed seed,
-- against a regtest node of Bitcoin Cash Node 29.2.0 of its own. A difference that
-- no rule of @doc/validation/fuzzing.md@ excludes fails the test, which
-- names the case, shrunk.
--
-- The same spec is the long run, with the settings of
-- 'Haskoin.Validation.Fuzz.readConfig' in the environment
-- (@scripts/fuzz.sh@ sets them).
module Haskoin.Validation.BitcoinCashNode.FuzzSpec (spec) where

import BitcoinCashNode (aroundNodeWith)
import Haskoin.Validation.BitcoinCashNode.Fuzz
import Haskoin.Validation.BitcoinCashNode.MempoolFuzz
import Haskoin.Validation.Fuzz
import Test.Hspec

-- | The cases of each kind in the short run.
shortRun :: Int
shortRun = 1000

spec :: Spec
spec = do
  group' "transactions in the mempool" Relay
  group' "transactions in a block" InBlock
  group' "blocks" WholeBlock
  -- the mempool, step by step: a case is a scenario of steps
  describe "Bitcoin Cash Node fuzzer, the mempool step by step" $
    aroundNodeWith ["-par=4"] startMempoolHarness $
      it "answers every step as the node does" $ \h -> do
        cfg <- readConfig 30
        report <- runTarget cfg {batch = min cfg.batch 20} (mempoolTarget h)
        [(n, d) | (n, d, _) <- report.mismatches] `shouldBe` []
  where
    -- each kind against a node of its own, which checks the scripts of a
    -- block on several threads, as a node with several cores does
    group' name kind =
      describe ("Bitcoin Cash Node fuzzer, " <> name) $
        aroundNodeWith ["-par=4"] startHarness $
          it "answers every case as the node does" $ \h -> do
            cfg <- readConfig shortRun
            report <- runTarget cfg (cashTarget h kind)
            [(n, d) | (n, d, _) <- report.mismatches] `shouldBe` []
