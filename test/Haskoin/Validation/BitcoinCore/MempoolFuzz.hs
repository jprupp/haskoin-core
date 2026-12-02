{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The mempool of Bitcoin Core as a stateful differential target of the
-- fuzzer ("Haskoin.Validation.Fuzz"): a case is a scenario of steps given
-- to a regtest node of Bitcoin Core 32.1 and to the mempool of the library
-- alike, with the steps of "Haskoin.Validation.BitcoinCore.Mempool.NodeSpec"
-- (its scenarios are written by hand; this target generates them), which
-- also runs every step on the reference model of the pool.
--
-- The steps: a transaction sent (@sendrawtransaction@), transactions tested
-- (@testmempoolaccept@, alone or as a package), a package submitted
-- (@submitpackage@: parents and a child that spends them), a block mined,
-- the tip invalidated, the clock moved, a transaction prioritised. A
-- transaction spends coins funded at the start of the scenario and outputs
-- of the transactions made before it: replacements, conflicts, chains,
-- packages of a parent of no fee and its child come by themselves. Fees go
-- around the minimum relay fee and the fee rates of what they replace;
-- versions 2 and 3 (TRUC), and sizes around the limits of TRUC.
--
-- After each step: the answers (the message of @sendrawtransaction@, the
-- view of each transaction of @testmempoolaccept@ and of
-- @submitpackage@), then @getrawmempool true@ and @getmempoolinfo@. A step
-- where the pool of the library and the reference model disagree is a
-- difference too, of the library against its model.
module Haskoin.Validation.BitcoinCore.MempoolFuzz
  ( CoreMempoolHarness,
    startCoreMempoolHarness,
    coreMempoolTarget,
  )
where

import BitcoinCore (Node)
import Control.Exception (evaluate, try)
import Control.Monad (foldM)
import Data.IORef
import Data.Int (Int64)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxOut (..), txHash)
import Haskoin.Validation.BitcoinCore.CoreSpec (subsidy)
import Haskoin.Validation.BitcoinCore.Mempool.NodeSpec
import Haskoin.Validation.Fuzz
import Test.HUnit.Lang (HUnitFailure)
import Test.QuickCheck (Gen, choose, elements, frequency, listOf1, vectorOf)

-- | A node, and the world of "Haskoin.Validation.BitcoinCore.Mempool.NodeSpec".
newtype CoreMempoolHarness = CoreMempoolHarness (IORef World)

startCoreMempoolHarness :: Node -> IO CoreMempoolHarness
startCoreMempoolHarness node = CoreMempoolHarness <$> setup node

{- The scenarios -}

-- | How a transaction is made: which coins it spends (indices that wrap
-- around), how many outputs, its fee rate in satoshis per 1000 virtual
-- bytes and some satoshis more or less, its version, and bytes of data that
-- make it larger.
data TxPlan = TxPlan
  { ins :: ![Int],
    outs :: !Int,
    rate :: !Int64,
    delta :: !Int64,
    version :: !Word32,
    pad :: !Int
  }
  deriving (Eq, Show)

data Step
  = Send !TxPlan
  | Test ![TxPlan]
  | -- | parents, then a child that spends an output of each
    Package ![TxPlan] !TxPlan
  | Mine
  | Invalidate
  | Wait !Int64
  | -- | prioritise the transaction this many back, by this fee
    Prioritise !Int !Int64
  deriving (Eq, Show)

data Scenario = Scenario {coins :: !Int, steps :: ![Step]}
  deriving (Eq, Show)

genScenario :: Gen Scenario
genScenario = do
  n <- choose (2, 8)
  k <- choose (5, 25)
  Scenario n <$> vectorOf k genStep

genStep :: Gen Step
genStep =
  frequency
    [ (12, Send <$> genPlan),
      (4, Test <$> (choose (1, 3) >>= (`vectorOf` genPlan))),
      (4, Package <$> (choose (1, 3) >>= (`vectorOf` genPlan)) <*> genPlan),
      (3, pure Mine),
      (1, pure Invalidate),
      (1, Wait <$> elements [1, 600, 3600, 1209600, 1209601]),
      (1, Prioritise <$> choose (0, 5) <*> elements [-100000, -1, 1, 1000, 100000])
    ]

genPlan :: Gen TxPlan
genPlan = do
  ins <- listOf1 (choose (0, 40))
  outs <- frequency [(5, pure 1), (3, pure 2), (1, choose (3, 5))]
  rate <-
    frequency
      [ (6, elements [100, 1000, 2000, 5000, 20000, 100000]),
        (2, elements [0, 99, 101]),
        (1, pure 1000000)
      ]
  delta <- frequency [(6, pure 0), (2, elements [-1, 1]), (1, elements [-1000, 1000])]
  version <- frequency [(8, pure 2), (3, pure 3), (1, pure 1)]
  pad <- frequency [(8, pure 0), (2, elements [100, 900, 1000]), (1, elements [9800, 9900, 10100])]
  return TxPlan {ins = take 3 ins, outs, rate, delta, version, pad}

shrinkScenario :: Scenario -> [Scenario]
shrinkScenario s =
  [Scenario s.coins (take k s.steps <> drop (k + 1) s.steps) | k <- [length s.steps - 1, length s.steps - 2 .. 0]]

{- Running a scenario -}

-- | The coins a scenario may spend, all locked by P2SH to @OP_TRUE@.
type Wallet = [(OutPoint, Word64)]

-- | A transaction of a plan from a wallet.
buildTx :: Wallet -> TxPlan -> Maybe Tx
buildTx [] _ = Nothing
buildTx wallet p = Just (make (feeOf (vsizeOf (make (feeOf (200 :: Int))))))
  where
    picked = dedupe [wallet !! (i `mod` length wallet) | i <- p.ins]
    dedupe = foldr (\c acc -> if fst c `elem` map fst acc then acc else c : acc) []
    total = sum (map (toInteger . snd) picked)
    feeOf size = max 0 ((toInteger size * toInteger p.rate + 999) `div` 1000 + toInteger p.delta)
    make fee =
      let left = max 0 (total - fee)
          each = fromInteger (left `div` toInteger p.outs)
       in spendV p.version (map fst picked) (replicate p.outs (out each) <> [filler p.pad | p.pad > 0])
    vsizeOf tx = 10 + 70 * length tx.inputs + 32 * length tx.outputs + p.pad

outsOf :: Tx -> Wallet
outsOf tx = [(op tx (fromIntegral n), o.value) | (n, o) <- zip [0 :: Int ..] tx.outputs, o.value > 0]

-- | Run a scenario: the first step where the two sides (or the pool and
-- its model) differ, or the same text for both.
runScenario :: IORef World -> Scenario -> IO Compared
runScenario ref s = do
  _ <- guarded (mineStep ref >> return ("", ""))
  w <- readIORef ref
  let coin = OutPoint (coinbaseAt w) 0
      v = (subsidy - 100000) `div` fromIntegral s.coins
      fan = spend [coin] (replicate s.coins (out v))
  r0 <- guarded (stepAnswer <$> sendStep ref fan)
  r1 <- guarded (mineStep ref >> stateDiff ref)
  results <- go (outsOf fan) [] (zip [1 :: Int ..] s.steps) [r0, r1]
  return $ case [(a, b) | (a, b) <- results, a /= b] of
    (a, b) : _ -> Compared {node = a, library = b, excluded = Nothing, raw = ""}
    [] -> Compared {node = "", library = "", excluded = Nothing, raw = ""}
  where
    go _ _ [] acc = return (reverse acc)
    go wal made ((i, st) : rest) acc = do
      (wal', made', r) <- runStep ref wal made st
      r' <- guarded (return r)
      let tag = "step " <> T.pack (show i) <> " "
          tagged = (tag <> fst r', tag <> snd r')
      if fst tagged /= snd tagged then return (reverse (tagged : acc)) else go wal' made' rest (tagged : acc)
    -- the coinbase that the block just mined made mature
    coinbaseAt w = Map.findWithDefault (error "no mature coinbase") (w.tip - 99) w.coinbases

-- | One step, given the wallet and the transactions made so far.
runStep :: IORef World -> Wallet -> [Tx] -> Step -> IO (Wallet, [Tx], (Text, Text))
runStep ref wal made = \case
  Send p -> case buildTx wal p of
    Nothing -> return (wal, made, ("", ""))
    Just tx -> do
      r <- guarded (stepAnswer <$> sendStep ref tx >>= thenState)
      return (wal <> outsOf tx, tx : made, r)
  Test ps -> do
    let txs = chainOf wal ps
    r <- guarded (showPair <$> testStep ref txs >>= thenState)
    return (wal, made, r)
  Package ps child -> do
    let parents = [t | Just t <- map (buildTx wal) ps]
        childTx = buildTx (concatMap (take 1 . outsOf) parents) child {ins = [0 .. length parents - 1]}
        txs = parents <> maybe [] pure childTx
    r <- guarded (showPair <$> packageStep ref txs >>= thenState)
    return (wal <> concatMap outsOf txs, reverse txs <> made, r)
  Mine -> (,,) wal made <$> guarded (mineStep ref >> stateDiff ref)
  Invalidate -> (,,) wal made <$> guarded (invalidateStep ref >> stateDiff ref)
  Wait d -> (,,) wal made <$> guarded (waitStep ref d >> stateDiff ref)
  Prioritise k d -> case drop k made of
    tx : _ -> (,,) wal made <$> guarded (prioritiseStep ref (txHash tx) d >> stateDiff ref)
    [] -> return (wal, made, ("", ""))
  where
    -- transactions to test: each spends from the wallet and the outputs of
    -- those before it, so that a list may be a package
    chainOf w =
      reverse
        . snd
        . foldl
          ( \(w', acc) p ->
              maybe
                (w', acc)
                ( \t ->
                    ( outsOf t
                        <> w',
                      t : acc
                    )
                )
                (buildTx w' p)
          )
          (w, [])
    thenState pair = if fst pair /= snd pair then return pair else stateDiff ref

stepAnswer :: (Either Text Text, Either Text Text) -> (Text, Text)
stepAnswer (n, l) = (T.pack (show n), T.pack (show l))

showPair :: (Show a) => (a, a) -> (Text, Text)
showPair (n, l) = (T.take 3000 (T.pack (show n)), T.take 3000 (T.pack (show l)))

-- | The pools after a step: @getrawmempool@, then @getmempoolinfo@.
stateDiff :: IORef World -> IO (Text, Text)
stateDiff ref = do
  (n, l) <- poolViews ref
  if n /= l
    then return (showPair ("getrawmempool " <> T.pack (show n), "getrawmempool " <> T.pack (show l)))
    else do
      _ <- sameInfo ref
      return ("", "")

-- | A step whose comparison fails inside (the pool against its model, or
-- the information of the pool, which the steps check themselves with
-- assertions) is a difference of the library: its message is the answer of
-- the library. Any other exception, such as a node that went away, stops
-- the run: it is no answer of the library.
guarded :: IO (Text, Text) -> IO (Text, Text)
guarded act = do
  r <- try (act >>= \x -> evaluate x)
  return $ case r of
    Right x -> x
    Left (e :: HUnitFailure) -> ("", T.take 3000 ("check failed: " <> T.pack (show e)))

coreMempoolTarget :: CoreMempoolHarness -> Target Scenario
coreMempoolTarget (CoreMempoolHarness ref) =
  Target
    { name = "Bitcoin Core, the mempool step by step",
      generate = genScenario,
      shrinkCase = shrinkScenario,
      evaluate = \ss -> foldM (\acc s -> (\c -> acc <> [c]) <$> runScenario ref s) [] ss,
      describeCase = T.take 6000 . T.pack . show
    }
