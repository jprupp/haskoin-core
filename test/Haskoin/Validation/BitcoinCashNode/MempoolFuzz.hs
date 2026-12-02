{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The mempool of Bitcoin Cash Node as a stateful differential target of
-- the fuzzer ("Haskoin.Validation.Fuzz"): a case is a scenario, a sequence
-- of steps given to a regtest node of Bitcoin Cash Node 29.2.0 and to the
-- mempool of the library ("Haskoin.Validation.BitcoinCashNode.Mempool.Pool"
-- and @Mempool.Accept@) alike, and the two are compared after every step.
--
-- The steps: a transaction sent (@sendrawtransaction@, 'acceptToMemoryPool'
-- with the fee limit of the RPC), a transaction tested
-- (@testmempoolaccept@), a chain of unconfirmed transactions, a block mined
-- by the node ('removeForBlock'), the last block of the scenario
-- invalidated (the reorganisation of the library), and a jump of the clock
-- (up to past the expiry of two weeks). A transaction spends coins of the
-- scenario, funded at its start, and outputs of the transactions it sent
-- before, whatever their fate: double spends, spends of refused or
-- conflicted parents and long chains come by themselves. Fees go around
-- the minimum relay fee and over the fee limit, outputs around dust.
--
-- After each step: the verdict and reason of a transaction, then
-- @getrawmempool true@ (each transaction with its size, time, fees, parents
-- and children), @getmempoolinfo@ (count, bytes, memory, minimum fee) and
-- @getdsprooflist@ (the double-spend proofs and their transactions). The
-- comparisons are those of "Haskoin.Validation.BitcoinCashNode.MempoolNodeSpec",
-- whose scenarios are written by hand; this target generates them.
module Haskoin.Validation.BitcoinCashNode.MempoolFuzz
  ( MempoolHarness,
    startMempoolHarness,
    mempoolTarget,
  )
where

import BitcoinCashNode
import Control.Exception (try)
import Control.Monad (foldM, forM)
import Data.Aeson (Value (..))
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KM
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, deserialize, serialize)
import Data.IORef
import Data.Int (Int64)
import Data.List (sort, sortOn)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Scientific (Scientific, toBoundedInteger)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Vector qualified as V
import Data.Word (Word32)
import Haskoin.Address (addrToText, p2pkhAddr)
import Haskoin.Block.Common (Block (..), BlockHeader (..))
import Haskoin.Crypto.Hash (addressHash)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCashNode.Mempool.Accept hiding (Accepted (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof (DoubleSpendProof (..), DspId (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.Pool
import Haskoin.Validation.BitcoinCashNode.Policy (defaultPolicy)
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec (p2pkhOf, pubOf, signP2pkh)
import Haskoin.Validation.BitcoinCashNode.Transaction (TxError (..), isCoinbase, rejectReason, txId)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import Haskoin.Validation.Fuzz
import Test.QuickCheck (Gen, choose, elements, frequency, listOf1, vectorOf)

{- The model -}

-- | The library's side of the node, and the node.
data Model = Model
  { node :: !Node,
    mpool :: !Pool,
    chain :: !(Map.Map OutPoint Utxo),
    tipHeight :: !Int,
    tipHash :: !Text,
    mtp :: !Int64,
    now :: !Int64,
    -- | the blocks mined by the current scenario, with the coins each
    -- spent, for invalidation
    blocks :: ![(Text, Block, [(OutPoint, Utxo)])],
    -- | the clock jumped: orphan proofs may expire at any moment
    jumped :: !Bool
  }

-- | A node and its model.
newtype MempoolHarness = MempoolHarness (IORef Model)

-- | The size of the mempool of the node in the harness (@-maxmempool=5@ of
-- "BitcoinCashNode").
maxMempoolBytes :: Int
maxMempoolBytes = 5000000

-- | The height the chain starts from: above the heights where regtest
-- starts its late rules (see "Haskoin.Validation.BitcoinCashNode.Fuzz").
startHeight :: Int
startHeight = 1400

addrOf0 :: Text
addrOf0 = fromMaybe (error "address") (addrToText bchRegTest (p2pkhAddr (addressHash (pubOf 0))))

-- | Mine 'startHeight' blocks to key 0, fix the clock, and read the chain.
startMempoolHarness :: Node -> IO MempoolHarness
startMempoolHarness node = do
  _ <- rpc node "generatetoaddress" [Number (fromIntegral startHeight), String addrOf0]
  hashes <- rpcBatch node [("getblockhash", [Number (fromIntegral h)]) | h <- [1 .. startHeight]]
  raws <- rpcBatch node [("getblock", [h, Number 0]) | Right h <- hashes]
  blks <- forM raws $ \case
    Right (String hex) -> either fail return (runGetS deserialize (fromMaybe (error "hex") (decodeHex hex)))
    other -> fail ("getblock: " <> show other)
  let chain =
        Map.fromList
          [ (OutPoint (txId t) (fromIntegral n), Utxo o (fromIntegral h) (isCoinbase t))
          | (h, b) <- zip [1 :: Int ..] (blks :: [Block]),
            t <- b.txs,
            (n, o) <- zip [0 :: Int ..] t.outputs
          ]
  (hash, header, mtp) <- tipOf node
  let now = fromIntegral header.timestamp + 1
  _ <- rpc node "setmocktime" [Number (fromIntegral now)]
  MempoolHarness
    <$> newIORef
      Model
        { node,
          mpool = emptyPool now 0,
          chain,
          tipHeight = startHeight,
          tipHash = hash,
          mtp,
          now,
          blocks = [],
          jumped = False
        }

tipOf :: Node -> IO (Text, BlockHeader, Int64)
tipOf node = do
  hashV <- rpc node "getbestblockhash" []
  hash <- textOf hashV
  hex <- textOf =<< rpc node "getblockheader" [hashV, Bool False]
  header <- either fail return (runGetS deserialize (fromMaybe (error "hex") (decodeHex hex)))
  verbose <- rpc node "getblockheader" [hashV, Bool True]
  mtpV <- at "mediantime" verbose
  mtp <- maybe (fail "mediantime") return (numberOf mtpV >>= toBoundedInteger)
  return (hash, header, mtp)

getBlock :: Node -> Value -> IO Block
getBlock node hash = do
  hex <- textOf =<< rpc node "getblock" [hash, Number 0]
  either fail return (runGetS deserialize (fromMaybe (error "hex") (decodeHex hex)))

textOf :: Value -> IO Text
textOf (String t) = return t
textOf v = fail ("not text: " <> show v)

numberOf :: Value -> Maybe Scientific
numberOf (Number n) = Just n
numberOf _ = Nothing

satsOf :: Value -> Maybe Int64
satsOf v = numberOf v >>= toBoundedInteger . (* 100000000)

envOf :: Model -> AcceptEnv
envOf m =
  AcceptEnv
    { policy = defaultPolicy,
      network = bchRegTest,
      context = ctxOf m,
      coins = (`Map.lookup` m.chain),
      maxMempool = maxMempoolBytes,
      expiry = defaultMempoolExpiry,
      now = m.now,
      doubleSpendProofs = True
    }

ctxOf :: Model -> ChainContext
ctxOf m =
  ChainContext
    { height = fromIntegral m.tipHeight + 1,
      medianTimePast = fromIntegral m.mtp,
      medianTimeAt = const Nothing
    }

-- | The fee limit of the RPC: 0.1 BCH (@-maxtxfee@).
rpcOptions :: Model -> AcceptOptions
rpcOptions m = (defaultAcceptOptions m.now) {absurdFee = 10000000}

hexOf :: (Serial a) => a -> Text
hexOf = encodeHex . runPutS . serialize

{- The scenarios -}

-- | How a transaction of a step is made: which coins it spends (indices
-- into the coins of the scenario, which wrap around), its outputs, fee,
-- signatures and version.
data TxPlan = TxPlan
  { ins :: ![Int],
    outs :: !Int,
    fee :: !FeePlan,
    dust :: !Bool,
    schnorr :: !Bool,
    version :: !Word32,
    lockDelta :: !(Maybe Int)
  }
  deriving (Eq, Show)

-- | The fee: a rate in satoshis per 1000 bytes and a few satoshis more or
-- less, or one over the fee limit of the RPC.
data FeePlan = FeeRate !Int !Integer | FeeAbsurd
  deriving (Eq, Show)

data Step
  = Send !TxPlan
  | Test !TxPlan
  | -- | a chain of this many transactions, each spending the first output
    -- of the one before, from the coin of the plan
    Chain !Int !TxPlan
  | Mine
  | Invalidate
  | Jump !Int64
  deriving (Eq, Show)

-- | A scenario: how many coins it funds, and its steps.
data Scenario = Scenario {coins :: !Int, steps :: ![Step]}
  deriving (Eq, Show)

genScenario :: Gen Scenario
genScenario = do
  n <- choose (3, 12)
  k <- choose (5, 30)
  Scenario n <$> vectorOf k genStep

genStep :: Gen Step
genStep =
  frequency
    [ (12, Send <$> genPlan),
      (4, Test <$> genPlan),
      (2, Chain <$> frequency [(3, choose (2, 30)), (1, choose (50, 120))] <*> genPlan),
      (3, pure Mine),
      (1, pure Invalidate),
      (2, Jump <$> frequency [(4, choose (1, 600)), (1, elements [3600, 86400, 1209599, 1209601, 1300000])])
    ]

genPlan :: Gen TxPlan
genPlan = do
  ins <- listOf1 (choose (0, 40))
  outs <- frequency [(5, pure 1), (3, pure 2), (1, choose (3, 5))]
  fee <-
    frequency
      [ (8, FeeRate <$> elements [1000, 1001, 2000, 5000, 20000] <*> elements [0, 1, 50]),
        (3, FeeRate <$> elements [999, 1000] <*> elements [-1, -10, 0]),
        (1, pure FeeAbsurd)
      ]
  dust <- frequency [(12, pure False), (1, pure True)]
  schnorr <- elements [False, True]
  version <- frequency [(20, pure 2), (2, pure 1), (1, elements [0, 3])]
  lockDelta <- frequency [(12, pure Nothing), (1, Just <$> choose (-1, 1))]
  return TxPlan {ins = take 3 ins, outs, fee, dust, schnorr, version, lockDelta}

shrinkScenario :: Scenario -> [Scenario]
shrinkScenario s =
  [Scenario s.coins (take k s.steps <> drop (k + 1) s.steps) | k <- [length s.steps - 1, length s.steps - 2 .. 0]]
    <> [Scenario s.coins (take (length s.steps `div` 2) s.steps) | length s.steps > 2]

{- Running a scenario -}

-- | The coins a scenario may spend: those funded at its start, then the
-- outputs of each transaction it made, in order.
type Wallet = [(OutPoint, Utxo)]

-- | A transaction of a plan, spending coins of key 0 and paying key 0.
buildTx :: Model -> Wallet -> TxPlan -> Maybe Tx
buildTx _ [] _ = Nothing
buildTx m wallet p = Just (signed (feeFor (sizeOf (signed (feeFor unsignedSize)))))
  where
    picked = dedupe [wallet !! (i `mod` length wallet) | i <- p.ins]
    dedupe = foldr (\c acc -> if fst c `elem` map fst acc then acc else c : acc) []
    total = sum [toInteger u.output.value | (_, u) <- picked]
    unsignedSize = 10 + 148 * length picked + 34 * (p.outs + 1)
    feeFor size = case p.fee of
      FeeRate r d -> (toInteger size * toInteger r + 999) `div` 1000 + d
      FeeAbsurd -> 10000001
    outputsWith fee =
      let left = max 0 (total - fee - (if p.dust then 545 else 0))
          each = left `div` toInteger p.outs
       in [TxOut (fromInteger each) (p2pkhOf 0) | _ <- [1 .. p.outs]]
            <> [TxOut 545 (p2pkhOf 0) | p.dust]
    lockTime = maybe 0 (\d -> fromIntegral (m.tipHeight + 1 + d)) p.lockDelta
    sequence' = if p.lockDelta == Nothing then 0xffffffff else 0xfffffffe
    signed fee =
      signP2pkh p.schnorr 0 (map snd picked) $
        Tx
          { version = p.version,
            inputs = [TxIn {outpoint = o, script = B.empty, sequence = sequence'} | (o, _) <- picked],
            outputs = outputsWith fee,
            witness = [],
            locktime = lockTime
          }
    sizeOf tx = B.length (runPutS (serialize tx))

-- | The outputs of a transaction as coins, at the height of the next block.
outsOf :: Model -> Tx -> Wallet
outsOf m tx =
  [ (OutPoint (txId tx) (fromIntegral n), Utxo o (fromIntegral m.tipHeight + 1) False)
  | (n, o) <- zip [0 :: Int ..] tx.outputs
  ]

-- | Run a scenario, and give the first step where the two sides differ, as
-- the answers of both, or the same text for both when none does.
runScenario :: IORef Model -> Scenario -> IO Compared
runScenario ref s = do
  -- a block first: the mempool of the scenario starts empty, and the blocks
  -- before it are not the scenario's to invalidate
  modifyIORef' ref (\m -> m {blocks = []})
  r0 <- stepMine ref
  m0 <- readIORef ref
  case fundingCoin m0 of
    Nothing -> fail "the mempool harness has no mature coin left"
    Just coin -> do
      let n = s.coins
          v = coin.utxo.output.value `div` fromIntegral (n + 1)
          fan =
            signP2pkh True 0 [coin.utxo] $
              Tx 2 [TxIn coin.outpoint B.empty 0xffffffff] (replicate n (TxOut v (p2pkhOf 0))) [] 0
      r1 <- stepSend ref fan
      r2 <- stepMine ref
      m1 <- readIORef ref
      let wallet0 = take n (outsOfAt (m1.tipHeight) fan)
      results <- go wallet0 (zip [1 :: Int ..] s.steps) [r0, r1, r2]
      return (verdictOf results)
  where
    go _ [] acc = return (reverse acc)
    go w ((i, st) : rest) acc = do
      (w', out) <- runStep ref w st
      let tagged = (\(a, b) -> ("step " <> T.pack (show i) <> " " <> a, "step " <> T.pack (show i) <> " " <> b)) out
      if fst tagged /= snd tagged then return (reverse (tagged : acc)) else go w' rest (tagged : acc)
    verdictOf results = case [(a, b) | (a, b) <- results, a /= b] of
      (a, b) : _ -> Compared {node = a, library = b, excluded = Nothing, raw = ""}
      [] -> Compared {node = "", library = "", excluded = Nothing, raw = ""}
    outsOfAt h tx =
      [ (OutPoint (txId tx) (fromIntegral k), Utxo o (fromIntegral h) False) | (k, o) <- zip [0 :: Int ..] tx.outputs
      ]

data Coin = Coin {outpoint :: !OutPoint, utxo :: !Utxo}

-- | A mature coinbase of key 0 that the model holds unspent, the oldest.
fundingCoin :: Model -> Maybe Coin
fundingCoin m =
  case [ Coin o u
       | (o, u) <- Map.toAscList m.chain,
         u.coinbase,
         fromIntegral u.height + 100 <= m.tipHeight,
         u.output.value > 100000,
         u.output.script == p2pkhOf 0
       ] of
    c : _ -> Just c
    [] -> Nothing

-- | One step: its answers (node, library), after the state is compared.
runStep :: IORef Model -> Wallet -> Step -> IO (Wallet, (Text, Text))
runStep ref w = \case
  Send p -> withTx p $ \tx -> stepSend ref tx
  Test p -> withTx p $ \tx -> stepTest ref tx
  Chain k p -> do
    m <- readIORef ref
    case buildTx m w p of
      Nothing -> return (w, ("", ""))
      Just first -> do
        let chainOf 0 _ acc = reverse acc
            chainOf j tx acc =
              let next = case outsOf m tx of
                    c : _ -> buildTx m [c] p {ins = [0], outs = 1, dust = False}
                    [] -> Nothing
               in maybe (reverse (tx : acc)) (\t -> chainOf (j - 1 :: Int) t (tx : acc)) next
            txs = chainOf k first []
        rs <- forM txs (stepSend ref)
        return (w <> concatMap (outsOf m) txs, firstDiff rs)
  Mine -> (,) w <$> stepMine ref
  Invalidate -> (,) w <$> stepInvalidate ref
  Jump d -> do
    m <- readIORef ref
    _ <- rpc m.node "setmocktime" [Number (fromIntegral (m.now + d))]
    writeIORef ref m {now = m.now + d, jumped = m.jumped || d > 60}
    (,) w <$> compareState ref
  where
    withTx p f = do
      m <- readIORef ref
      case buildTx m w p of
        Nothing -> return (w, ("", ""))
        Just tx -> do
          r <- f tx
          return (w <> outsOf m tx, r)
    firstDiff rs = case [(a, b) | (a, b) <- rs, a /= b] of
      d : _ -> d
      [] -> ("", "")

-- | Send a transaction to both (@sendrawtransaction@ and the library's
-- 'acceptToMemoryPool' with the fee limit of the RPC); the answers, then
-- the state.
stepSend :: IORef Model -> Tx -> IO (Text, Text)
stepSend ref tx = do
  m <- readIORef ref
  theirs <- try (rpc m.node "sendrawtransaction" [String (hexOf tx)])
  let txid = txId tx
      inChain = any (\n -> Map.member (OutPoint txid n) m.chain) [0 .. fromIntegral (length tx.outputs) - 1]
      (ours, pool')
        | inChain = ("transaction already in block chain", m.mpool)
        | member txid m.mpool = ("ok", m.mpool)
        | otherwise =
            let res = acceptToMemoryPool (envOf m) (rpcOptions m) tx m.mpool
             in (either sendMessage (const "ok") res.outcome, res.pool)
  writeIORef ref m {mpool = pool'}
  let nodeV = either rpcMessage (const "ok") theirs
  stateDiff ref ("send " <> nodeV, "send " <> ours)

-- | @testmempoolaccept@ on both.
stepTest :: IORef Model -> Tx -> IO (Text, Text)
stepTest ref tx = do
  m <- readIORef ref
  answer <- rpc m.node "testmempoolaccept" [Array (V.singleton (String (hexOf tx)))]
  theirs <- case answer of
    Array a | Just r <- a V.!? 0 -> do
      allowed <- at "allowed" r
      case allowed of
        Bool True -> return "ok"
        _ -> textAt "reject-reason" r
    _ -> fail "testmempoolaccept"
  let res = acceptToMemoryPool (envOf m) (rpcOptions m) {testAccept = True} tx m.mpool
      ours = case res.outcome of
        Right _ -> "ok"
        Left r -> case r.reason of
          TxMissingInputs _ -> "missing-inputs"
          e -> T.pack (show (rejectionCodeNumber r.code)) <> ": " <> rejectReason e
  writeIORef ref m {mpool = res.pool}
  stateDiff ref ("test " <> theirs, "test " <> ours)

-- | The answers of a step, or the difference of the state after it.
stateDiff :: IORef Model -> (Text, Text) -> IO (Text, Text)
stateDiff ref (a, b)
  | a /= b = return (a, b)
  | otherwise = do
      (sa, sb) <- compareState ref
      return (if sa /= sb then (sa, sb) else (a, b))

sendMessage :: Rejection -> Text
sendMessage r = case r.reason of
  TxMissingInputs _ -> "Missing inputs"
  e -> rejectReason e <> " (code " <> T.pack (show (rejectionCodeNumber r.code)) <> ")"

-- | The message of an error of @sendrawtransaction@, without the debug part
-- that the node adds after a comma.
rpcMessage :: RpcError -> Text
rpcMessage (RpcError _ v) = case v of
  Object o -> case KM.lookup "message" o of
    Just (String s) -> dropDebug s
    _ -> T.pack (show v)
  _ -> T.pack (show v)
  where
    dropDebug s =
      let (body, code) = T.breakOnEnd " (code " s
       in if T.null body
            then s
            else fst (T.breakOn ", " (T.dropEnd 7 body)) <> " (code " <> code

-- | The node mines a block; the model takes it out of its pool.
stepMine :: IORef Model -> IO (Text, Text)
stepMine ref = do
  m <- readIORef ref
  mined <- try (rpc m.node "generatetoaddress" [Number 1, String addrOf0])
  hashes <- case mined of
    Right v -> return v
    Left (e :: RpcError) -> do
      logLines <- nodeLogTail m.node 30
      fail ("the node mined no block: " <> show e <> "\n" <> logLines)
  hash <- case hashes of
    Array a | Just (String h) <- a V.!? 0 -> return h
    other -> fail ("generatetoaddress: " <> show other)
  blk <- getBlock m.node (String hash)
  (_, _, mtp) <- tipOf m.node
  let h = m.tipHeight + 1
      spent =
        [ (i.outpoint, u) | t <- blk.txs, not (isCoinbase t), i <- t.inputs, Just u <- [Map.lookup i.outpoint m.chain]
        ]
      inBlock = Map.fromList [(i.outpoint, ()) | t <- blk.txs, i <- t.inputs]
      chain1 = foldl (flip Map.delete) m.chain (map fst spent)
      chain2 =
        foldl
          (\c (t, n, o) -> Map.insert (OutPoint (txId t) n) (Utxo o (fromIntegral h) (isCoinbase t)) c)
          chain1
          [ (t, fromIntegral n, o)
          | t <- blk.txs,
            (n, o) <- zip [0 :: Int ..] t.outputs,
            not (Map.member (OutPoint (txId t) (fromIntegral n)) inBlock)
          ]
      (_, pool') = removeForBlock m.now blk.txs m.mpool
  writeIORef
    ref
    m {mpool = pool', chain = chain2, tipHeight = h, tipHash = hash, mtp, blocks = (hash, blk, spent) : m.blocks}
  stateDiff ref ("mine", "mine")

-- | The node invalidates the last block of the scenario; the model
-- disconnects it and takes its transactions back, as the node does.
stepInvalidate :: IORef Model -> IO (Text, Text)
stepInvalidate ref = do
  m <- readIORef ref
  case m.blocks of
    [] -> return ("", "")
    -- the block that funded the scenario stays
    [_] -> return ("", "")
    (hash, blk, spent) : rest -> do
      _ <- rpc m.node "invalidateblock" [String hash]
      (tipHash, _, mtp) <- tipOf m.node
      let created = [OutPoint (txId t) (fromIntegral n) | t <- blk.txs, (n, _) <- zip [0 :: Int ..] t.outputs]
          chain' = foldl (\c (o, u) -> Map.insert o u c) (foldl (flip Map.delete) m.chain created) spent
          m' = m {chain = chain', tipHeight = m.tipHeight - 1, tipHash, mtp, blocks = rest}
          d0 = emptyDisconnected (defaultMaxDisconnectedUsage maxMempoolBytes)
          (d1, _, cleared) = importMempool m.now 0 m.mpool d0
          (d2, _, cleared') = addForBlock m.now blk.txs cleared d1
          (_, _, back) = updateMempoolForReorg (envOf m') True d2 cleared'
      -- the clock moves past the time of the block invalidated on both:
      -- the next block mined would otherwise be the very block
      -- invalidated (its time the later of the clock and the median time
      -- past), which the node refuses for good
      let later = max (m.now + 1) (fromIntegral blk.header.timestamp + 1)
      _ <- rpc m.node "setmocktime" [Number (fromIntegral later)]
      writeIORef ref m' {mpool = back, now = later}
      stateDiff ref ("invalidate", "invalidate")

-- | What the node shows of its mempool, against the model, each as text:
-- equal texts when the two agree.
compareState :: IORef Model -> IO (Text, Text)
compareState ref = do
  m0 <- readIORef ref
  let node = m0.node
  raw <- rpc node "getrawmempool" [Bool True]
  theirs <- case raw of
    Object o -> forM (KM.toList o) $ \(k, e) -> do
      size <- at "size" e
      time <- at "time" e
      fees <- at "fees" e
      base <- at "base" fees
      modified <- at "modified" fees
      depends <- at "depends" e
      spentby <- at "spentby" e
      return
        ( Key.toText k,
          ( numberOf size >>= toBoundedInteger :: Maybe Int,
            numberOf time >>= toBoundedInteger :: Maybe Int64,
            satsOf base,
            satsOf modified,
            sort (textsOf depends),
            sort (textsOf spentby)
          )
        )
    _ -> fail "getrawmempool"
  let ours =
        [ ( txIdText e.txid,
            ( Just e.size,
              Just e.time,
              Just e.fee,
              Just (modifiedFee e),
              sort (map (txIdText . (.txid)) (parentsOf e m0.mpool)),
              sort (map (txIdText . (.txid)) (childrenOf e m0.mpool))
            )
          )
        | e <- entriesInOrder m0.mpool
        ]
  info <- rpc node "getmempoolinfo" []
  let (minRate, pool1) = getMinFee m0.now maxMempoolBytes m0.mpool
  let int n = n >>= toBoundedInteger :: Maybe Int
  infoTheirs <- forM ["size", "bytes", "usage"] $ \k -> int . numberOf <$> at k info
  minfee <- satsOf <$> at "mempoolminfee" info
  list <- rpc node "getdsprooflist" [Number 2, Bool (not m0.jumped)]
  proofsTheirs <- forM (arrayOf list) $ \p -> do
    i <- at "dspid" p >>= textOf
    t <- at "txid" p
    return (i, case t of String s -> Just s; _ -> Nothing)
  let proofsOurs = [(dspText d.dspId, txIdText <$> h) | (d, h) <- listDoubleSpendProofs (not m0.jumped) pool1]
  modifyIORef' ref (\m -> m {mpool = pool1})
  let showPart :: (Show a) => Text -> a -> Text
      showPart name x = name <> " " <> T.pack (show x)
      parts =
        [ ( showPart "getrawmempool" (sortOn fst theirs),
            showPart "getrawmempool" (sortOn fst ours)
          ),
          ( showPart "getmempoolinfo" (infoTheirs, minfee),
            showPart
              "getmempoolinfo"
              ( map
                  Just
                  [ poolSize pool1,
                    totalTxSize pool1,
                    dynamicMemoryUsage pool1
                  ],
                Just (max minRate 1000)
              )
          ),
          (showPart "getdsprooflist" (sort proofsTheirs), showPart "getdsprooflist" (sort proofsOurs))
        ]
  return $ case [p | p@(a, b) <- parts, a /= b] of
    (a, b) : _ -> (T.take 3000 a, T.take 3000 b)
    [] -> ("", "")

textsOf :: Value -> [Text]
textsOf v = [s | String s <- arrayOf v]

arrayOf :: Value -> [Value]
arrayOf (Array a) = V.toList a
arrayOf _ = []

txIdText :: (Show a) => a -> Text
txIdText = T.filter (/= '"') . T.pack . show

dspText :: DspId -> Text
dspText (DspId h) = encodeHex (B.reverse (runPutS (serialize h)))

{- The target -}

-- | The mempool of Bitcoin Cash Node, a scenario a case.
mempoolTarget :: MempoolHarness -> Target Scenario
mempoolTarget (MempoolHarness ref) =
  Target
    { name = "Bitcoin Cash Node, the mempool step by step",
      generate = genScenario,
      shrinkCase = shrinkScenario,
      evaluate = \ss -> foldM (\acc s -> (\c -> acc <> [c]) <$> runScenario ref s) [] ss,
      describeCase = T.take 6000 . T.pack . show
    }
