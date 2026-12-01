{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The mempool of the library against the mempool of a real Bitcoin Cash
-- Node 29.2.0 on regtest ("BitcoinCashNode"), step by step.
--
-- The node mines blocks to key 0 and its clock is fixed (@setmocktime@).
-- The library keeps a model: its own pool, the coins of the chain, the tip
-- and the time. Each step gives both the same input: a transaction to
-- @sendrawtransaction@ or @testmempoolaccept@ (the library's
-- 'acceptToMemoryPool' with the RPC's fee limit of 0.1 BCH), a block mined
-- by the node (the library's 'removeForBlock'), a block invalidated (the
-- library's reorganisation: 'importMempool', 'addForBlock',
-- 'updateMempoolForReorg'), or a jump of the clock. After each step the two
-- must agree on:
--
-- * the verdict and the reject reason and code;
-- * @getrawmempool true@: the transactions with their size, time, fees,
--   parents and children;
-- * @getmempoolinfo@: count, bytes, memory (@usage@), limit, and the
--   minimum fee rate;
-- * @getblocktemplate@: the transactions in order;
-- * @getdsprooflist@ and @getdsproof@: the double-spend proofs the node
--   made, with their transactions and their bytes.
--
-- Orphan proofs are compared only until the clock jumps: the node expires
-- them from a task that runs every minute of real time, so after a jump
-- they may go at any moment.
module Haskoin.Validation.BitcoinCashNode.MempoolNodeSpec (spec) where

import BitcoinCashNode
import Control.Exception (try)
import Control.Monad (forM, forM_)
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
import Data.Word (Word32, Word64)
import Haskoin.Address (addrToText, p2pkhAddr)
import Haskoin.Block.Common (Block (..), BlockHeader (..))
import Haskoin.Crypto.Hash (addressHash)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Script.CashToken (TokenData (..), encodeTokenPrefix)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCashNode.Mempool.Accept hiding (Accepted (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof (DoubleSpendProof (..), DspId (..), encodeProof)
import Haskoin.Validation.BitcoinCashNode.Mempool.Pool
import Haskoin.Validation.BitcoinCashNode.Policy (defaultPolicy)
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec (p2pkhOf, pubOf, signP2pkh)
import Haskoin.Validation.BitcoinCashNode.Transaction
  ( TxError (..),
    contextualCheckTransaction,
    isCoinbase,
    rejectReason,
    txId,
    txIdKey,
  )
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import Test.Hspec

-- | The library's side of a node.
data Model = Model
  { node :: !Node,
    mpool :: !Pool,
    chain :: !(Map.Map OutPoint Utxo),
    tipHeight :: !Int,
    tipHash :: !Text,
    mtp :: !Int64,
    now :: !Int64,
    maxMempool :: !Int,
    -- | the blocks mined, with the coins each spent, for invalidation
    blocks :: ![(Text, Block, [(OutPoint, Utxo)])],
    -- | the clock has jumped: orphan proofs may expire at any moment
    jumped :: !Bool,
    -- | the coins of the scenario, by name
    named :: !(Map.Map String (OutPoint, Utxo)),
    -- | the steps compared
    steps :: !Int
  }

spec :: Spec
spec = do
  describe "against Bitcoin Cash Node on regtest, the mempool" $
    aroundNodeWith ["-allowunconnectedmining=1"] (setup 1000000 5) relayScenario
  describe "against Bitcoin Cash Node on regtest, a full mempool" $
    aroundNodeWith ["-allowunconnectedmining=1", "-maxmempool=1"] (setup 1000000 1) fullScenario

hexOf :: (Serial a) => a -> Text
hexOf = encodeHex . runPutS . serialize

addrOf0 :: Text
addrOf0 = fromMaybe (error "address") (addrToText bchRegTest (p2pkhAddr (addressHash (pubOf 0))))

-- | Mine 130 blocks to key 0, fix the clock, and read the chain.
setup :: Int -> Int -> Node -> IO (IORef Model)
setup _ maxMb node = do
  _ <- rpc node "generatetoaddress" [Number 130, String addrOf0]
  hashes <- forM [1 .. 130 :: Int] $ \h -> rpc node "getblockhash" [Number (fromIntegral h)]
  blks <- mapM (getBlock node) hashes
  let chain =
        Map.fromList
          [ (OutPoint (txId t) (fromIntegral n), Utxo o (fromIntegral h) (isCoinbase t))
          | (h, b) <- zip [1 :: Int ..] blks,
            t <- b.txs,
            (n, o) <- zip [0 :: Int ..] t.outputs
          ]
  (hash, header, mtp) <- tipOf node
  let now = fromIntegral header.timestamp + 1
  _ <- rpc node "setmocktime" [Number (fromIntegral now)]
  newIORef
    Model
      { node,
        mpool = emptyPool now 0,
        chain,
        tipHeight = 130,
        tipHash = hash,
        mtp,
        now,
        maxMempool = maxMb * 1000000,
        blocks = [],
        jumped = False,
        named = Map.empty,
        steps = 0
      }

getBlock :: Node -> Value -> IO Block
getBlock node hash = do
  hex <- textOf =<< rpc node "getblock" [hash, Number 0]
  either fail return (runGetS deserialize (fromMaybe (error "hex") (decodeHex hex)))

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
      maxMempool = m.maxMempool,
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

-- | The RPCs' fee limit: 0.1 BCH (@-maxtxfee@).
rpcOptions :: Model -> AcceptOptions
rpcOptions m = (defaultAcceptOptions m.now) {absurdFee = 10000000}

-- | Send a transaction to both: the node's @sendrawtransaction@ and the
-- library's model of it (@BroadcastTransaction@). Both answers must be the
-- same: the transaction id, or the reason and code of the error.
send :: IORef Model -> Tx -> IO ()
send ref tx = do
  m <- readIORef ref
  theirs <- try (rpc m.node "sendrawtransaction" [String (hexOf tx)])
  let txid = txId tx
      inChain = any (\n -> Map.member (OutPoint txid n) m.chain) [0 .. fromIntegral (length tx.outputs) - 1]
      (ours, pool')
        | inChain = (Left "transaction already in block chain", m.mpool)
        | member txid m.mpool = (Right (), m.mpool)
        | otherwise =
            let res = acceptToMemoryPool (envOf m) (rpcOptions m) tx m.mpool
             in (either (Left . sendMessage) (const (Right ())) res.outcome, res.pool)
  writeIORef ref m {mpool = pool', steps = m.steps + 1}
  either (Left . rpcMessage) (const (Right ())) theirs `shouldBe` ours

-- | The message of @sendrawtransaction@ for a refusal, without the debug
-- part that the node adds after a comma.
sendMessage :: Rejection -> Text
sendMessage r = case r.reason of
  TxMissingInputs _ -> "Missing inputs"
  e -> rejectReason e <> " (code " <> T.pack (show (rejectionCodeNumber r.code)) <> ")"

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

-- | @testmempoolaccept@ on both.
testAccept :: IORef Model -> Tx -> IO ()
testAccept ref tx = do
  m <- readIORef ref
  answer <- rpc m.node "testmempoolaccept" [Array (V.singleton (String (hexOf tx)))]
  theirs <- case answer of
    Array a | Just r <- a V.!? 0 -> do
      allowed <- at "allowed" r
      case allowed of
        Bool True -> return Nothing
        _ -> Just <$> textAt "reject-reason" r
    _ -> fail "testmempoolaccept"
  let res = acceptToMemoryPool (envOf m) (rpcOptions m) {testAccept = True} tx m.mpool
      ours = case res.outcome of
        Right _ -> Nothing
        Left r -> Just $ case r.reason of
          TxMissingInputs _ -> "missing-inputs"
          e -> T.pack (show (rejectionCodeNumber r.code)) <> ": " <> rejectReason e
  writeIORef ref m {mpool = res.pool, steps = m.steps + 1}
  theirs `shouldBe` ours

-- | Compare everything the node shows of its mempool with the model.
compareState :: IORef Model -> IO ()
compareState ref = do
  m0 <- readIORef ref
  let node = m0.node
  -- getrawmempool true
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
  sortOn fst theirs `shouldBe` sortOn fst ours
  -- getmempoolinfo, which decays the rolling minimum fee
  info <- rpc node "getmempoolinfo" []
  let (minRate, pool1) = getMinFee m0.now m0.maxMempool m0.mpool
  infoTheirs <- forM ["size", "bytes", "usage", "maxmempool"] $ \k ->
    (numberOf <$> at k info) >>= \n ->
      return
        (n >>= toBoundedInteger :: Maybe Int)
  minfee <- satsOf <$> at "mempoolminfee" info
  (infoTheirs, minfee)
    `shouldBe` ( map Just [poolSize pool1, totalTxSize pool1, dynamicMemoryUsage pool1, m0.maxMempool],
                 Just (max minRate 1000)
               )
  -- getblocktemplate: the node keeps a template for five seconds of its
  -- clock while the tip stays, so both clocks move six seconds first
  setTime ref (m0.now + 6)
  template <- rpc node "getblocktemplate" []
  txs <- at "transactions" template
  templateTheirs <- forM (arrayOf txs) $ \t -> at "txid" t >>= textOf
  let final tx = either (const False) (const True) (contextualCheckTransaction (ctxOf m0) tx)
      picked = sortOn (txIdKey . (.txid)) (blockTemplate defaultTemplateOptions final pool1)
  templateTheirs `shouldBe` map (txIdText . (.txid)) picked
  -- double-spend proofs
  list <- rpc node "getdsprooflist" [Number 2, Bool (not m0.jumped)]
  proofsTheirs <- forM (arrayOf list) $ \p -> do
    i <- at "dspid" p >>= textOf
    t <- at "txid" p
    return (i, case t of String s -> Just s; _ -> Nothing)
  let proofsOurs =
        [ (dspText d.dspId, txIdText <$> h)
        | (d, h) <- listDoubleSpendProofs (not m0.jumped) pool1
        ]
  sort proofsTheirs `shouldBe` sort proofsOurs
  forM_ (listDoubleSpendProofs False pool1) $ \(d, _) -> do
    p <- rpc node "getdsproof" [String (dspText d.dspId), Number 1]
    hex <- at "hex" p >>= textOf
    hex `shouldBe` encodeHex (encodeProof d)
  modifyIORef' ref (\m -> m {mpool = pool1, steps = m.steps + 1})

textsOf :: Value -> [Text]
textsOf v = [s | String s <- arrayOf v]

arrayOf :: Value -> [Value]
arrayOf (Array a) = V.toList a
arrayOf _ = []

txIdText :: (Show a) => a -> Text
txIdText = T.filter (/= '"') . T.pack . show

dspText :: DspId -> Text
dspText (DspId h) = encodeHex (B.reverse (runPutS (serialize h)))

-- | The node mines one block; the model takes it out of its pool and
-- updates its chain.
mine :: IORef Model -> IO ()
mine ref = do
  m <- readIORef ref
  [String hash] <- arrayOf <$> rpc m.node "generatetoaddress" [Number 1, String addrOf0]
  blk <- getBlock m.node (String hash)
  (_, _, mtp) <- tipOf m.node
  let h = m.tipHeight + 1
      spent =
        [ (i.outpoint, u)
        | t <- blk.txs,
          not (isCoinbase t),
          i <- t.inputs,
          Just u <-
            [Map.lookup i.outpoint m.chain]
        ]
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
      inBlock = Map.fromList [(i.outpoint, ()) | t <- blk.txs, i <- t.inputs]
      (_, pool') = removeForBlock m.now blk.txs m.mpool
  writeIORef
    ref
    m
      { mpool = pool',
        chain = chain2,
        tipHeight = h,
        tipHash = hash,
        mtp,
        blocks =
          (hash, blk, spent) : m.blocks
      }

-- | The node invalidates its tip; the model disconnects the block and takes
-- its transactions and its pool back, as the node does.
invalidate :: IORef Model -> IO ()
invalidate ref = do
  m <- readIORef ref
  case m.blocks of
    [] -> fail "no block to invalidate"
    (hash, blk, spent) : rest -> do
      _ <- rpc m.node "invalidateblock" [String hash]
      (tipHash, _, mtp) <- tipOf m.node
      let created = [OutPoint (txId t) (fromIntegral n) | t <- blk.txs, (n, _) <- zip [0 :: Int ..] t.outputs]
          chain' = foldl (\c (o, u) -> Map.insert o u c) (foldl (flip Map.delete) m.chain created) spent
          m' = m {chain = chain', tipHeight = m.tipHeight - 1, tipHash, mtp, blocks = rest}
          d0 = emptyDisconnected (defaultMaxDisconnectedUsage m.maxMempool)
          (d1, _, cleared) = importMempool m.now 0 m.mpool d0
          (d2, _, cleared') = addForBlock m.now blk.txs cleared d1
          (_, _, back) = updateMempoolForReorg (envOf m') True d2 cleared'
      writeIORef ref m' {mpool = back}

-- | Move the clock of both.
setTime :: IORef Model -> Int64 -> IO ()
setTime ref t = do
  m <- readIORef ref
  _ <- rpc m.node "setmocktime" [Number (fromIntegral t)]
  writeIORef ref m {now = t, jumped = m.jumped || t > m.now + 60}

-- | A coin of the chain: the coinbase of block n.
coinbaseCoin :: Model -> Int -> (OutPoint, Utxo)
coinbaseCoin m n =
  case [(o, u) | (o, u) <- Map.toList m.chain, u.coinbase, u.height == fromIntegral n] of
    c : _ -> c
    [] -> error "coinbase"

-- | A transaction of version 2 spending these coins of key 0, with these
-- outputs, signed (Schnorr or ECDSA).
spend :: Bool -> [(OutPoint, Utxo)] -> [TxOut] -> Tx
spend = spendV 2

-- | The same with a version.
spendV :: Word32 -> Bool -> [(OutPoint, Utxo)] -> [TxOut] -> Tx
spendV v schnorr ins outs =
  signP2pkh schnorr 0 (map snd ins) $
    Tx
      { version = v,
        inputs = [TxIn {outpoint = o, script = B.empty, sequence = 0xffffffff} | (o, _) <- ins],
        outputs = outs,
        witness = [],
        locktime = 0
      }

-- | The outputs of a transaction as coins of the mempool.
outsOf :: Model -> Tx -> [(OutPoint, Utxo)]
outsOf m tx =
  [ (OutPoint (txId tx) (fromIntegral n), Utxo o (fromIntegral m.tipHeight + 1) False)
  | (n, o) <-
      zip
        [0 :: Int ..]
        tx.outputs
  ]

p2pkh :: Word64 -> TxOut
p2pkh v = TxOut v (p2pkhOf 0)

-- | A step: run it, then compare the state.
step :: String -> (IORef Model -> IO ()) -> SpecWith (IORef Model)
step name f = it name $ \ref -> f ref >> compareState ref

relayScenario :: SpecWith (IORef Model)
relayScenario = do
  step "starts empty" (const (return ()))
  step "takes a payment" $ \ref -> do
    m <- readIORef ref
    let tx = spend True [coinbaseCoin m 1] [p2pkh 2000000000, p2pkh 2999990000]
    send ref tx
    modifyIORef'
      ref
      ( \x ->
          x
            { named =
                Map.insert
                  "a"
                  (head' (outsOf m tx))
                  ( Map.insert
                      "a1"
                      (outsOf m tx !! 1)
                      x.named
                  )
            }
      )
  step "takes a chain of 60 unconfirmed transactions" $ \ref -> do
    m <- readIORef ref
    let start = m.named Map.! "a1"
        go _ 0 = return ()
        go (o, u) (n :: Int) = do
          let tx = spend (odd n) [(o, u)] [p2pkh (u.output.value - 1000)]
          send ref tx
          go (head' (outsOf m tx)) (n - 1)
    go start 60
  step "refuses a double spend and makes a proof of it" $ \ref -> do
    m <- readIORef ref
    let ds = spend False [coinbaseCoin m 1] [p2pkh 4999990000]
    testAccept ref ds
    send ref ds
  step "refuses another double spend, with no second proof" $ \ref -> do
    m <- readIORef ref
    send ref (spend True [coinbaseCoin m 1] [p2pkh 4999980000])
  step "refuses a fee under the minimum relay fee" $ \ref -> do
    m <- readIORef ref
    let tx = spend True [coinbaseCoin m 2] [p2pkh 4999999900]
    testAccept ref tx
    send ref tx
  step "refuses a fee over the limit of the RPC" $ \ref -> do
    m <- readIORef ref
    let tx = spend True [coinbaseCoin m 2] [p2pkh 4000000000]
    testAccept ref tx
    send ref tx
  step "calls a transaction with an unknown input an orphan" $ \ref -> do
    m <- readIORef ref
    let fake = (OutPoint (txId (spend True [coinbaseCoin m 3] [p2pkh 1])) 5, snd (coinbaseCoin m 3))
        tx = spend True [fake] [p2pkh 1000000]
    testAccept ref tx
    send ref tx
  step "refuses what is not standard: dust and version" $ \ref -> do
    m <- readIORef ref
    testAccept ref (spend True [coinbaseCoin m 4] [p2pkh 100, p2pkh 4999900000])
    testAccept ref (spendV 3 True [coinbaseCoin m 4] [p2pkh 4999900000])
  step "takes tokens: a genesis and a spend of it" $ \ref -> do
    m <- readIORef ref
    let (op, u) = coinbaseCoin m 5
        tok = TokenData {category = op.hash, amount = 1000000, nft = Nothing}
        prefix = fromMaybe (error "prefix") (encodeTokenPrefix tok)
        genesis = spend True [(op, u)] [TxOut 100000 (prefix <> p2pkhOf 0), p2pkh 4999890000]
        tok' = tok {amount = 999999}
        prefix' = fromMaybe (error "prefix") (encodeTokenPrefix tok')
        moved = spend False [head' (outsOf m genesis)] [TxOut 99000 (prefix' <> p2pkhOf 0)]
    send ref genesis
    send ref moved
    modifyIORef' ref (\x -> x {named = Map.insert "token" (head' (outsOf m genesis)) x.named})
  step "refuses a double spend of a coin with tokens, with a proof" $ \ref -> do
    m <- readIORef ref
    let (op, u) = m.named Map.! "token"
        tok = TokenData {category = (fst (coinbaseCoin m 5)).hash, amount = 1000000, nft = Nothing}
        prefix = fromMaybe (error "prefix") (encodeTokenPrefix tok)
    send ref (spend True [(op, u)] [TxOut 98000 (prefix <> p2pkhOf 0)])
  step "gives txn-already-in-mempool to testmempoolaccept" $ \ref -> do
    m <- readIORef ref
    case entriesInOrder m.mpool of
      e : _ -> testAccept ref e.tx
      [] -> fail "empty pool"
  step "mines a block, which empties the pool and orphans the proofs" mine
  step "says txn-already-known for a mined transaction" $ \ref -> do
    m <- readIORef ref
    case m.blocks of
      (_, blk, _) : _ -> do
        let unspent t = any (\n -> Map.member (OutPoint (txId t) n) m.chain) [0 .. fromIntegral (length t.outputs) - 1]
            spentOut t =
              not
                ( all
                    (\n -> Map.member (OutPoint (txId t) n) m.chain)
                    [ 0
                      .. fromIntegral
                        (length t.outputs)
                        - 1
                    ]
                )
        case filter (\t -> not (isCoinbase t) && unspent t) blk.txs of
          t : _ -> testAccept ref t >> send ref t
          [] -> fail "no transaction with an unspent output"
        case filter (\t -> not (isCoinbase t) && not (unspent t) && spentOut t) blk.txs of
          t : _ -> testAccept ref t >> send ref t
          [] -> return ()
      [] -> fail "no block"
  step "takes a new chain on the mined coins" $ \ref -> do
    m <- readIORef ref
    let tx = spend True [coinbaseCoin m 6] [p2pkh 2500000000, p2pkh 2499990000]
        child = spend False [head' (outsOf m tx)] [p2pkh 2499980000]
    send ref tx
    send ref child
  step "puts the transactions of an invalidated block back" invalidate
  step "mines again, a second later" $ \ref -> do
    m <- readIORef ref
    setTime ref (m.now + 1)
    mine ref
  step "invalidates again" invalidate
  step "double spends a transaction of the pool again, after the reorganisation" $ \ref -> do
    m <- readIORef ref
    send ref (spend False [coinbaseCoin m 6] [p2pkh 4999970000])
  step "expires everything two weeks later" $ \ref -> do
    m <- readIORef ref
    setTime ref (m.now + defaultMempoolExpiry + 1)
    m' <- readIORef ref
    send ref (spend True [coinbaseCoin m' 7] [p2pkh 4999990000])
  it "compared every step" $ \ref -> do
    m <- readIORef ref
    m.steps `shouldSatisfy` (> 30)

fullScenario :: SpecWith (IORef Model)
fullScenario = do
  step "starts empty" (const (return ()))
  let fanOut m n fee =
        spend (odd n) [coinbaseCoin m n] (replicate 2800 (p2pkh 1000) <> [p2pkh (5000000000 - 2800000 - fee)])
  step "fills the pool to its limit" $ \ref -> do
    m <- readIORef ref
    forM_ [1 .. 7] $ \n -> send ref (fanOut m n (fromIntegral (100000 + 10000 * n)))
  step "evicts the lowest fee rate when full" $ \ref -> do
    m <- readIORef ref
    send ref (fanOut m 8 200000)
  step "refuses a fee under the rolling minimum" $ \ref -> do
    m <- readIORef ref
    let tx = fanOut m 9 100000
    testAccept ref tx
    send ref tx
  step "refuses a transaction that would be evicted at once" $ \ref -> do
    m <- readIORef ref
    send ref (fanOut m 10 135000)
  step "mines, and lets the minimum decay" mine
  step "halves the minimum fee after three hours of a small pool" $ \ref -> do
    m <- readIORef ref
    setTime ref (m.now + 3 * 3600)
  step "takes a fee under the old minimum later" $ \ref -> do
    m <- readIORef ref
    setTime ref (m.now + 12 * 3600)
    m' <- readIORef ref
    send ref (fanOut m' 11 50000)

head' :: [a] -> a
head' xs = case xs of
  x : _ -> x
  [] -> error "empty"
