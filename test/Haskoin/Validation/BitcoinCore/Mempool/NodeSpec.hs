{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The relay rules that need a mempool, against a regtest node of Bitcoin
-- Core 32.1: scenarios of transactions and packages sent to the node and,
-- in the same order, to the library over the model pool of
-- "Haskoin.Validation.BitcoinCore.Mempool.ReferencePool". After each step
-- the answers are compared (@sendrawtransaction@, @testmempoolaccept@,
-- @submitpackage@: verdicts, reject strings and their details, sizes,
-- fees, fee rates), then the two pools (@getrawmempool@,
-- @getmempoolentry@).
--
-- Every scenario starts on an empty pool: it mines a block, which takes
-- what the pool held and matures one more coinbase, the coin it spends.
-- Every coin is locked by P2SH to @OP_TRUE@, so no script decides a case.
module Haskoin.Validation.BitcoinCore.Mempool.NodeSpec (spec) where

import BitcoinCore
import Control.Exception (try)
import Control.Lens ((^?))
import Control.Monad (forM, forM_)
import Data.Aeson (Value (..))
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Aeson.Lens (key, values, _Array, _Bool, _Integer, _Number, _String)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Foldable (toList)
import Data.IORef
import Data.Int (Int64)
import Data.List (sort)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust)
import Data.Scientific (Scientific)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Vector qualified as V
import Data.Word (Word32, Word64)
import Haskoin.Block.Common
import Haskoin.Transaction.Common
import Haskoin.Util (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCore.CoreSpec (anyoneScript, anyoneSig, subsidy)
import Haskoin.Validation.BitcoinCore.Mempool.Accept
import Haskoin.Validation.BitcoinCore.Mempool.Feerate
import Haskoin.Validation.BitcoinCore.Mempool.Interface
import Haskoin.Validation.BitcoinCore.Mempool.Packages
import Haskoin.Validation.BitcoinCore.Mempool.ReferencePool
import Haskoin.Validation.BitcoinCore.Mempool.Reorg
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common
import Test.Hspec

-- | The chain as the node has it, and the model pool.
data World = World
  { node :: !Node,
    tip :: !Word32,
    hashes :: !(Map.Map Word32 BlockHash),
    mtps :: !(Map.Map Word32 Word32),
    coinbases :: !(Map.Map Word32 TxHash),
    pool :: !RefPool,
    -- | the blocks mined by the tests, for the time of the next
    mined :: !Integer
  }

-- | Read the blocks above this height again (all after a reorganisation).
syncChain :: World -> IO World
syncChain w = do
  count <- rpc w.node "getblockcount" []
  height <- maybe (fail "no block count") (return . fromInteger) (count ^? _Integer)
  -- the blocks that changed: from the first height whose hash differs
  let known = Map.toDescList (Map.filterWithKey (\h _ -> h <= height) w.hashes)
  start <- firstSame known
  blocks <- forM [start .. height] $ \h -> do
    hash <- rpc w.node "getblockhash" [Number (fromIntegral h)]
    b <- rpc w.node "getblock" [hash]
    let text k = maybe (fail ("no " <> show k)) return (b ^? key k . _String)
    mtp <- maybe (fail "no mediantime") (return . fromInteger) (b ^? key "mediantime" . _Integer)
    hashText <- text "hash"
    cb <- maybe (fail "no coinbase") return (b ^? key "tx" . values . _String)
    bh <- maybe (fail "bad hash") return (hexToBlockHash hashText)
    txid <- maybe (fail "bad txid") return (hexToTxHash cb)
    return (h, bh, mtp, txid)
  let keep m = Map.filterWithKey (\h _ -> h < start) m
  return
    w
      { tip = height,
        hashes = Map.union (Map.fromList [(h, x) | (h, x, _, _) <- blocks]) (keep w.hashes),
        mtps = Map.union (Map.fromList [(h, x) | (h, _, x, _) <- blocks]) (keep w.mtps),
        coinbases = Map.union (Map.fromList [(h, x) | (h, _, _, x) <- blocks]) (keep w.coinbases)
      }
  where
    firstSame [] = return 0
    firstSame ((h, bh) : rest) = do
      hash <- rpc w.node "getblockhash" [Number (fromIntegral h)]
      if hash ^? _String == Just (blockHashToHex bh) then return (h + 1) else firstSame rest

-- | The coins of the chain at these outpoints, as the node has them.
chainCoins :: World -> [OutPoint] -> IO (Map.Map OutPoint Utxo)
chainCoins w ops = Map.fromList . concat <$> mapM one ops
  where
    one :: OutPoint -> IO [(OutPoint, Utxo)]
    one o = do
      r <- rpc w.node "gettxout" [String (txHashToHex o.hash), Number (fromIntegral o.index), Bool False]
      case r of
        Null -> return []
        _ -> do
          let value = maybe 0 (\v -> round (v * 100000000)) (r ^? key "value" . _Number)
              confirmations = maybe 0 fromInteger (r ^? key "confirmations" . _Integer)
              coinbase = r ^? key "coinbase" == Just (Bool True)
              script = fromMaybe B.empty (r ^? key "scriptPubKey" . key "hex" . _String >>= decodeHex)
          return [(o, Utxo (TxOut value script) (w.tip - confirmations + 1) coinbase)]

-- | What the library is given for the next block: the coins of the
-- outpoints that these transactions spend and make.
contextFor :: World -> [Tx] -> IO AcceptContext
contextFor w txs = do
  let ops =
        [i.outpoint | t <- txs, i <- t.inputs]
          <> [OutPoint (txHash t) (fromIntegral n) | t <- txs, n <- [0 .. length t.outputs - 1]]
  coins <- chainCoins w ops
  return
    AcceptContext
      { chain =
          ChainContext
            { height = w.tip + 1,
              medianTimePast = Map.findWithDefault 0 w.tip w.mtps,
              medianTimeAt = (`Map.lookup` w.mtps)
            },
        coins = (`Map.lookup` coins),
        blockHashAt = (`Map.lookup` w.hashes),
        now = 2000000000
      }

hexTx :: Tx -> Value
hexTx t = String (encodeHex (runPutS (serialize t)))

sats :: Scientific -> Int64
sats v = round (v * 100000000)

-- | A transaction of version 2 that spends outpoints with 'anyoneSig'.
spend :: [OutPoint] -> [TxOut] -> Tx
spend = spendV 2

spendV :: Word32 -> [OutPoint] -> [TxOut] -> Tx
spendV v ops outs = Tx v [TxIn o anyoneSig 0xfffffffd | o <- ops] outs [] 0

out :: Word64 -> TxOut
out v = TxOut v anyoneScript

-- | An output of OP_RETURN that adds this many bytes of data, to make a
-- transaction large.
filler :: Int -> TxOut
filler n = TxOut 0 (B.concat [B.pack [0x6a, 0x4d, fromIntegral n, fromIntegral (n `div` 256)], B.replicate n 0])

op :: Tx -> Word32 -> OutPoint
op t = OutPoint (txHash t)

-- | The coin that became mature with the last block mined.
freshCoin :: World -> OutPoint
freshCoin w = OutPoint (Map.findWithDefault (TxHash (nullOutPoint.hash).get) (w.tip - 99) w.coinbases) 0

-- * The steps, on both sides

-- | Mine a block on the node, with what its pool holds, and do the same to
-- the model.
mineStep :: IORef World -> IO ()
mineStep ref = do
  w <- readIORef ref
  info <- rpc w.node "getdescriptorinfo" [String ("raw(" <> encodeHex anyoneScript <> ")")]
  descriptor <- textAt "descriptor" info
  -- a time of its own for each block, so that a block mined again after
  -- another of the same height was invalidated is not that block
  _ <- rpc w.node "setmocktime" [Number (fromInteger (1900000000 + w.mined * 600))]
  hashes <- rpc w.node "generatetodescriptor" [Number 1, String descriptor]
  txs <- concat <$> mapM (blockTxs w.node) (toList (fromMaybe mempty (hashes ^? _Array)))
  w' <- syncChain w
  let (_, pool', _) = connectBlock 0 txs (emptyDisconnected maxDisconnectedTxPoolBytes, w'.pool)
  writeIORef ref w' {pool = pool', mined = w.mined + 1}

blockTxs :: Node -> Value -> IO [Tx]
blockTxs node hash = do
  b <- rpc node "getblock" [hash, Number 0]
  raw <- maybe (fail "no block") return (b ^? _String >>= decodeHex)
  case runGetS deserialize raw of
    Left e -> fail e
    Right (Block _ txs) -> return txs

-- | Take the tip off on the node, and do the same to the model.
invalidateStep :: IORef World -> IO ()
invalidateStep ref = do
  w <- readIORef ref
  let tipHash = Map.findWithDefault (BlockHash (nullOutPoint.hash).get) w.tip w.hashes
  txs <- blockTxs w.node (String (blockHashToHex tipHash))
  _ <- rpc w.node "invalidateblock" [String (blockHashToHex tipHash)]
  w' <- syncChain w
  ctx <- contextFor w' (txs <> map (.tx) (poolEntries w'.pool))
  let (d, p) = disconnectBlock txs (emptyDisconnected maxDisconnectedTxPoolBytes, w'.pool)
      (_, p') = maybeUpdateMempoolForReorg defaultMempoolOptions ctx True d p
  writeIORef ref w' {pool = p'}

-- | @sendrawtransaction@ with no limit on the fee rate, on both sides; the
-- error is the message of the node.
sendStep :: IORef World -> Tx -> IO (Either Text Text, Either Text Text)
sendStep ref tx = do
  w <- readIORef ref
  n <- try (rpc w.node "sendrawtransaction" [hexTx tx, Number 0])
  let nodeAnswer = case n of
        Left (RpcError _ e) -> Left (fromMaybe "?" (e ^? key "message" . _String))
        Right v -> Right (fromMaybe "?" (v ^? _String))
  ctx <- contextFor w [tx]
  let txid = txHash tx
      inChain = any (\k -> isJust (ctx.coins (OutPoint txid k))) [0 .. fromIntegral (length tx.outputs) - 1]
      (libAnswer, pool')
        | inChain = (Left "Transaction outputs already in utxo set", w.pool)
        | entryExists w.pool txid = (Right (txHashToHex txid), w.pool)
        | otherwise = case acceptToMemoryPool defaultMempoolOptions ctx False False w.pool tx of
            (Accepted {}, p) -> (Right (txHashToHex txid), p)
            (r, p) -> (Left (maybe "?" (txStateString tx) (resultError r)), p)
  writeIORef ref w {pool = pool'}
  return (nodeAnswer, libAnswer)

-- | What @testmempoolaccept@ shows of one transaction.
data TestView = TestView
  { txid :: Text,
    allowed :: Maybe Bool,
    reason :: Maybe Text,
    details :: Maybe Text,
    packageError :: Maybe Text,
    vsize :: Maybe Integer,
    fee :: Maybe Int64,
    effective :: Maybe Int64,
    includes :: Maybe [Text]
  }
  deriving (Eq, Show)

testStep :: IORef World -> [Tx] -> IO ([TestView], [TestView])
testStep ref txs = do
  w <- readIORef ref
  r <- rpc w.node "testmempoolaccept" [Array (fmap hexTx (fromListV txs))]
  let nodeViews =
        [ TestView
            { txid = fromMaybe "" (o ^? key "txid" . _String),
              allowed = o ^? key "allowed" . _Bool,
              reason = o ^? key "reject-reason" . _String,
              details = o ^? key "reject-details" . _String,
              packageError = o ^? key "package-error" . _String,
              vsize = o ^? key "vsize" . _Integer,
              fee = sats <$> o ^? key "fees" . key "base" . _Number,
              effective = sats <$> o ^? key "fees" . key "effective-feerate" . _Number,
              includes = textList <$> o ^? key "fees" . key "effective-includes"
            }
        | o <- toList (fromMaybe mempty (r ^? _Array))
        ]
  ctx <- contextFor w txs
  let result = testMempoolAccept defaultMempoolOptions ctx w.pool txs
      pkgErr = case result.packageError of
        Just e | packageResult e == PackagePolicy -> Just (packageStateString e)
        _ -> Nothing
      libViews = [view t pkgErr (Map.lookup (txWitnessHash t) result.results) | t <- txs]
  return (nodeViews, libViews)
  where
    view t pkgErr r =
      let base = TestView (txHashToHex (txHash t)) Nothing Nothing Nothing pkgErr Nothing Nothing Nothing Nothing
       in case r of
            Nothing -> base
            Just (Accepted {vsize, baseFee, effectiveFeerate, feerateWtxids}) ->
              base
                { allowed = Just True,
                  vsize = Just (toInteger vsize),
                  fee = Just baseFee,
                  effective = Just (feePerK effectiveFeerate),
                  includes = Just (map txHashToHex feerateWtxids)
                }
            Just (Rejected {failure})
              | txResult failure == TxMissingInputs -> base {allowed = Just False, reason = Just "missing-inputs"}
              | otherwise ->
                  base
                    { allowed = Just False,
                      reason = Just (rejectReason failure),
                      details = Just (txStateString t failure)
                    }
            Just _ -> base

fromListV :: [a] -> V.Vector a
fromListV = V.fromList

-- | What @submitpackage@ shows of one transaction: its error, the witness
-- id of the transaction kept in its place, or its size, fee, fee rate and
-- what it replaced.
data PackageView = PackageView
  { pWtxid :: Text,
    pError :: Maybe Text,
    pOther :: Maybe Text,
    pVsize :: Maybe Integer,
    pFee :: Maybe Int64,
    pEffective :: Maybe Int64,
    pIncludes :: Maybe [Text]
  }
  deriving (Eq, Show)

-- | @submitpackage@ with no limit on the fee rate, on both sides: the
-- message of the package, the view of each transaction, and the ids of
-- what it replaced. An error of the call itself is the message.
packageStep :: IORef World -> [Tx] -> IO (Either Text PackageAnswer, Either Text PackageAnswer)
packageStep ref txs = do
  w <- readIORef ref
  r <- try (rpc w.node "submitpackage" [Array (fmap hexTx (fromListV txs)), Number 0])
  let nodeAnswer = case r of
        Left (RpcError _ e) -> Left (fromMaybe "?" (e ^? key "message" . _String))
        Right v ->
          let results = fromMaybe KeyMap.empty (case v ^? key "tx-results" of Just (Object o) -> Just o; _ -> Nothing)
              views =
                [ PackageView
                    { pWtxid = Key.toText k,
                      pError = o ^? key "error" . _String,
                      pOther = o ^? key "other-wtxid" . _String,
                      pVsize = o ^? key "vsize" . _Integer,
                      pFee = sats <$> o ^? key "fees" . key "base" . _Number,
                      pEffective = sats <$> o ^? key "fees" . key "effective-feerate" . _Number,
                      pIncludes = textList <$> o ^? key "fees" . key "effective-includes"
                    }
                | (k, o) <- KeyMap.toList results
                ]
              replaced = maybe [] textList (v ^? key "replaced-transactions")
           in Right (fromMaybe "" (v ^? key "package_msg" . _String), sortViews views, sort replaced)
  ctx <- contextFor w txs
  let (result, pool') = processNewPackage defaultMempoolOptions ctx False Nothing w.pool txs
      msg = maybe "success" packageStateString result.packageError
      views = [view t (Map.lookup (txWitnessHash t) result.results) | t <- txs]
      replaced = sort [txHashToHex (txHash x) | Accepted {replaced = rs} <- Map.elems result.results, x <- rs]
      libAnswer
        | length txs > 1 && not (isChildWithParentsTree txs) =
            Left "package topology disallowed. not child-with-parents or parents depend on each other."
        | otherwise = Right (msg, sortViews views, replaced)
  case libAnswer of
    Right _ -> writeIORef ref w {pool = pool'}
    Left _ -> return ()
  return (nodeAnswer, libAnswer)
  where
    sortViews = sortOn' (.pWtxid)
    view t r =
      let base = PackageView (txHashToHex (txWitnessHash t)) Nothing Nothing Nothing Nothing Nothing Nothing
       in case r of
            Nothing -> base {pError = Just "package-not-validated"}
            Just (Accepted {vsize, baseFee, effectiveFeerate, feerateWtxids}) ->
              base
                { pVsize = Just (toInteger vsize),
                  pFee = Just baseFee,
                  pEffective = Just (feePerK effectiveFeerate),
                  pIncludes = Just (map txHashToHex feerateWtxids)
                }
            Just (InMempool {vsize, baseFee}) -> base {pVsize = Just (toInteger vsize), pFee = Just baseFee}
            Just (DifferentWitness {otherWtxid}) -> base {pOther = Just (txHashToHex otherWtxid)}
            Just (Rejected {failure}) -> base {pError = Just (txStateString t failure)}

-- | The message of a package, the view of each transaction, and what it
-- replaced.
type PackageAnswer = (Text, [PackageView], [Text])

-- | The texts of a JSON array.
textList :: Value -> [Text]
textList v = [t | String t <- toList (fromMaybe mempty (v ^? _Array))]

sortOn' :: (Ord b) => (a -> b) -> [a] -> [a]
sortOn' f = map snd . Map.toAscList . Map.fromList . map (\x -> (f x, x))

-- | @prioritisetransaction@ on both sides.
prioritiseStep :: IORef World -> TxHash -> Int64 -> IO ()
prioritiseStep ref h d = do
  w <- readIORef ref
  _ <- rpc w.node "prioritisetransaction" [String (txHashToHex h), Number 0, Number (fromIntegral d)]
  writeIORef ref w {pool = prioritise h d w.pool}

-- | Each entry of the pool: its id, virtual size, fee and modified fee.
type PoolView = [(Text, Integer, Int64, Int64)]

poolViews :: IORef World -> IO (PoolView, PoolView)
poolViews ref = do
  w <- readIORef ref
  r <- rpc w.node "getrawmempool" [Bool True]
  let nodeView = case r of
        Object o ->
          sort
            [ ( Key.toText k,
                fromMaybe 0 (e ^? key "vsize" . _Integer),
                maybe 0 sats (e ^? key "fees" . key "base" . _Number),
                maybe 0 sats (e ^? key "fees" . key "modified" . _Number)
              )
            | (k, e) <- KeyMap.toList o
            ]
        _ -> []
      libView = sort [(txHashToHex e.txid, toInteger e.vsize, e.fee, e.modifiedFee) | e <- poolEntries w.pool]
  return (nodeView, libView)

-- | The two pools hold the same.
samePools :: IORef World -> IO ()
samePools ref = do
  (n, l) <- poolViews ref
  l `shouldBe` n

-- | Start a scenario: mine a block, so that the pool is empty, and give
-- the coin that matured.
fresh :: IORef World -> IO OutPoint
fresh ref = do
  mineStep ref
  samePools ref
  freshCoin <$> readIORef ref

-- | Send and expect both to answer this.
sends :: IORef World -> Tx -> Either Text () -> IO ()
sends ref tx expected = do
  (n, l) <- sendStep ref tx
  let shape = either Left (const (Right ()))
  (shape n, shape l) `shouldBe` (expected, expected)
  l `shouldBe` n
  samePools ref

-- | Send and expect both to give the same reject string first.
refused :: IORef World -> Tx -> Text -> IO ()
refused ref tx reason = do
  (n, l) <- sendStep ref tx
  (fmap (T.takeWhile (/= ',')) (either Just (const Nothing) n)) `shouldBe` Just reason
  l `shouldBe` n
  samePools ref

-- | @testmempoolaccept@, with the reject string of each transaction that
-- both must give.
tests :: IORef World -> [Tx] -> [Maybe Text] -> IO ()
tests ref txs expected = do
  (n, l) <- testStep ref txs
  map (\v -> v.reason) n `shouldBe` expected
  l `shouldBe` n

-- | @submitpackage@, with the message that both must give.
packages :: IORef World -> [Tx] -> Text -> IO ()
packages ref txs expected = do
  (n, l) <- packageStep ref txs
  either id (\(m, _, _) -> m) n `shouldSatisfy` T.isPrefixOf expected
  l `shouldBe` n
  samePools ref

-- | Split a coin of 'subsidy' into outputs of these values, with what is
-- left as fee.
fanOut :: OutPoint -> [Word64] -> Tx
fanOut c vs = spend [c] (map out vs)

-- | The node, with 110 blocks, and the model of its pool, empty.
setup :: Node -> IO (IORef World)
setup node = do
  info <- rpc node "getdescriptorinfo" [String ("raw(" <> encodeHex anyoneScript <> ")")]
  descriptor <- textAt "descriptor" info
  _ <- rpc node "generatetodescriptor" [Number 110, String descriptor]
  w <- syncChain (World node 0 Map.empty Map.empty Map.empty emptyRefPool 0)
  newIORef w

spec :: Spec
spec = describe "Mempool rules against Bitcoin Core" $ aroundNode setup $ do
  describe "single transactions" $ do
    it "a transaction, the same again, and the same with another witness" $ \ref -> do
      c <- fresh ref
      let t = spend [c] [out (subsidy - 1000)]
          Tx v i o _ l = t
      sends ref t (Right ())
      tests ref [t] [Just "txn-already-in-mempool"]
      tests ref [Tx v i o [[B.singleton 1]] l] [Just "txn-same-nonwitness-data-in-mempool"]
      sends ref t (Right ())
    it "a missing input" $ \ref -> do
      _ <- fresh ref
      let t = spend [OutPoint (TxHash (nullOutPoint.hash).get) 3] [out 1000]
      tests ref [t] [Just "missing-inputs"]
      refused ref t "bad-txns-inputs-missingorspent"
    it "a transaction already in a block" $ \ref -> do
      c <- fresh ref
      let t = spend [c] [out (subsidy - 1000)]
      sends ref t (Right ())
      mineStep ref
      samePools ref
      tests ref [t] [Just "txn-already-known"]
      sends ref t (Left "Transaction outputs already in utxo set")
    it "the minimum relay fee, one satoshi under and at it" $ \ref -> do
      c <- fresh ref
      -- 85 virtual bytes ask for 9 satoshi
      tests ref [spend [c] [out (subsidy - 8)]] [Just "min relay fee not met"]
      sends ref (spend [c] [out (subsidy - 9)]) (Right ())
    it "a dust output with a fee, and two dust outputs" $ \ref -> do
      c <- fresh ref
      tests ref [spend [c] [out (subsidy - 2000), out 1]] [Just "dust"]
      tests ref [spend [c] [out (subsidy - 2000), out 1, out 1]] [Just "dust"]
  describe "replacement" $ do
    it "fewer fees than the conflict" $ \ref -> do
      c <- fresh ref
      sends ref (spend [c] [out (subsidy - 1000)]) (Right ())
      refused ref (spend [c] [out (subsidy - 999)]) "insufficient fee"
    it "the incremental relay fee, one satoshi under and at it" $ \ref -> do
      c <- fresh ref
      sends ref (spend [c] [out (subsidy - 1000)]) (Right ())
      refused ref (spend [c] [out (subsidy - 1008)]) "insufficient fee"
      sends ref (spend [c] [out (subsidy - 1009)]) (Right ())
    it "the fees of the descendants of the conflict" $ \ref -> do
      c <- fresh ref
      let t = spend [c] [out (subsidy - 1000)]
      sends ref t (Right ())
      sends ref (spend [op t 0] [out (subsidy - 2000)]) (Right ())
      refused ref (spend [c] [out (subsidy - 1500)]) "insufficient fee"
      sends ref (spend [c] [out (subsidy - 2018)]) (Right ())
    it "a replacement that does not improve the feerate diagram" $ \ref -> do
      c <- fresh ref
      let p = spend [c] [out (subsidy - 100)]
      sends ref p (Right ())
      sends ref (spend [op p 0] [out (subsidy - 10100)]) (Right ())
      refused ref (spend [c] [out (subsidy - 10310), filler 1900]) "replacement-failed"
    it "a prioritised conflict" $ \ref -> do
      c <- fresh ref
      let t = spend [c] [out (subsidy - 1000)]
      sends ref t (Right ())
      prioritiseStep ref (txHash t) 10000
      samePools ref
      refused ref (spend [c] [out (subsidy - 5000)]) "insufficient fee"
      sends ref (spend [c] [out (subsidy - 11009)]) (Right ())
    it "a replacement that spends what it replaces" $ \ref -> do
      c <- fresh ref
      let f = fanOut c [subsidy `div` 2, subsidy `div` 2 - 1000]
      sends ref f (Right ())
      let a = spend [op f 0] [out (subsidy `div` 2 - 1000)]
      sends ref a (Right ())
      (n, l) <- sendStep ref (spend [op f 0, op a 0] [out (subsidy - 5000)])
      l `shouldBe` n
      samePools ref
    it "conflicts in 101 clusters" $ \ref -> do
      c <- fresh ref
      let f = fanOut c (replicate 101 10000000)
      sends ref f (Right ())
      mineStep ref
      samePools ref
      forM_ [0 .. 100] $ \k -> sends ref (spend [op f k] [out (10000000 - 1000)]) (Right ())
      refused ref (spend [op f k | k <- [0 .. 100]] [out (1010000000 - 1000000)]) "too many potential replacements"
  describe "TRUC" $ do
    it "a transaction of another version spends one of version 3" $ \ref -> do
      c <- fresh ref
      let p = spendV 3 [c] [out (subsidy - 1000)]
      sends ref p (Right ())
      refused ref (spend [op p 0] [out (subsidy - 2000)]) "TRUC-violation"
    it "a transaction of version 3 spends one of another version" $ \ref -> do
      c <- fresh ref
      let p = spend [c] [out (subsidy - 1000)]
      sends ref p (Right ())
      refused ref (spendV 3 [op p 0] [out (subsidy - 2000)]) "TRUC-violation"
    it "too big, and a child too big" $ \ref -> do
      c <- fresh ref
      refused ref (spendV 3 [c] [out (subsidy - 20000), filler 10000]) "TRUC-violation"
      let p = spendV 3 [c] [out (subsidy - 1000)]
      sends ref p (Right ())
      refused ref (spendV 3 [op p 0] [out (subsidy - 5000), filler 1000]) "TRUC-violation"
    it "a third generation" $ \ref -> do
      c <- fresh ref
      let p = spendV 3 [c] [out (subsidy - 1000)]
          k = spendV 3 [op p 0] [out (subsidy - 2000)]
      sends ref p (Right ())
      sends ref k (Right ())
      refused ref (spendV 3 [op k 0] [out (subsidy - 3000)]) "TRUC-violation"
    it "sibling eviction, paid and not paid" $ \ref -> do
      c <- fresh ref
      let half = subsidy `div` 2
          p = spendV 3 [c] [out half, out (half - 1000)]
      sends ref p (Right ())
      sends ref (spendV 3 [op p 0] [out (half - 1000)]) (Right ())
      sends ref (spendV 3 [op p 1] [out (half - 4000)]) (Right ())
      refused ref (spendV 3 [op p 0] [out (half - 3005)]) "insufficient fee (including sibling eviction)"
  describe "ephemeral dust" $ do
    let parent c = spendV 3 [c] [TxOut 0 anyoneScript, out subsidy]
    it "alone, it pays too little" $ \ref -> do
      c <- fresh ref
      tests ref [parent c] [Just "min relay fee not met"]
    it "spent by its child in a package" $ \ref -> do
      c <- fresh ref
      let p = parent c
      packages ref [p, spendV 3 [op p 0, op p 1] [out (subsidy - 5000)]] "success"
    it "left unspent by the child" $ \ref -> do
      c <- fresh ref
      let p = parent c
      packages ref [p, spendV 3 [op p 1] [out (subsidy - 5000)]] "unspent-dust"
  describe "packages" $ do
    it "a child pays for its parent" $ \ref -> do
      c <- fresh ref
      let p = spend [c] [out subsidy]
      tests ref [p] [Just "min relay fee not met"]
      packages ref [p, spend [op p 0] [out (subsidy - 2000)]] "success"
    it "the context-free rules of testmempoolaccept" $ \ref -> do
      c <- fresh ref
      let p = spend [c] [out (subsidy - 1000)]
          k = spend [op p 0] [out (subsidy - 2000)]
          other = spend [c] [out (subsidy - 3000)]
      (n1, l1) <- testStep ref [k, p]
      l1 `shouldBe` n1
      map (\v -> v.packageError) n1 `shouldBe` [Just "package-not-sorted", Just "package-not-sorted"]
      (n2, l2) <- testStep ref [p, p]
      l2 `shouldBe` n2
      (n3, l3) <- testStep ref [p, other]
      l3 `shouldBe` n3
      map (\v -> v.packageError) n3 `shouldBe` [Just "conflict-in-package", Just "conflict-in-package"]
      (n4, l4) <- testStep ref [p, k]
      l4 `shouldBe` n4
    it "a package over the weight limit" $ \ref -> do
      c <- fresh ref
      let p = spend [c] [out (subsidy - 60000), filler 50500]
          k = spend [op p 0] [out (subsidy - 120000), filler 50500]
      (n, l) <- testStep ref [p, k]
      l `shouldBe` n
      map (\v -> v.packageError) n `shouldBe` [Just "package-too-large", Just "package-too-large"]
    it "a test of a package that conflicts with the pool" $ \ref -> do
      c <- fresh ref
      sends ref (spend [c] [out (subsidy - 1000)]) (Right ())
      let p = spend [c] [out (subsidy - 5000)]
      (n, l) <- testStep ref [p, spend [op p 0] [out (subsidy - 6000)]]
      l `shouldBe` n
      map (\v -> v.reason) n `shouldBe` [Just "bip125-replacement-disallowed", Nothing]
    it "a parent already in the pool" $ \ref -> do
      c <- fresh ref
      let p = spend [c] [out (subsidy - 1000)]
      sends ref p (Right ())
      packages ref [p, spend [op p 0] [out (subsidy - 2000)]] "success"
    it "a parent that breaks a block rule" $ \ref -> do
      c <- fresh ref
      let p = spend [c] [out (subsidy + 1)]
      packages ref [p, spend [op p 0] [out subsidy]] "transaction failed"
    it "a parent and child that replace a transaction" $ \ref -> do
      c <- fresh ref
      sends ref (spend [c] [out (subsidy - 1000)]) (Right ())
      let p = spend [c] [out subsidy]
      packages ref [p, spend [op p 0] [out (subsidy - 5000)]] "success"
    it "package replacement: the child pays less than the parent" $ \ref -> do
      c <- fresh ref
      sends ref (spend [c] [out (subsidy - 1000)]) (Right ())
      let p = spend [c] [out (subsidy - 1005)]
      packages ref [p, spend [op p 0] [out (subsidy - 1105)]] "package RBF failed: package feerate"
    it "package replacement: too little on top of the conflict" $ \ref -> do
      c <- fresh ref
      sends ref (spend [c] [out (subsidy - 1000)]) (Right ())
      let p = spend [c] [out subsidy]
      packages ref [p, spend [op p 0] [out (subsidy - 1005)]] "package RBF failed: insufficient anti-DoS fees"
    it "package replacement with a parent in the pool" $ \ref -> do
      c <- fresh ref
      let f = fanOut c [subsidy `div` 2, subsidy `div` 2 - 1000]
      sends ref f (Right ())
      sends ref (spend [op f 1] [out (subsidy `div` 2 - 2000)]) (Right ())
      let p = spend [op f 1, op f 0] [out (subsidy - 1000)]
      packages ref [p, spend [op p 0] [out (subsidy - 9000)]] "package RBF failed: new transaction cannot have"
  describe "reorganisations" $ do
    it "a transaction of a block comes back" $ \ref -> do
      c <- fresh ref
      sends ref (spend [c] [out (subsidy - 1000)]) (Right ())
      mineStep ref
      samePools ref
      invalidateStep ref
      samePools ref
      (n, _) <- poolViews ref
      length n `shouldBe` 1
    it "a spend of a coinbase that the reorganisation makes immature" $ \ref -> do
      c <- fresh ref
      let t = spend [c] [out (subsidy - 1000)]
      sends ref t (Right ())
      -- the block taken off may hold transactions that come back; the
      -- spend of the coinbase must not
      invalidateStep ref
      samePools ref
      (n, _) <- poolViews ref
      [i | (i, _, _, _) <- n, i == txHashToHex (txHash t)] `shouldBe` []
    it "a lock time that the reorganisation makes non-final" $ \ref -> do
      _ <- fresh ref
      _ <- fresh ref
      w <- readIORef ref
      let c = OutPoint (Map.findWithDefault (TxHash (nullOutPoint.hash).get) (w.tip - 100) w.coinbases) 0
          Tx v _ o wit _ = spend [c] [out (subsidy - 1000)]
          t = Tx v [TxIn c anyoneSig 0] o wit w.tip
      sends ref t (Right ())
      invalidateStep ref
      samePools ref
      (n, _) <- poolViews ref
      [i | (i, _, _, _) <- n, i == txHashToHex (txHash t)] `shouldBe` []
