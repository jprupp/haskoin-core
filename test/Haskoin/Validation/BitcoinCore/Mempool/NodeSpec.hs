{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The mempool against a regtest node of Bitcoin Core 32.1: scenarios of
-- transactions, packages, blocks and reorganisations given to the node
-- and, in the same order, to the library: the relay rules of
-- "Haskoin.Validation.BitcoinCore.Mempool.Accept" on the pool of
-- "Haskoin.Validation.BitcoinCore.Mempool.Pool". After each step the
-- answers are compared (@sendrawtransaction@, @testmempoolaccept@,
-- @submitpackage@: verdicts, reject strings and their details, sizes,
-- fees, fee rates), then the two pools (@getrawmempool@,
-- @getmempoolentry@).
--
-- The same steps run on a second pool, the model of
-- "Haskoin.Validation.BitcoinCore.Mempool.ReferencePool", which must give
-- the answers of the first and hold the same transactions after each: a
-- fault of the pool of the library that the node happens not to show is
-- still a difference with the model. The model is never full, so the
-- scenarios of a full pool run without it.
--
-- Every scenario starts on an empty pool: it mines a block, which takes
-- what the pool held and matures one more coinbase, the coin it spends.
-- Every coin is locked by P2SH to @OP_TRUE@, so no script decides a case.
module Haskoin.Validation.BitcoinCore.Mempool.NodeSpec
  ( spec,

    -- * The steps, for the fuzzer of the mempool
    World (..),
    TestView (..),
    PackageView (..),
    setup,
    sendStep,
    testStep,
    packageStep,
    mineStep,
    invalidateStep,
    waitStep,
    prioritiseStep,
    poolViews,
    sameInfo,
    spend,
    spendV,
    out,
    op,
    filler,
  )
where

import BitcoinCore
import Control.Exception (try)
import Control.Lens ((^?))
import Control.Monad (forM, forM_, when)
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
import Data.Maybe (fromMaybe)
import Data.Scientific (Scientific)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Vector qualified as V
import Data.Word (Word32, Word64)
import Haskoin.Block.Common
import Haskoin.Network.Common (GetData (..), InvVector (..), Ping (..), Pong (..))
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Network.Message (Message (..))
import Haskoin.Transaction.Common
import Haskoin.Util (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCore.CoreSpec (anyoneScript, anyoneSig, subsidy)
import Haskoin.Validation.BitcoinCore.Mempool.Accept
import Haskoin.Validation.BitcoinCore.Mempool.Feerate
import Haskoin.Validation.BitcoinCore.Mempool.Interface
import Haskoin.Validation.BitcoinCore.Mempool.Orphanage (OrphanInfo (..), getOrphanTransactions)
import Haskoin.Validation.BitcoinCore.Mempool.Packages
import Haskoin.Validation.BitcoinCore.Mempool.Pool (Entry (..), Pool, PoolOptions (..))
import Haskoin.Validation.BitcoinCore.Mempool.Pool qualified as P
import Haskoin.Validation.BitcoinCore.Mempool.ReferencePool
import Haskoin.Validation.BitcoinCore.Mempool.Reorg
import Haskoin.Validation.BitcoinCore.Mempool.TxDownload
  ( ConnectionInfo (..),
    TxDownloadManager (..),
    connectedPeer,
    getRequestsToSend,
    getTxToReconsider,
    mempoolAcceptedTx,
    mempoolRejectedTx,
    newTxDownloadManager,
    receivedTx,
  )
import Haskoin.Validation.BitcoinCore.Mempool.TxRequest (GenTxid (..), genTxidHash)
import Haskoin.Validation.BitcoinCore.Policy (FeeRate (..), Policy, defaultPolicy, feeRateFee)
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common
import PeerWire
import ProtocolDiff (peerVersion)
import Test.Hspec

-- | The chain as the node has it, the pool of the library and the model.
data World = World
  { node :: !Node,
    tip :: !Word32,
    hashes :: !(Map.Map Word32 BlockHash),
    mtps :: !(Map.Map Word32 Word32),
    coinbases :: !(Map.Map Word32 TxHash),
    pool :: !Pool,
    model :: !RefPool,
    -- | whether the model follows (not when the pool can be full)
    withModel :: !Bool,
    policy :: !Policy,
    -- | the blocks mined by the tests, for the time of the next
    mined :: !Integer,
    -- | the time of the node (@setmocktime@), in seconds
    clock :: !Int64
  }

-- | One step on the pool of the library and on the model: the two must
-- give the same view of the answer and hold the same transactions after.
-- The pool is settled after each step, as a regtest node checks its pool
-- (and so orders every cluster) after each.
onBoth :: (Eq b, Show b) => IORef World -> (a -> b) -> (forall p. (MempoolEngine p) => p -> (a, p)) -> IO a
onBoth ref view f = do
  w <- readIORef ref
  let (a, p) = f w.pool
      (m, q) = f w.model
  when w.withModel $
    (view m, refTxids q) `shouldBe` (view a, sort (map (\(e :: Entry) -> e.txid) (P.entryAll p)))
  writeIORef ref w {pool = P.settle p, model = q}
  return a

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
        now = w.clock,
        trusted = False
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
-- the library. The clock moves ten minutes first.
mineStep :: IORef World -> IO ()
mineStep ref = do
  w <- readIORef ref
  info <- rpc w.node "getdescriptorinfo" [String ("raw(" <> encodeHex anyoneScript <> ")")]
  descriptor <- textAt "descriptor" info
  -- a time of its own for each block, so that a block mined again after
  -- another of the same height was invalidated is not that block
  let clock = w.clock + 600
  _ <- rpc w.node "setmocktime" [Number (fromIntegral clock)]
  hashes <- rpc w.node "generatetodescriptor" [Number 1, String descriptor]
  txs <- concat <$> mapM (blockTxs w.node) (toList (fromMaybe mempty (hashes ^? _Array)))
  w' <- syncChain w
  writeIORef ref w' {mined = w.mined + 1, clock}
  onBoth ref id $ \p ->
    let (_, p', _) = connectBlock clock txs (emptyDisconnected maxDisconnectedTxPoolBytes, p) in ((), p')

-- | Move the clock of the node and of the library, without a block.
waitStep :: IORef World -> Int64 -> IO ()
waitStep ref seconds = do
  w <- readIORef ref
  let clock = w.clock + seconds
  _ <- rpc w.node "setmocktime" [Number (fromIntegral clock)]
  writeIORef ref w {clock}

blockTxs :: Node -> Value -> IO [Tx]
blockTxs node hash = do
  b <- rpc node "getblock" [hash, Number 0]
  raw <- maybe (fail "no block") return (b ^? _String >>= decodeHex)
  case runGetS deserialize raw of
    Left e -> fail e
    Right (Block _ txs) -> return txs

-- | Take the tip off on the node, and do the same to the library.
invalidateStep :: IORef World -> IO BlockHash
invalidateStep ref = do
  w <- readIORef ref
  let tipHash = Map.findWithDefault (BlockHash (nullOutPoint.hash).get) w.tip w.hashes
  txs <- blockTxs w.node (String (blockHashToHex tipHash))
  _ <- rpc w.node "invalidateblock" [String (blockHashToHex tipHash)]
  w' <- syncChain w
  ctx <- contextFor w' (txs <> map (\(e :: Entry) -> e.tx) (P.entryAll w'.pool))
  writeIORef ref w'
  onBoth ref id $ \p ->
    let (d, p1) = disconnectBlock txs (emptyDisconnected maxDisconnectedTxPoolBytes, p)
        (_, p2) = maybeUpdateMempoolForReorg w'.policy ctx True d p1
     in ((), p2)
  return tipHash

-- | Put a block taken off back on the node (@reconsiderblock@), and
-- connect it in the library: the chain must be one block longer.
reconsiderStep :: IORef World -> BlockHash -> IO ()
reconsiderStep ref hash = do
  w <- readIORef ref
  _ <- rpc w.node "reconsiderblock" [String (blockHashToHex hash)]
  txs <- blockTxs w.node (String (blockHashToHex hash))
  w' <- syncChain w
  w'.tip `shouldBe` w.tip + 1
  writeIORef ref w'
  onBoth ref id $ \p ->
    let (_, p', _) = connectBlock w'.clock txs (emptyDisconnected maxDisconnectedTxPoolBytes, p) in ((), p')

-- | @sendrawtransaction@ with no limit on the fee rate, on both sides; the
-- error is the message of the node.
sendStep :: IORef World -> Tx -> IO (Either Text Text, Either Text Text)
sendStep ref = sendStepMax ref 0

-- | @sendrawtransaction@ with a @maxfeerate@ in satoshi for 1000 virtual
-- bytes (0 for none).
sendStepMax :: IORef World -> Int64 -> Tx -> IO (Either Text Text, Either Text Text)
sendStepMax ref maxRate tx = do
  w <- readIORef ref
  n <- try (rpc w.node "sendrawtransaction" [hexTx tx, Number (fromIntegral maxRate / 100000000)])
  let nodeAnswer = case n of
        Left (RpcError _ e) -> Left (fromMaybe "?" (e ^? key "message" . _String))
        Right v -> Right (fromMaybe "?" (v ^? _String))
  ctx <- contextFor w [tx]
  -- the fee of the rate for the virtual size, as the call computes it
  let maxFee = feeRateFee (FeeRate maxRate) (fromIntegral ((transactionWeight tx + 3) `div` 4))
  libAnswer <- onBoth ref id $ \p -> case broadcastTransaction w.policy ctx maxFee p tx of
    (Right _, p') -> (Right (txHashToHex (txHash tx)), p')
    (Left AlreadyInUtxoSet, p') -> (Left "Transaction outputs already in utxo set", p')
    (Left MaxFeeExceeded, p') -> (Left "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)", p')
    (Left (BroadcastRejected e), p') -> (Left (txStateString tx e), p')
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
  result <- onBoth ref id (\p -> testMempoolAccept w.policy ctx p txs)
  let pkgErr = case result.packageError of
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
packageStep ref = packageStepMax ref 0

-- | @submitpackage@ with a @maxfeerate@ in satoshi for 1000 virtual bytes
-- (0 for none).
packageStepMax :: IORef World -> Int64 -> [Tx] -> IO (Either Text PackageAnswer, Either Text PackageAnswer)
packageStepMax ref maxRate txs = do
  w <- readIORef ref
  r <-
    try $
      rpc w.node "submitpackage" [Array (fmap hexTx (fromListV txs)), Number (fromIntegral maxRate / 100000000)]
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
  let limit = if maxRate == 0 then Nothing else Just (feerate maxRate 1000)
      answer :: PackageMempoolAcceptResult -> PackageAnswer
      answer result =
        let msg = maybe "success" packageStateString result.packageError
            views = [view t (Map.lookup (txWitnessHash t) result.results) | t <- txs]
            replaced = sort [txHashToHex (txHash x) | Accepted {replaced = rs} <- Map.elems result.results, x <- rs]
         in (msg, sortViews views, replaced)
  libAnswer <-
    if length txs > 1 && not (isChildWithParentsTree txs)
      then return (Left "package topology disallowed. not child-with-parents or parents depend on each other.")
      else Right . answer <$> onBoth ref answer (\p -> processNewPackage w.policy ctx False limit p txs)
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
  writeIORef ref w {pool = P.settle (P.prioritiseTransaction h d w.pool), model = prioritise h d w.model}

-- | Each entry of the pool: its id, virtual size, fee, modified fee, and
-- how many ancestors and descendants it has in the pool, itself counted.
type PoolView = [(Text, Integer, Int64, Int64, Integer, Integer)]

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
                maybe 0 sats (e ^? key "fees" . key "modified" . _Number),
                fromMaybe 0 (e ^? key "ancestorcount" . _Integer),
                fromMaybe 0 (e ^? key "descendantcount" . _Integer)
              )
            | (k, e) <- KeyMap.toList o
            ]
        _ -> []
      count (n, _, _) = toInteger n
      libView =
        sort
          [ ( txHashToHex e.txid,
              toInteger e.vsize,
              e.fee,
              e.modifiedFee,
              count (P.ancestorData e w.pool),
              count (P.descendantData e w.pool)
            )
          | (e :: Entry) <- P.entryAll w.pool
          ]
  return (nodeView, libView)

-- | What @getmempoolinfo@ shows that depends on the whole pool: the
-- number of transactions, the memory, and the fee rate under which
-- nothing enters, in satoshi for 1000 virtual bytes. Reading the rate
-- decays it, on both sides.
sameInfo :: IORef World -> IO (Integer, Integer, Int64)
sameInfo ref = do
  w <- readIORef ref
  info <- rpc w.node "getmempoolinfo" []
  let (FeeRate rate, p) = P.getMinFee w.clock w.pool
      lib =
        ( toInteger (P.poolSize p),
          toInteger (P.dynamicMemoryUsage p),
          max rate (P.poolOptions p).minRelayFeerate.satsPerKvB
        )
      nodeInfo =
        ( fromMaybe 0 (info ^? key "size" . _Integer),
          fromMaybe 0 (info ^? key "usage" . _Integer),
          maybe 0 sats (info ^? key "mempoolminfee" . _Number)
        )
  writeIORef ref w {pool = p}
  lib `shouldBe` nodeInfo
  return lib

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

-- | The node, with 110 blocks, and the two pools, empty.
setup :: Node -> IO (IORef World)
setup = setupWith True (poolOptionsFor defaultPolicy)

-- | The same with other settings of the pool, with or without the model.
setupWith :: Bool -> PoolOptions -> Node -> IO (IORef World)
setupWith withModel options node = do
  info <- rpc node "getdescriptorinfo" [String ("raw(" <> encodeHex anyoneScript <> ")")]
  descriptor <- textAt "descriptor" info
  let clock = 1900000000
  _ <- rpc node "setmocktime" [Number (fromIntegral clock)]
  _ <- rpc node "generatetodescriptor" [Number 110, String descriptor]
  pool <- either (fail . show) return (P.newPool options)
  w <-
    syncChain
      World
        { node,
          tip = 0,
          hashes = Map.empty,
          mtps = Map.empty,
          coinbases = Map.empty,
          pool,
          model = emptyRefPool options,
          withModel,
          policy = defaultPolicy,
          mined = 0,
          clock
        }
  newIORef w

-- | A transaction of about 65,600 virtual bytes that spends one coin of
-- 10,000,000 satoshi and pays this fee.
big :: OutPoint -> Word64 -> Tx
big c fee = spend [c] [out (10000000 - fee), filler 65000]

-- | A node whose pool holds 5 MB, and the same pool here: sends until it
-- is full and past it, then lets the minimum fee decay.
fullSpec :: Spec
fullSpec =
  describe "Mempool of 5 MB against Bitcoin Core" $
    aroundNodeWith ["-maxmempool=5"] (setupWith False (poolOptionsFor defaultPolicy) {maxSizeBytes = 5000000}) $
      it "fills, refuses, evicts, and lets its minimum fee decay" $ \ref -> do
        c <- fresh ref
        let f = fanOut c (replicate 100 10000000)
            coin k = op f k
            exact tx = do
              (n, l) <- sendStep ref tx
              l `shouldBe` n
              samePools ref
              _ <- sameInfo ref
              return (either (T.takeWhile (/= ',')) (const "") n)
        sends ref f (Right ())
        mineStep ref
        -- fee rates that fall: the first that does not fit is the worst
        -- of the pool, and leaves at once
        answers <- forM [0 .. 89] $ \k -> exact (big (coin k) (3000000 - fromIntegral k * 20000))
        filter (/= "") answers `shouldSatisfy` elem "mempool full"
        filter (/= "") answers `shouldSatisfy` elem "mempool min fee not met"
        (_, _, raised) <- sameInfo ref
        raised > 1000 `shouldBe` True
        -- the same refusal as a test, and of a package
        (n1, l1) <- testStep ref [big (coin 90) 1000000]
        l1 `shouldBe` n1
        map (\v -> v.reason) n1 `shouldBe` [Just "mempool min fee not met"]
        let low = big (coin 91) 1000000
        (n2, l2) <- packageStep ref [low, spend [op low 0] [out (9000000 - 1000)]]
        l2 `shouldBe` n2
        samePools ref
        -- a transaction that pays more than all evicts the worst
        paid <- exact (big (coin 92) 6000000)
        paid `shouldBe` ""
        -- a parent that pays too little enters with the child that pays for it
        let parent = big (coin 93) 100000
        (n3, l3) <- packageStep ref [parent, spend [op parent 0] [out (9900000 - 8000000)]]
        l3 `shouldBe` n3
        samePools ref
        _ <- sameInfo ref
        -- blocks take the pool down; the minimum fee decays from then on,
        -- faster in a pool that is nearly empty, down to nothing
        forM_ [1 .. 6 :: Int] $ \_ -> mineStep ref >> samePools ref >> sameInfo ref
        rates <- forM [1 .. 60 :: Int] $ \_ -> do
          waitStep ref 3600
          (_, _, rate) <- sameInfo ref
          return rate
        (raised : rates) `shouldBe` reverse (sort (raised : rates))
        drop 59 rates `shouldBe` [100]
        cheap <- exact (big (coin 94) 10000)
        cheap `shouldBe` ""

-- | A node that keeps a transaction for one hour, and the same pool here.
expirySpec :: Spec
expirySpec =
  describe "Mempool that expires after an hour against Bitcoin Core" $
    aroundNodeWith ["-mempoolexpiry=1"] (setupWith True (poolOptionsFor defaultPolicy) {expiry = 3600}) $
      it "drops an old transaction and its descendants when the next enters" $ \ref -> do
        c <- fresh ref
        let f = fanOut c [10000000, 10000000, 10000000]
        sends ref f (Right ())
        mineStep ref
        let old = spend [op f 0] [out (10000000 - 1000)]
        sends ref old (Right ())
        waitStep ref 3000
        sends ref (spend [op old 0] [out (10000000 - 2000)]) (Right ())
        let young = spend [op f 1] [out (10000000 - 1000)]
        sends ref young (Right ())
        waitStep ref 599
        -- one second short of the hour: nothing leaves
        sends ref (spend [op young 0] [out (10000000 - 2000)]) (Right ())
        (n1, _) <- poolViews ref
        length n1 `shouldBe` 4
        waitStep ref 2
        sends ref (spend [op f 2] [out (10000000 - 1000)]) (Right ())
        (n2, _) <- poolViews ref
        length n2 `shouldBe` 3

-- | The download manager of the library beside a node that a test peer
-- sends transactions to.
data Relay = Relay
  { world :: !(IORef World),
    wire :: !Wire,
    manager :: !(IORef TxDownloadManager)
  }

-- | A peer of the node, after the handshake, and the same peer in the
-- download manager: inbound, without permissions, announcing by id.
relaySetup :: Node -> IO Relay
relaySetup node = do
  world <- setupWith False (poolOptionsFor defaultPolicy) node
  w <- readIORef world
  wire <- connectWire btcRegTest (peerAddress node)
  sendMessage wire (MVersion (peerVersion 0 w.clock))
  (_, got) <- receiveUntil wire 20000 (== Got MVerAck)
  got `shouldBe` True
  sendMessage wire MVerAck
  _ <- listen wire 1000 (const False)
  manager <- newIORef (connectedPeer 0 (ConnectionInfo False False False) (newTxDownloadManager (1, 2) (3, 4, 5)))
  return Relay {world, wire, manager}

-- | What the node sends until a message that is waited for, or for so
-- many milliseconds. Its pings are answered: the clock of the node jumps
-- by ten minutes at each block, and a ping left unanswered for twenty
-- closes the connection.
listen :: Wire -> Int -> (Incoming -> Bool) -> IO [Incoming]
listen wire ms wanted = do
  (got, _) <- receiveUntil wire ms wanted
  forM_ [n | Got (MPing (Ping n)) <- got] $ \n -> sendMessage wire (MPong (Pong n))
  return got

-- | Whether the pool of the library holds a transaction, by either id.
inPool :: World -> GenTxid -> Bool
inPool w g = case g of
  Txid h -> P.existsTxid h w.pool
  Wtxid h -> P.existsWtxid h w.pool

-- | The node is given a transaction by the peer, and has the time to judge
-- it and the orphans it completes; the library does the same: the
-- download manager says whether to judge it, the pool judges, the manager
-- hears the verdict, and the orphans that the transaction may have
-- completed are judged in turn.
peerSends :: Relay -> Tx -> IO ()
peerSends r tx = do
  sendMessage r.wire (MTx tx)
  -- a ping after it: the node answers once it has handled the transaction,
  -- and again after it has handled the orphans of its work set
  forM_ [1, 2 :: Word64] $ \n -> do
    sendMessage r.wire (MPing (Ping n))
    listen r.wire 20000 (== Got (MPong (Pong n)))
  w <- readIORef r.world
  m <- readIORef r.manager
  let ((judge, _), m1) = receivedTx (inPool w) 0 tx m
  writeIORef r.manager m1
  when judge (judged True tx)
  reconsider
  where
    micros :: World -> Int64
    micros w = w.clock * 1000000
    judged first t = do
      w <- readIORef r.world
      ctx <- contextFor w [t]
      let (result, pool) = acceptToMemoryPool w.policy ctx False False w.pool t
          w' = w {pool = P.settle pool}
      writeIORef r.world w'
      modifyIORef' r.manager $ \m -> case result of
        Accepted {} -> mempoolAcceptedTx (const 0) t m
        Rejected {failure} -> snd (mempoolRejectedTx (inPool w') (micros w') t (txResult failure) 0 first m)
        _ -> m
    reconsider = do
      m <- readIORef r.manager
      case getTxToReconsider 0 m of
        (Just orphan, m') -> writeIORef r.manager m' >> judged False orphan >> reconsider
        (Nothing, _) -> return ()

-- | The orphans of the node (@getorphantxs@) and of the library, by id.
sameOrphans :: Relay -> IO [Text]
sameOrphans r = do
  w <- readIORef r.world
  m <- readIORef r.manager
  v <- rpc w.node "getorphantxs" []
  let lib = sort [txHashToHex (txHash o.tx) | o <- getOrphanTransactions m.orphanage]
  lib `shouldBe` sort (textList v)
  return lib

-- | Time passes, and the node asks the peer for what it wants: the same
-- hashes as the download manager lists for that peer.
sameRequests :: Relay -> IO [TxHash]
sameRequests r = do
  waitStep r.world 5
  w <- readIORef r.world
  m <- readIORef r.manager
  let (wanted, m') = getRequestsToSend (inPool w) 0 (w.clock * 1000000) m
      hashes = sort (map genTxidHash wanted)
  writeIORef r.manager m'
  got <- listen r.wire (if null hashes then 3000 else 20000) isGetData
  sort [TxHash i.invHash | Got (MGetData (GetData is)) <- got, i <- is] `shouldBe` hashes
  return hashes
  where
    isGetData = \case
      Got (MGetData _) -> True
      _ -> False

-- | Orphans reach a node only from a peer: a raw peer sends transactions
-- whose parents the node does not have.
orphanSpec :: Spec
orphanSpec =
  describe "Orphans from a peer against Bitcoin Core" $
    aroundPeerNode [] relaySetup $
      it "keeps, asks for the parents of, resolves, refuses and evicts the orphans the node does" $ \r -> do
        c <- fresh r.world
        let f = fanOut c (replicate 12 10000000)
            coin = 10000000
            child t fee = spend [op t 0] [out (coin - fee)]
        sends r.world f (Right ())
        mineStep r.world
        -- an orphan: the node keeps it and asks its peer for the parent
        let p1 = spend [op f 0] [out (coin - 1000)]
            k1 = child p1 2000
        peerSends r k1
        o1 <- sameOrphans r
        o1 `shouldBe` [txHashToHex (txHash k1)]
        asked <- sameRequests r
        asked `shouldBe` [txHash p1]
        -- a second orphan of another parent, and one of two parents
        let p2 = spend [op f 1] [out (coin - 1000)]
            p3 = spend [op f 2] [out (coin - 1000)]
            k2 = child p2 2000
            k3 = spend [op p2 0, op p3 0] [out (2 * coin - 5000)]
        peerSends r k2
        peerSends r k3
        o2 <- sameOrphans r
        length o2 `shouldBe` 3
        _ <- sameRequests r
        -- the parent arrives: the orphan enters the pool with it
        peerSends r p1
        samePools r.world
        o3 <- sameOrphans r
        length o3 `shouldBe` 2
        (n1, _) <- poolViews r.world
        length n1 `shouldBe` 2
        -- a parent that the node refuses for good (dust), then its child: not kept
        let bad = spend [op f 3] [out (coin - 2000), out 1]
        peerSends r bad
        peerSends r (child bad 2000)
        o4 <- sameOrphans r
        o4 `shouldBe` o3
        -- orphans too heavy for what one peer may keep: the oldest leave
        let heavy n = spend [op (spend [op f n] [out (coin - 1000)]) 0] [out (coin - 500000), filler 65000]
        forM_ [4 .. 7] $ \n -> peerSends r (heavy n) >> sameOrphans r
        o5 <- sameOrphans r
        length o5 < 6 `shouldBe` True
        samePools r.world
        closeWire r.wire

spec :: Spec
spec = do
  mainSpec
  fullSpec
  expirySpec
  orphanSpec

mainSpec :: Spec
mainSpec = do
  group "single transactions" $ do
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
  group "replacement" $ do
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
  group "TRUC" $ do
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
  group "ephemeral dust" $ do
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
  group "packages" $ do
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
  group "reorganisations" $ do
    it "a transaction of a block comes back" $ \ref -> do
      c <- fresh ref
      sends ref (spend [c] [out (subsidy - 1000)]) (Right ())
      mineStep ref
      samePools ref
      _ <- invalidateStep ref
      samePools ref
      (n, _) <- poolViews ref
      length n `shouldBe` 1
    it "a spend of a coinbase that the reorganisation makes immature" $ \ref -> do
      c <- fresh ref
      let t = spend [c] [out (subsidy - 1000)]
      sends ref t (Right ())
      -- the block taken off may hold transactions that come back; the
      -- spend of the coinbase must not
      _ <- invalidateStep ref
      samePools ref
      (n, _) <- poolViews ref
      [i | (i, _, _, _, _, _) <- n, i == txHashToHex (txHash t)] `shouldBe` []
    it "a lock time that the reorganisation makes non-final" $ \ref -> do
      _ <- fresh ref
      _ <- fresh ref
      w <- readIORef ref
      let c = OutPoint (Map.findWithDefault (TxHash (nullOutPoint.hash).get) (w.tip - 100) w.coinbases) 0
          Tx v _ o wit _ = spend [c] [out (subsidy - 1000)]
          t = Tx v [TxIn c anyoneSig 0] o wit w.tip
      sends ref t (Right ())
      _ <- invalidateStep ref
      samePools ref
      (n, _) <- poolViews ref
      [i | (i, _, _, _, _, _) <- n, i == txHashToHex (txHash t)] `shouldBe` []
    it "a block taken off and put back" $ \ref -> do
      c <- fresh ref
      sends ref (spend [c] [out (subsidy - 1000)]) (Right ())
      mineStep ref
      samePools ref
      hash <- invalidateStep ref
      samePools ref
      (n1, _) <- poolViews ref
      length n1 `shouldBe` 1
      reconsiderStep ref hash
      samePools ref
      (n2, _) <- poolViews ref
      n2 `shouldBe` []
    it "a transaction that comes back is the parent of one in the pool" $ \ref -> do
      c <- fresh ref
      let f = fanOut c [subsidy `div` 2, subsidy `div` 2 - 1000]
          k = spend [op f 0] [out (subsidy `div` 2 - 1000)]
      sends ref f (Right ())
      mineStep ref
      sends ref k (Right ())
      sends ref (spend [op k 0] [out (subsidy `div` 2 - 2000)]) (Right ())
      _ <- invalidateStep ref
      -- the counts of ancestors and descendants show the links
      samePools ref
      (n, _) <- poolViews ref
      sort [a | (_, _, _, _, a, _) <- n] `shouldBe` [1, 2, 3]
    it "a relative lock time that the reorganisation leaves unmet" $ \ref -> do
      c <- fresh ref
      let f = fanOut c [subsidy - 1000]
      sends ref f (Right ())
      mineStep ref
      -- two blocks after the one of its coin, and the next is only the first
      let locked = Tx 2 [TxIn (op f 0) anyoneSig 2] [out (subsidy - 2000)] [] 0
      refused ref locked "non-BIP68-final"
      mineStep ref
      sends ref locked (Right ())
      _ <- invalidateStep ref
      samePools ref
      (n, _) <- poolViews ref
      n `shouldBe` []
  group "the highest fee rate that the caller allows" $ do
    it "sendrawtransaction, one satoshi over and at it" $ \ref -> do
      c <- fresh ref
      -- 85 virtual bytes: 20,000 satoshi for 1000 allow 1700
      let pays fee = spend [c] [out (subsidy - fee)]
      (n1, l1) <- sendStepMax ref 20000 (pays 1701)
      l1 `shouldBe` n1
      n1 `shouldBe` Left "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)"
      samePools ref
      (n2, l2) <- sendStepMax ref 20000 (pays 1700)
      l2 `shouldBe` n2
      either (const False) (const True) n2 `shouldBe` True
      samePools ref
    it "submitpackage, with a child over it" $ \ref -> do
      c <- fresh ref
      let p = spend [c] [out (subsidy - 1000)]
          k = spend [op p 0] [out (subsidy - 11000)]
      (n, l) <- packageStepMax ref 50000 [p, k]
      l `shouldBe` n
      samePools ref
      (n2, l2) <- packageStepMax ref 200000 [p, k]
      l2 `shouldBe` n2
      samePools ref
  group "package replacement of a whole cluster" $ do
    let chain c = scanl (\t k -> spend [op t 0] [out (subsidy - 1000 * k)]) (spend [c] [out (subsidy - 1000)]) [2 .. 8]
    it "a parent and child replace a chain of eight" $ \ref -> do
      c <- fresh ref
      forM_ (chain c) $ \t -> sends ref t (Right ())
      let p = spend [c] [out subsidy]
      packages ref [p, spend [op p 0] [out (subsidy - 7000)]] "package RBF failed: insufficient anti-DoS fees"
      packages ref [p, spend [op p 0] [out (subsidy - 40000)]] "success"
      (n, _) <- poolViews ref
      length n `shouldBe` 2
    it "a package that pays more in all, and less at the top of the diagram" $ \ref -> do
      c <- fresh ref
      let f = fanOut c [subsidy `div` 2, subsidy `div` 2 - 1000]
      sends ref f (Right ())
      mineStep ref
      -- a small transaction of a high rate, replaced by a large package
      sends ref (spend [op f 0] [out (subsidy `div` 2 - 20000)]) (Right ())
      let p = spend [op f 0] [out (subsidy `div` 2), filler 3000]
      packages ref [p, spend [op p 0] [out (subsidy `div` 2 - 30000), filler 3000]] "package RBF failed"
  where
    -- a node for each group, so that the groups run in processes of their own
    group :: String -> SpecWith (IORef World) -> Spec
    group name = describe ("Mempool rules against Bitcoin Core, " <> name) . aroundNode setup
