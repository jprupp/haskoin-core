{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The pool against the mempool of a regtest node of Bitcoin Core, in
-- Podman. Random graphs of real transactions are sent to the node one by
-- one, and given to a pool of the library when the node takes them. Then
-- the two are compared on everything the node shows: the order of mining
-- (@getrawmempool@), every entry (@getrawmempool true@), every cluster
-- with its chunks (@getmempoolcluster@), the diagram
-- (@getmempoolfeeratediagram@), the totals, the memory and the minimum fee
-- (@getmempoolinfo@) and the block template (@getblocktemplate@); after
-- priorities, replacements and blocks too; and, on a node with a mempool
-- of one megabyte, what is evicted when it is full and what the node then
-- refuses for its fee.
--
-- Every coin is locked by P2SH or P2WSH to @OP_TRUE@, so that no key is
-- needed. The clusters stay small enough for the node to prove their
-- order best, which is when the order is the same on every node.
module Haskoin.Validation.BitcoinCore.Mempool.PoolCoreSpec (spec, evictionSpec) where

import BitcoinCore
import Control.Exception (try)
import Control.Lens ((^..), (^?))
import Control.Monad (foldM, forM_, unless)
import Data.Aeson (Value (..), object, (.=))
import Data.Aeson.Key qualified as Key
import Data.Aeson.Lens (key, values, _Integer, _Number, _String)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Int (Int32, Int64)
import Data.List (sort)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Crypto (sha256)
import Haskoin.Transaction.Common
import Haskoin.Util (encodeHex)
import Haskoin.Validation.BitcoinCore.CoreSpec (Chain (..), anyoneScript, anyoneSig, mine, mineMore, subsidy)
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac
import Haskoin.Validation.BitcoinCore.Mempool.Pool
import Haskoin.Validation.BitcoinCore.Policy (FeeRate (..), feeRateFee, virtualTransactionSize)
import Haskoin.Validation.Common (Utxo (..))
import Test.Hspec
import Test.QuickCheck (Gen, choose, elements, frequency, shuffle, vectorOf)
import Test.QuickCheck.Gen (unGen)
import Test.QuickCheck.Random (mkQCGen)

-- | An output that anyone can spend: where it is, its value, and whether
-- it is spent with a witness.
data Coin = Coin
  { point :: !OutPoint,
    amount :: !Word64,
    segwit :: !Bool
  }
  deriving (Eq, Show)

-- | P2WSH of @OP_TRUE@.
witnessScript :: ByteString
witnessScript = B.pack [0x00, 0x20] <> runPutS (serialize (sha256 (B.singleton 0x51)))

-- | A bare multisig of one key in three, which counts for twenty
-- signature operations before it is spent.
multisigScript :: ByteString
multisigScript = B.concat ([B.singleton 0x51] ++ replicate 3 key33 ++ [B.pack [0x53, 0xae]])
  where
    key33 = B.cons 0x21 (B.cons 0x02 (B.replicate 32 0x11))

-- | An output that carries data and no value.
dataScript :: Int -> ByteString
dataScript n = B.pack [0x6a, 0x4d, fromIntegral (n `mod` 256), fromIntegral (n `div` 256)] <> B.replicate n 0x2a

-- | What a transaction of the tests is made of.
data Shape = Shape
  { spends :: ![Coin],
    -- | whether each spendable output has a witness program
    pays :: ![Bool],
    multisigs :: !Int,
    -- | the bytes of a data output, or 0 for none
    padding :: !Int,
    feePaid :: !Word64
  }

-- | The transaction of a shape: the inputs pay the fee, the multisig
-- outputs take 10 000 satoshi each and the others share the rest.
build :: Shape -> Tx
build s = Tx 2 ins outs wit 0
  where
    ins = [TxIn c.point (if c.segwit then B.empty else anyoneSig) 0xfffffffd | c <- s.spends]
    wit = if any (.segwit) s.spends then [[B.singleton 0x51 | c.segwit] | c <- s.spends] else []
    total = sum (map (.amount) s.spends) - s.feePaid - 10000 * fromIntegral s.multisigs
    n = fromIntegral (length s.pays)
    share = total `div` n
    spendable =
      [ TxOut (if i == 0 then total - share * (n - 1) else share) (if w then witnessScript else anyoneScript)
      | (i, w) <- zip [0 :: Int ..] s.pays
      ]
    outs =
      spendable
        ++ replicate s.multisigs (TxOut 10000 multisigScript)
        ++ [TxOut 0 (dataScript s.padding) | s.padding > 0]

-- | The spendable outputs of a transaction.
coinsOf :: Tx -> [Coin]
coinsOf t =
  [ Coin (OutPoint (txHash t) i) o.value (o.script == witnessScript)
  | (i, o) <- zip [0 ..] t.outputs,
    o.script == witnessScript || o.script == anyoneScript
  ]

-- | The signature operation cost that the node counts for a transaction
-- of the tests: 80 for each bare multisig output.
sigOpCostOf :: Tx -> Int64
sigOpCostOf t = 80 * fromIntegral (length (filter ((== multisigScript) . (.script)) t.outputs))

vsizeOf :: Tx -> Int64
vsizeOf t = virtualTransactionSize (fromIntegral (txWeight t)) (sigOpCostOf t) 20

-- | The node, the pool of the library, and what the tests know of both.
data Sim = Sim
  { node :: !Node,
    pool :: !Pool,
    -- | the confirmed coins that the tests may spend
    funding :: ![Coin],
    -- | the transactions that the node took and that are not confirmed
    taken :: !(Map.Map TxHash Tx),
    -- | the value of every output seen
    values :: !(Map.Map OutPoint Word64),
    height :: !Word32,
    counter :: !Int
  }

-- | The coins that a new transaction may spend: confirmed or made by the
-- pool, not spent by the pool, and worth at least an amount. The newest
-- come first.
available :: Word64 -> Sim -> [Coin]
available least s =
  [ c
  | c <- concatMap coinsOf (reverse (Map.elems s.taken)) ++ s.funding,
    c.amount >= least,
    not (isSpent c.point s.pool)
  ]

hexTx :: Tx -> Value
hexTx = String . encodeHex . runPutS . serialize

txidText :: TxHash -> Text
txidText = txHashToHex

-- | A call that the node may refuse: the message of the refusal.
attempt :: Node -> Text -> [Value] -> IO (Either Text Value)
attempt n method params =
  try (rpc n method params) >>= \case
    Right v -> pure (Right v)
    Left (RpcError _ e) -> pure (Left (fromMaybe (T.pack (show e)) (e ^? key "message" . _String)))

sats :: Value -> Maybe Int64
sats v = (\x -> round (x * 100000000)) <$> v ^? _Number

at' :: [Text] -> Value -> Maybe Value
at' [] x = Just x
at' (k : ks) x = x ^? key (Key.fromText k) >>= at' ks

intAt :: [Text] -> Value -> Maybe Integer
intAt path v = at' path v >>= (^? _Integer)

satsAt :: [Text] -> Value -> Maybe Int64
satsAt path v = at' path v >>= sats

-- | Draws from a generator with a seed of its own for each call.
draw :: Sim -> Gen a -> (a, Sim)
draw s g = (unGen g (mkQCGen (s.counter * 7919 + 17)) 30, s {counter = s.counter + 1})

feeOf :: Sim -> Tx -> Int64
feeOf s t =
  fromIntegral (sum [Map.findWithDefault 0 i.outpoint s.values | i <- t.inputs])
    - fromIntegral (sum (map (.value) t.outputs))

entryFor :: Sim -> Tx -> NewEntry
entryFor s t =
  NewEntry
    { tx = t,
      fee = feeOf s t,
      time = 0,
      height = s.height,
      sequence = sequenceNumber s.pool,
      spendsCoinbase = False,
      sigOpCost = sigOpCostOf t,
      lockPoints = LockPoints 0 0 Nothing
    }

remember :: Tx -> Sim -> Sim
remember t s =
  s
    { taken = Map.insert (txHash t) t s.taken,
      values = foldl (\m c -> Map.insert c.point c.amount m) s.values (coinsOf t)
    }

-- | Forgets the transactions that are not in the pool any more.
prune :: Sim -> Sim
prune s = s {taken = Map.filterWithKey (\h _ -> existsTxid h s.pool) s.taken}

-- | A random transaction on some coins, with a data output of up to a
-- number of bytes.
genShape :: Int -> [Coin] -> Gen Shape
genShape maxPadding coins = do
  nIn <- frequency [(5, pure 1), (3, pure 2), (1, pure 3)]
  -- Mostly recent coins, so that the graphs are deep and wide.
  recent <- shuffle (take 12 coins)
  older <- shuffle (drop 12 coins)
  -- With padding a cluster is soon at its size limit: spread out.
  favourRecent <- frequency [(3, pure True), (if maxPadding > 0 then 4 else 2, pure False)]
  let chosen = take nIn (if favourRecent then recent ++ older else older ++ recent)
  nOut <- frequency [(3, pure 1), (4, pure 2), (1, pure 3)]
  outs <- vectorOf nOut (frequency [(2, pure False), (1, pure True)])
  multi <- frequency [(12, pure 0), (1, pure 1), (1, pure 2)]
  pad <-
    if maxPadding > 0
      then choose (maxPadding `div` 3, maxPadding)
      else frequency [(8, pure 0), (1, choose (1, 400))]
  rate <- elements [1, 1, 2, 2, 3, 5, 5, 8, 10, 20, 20, 50 :: Word64]
  exact <- frequency [(2, pure True), (1, pure False)]
  extra <- choose (0, 300)
  let size = fromIntegral (vsizeOf (build (Shape chosen outs multi pad 0)))
  pure (Shape chosen outs multi pad (rate * size + (if exact then 0 else extra)))

-- | Sends a transaction to the node. When the node takes it, so does the
-- pool; when the node refuses it, the reason is returned.
submit :: Tx -> Sim -> IO (Either Text Sim)
submit t s = do
  r <- attempt s.node "sendrawtransaction" [hexTx t, Number 0]
  case r of
    Left why -> pure (Left why)
    Right _ -> case addUnchecked (entryFor s t) s.pool of
      Left e -> fail ("the pool refuses what the node took: " <> show e)
      Right (_, p) -> pure (Right (remember t s {pool = p}))

-- | Submits a number of random transactions. A refusal for the size of a
-- cluster must be one that the pool predicts, and no other is expected.
grow :: Int -> Sim -> IO Sim
grow count s0 = foldM step s0 [1 .. count]
  where
    step s _ = do
      let (shape, s1) = draw s (genShape 0 (available 60000 s))
          t = build shape
          fits = checkPolicyLimits t s1.pool
      r <- submit t s1
      case r of
        Right s2 -> do
          unless fits $ expectationFailure "the node took a transaction that the pool counts over the cluster limits"
          pure s2
        Left why -> do
          (why, fits) `shouldBe` ("too-large-cluster", False)
          pure s1

-- | The chunks of a cluster given in its order: the entries are cut where
-- the adjusted weight of a chunk is reached.
chunksOf :: Pool -> [Entry] -> [(FeeFrac, [Entry])]
chunksOf _ [] = []
chunksOf p ms@(m : _) = (rate, run) : chunksOf p rest
  where
    rate = chunkFeerate m p
    (run, rest) = takeWeight (0 :: Int32) ms
    takeWeight :: Int32 -> [Entry] -> ([Entry], [Entry])
    takeWeight _ [] = ([], [])
    takeWeight acc (x : xs)
      | acc + x.adjustedWeight >= rate.size = ([x], xs)
      | otherwise = let (r, more) = takeWeight (acc + x.adjustedWeight) xs in (x : r, more)

-- | Compares the pool with everything the node shows of its mempool; the
-- block template too when asked, which the node keeps for five seconds
-- unless the chain moved.
compareAll :: Bool -> Sim -> IO Sim
compareAll template s = do
  let n = s.node
  -- The order of mining. The node orders every cluster to answer; so
  -- does 'settle'.
  order <- rpc n "getrawmempool" []
  let p = settle s.pool
      ordered = entryAll p
      ids = map (txidText . (.txid))
  (order ^.. values . _String) `shouldBe` ids ordered
  -- Every entry.
  verbose <- rpc n "getrawmempool" [Bool True]
  forM_ ordered $ \e -> do
    let name = T.unpack (txidText e.txid)
    v <- maybe (fail ("the node has no entry for " <> name)) pure (at' [txidText e.txid] verbose)
    let (ancN, ancSize, ancFee) = ancestorData e p
        (descN, descSize, descFee) = descendantData e p
        chunk = chunkFeerate e p
        got =
          ( [intAt ["vsize"] v, intAt ["weight"] v, intAt ["height"] v, intAt ["chunkweight"] v],
            map (\k -> intAt [k] v) ["ancestorcount", "ancestorsize", "descendantcount", "descendantsize"],
            [satsAt ["fees", "base"] v, satsAt ["fees", "modified"] v, satsAt ["fees", "ancestor"] v],
            [satsAt ["fees", "descendant"] v, satsAt ["fees", "chunk"] v],
            (sort (v ^.. key "depends" . values . _String), sort (v ^.. key "spentby" . values . _String)),
            v ^? key "wtxid" . _String
          )
        expected =
          ( map Just [toInteger e.vsize, toInteger e.weight, toInteger e.height, toInteger chunk.size],
            map Just [toInteger ancN, toInteger ancSize, toInteger descN, toInteger descSize],
            map Just [e.fee, e.modifiedFee, ancFee],
            map Just [descFee, chunk.fee],
            (sort (ids (parents e p)), sort (ids (children e p))),
            Just (txidText e.wtxid)
          )
    (name, got) `shouldBe` (name, expected)
  -- Every cluster, with its chunks, once.
  _ <-
    foldM
      ( \seen e ->
          if Set.member e.txid seen
            then pure seen
            else do
              c <- rpc n "getmempoolcluster" [String (txidText e.txid)]
              let members = cluster e.txid p
                  chunksOfNode =
                    [ ( ch ^.. key "txs" . values . _String,
                        ch ^? key "chunkfee" >>= sats,
                        ch ^? key "chunkweight" . _Integer
                      )
                    | ch <- c ^.. key "chunks" . values
                    ]
                  chunksOfPool = [(ids run, Just f.fee, Just (toInteger f.size)) | (f, run) <- chunksOf p members]
              chunksOfNode `shouldBe` chunksOfPool
              (c ^? key "txcount" . _Integer) `shouldBe` Just (toInteger (length members))
              (c ^? key "clusterweight" . _Integer) `shouldBe` Just (sum [toInteger m.adjustedWeight | m <- members])
              pure (foldr (Set.insert . (.txid)) seen members)
      )
      Set.empty
      ordered
  -- The diagram.
  diagram <- rpc n "getmempoolfeeratediagram" []
  [(d ^? key "weight" . _Integer, d ^? key "fee" >>= sats) | d <- diagram ^.. values]
    `shouldBe` [(Just (toInteger f.size), Just f.fee) | f <- feerateDiagram p]
  -- The totals, the memory and the minimum fee.
  info <- rpc n "getmempoolinfo" []
  let (FeeRate minFee, _) = getMinFee 0 p
  ( info ^? key "size" . _Integer,
    info ^? key "bytes" . _Integer,
    info ^? key "total_fee" >>= sats,
    info ^? key "usage" . _Integer,
    info ^? key "mempoolminfee" >>= sats
    )
    `shouldBe` ( Just (toInteger (poolSize p)),
                 Just (toInteger (totalTxSize p)),
                 Just (totalFee p),
                 Just (toInteger (dynamicMemoryUsage p)),
                 Just (max minFee 100)
               )
  -- The block template.
  if template
    then do
      gbt <- rpc n "getblocktemplate" [object ["rules" .= [String "segwit"]]]
      (gbt ^.. key "transactions" . values . key "txid" . _String)
        `shouldBe` ids (assembleBlock defaultBlockOptions (const True) p)
    else pure ()
  -- The consistency check of the node, on the coins that the tests know.
  let view o = (\v -> Utxo (TxOut v anyoneScript) 1 False) <$> Map.lookup o s.values
  check view (s.height + 1) p `shouldBe` Right ()
  pure s {pool = p}

-- | Gives random priorities on the node and in the pool.
prioritise :: Int -> Sim -> IO Sim
prioritise count s0 = foldM step s0 [1 .. count]
  where
    step s _ = do
      let gen = (,) <$> elements (Map.keys s.taken) <*> elements [-2000, -300, 150, 1000, 5000, 40000]
          ((h, d), s1) = draw s gen
      _ <- rpc s1.node "prioritisetransaction" [String (txidText h), Number 0, Number (fromIntegral d)]
      pure s1 {pool = prioritiseTransaction h d s1.pool}

-- | Tries to replace a transaction of the pool by one that pays more than
-- it and its descendants, and so passes every rule of replacement but,
-- perhaps, the comparison of the diagrams. The node and the pool must
-- agree on that comparison.
replace :: Sim -> IO (Sim, Text)
replace s = do
  let gen =
        (,,)
          <$> elements (Map.elems s.taken)
          <*> frequency [(1, pure 0), (1, choose (2000, 9000))]
          <*> elements [1, 500, 20000]
      ((victim, pad, extra), s1) = draw s gen
      p = s1.pool
      firstHasWitness = case victim.witness of
        (stack : _) -> not (null stack)
        [] -> False
      spent = case victim.inputs of
        (i : _) -> [Coin i.outpoint (Map.findWithDefault 0 i.outpoint s1.values) firstHasWitness]
        [] -> []
      fresh = take 1 [c | c <- s1.funding, not (isSpent c.point p)]
      conflicts = maybe [] (`descendants` p) (lookupTxid (txHash victim) p)
      paid = sum [e.modifiedFee | e <- conflicts]
      shape0 = Shape (spent ++ fresh) [False] 0 pad 0
      size = vsizeOf (build shape0)
      t = build shape0 {feePaid = fromIntegral (max 0 paid + size + extra)}
  r <- attempt s1.node "sendrawtransaction" [hexTx t, Number 0]
  let staged = do
        (_, c0) <- either (const Nothing) Just (stageAddition (entryFor s1 t) (openChangeSet p))
        Just (chunksForRbf (foldl (flip stageRemoval) c0 conflicts))
  case (r, staged) of
    (Right _, Just (Right (old, new), c)) -> do
      compareChunks new old `shouldBe` Just GT
      let (p', removed) = applyChangeSet c
      sort [x.entry.txid | x <- removed] `shouldBe` sort (map (.txid) conflicts)
      map (.reason) removed `shouldSatisfy` all (== Replaced)
      pure (prune (remember t s1 {pool = p'}), "replaced")
    (Left why, Just (Right (old, new), _))
      | "replacement-failed" `T.isPrefixOf` why || "insufficient feerate" `T.isInfixOf` why -> do
          compareChunks new old `shouldNotBe` Just GT
          pure (s1, "diagram")
    (Left why, Just (Left ClusterLimitExceeded, _)) | "too-large-cluster" `T.isPrefixOf` why -> pure (s1, "cluster")
    (other, _) -> fail ("replacement: the node says " <> show other <> " and the pool disagrees")

-- | Mines the best transactions of the pool in a block, on the node and
-- in the pool.
mineSome :: Int -> Sim -> IO Sim
mineSome count s = do
  let chosen = take count (entryAll s.pool)
      mined = map (.tx) chosen
      spent = Set.fromList [i.outpoint | t <- mined, i <- t.inputs]
  info <- rpc s.node "getdescriptorinfo" [String ("raw(" <> encodeHex anyoneScript <> ")")]
  descriptor <- maybe (fail "no descriptor") pure (info ^? key "descriptor" . _String)
  _ <- rpc s.node "generateblock" [String descriptor, Array (foldMap (pure . String . txidText . (.txid)) chosen)]
  let (p, removed) = removeForBlock 0 mined s.pool
  map (.reason) removed `shouldSatisfy` all (== InBlock)
  length removed `shouldBe` length chosen
  pure
    (prune s {pool = p, height = s.height + 1})
      { funding = [c | c <- concatMap coinsOf mined ++ s.funding, not (Set.member c.point spent)]
      }

-- | A node with a mined chain, and a confirmed transaction that pays a
-- number of coins of seven million satoshi.
start :: PoolOptions -> Int -> Node -> IO Sim
start options coins n = do
  chain <- mine n
  cb <- maybe (fail "no coinbase") pure (Map.lookup 1 chain.coinbases)
  let outs =
        [TxOut 7000000 (if even i then anyoneScript else witnessScript) | i <- [1 .. coins]]
          ++ [TxOut (subsidy - 7000000 * fromIntegral coins - 100000) anyoneScript]
      fund = Tx 2 [TxIn (OutPoint cb 0) anyoneSig 0xffffffff] outs [] 0
  _ <- rpc n "sendrawtransaction" [hexTx fund, Number 0]
  chain' <- mineMore n 1
  p <- either (fail . show) pure (newPool options)
  let funding = take coins (coinsOf fund)
  pure
    Sim
      { node = n,
        pool = p,
        funding = funding,
        taken = Map.empty,
        values = Map.fromList [(c.point, c.amount) | c <- funding],
        height = chain'.tip,
        counter = 0
      }

-- | One transaction with padding on a node whose mempool is small. The
-- node refuses it when it pays less than the minimum fee of the pool, or
-- when it is the one that is evicted; the pool must say which. Counts
-- the evictions, the refusals for the fee, and the evictions that left a
-- cluster to put in order again: after those the node counts less memory
-- than once it has ordered the cluster, and the pool must count the same.
fill :: (Sim, Int, Int, Int) -> Int -> IO (Sim, Int, Int, Int)
fill (s, evicted, refused, unordered) i = do
  let (shape, s1) = draw s (genShape 8000 (available 600000 s))
      t = build shape
      e = entryFor s1 t
      (FeeRate minFee, _) = getMinFee 0 s1.pool
      tooCheap = e.fee < feeRateFee (FeeRate minFee) (vsizeOf t)
      fits = checkPolicyLimits t s1.pool
  r <- attempt s1.node "sendrawtransaction" [hexTx t, Number 0]
  (p1, p2, removed) <- case addUnchecked e s1.pool of
    Left err -> fail (show err)
    Right (_, added) ->
      let (trimmed, out, _) = trimToSize (poolOptions added).maxSizeBytes added in pure (added, trimmed, out)
  let selfEvicted = existsTxid (txHash t) p1 && not (existsTxid (txHash t) p2)
  (s2, gone, cheap) <- case r of
    Left why
      | tooCheap -> do
          why `shouldSatisfy` T.isPrefixOf "mempool min fee not met"
          pure (s1, 0, 1)
      | not fits -> do
          why `shouldBe` "too-large-cluster"
          pure (s1, 0, 0)
      | otherwise -> do
          (why, selfEvicted) `shouldBe` ("mempool full", True)
          pure (prune s1 {pool = p2}, length removed, 0)
    Right _ -> do
      (tooCheap, fits, selfEvicted) `shouldBe` (False, True, False)
      pure (prune (remember t s1 {pool = p2}), length removed, 0)
  -- After an eviction, the memory that the node counts before it has put
  -- what is left of the clusters in order again, and its minimum fee.
  if gone > 0
    then do
      info <- rpc s2.node "getmempoolinfo" []
      let (FeeRate asked, _) = getMinFee 0 s2.pool
      (info ^? key "size" . _Integer, info ^? key "usage" . _Integer, info ^? key "mempoolminfee" >>= sats)
        `shouldBe` ( Just (toInteger (poolSize s2.pool)),
                     Just (toInteger (dynamicMemoryUsage s2.pool)),
                     Just (max asked 100)
                   )
    else pure ()
  -- Every tenth transaction, the transactions of the node. The node
  -- orders its clusters to answer, so the pool does too.
  s3 <-
    if i `mod` 10 == 0
      then do
        order <- rpc s2.node "getrawmempool" []
        let p3 = settle s2.pool
        (order ^.. values . _String) `shouldBe` map (txidText . (.txid)) (entryAll p3)
        pure s2 {pool = p3}
      else pure s2
  let lazy = gone > 0 && dynamicMemoryUsage (settle s2.pool) /= dynamicMemoryUsage s2.pool
  pure (s3, evicted + gone, refused + cheap, unordered + fromEnum lazy)

spec :: Spec
spec = describe "Pool against Bitcoin Core" $
  aroundNodeWith
    ["-limitancestorcount=100", "-limitdescendantcount=100"]
    (start defaultPoolOptions {maxSizeBytes = 5000000} 400)
    $ it "agrees on graphs of transactions, priorities, replacements and blocks"
    $ \s0 -> do
      s1 <- grow 90 s0 >>= compareAll True
      poolSize s1.pool `shouldSatisfy` (> 50)
      s2 <- prioritise 25 s1 >>= compareAll False
      (s3, outcomes) <-
        foldM (\(s, acc) _ -> (\(s', o) -> (s', o : acc)) <$> replace s) (s2, []) [1 .. 24 :: Int]
      -- Both outcomes of the comparison of diagrams must have been seen.
      outcomes `shouldSatisfy` (\os -> "replaced" `elem` os && "diagram" `elem` os)
      s4 <- compareAll False s3
      s5 <- mineSome 40 s4 >>= compareAll True
      s6 <- grow 70 s5 >>= compareAll False
      s7 <- mineSome 25 s6 >>= prioritise 10 >>= compareAll True
      poolSize s7.pool `shouldSatisfy` (> 50)

-- | The tests of a full mempool, which the spec of another module runs so
-- that the two nodes are run by two test processes.
evictionSpec :: Spec
evictionSpec = describe "Full pool against Bitcoin Core" $
  aroundNodeWith
    -- Without the consistency check that a regtest node runs after every
    -- transaction, and which orders every cluster as a side effect: the
    -- node is then as lazy as on the main network, and so must the pool be.
    [ "-maxmempool=1",
      "-limitclustersize=20",
      "-limitancestorcount=100",
      "-limitdescendantcount=100",
      "-checkmempool=0"
    ]
    (start small 480)
    $ it "evicts the same transactions when the mempool is full, and asks the same fee after"
    $ \s0 -> do
      (s1, evicted, refused, unordered) <- foldM fill (s0, 0, 0, 0) [1 .. 230]
      (evicted, refused, unordered) `shouldSatisfy` (\(e, r, u) -> e >= 10 && r >= 2 && u >= 2)
      _ <- compareAll True s1
      pure ()
  where
    small = defaultPoolOptions {maxSizeBytes = 1000000, limits = defaultLimits {clusterSizeVBytes = 20000}}
