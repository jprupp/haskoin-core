{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | "Haskoin.Validation", the entry for both chains, tested through the
-- entry only: a regtest chain of each family followed through a
-- reorganisation with the in-memory set of coins, the real blocks of both
-- main networks, a block below the anchor, and transactions for relay.
module Haskoin.ValidationSpec
  ( spec,

    -- * Building blocks, for "Haskoin.Validation.PinnedSpec"
    opTrue,
    blockOn,
    emptyBlocks,
    spend,
    spendWith,
    coinbaseCoin,
    txCoin,
  )
where

import Control.Monad (forM_, when)

import Data.Bits (xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Either (isLeft, isRight)
import Data.Map.Strict qualified as Map
import Data.Maybe (isJust)
import Data.Text qualified as T
import Data.Text.Encoding (decodeUtf8)
import Data.Word (Word32, Word64, Word8)
import Haskoin.Block.Common (Block (..), BlockHeader (..), BlockHeight, headerHash)
import Haskoin.Block.Headers
  ( BlockHeaders (..),
    HeaderMemory,
    HeaderState,
    computeSubsidy,
    initialChain,
    mineBlock,
    runHeaderMemory,
  )
import Haskoin.Block.Headers qualified as Headers
import Haskoin.Crypto (addressHash, sha256)
import Haskoin.Network.Constants (bch, bchRegTest, btc, btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxIn (..), TxOut (..), nullOutPoint, txHash)
import Haskoin.Util (decodeHex)
import Haskoin.Validation
import Haskoin.Validation.BitcoinCashNode.Abla (AblaState (..), ablaConfig, nextBlockState)
import Haskoin.Validation.BitcoinCashNode.MainnetSpec qualified as CashMainnet
import Haskoin.Validation.BitcoinCore.Block (computeMerkleRoot, coinbaseHeightPrefix)
import Haskoin.Validation.BitcoinCore.MainnetSpec qualified as CoreMainnet
import Haskoin.Validation.BitcoinCore.Policy qualified as CorePolicy
import Haskoin.Validation.UtxoMap
import Test.Hspec

spec :: Spec
spec = do
  regtestSpec btcRegTest
  -- the rules of today from block 1: the chain is below the heights where
  -- the regtest of the node starts some of them (lateRules)
  regtestSpec bchRegTest {lateRules = Nothing}
  mainnetSpec
  anchorSpec
  relaySpec
  stateSpec

-- * Building blocks

opTrue :: ByteString
opTrue = B.singleton 0x51

-- | A long enough time for every header of the tests.
now :: Word32
now = 2000000000

-- | A coinbase at a height, with a tag that tells branches apart, paying
-- the subsidy and the fees to @OP_TRUE@.
coinbaseAt :: Network -> Word8 -> BlockHeight -> Word64 -> Tx
coinbaseAt net tag h fees =
  Tx
    { version = 1,
      inputs = [TxIn nullOutPoint (coinbaseHeightPrefix h <> B.pack [tag, 0, 0, 0, 0, 0, 0, 0]) 0xffffffff],
      outputs = [TxOut (computeSubsidy net h + fees) opTrue],
      witness = [],
      locktime = 0
    }

-- | A transaction that spends one coin locked to @OP_TRUE@ to two more, less
-- a fee of 1000, with this sequence.
spendWith :: Word32 -> (OutPoint, Word64) -> Tx
spendWith sequence' (op, value) =
  Tx
    { version = 2,
      inputs = [TxIn op B.empty sequence'],
      outputs = [TxOut half opTrue, TxOut (value - half - 1000) opTrue],
      witness = [],
      locktime = 0
    }
  where
    half = value `div` 2

spend :: (OutPoint, Word64) -> Tx
spend = spendWith 0xffffffff

-- | A mined block over a parent at a height, with its transactions (at most
-- one besides the coinbase, so that no order of the chain matters).
blockOn :: Network -> Word8 -> BlockHeader -> BlockHeight -> [Tx] -> Block
blockOn net tag parent h txs = Block {header = mined, txs = all'}
  where
    all' = coinbaseAt net tag h (1000 * fromIntegral (length txs)) : txs
    header =
      BlockHeader
        { version = 0x20000000,
          prev = headerHash parent,
          merkle = fst (computeMerkleRoot [(txHash t).get | t <- all']),
          timestamp = parent.timestamp + 600,
          bits = 0x207fffff,
          nonce = 0
        }
    mined = maybe (error "no nonce") id (mineBlock net 0 header)

-- * Following a chain

-- | What a program that follows the chain keeps.
data Node = Node
  { headers :: !HeaderMemory,
    coins :: !UtxoMap,
    state :: !ChainState
  }

startNode :: Network -> Node
startNode net = Node (initialChain net) emptyUtxoMap (genesisState net)

-- | Connect the header, read the context from the header chain, and connect
-- the block to the coins.
connect :: Network -> Node -> Block -> Either String (Node, ProcessedBlock, ChainContext)
connect net n b = do
  let (found, headers') = runHeaderMemory (contextOf b) n.headers
  ctx <- found
  p <- either (Left . T.unpack . invalidBlockReason) Right (processBlock net n.state ctx (utxoMapView n.coins) b)
  return (Node headers' (applyChanges p.changes n.coins) p.state, p, ctx)
  where
    contextOf :: Block -> HeaderState (Either String ChainContext)
    contextOf blk = do
      r <- Headers.connectBlock net now blk.header
      case r of
        Left e -> return (Left e)
        Right _ -> do
          parent <- getBlockHeader blk.header.prev
          maybe (return (Left "no parent")) (\p -> blockContext p (utxoMapView n.coins) blk) parent

-- | Connect blocks in order, keeping what each gave.
connectAll :: Network -> Node -> [Block] -> Either String (Node, [(ProcessedBlock, ChainContext)])
connectAll net n0 = go n0 []
  where
    go n acc [] = Right (n, reverse acc)
    go n acc (b : rest) = do
      (n', p, ctx) <- connect net n b
      go n' ((p, ctx) : acc) rest

-- | The output 0 of a coinbase, with its value.
coinbaseCoin :: Block -> (OutPoint, Word64)
coinbaseCoin b = case b.txs of
  cb : _ -> (OutPoint (txHash cb) 0, sum (map (.value) (take 1 cb.outputs)))
  [] -> error "no coinbase"

-- | An output of the second transaction of a block, with its value.
txCoin :: Word32 -> Block -> (OutPoint, Word64)
txCoin i b = case drop 1 b.txs of
  t : _ -> (OutPoint (txHash t) i, sum (map (.value) (take 1 (drop (fromIntegral i) t.outputs))))
  [] -> error "no transaction"

-- | Mine blocks with only a coinbase, from a parent at a height.
emptyBlocks :: Network -> BlockHeader -> BlockHeight -> Int -> [Block]
emptyBlocks net parent h count
  | count <= 0 = []
  | otherwise =
      let b = blockOn net 0 parent h []
       in b : emptyBlocks net b.header (h + 1) (count - 1)

regtestSpec :: Network -> Spec
regtestSpec net = describe ("a regtest chain of " <> net.name) $ do
  let base = emptyBlocks net net.genesisHeader 1 100
      top = case reverse base of
        b : _ -> b
        [] -> error "no block"
      cb :: Int -> (OutPoint, Word64)
      cb h = coinbaseCoin (case drop (h - 1) base of b : _ -> b; [] -> error "height")
      -- branch A: 101 spends the coinbase of 1, 102 that of 2 and an
      -- output of 101
      a101 = blockOn net 1 top.header 101 [spend (cb 1)]
      a102 = blockOn net 1 a101.header 102 [spend (cb 2)]
      -- branch B, from 100: 101 spends the coinbase of 1 in another
      -- transaction, 102 an output of
      -- 101, 103 the other output of 101 with a relative lock of 512 s
      b101 = blockOn net 2 top.header 101 [spendWith 0xfffffffe (cb 1)]
      b102 = blockOn net 2 b101.header 102 [spend (txCoin 0 b101)]
      b103 = blockOn net 2 b102.header 103 [spendWith 0x00400001 (txCoin 1 b101)]
      (atTop, _) = either error id (connectAll net (startNode net) base)
      (onA, resultsA) = either error id (connectAll net atTop [a101, a102])
  it "connects 100 blocks of coinbases from the genesis block" $ do
    utxoMapSize atTop.coins `shouldBe` 100
    chainStateAbla atTop.state `shouldSatisfy` (if net.name == "bchreg" then (/= Nothing) else (== Nothing))
  it "connects blocks that spend coins, and counts their fees" $ do
    map ((.fees) . fst) resultsA `shouldBe` [1000, 1000]
    map ((.validated) . fst) resultsA `shouldBe` [True, True]
    utxoMapSize onA.coins `shouldBe` 100 - 2 + 2 + 2 * 2
  it "undoes a branch, connects another, and ends where a direct build ends" $ do
    -- undo 102 and 101 of branch A, from the tip down
    let undone = foldl' (flip undoChanges) onA.coins (reverse (map ((.changes) . fst) resultsA))
    undone `shouldBe` atTop.coins
    -- the headers of branch A stay in the store, as they do in a node
    let withA = Node onA.headers undone atTop.state
    case (connectAll net withA [b101, b102, b103], connectAll net (startNode net) (base <> [b101, b102, b103])) of
      (Right (reorged, _), Right (direct, _)) -> do
        utxoMapToList reorged.coins `shouldBe` utxoMapToList direct.coins
        reorged.state `shouldBe` direct.state
      (r1, r2) -> expectationFailure (show (fmap (const ()) r1, fmap (const ()) r2))
  it "reads from the header chain the median time past that a relative lock needs" $
    case connectAll net atTop [b101, b102] of
      Left e -> expectationFailure e
      Right (n, _) -> do
        lockTimeHeights 103 (utxoMapView n.coins) b103.txs `shouldBe` [100]
        case connect net n b103 of
          Left e -> expectationFailure e
          Right (_, _, ctx) -> do
            fmap (const ()) (ctx.medianTimeAt 100) `shouldBe` Just ()
            ctx.medianTimeAt 99 `shouldBe` Nothing
            ctx.height `shouldBe` 103
  -- the rules of today: the regtest of Bitcoin Cash starts BIP 68 only at
  -- 576 ('lateRules'), so its case is the network without its late rules
  it "refuses the relative lock without the median time past it counts from" $
    case connectAll net atTop [b101, b102] of
      Left e -> expectationFailure e
      Right (n, (_, ctx102) : _) -> do
        let ctx =
              ChainContext
                { height = 103,
                  medianTimePast = ctx102.medianTimePast + 1200,
                  medianTimeAt = const Nothing
                }
            today = net {lateRules = Nothing}
        processBlock today n.state ctx (utxoMapView n.coins) b103 `shouldSatisfy` isLeft
        -- below 576 on the regtest of Bitcoin Cash, as in the node, the
        -- relative lock is not a rule of the block, and it is accepted
        when (isJust net.lateRules) $
          processBlock net n.state ctx (utxoMapView n.coins) b103 `shouldSatisfy` isRight
      Right _ -> expectationFailure "no block"
  it "gives the same result with the scripts in parallel, in steps, or known" $ do
    let ctx0 = ChainContext {height = 101, medianTimePast = top.header.timestamp, medianTimeAt = const Nothing}
        view = utxoMapView atTop.coins
        direct = processBlock net atTop.state ctx0 view a101
    direct `shouldSatisfy` isRight
    processBlockParallel noKnownScripts net atTop.state ctx0 view a101 `shouldBe` direct
    processBlockSkipping (const (Just 0)) net atTop.state ctx0 view a101 `shouldBe` direct
    let prepared = prepareBlock noKnownScripts net atTop.state ctx0 view a101
    fmap (length . preparedJobs) prepared `shouldBe` Right 1
    fmap (map forceScriptJob . preparedJobs) prepared `shouldBe` Right [()]
    (prepared >>= finishPreparedBlock) `shouldBe` direct
    fmap (length . preparedJobs) (prepareBlock (const (Just 0)) net atTop.state ctx0 view a101) `shouldBe` Right 0
  it "refuses a block that spends a coinbase too early, with the reason of the node" $ do
    let early = blockOn net 1 top.header 101 [spend (cb 2)]
        ctx0 = ChainContext {height = 101, medianTimePast = top.header.timestamp, medianTimeAt = const Nothing}
    fmap (const ()) (processBlock net atTop.state ctx0 (utxoMapView atTop.coins) early)
      `shouldSatisfy` either
        ((`elem` ["bad-txns-premature-spend-of-coinbase"]) . invalidBlockReason)
        (const False)
  it "refuses a script that fails, and a known script is not run" $ do
    let lock = (spend (cb 1)) {outputs = [TxOut 1000 (B.singleton 0x00), TxOut 1000 opTrue]} :: Tx
        b1 = blockOn net 1 top.header 101 [lock]
        spender = (spend (OutPoint (txHash lock) 0, 1000)) {outputs = [TxOut 0 opTrue, TxOut 0 opTrue]} :: Tx
        b2 = blockOn net 1 b1.header 102 [spender]
    case connect net atTop b1 of
      Left e -> expectationFailure e
      Right (n, _, _) -> do
        let ctx = ChainContext {height = 102, medianTimePast = b1.header.timestamp, medianTimeAt = const Nothing}
            r = processBlock net n.state ctx (utxoMapView n.coins) b2
        fmap (const ()) r `shouldSatisfy` either (const True) (const False)
        either (T.unpack . invalidBlockReason) (const "") r
          `shouldSatisfy` (\s -> s == "blk-bad-inputs" || "block-script-verify-flag-failed" `isPrefixOf'` s)
        fmap (.validated) (processBlockSkipping (const (Just 0)) net n.state ctx (utxoMapView n.coins) b2)
          `shouldBe` Right True
  where
    isPrefixOf' p s = p == take (length p) s

-- * The real blocks of the main networks

mainnetSpec :: Spec
mainnetSpec = describe "real blocks of the main networks" $ do
  coreBlocks <- runIO CoreMainnet.readFixtures
  cashBlocks <- runIO CashMainnet.readMainnetBlocks
  it "validates the blocks of Bitcoin with the state at the anchor" $
    forM_ coreBlocks $ \f -> do
      let r = processBlock btc anchored f.context (`Map.lookup` f.coins) f.block
          anchored = maybe (error "no anchor state") id (anchorState btc)
      fmap (.validated) r `shouldBe` Right True
      processBlockParallel noKnownScripts btc anchored f.context (`Map.lookup` f.coins) f.block `shouldBe` r
  it "validates the blocks of Bitcoin Cash, and gives the next state" $
    forM_ cashBlocks $ \b -> do
      let ctx = ChainContext {height = b.height, medianTimePast = b.medianTimePast, medianTimeAt = const Nothing}
          st = chainStateFromAbla (Just b.parent)
          r = processBlock bch st ctx (`Map.lookup` b.coins) b.block
      fmap (.validated) r `shouldBe` Right True
      fmap (chainStateAbla . (.state)) r
        `shouldBe` Right (Just (nextBlockState (ablaConfig bch) (fromIntegral (blockBytes b.block)) b.parent))
      processBlockParallel noKnownScripts bch st ctx (`Map.lookup` b.coins) b.block `shouldBe` r
  it "starts Bitcoin Cash at the anchor from the floors of the state" $ do
    let floors :: AblaState -> (Word64, Word64)
        floors s = (s.controlBlockSize, s.elasticBufferSize)
    fmap (fmap floors . chainStateAbla) (anchorState bch) `shouldBe` Just (Just (16000000, 16000000))
    forM_ cashBlocks $ \b -> floors b.parent `shouldBe` (16000000, 16000000)
  it "refuses a block of Bitcoin with one signature byte changed" $
    case coreBlocks of
      f : _ -> case flipSignature f.block of
        Nothing -> pendingWith "no signature to change"
        Just bad ->
          processBlock btc (genesisState btc) f.context (`Map.lookup` f.coins) bad
            `shouldSatisfy` either (const True) (const False)
      [] -> expectationFailure "no block"
  where
    blockBytes :: Block -> Int
    blockBytes = B.length . runPutS . serialize

-- | The block with one byte flipped in the first input script that has
-- one, the Merkle root made again. 'Nothing' when every input script is
-- empty.
flipSignature :: Block -> Maybe Block
flipSignature (Block h txs) = case break hasScript (drop 1 txs) of
  (pre, t : post) ->
    let t' = t {inputs = flipFirst t.inputs} :: Tx
        txs' = take 1 txs <> pre <> (t' : post)
     in Just (Block h {merkle = fst (computeMerkleRoot [(txHash x).get | x <- txs'])} txs')
  _ -> Nothing
  where
    hasScript :: Tx -> Bool
    hasScript t = any (\i -> B.length i.script > 20) t.inputs
    flipFirst :: [TxIn] -> [TxIn]
    flipFirst (TxIn op script sq : rest)
      | B.length script > 20 =
          TxIn op (B.take 10 script <> B.singleton (B.index script 10 `xor` 1) <> B.drop 11 script) sq : rest
      | otherwise = TxIn op script sq : flipFirst rest
    flipFirst [] = []

-- * Below the anchor

block100000 :: IO Block
block100000 = do
  hex <- B.readFile "data/block_100000.hex"
  either fail return (maybe (Left "hex") Right (decodeHex (T.strip (decodeUtf8 hex))) >>= runGetS deserialize)

anchorSpec :: Spec
anchorSpec = describe "the anchor" $ do
  block <- runIO block100000
  -- each transaction but the coinbase is given 1000 satoshis more than it
  -- pays on its first input, and nothing on the others
  let txs = drop 1 block.txs
      given =
        [ (i.outpoint, Utxo (TxOut v (B.singleton 0x51)) 99999 False)
        | t <- txs,
          (k, i) <- zip [0 :: Int ..] t.inputs,
          let v = if k == 0 then sum (map (.value) t.outputs) + 1000 else 0
        ]
      view = (`Map.lookup` Map.fromList given)
      ctx =
        ChainContext
          { height = 100000,
            medianTimePast = block.header.timestamp - 3600,
            medianTimeAt = const Nothing
          }
      at net = (net :: Network) {anchor = (100000, headerHash block.header)}
  forM_ [btc, bch] $ \net -> describe net.name $ do
    it "applies block 100000, below the anchor, without its rules" $ do
      let r = processBlock net (genesisState net) ctx view block
      fmap (.validated) r `shouldBe` Right False
      fmap (.fees) r `shouldBe` Right (1000 * fromIntegral (length txs))
      fmap (map fst . (.changes.spent)) r `shouldBe` Right (map fst given)
      fmap (length . (.changes.created)) r `shouldBe` Right (sum (map (length . (.outputs)) block.txs))
      fmap (.state) r `shouldBe` Right (genesisState net)
    it "refuses the same block at the anchor, by the rules of today" $
      fmap (const ()) (processBlock (at net) (genesisState net) ctx view block)
        `shouldSatisfy` either ((`elem` ["bad-cb-height", "tx-ordering"]) . invalidBlockReason) (const False)
    it "refuses a block below the anchor whose transactions are not those of its header" $
      invalidReasonOf (processBlock net (genesisState net) ctx view block {txs = take 2 block.txs})
        `shouldBe` Just "bad-txnmrklroot"
    it "refuses a block below the anchor that spends a coin it does not know" $
      invalidReasonOf (processBlock net (genesisState net) ctx (const Nothing) block)
        `shouldBe` Just "bad-txns-inputs-missingorspent"
  where
    invalidReasonOf :: Either InvalidBlock ProcessedBlock -> Maybe T.Text
    invalidReasonOf = either (Just . invalidBlockReason) (const Nothing)

-- * Relay

-- | A coin of 100,000 satoshis at height 100 locked by this script.
coinWith :: ByteString -> (OutPoint, Utxo)
coinWith script = (OutPoint (txHash (coinbaseAt btc 9 1 0)) 0, Utxo (TxOut 100000 script) 100 False)

p2wshTrue, p2shTrue, p2pkh :: ByteString
p2wshTrue = B.pack [0x00, 0x20] <> runPutS (serialize (sha256 opTrue))
p2shTrue = B.pack [0xa9, 0x14] <> runPutS (serialize (addressHash opTrue)) <> B.singleton 0x87
p2pkh = B.pack [0x76, 0xa9, 0x14] <> B.replicate 20 7 <> B.pack [0x88, 0xac]

relaySpec :: Spec
relaySpec = describe "transactions for relay" $ do
  let ctx = ChainContext {height = 200, medianTimePast = 1700000000, medianTimeAt = const Nothing}
      input script coin = TxIn (fst (coinWith coin)) script 0xffffffff
      bitcoinTx outs =
        Tx {version = 2, inputs = [input B.empty p2wshTrue], outputs = outs, witness = [[opTrue]], locktime = 0}
      cashTx outs =
        Tx {version = 2, inputs = [input (B.pack [0x01, 0x51]) p2shTrue], outputs = outs, witness = [], locktime = 0}
      viewOf script op = if op == fst (coinWith script) then Just (snd (coinWith script)) else Nothing
      reason = either (Just . invalidTxReason) (const Nothing)
  it "accepts a standard spend on Bitcoin, with its fee" $ do
    let r = validateTransaction btcRegTest ctx (viewOf p2wshTrue) (bitcoinTx [TxOut 90000 p2wshTrue])
    fmap (.fee) r `shouldBe` Right 10000
  it "refuses dust on Bitcoin" $
    let dusty = bitcoinTx [TxOut 100 p2wshTrue, TxOut 100 p2wshTrue]
     in reason (validateTransaction btcRegTest ctx (viewOf p2wshTrue) dusty) `shouldBe` Just "dust"
  it "accepts a standard spend on Bitcoin Cash, with its fee" $ do
    let r = validateTransaction bchRegTest ctx (viewOf p2shTrue) (cashTx [TxOut 90000 p2pkh])
    fmap (.fee) r `shouldBe` Right 10000
  it "refuses dust on Bitcoin Cash" $
    reason (validateTransaction bchRegTest ctx (viewOf p2shTrue) (cashTx [TxOut 100 p2pkh]))
      `shouldBe` Just "dust"
  it "follows the policy it is given" $ do
    let cheap = bitcoinTx [TxOut 99995 p2wshTrue]
        lax = defaultRelayPolicy {bitcoin = CorePolicy.defaultPolicy {CorePolicy.minRelayTxFee = CorePolicy.FeeRate 0}}
    reason (validateTransaction btcRegTest ctx (viewOf p2wshTrue) cheap) `shouldBe` Just "min relay fee not met"
    fmap (.fee) (validateTransactionWith lax btcRegTest ctx (viewOf p2wshTrue) cheap) `shouldBe` Right 5
  it "refuses a missing coin on each chain" $ do
    reason (validateTransaction btcRegTest ctx (const Nothing) (bitcoinTx [TxOut 90000 p2wshTrue]))
      `shouldBe` Just "bad-txns-inputs-missingorspent"
    reason (validateTransaction bchRegTest ctx (const Nothing) (cashTx [TxOut 90000 p2pkh]))
      `shouldBe` Just "missing-inputs"

-- * The state between blocks

stateSpec :: Spec
stateSpec = describe "the state between blocks" $ do
  it "is empty on Bitcoin, at the genesis block and at the anchor" $ do
    chainStateAbla (genesisState btc) `shouldBe` Nothing
    fmap chainStateAbla (anchorState btc) `shouldBe` Just Nothing
  it "starts the adaptive block size limit at the genesis block of regtest" $
    fmap (.blockSize) (chainStateAbla (genesisState bchRegTest)) `shouldBe` Just 285
  it "has no state at the genesis block of the main network of Bitcoin Cash" $
    chainStateAbla (genesisState bch) `shouldBe` Nothing
  it "takes the state of the anchor from Haskoin.Validation.Anchor" $
    fmap chainStateAbla (anchorState bch)
      `shouldBe` Just (Just (AblaState {blockSize = 92287, controlBlockSize = 16000000, elasticBufferSize = 16000000}))
  it "has no known state at the anchor of a network made by hand" $
    fmap chainStateAbla (anchorState bch {name = "mine"}) `shouldBe` Nothing
  it "starts at the genesis block where the anchor is" $
    anchorState bchRegTest `shouldBe` Just (genesisState bchRegTest)
