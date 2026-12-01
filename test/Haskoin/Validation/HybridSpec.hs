{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Hybrid validation through "Haskoin.Validation" ('processBlockHybrid',
-- 'validationLevel'), on a regtest chain of each family: a block with a
-- script that fails is refused within 'hybridDepth' blocks of the tip and
-- accepted beyond, at exactly 100 and 101 blocks on top of it; a block
-- that breaks a rule that runs no script is refused at every depth; below
-- the minimum chain work of the network every block gets every rule.
module Haskoin.Validation.HybridSpec (spec) where

import Control.Monad (forM_)
import Data.ByteString qualified as B
import Data.Text qualified as T
import Data.Word (Word64)
import Haskoin.Block.Common (Block (..), BlockHeader (..), BlockHeight, headerHash)
import Haskoin.Block.Headers (BlockNode (..), BlockWork)
import Haskoin.Network.Constants (bchRegTest, btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxOut (..), txHash)
import Haskoin.Validation
import Haskoin.Validation.BitcoinCore.Block (computeMerkleRoot)
import Haskoin.Validation.UtxoMap
import Haskoin.ValidationSpec (blockOn, coinbaseCoin, emptyBlocks, opTrue, spend)
import Test.Hspec

spec :: Spec
spec = do
  levelSpec
  chainSpec btcRegTest
  chainSpec bchRegTest

levelSpec :: Spec
levelSpec = describe "validationLevel" $ do
  let net = btcRegTest {anchor = (150, headerHash btcRegTest.genesisHeader)}
  it "is 100" $ hybridDepth `shouldBe` 100
  it "gives the coins only below the anchor, whatever the tip" $
    map (validationLevel net 149 . tipAt) [149, 250, 1000000] `shouldBe` replicate 3 CoinsOnly
  it "gives every rule within 100 blocks of the tip, and no script beyond, from the anchor on" $
    map (validationLevel net 150 . tipAt) [100, 150, 151, 249, 250, 251, 252]
      `shouldBe` [AllRules, AllRules, AllRules, AllRules, AllRules, AllButScripts, AllButScripts]
  it "does not wrap around at the end of the heights" $ do
    validationLevel net maxBound (tipAt 0) `shouldBe` AllRules
    validationLevel net 150 (tipAt maxBound) `shouldBe` AllButScripts
  it "gives every rule above the anchor to a tip with less than the minimum chain work" $ do
    let hard = net {minimumChainWork = 1000}
    map (validationLevel hard 150 . workedTip 251) [0, 999, 1000, 1001]
      `shouldBe` [AllRules, AllRules, AllButScripts, AllButScripts]
    validationLevel hard 149 (workedTip 251 0) `shouldBe` CoinsOnly

-- | A tip at this height, with the work of no block: on regtest, whose
-- minimum chain work is zero, enough.
tipAt :: BlockHeight -> BlockNode
tipAt h = workedTip h 0

-- | A tip at this height with this chain work. Only its height and work
-- are read.
workedTip :: BlockHeight -> BlockWork -> BlockNode
workedTip h w =
  BlockNode
    { header = btcRegTest.genesisHeader,
      height = h,
      work = w,
      skip = headerHash btcRegTest.genesisHeader
    }

-- | What a chain at a height gives the tests: the coins, the state and the
-- header of the tip, and the coin locked by a script that fails.
data AtTip = AtTip
  { coins :: !UtxoMap,
    state :: !ChainState,
    header :: !BlockHeader,
    height :: !BlockHeight,
    locked :: !OutPoint,
    spare :: !(OutPoint, Word64)
  }

-- | 100 blocks of coinbases, then block 101, which locks 1000 satoshis
-- with the script @OP_0@, which no input script satisfies, and keeps an
-- output of @OP_TRUE@.
setup :: Network -> Either String AtTip
setup net = do
  let base = emptyBlocks net net.genesisHeader 1 100
  (coins0, st0, top) <- connectAll net base
  first <- case base of
    b : _ -> Right b
    [] -> Left "no block"
  let lock = (spend (coinbaseCoin first)) {outputs = [TxOut 1000 (B.singleton 0x00), TxOut 1000 opTrue]} :: Tx
      b101 = blockOn net 1 top 101 [lock]
  (coins1, st1, _) <- connectFrom net coins0 st0 top 100 [b101]
  Right AtTip
    { coins = coins1,
      state = st1,
      header = b101.header,
      height = 101,
      locked = OutPoint (txHash lock) 0,
      spare = (OutPoint (txHash lock) 1, 1000)
    }

-- | Connect blocks from the genesis block with 'processBlock'.
connectAll :: Network -> [Block] -> Either String (UtxoMap, ChainState, BlockHeader)
connectAll net = connectFrom net emptyUtxoMap (genesisState net) net.genesisHeader 0

connectFrom ::
  Network ->
  UtxoMap ->
  ChainState ->
  BlockHeader ->
  BlockHeight ->
  [Block] ->
  Either String (UtxoMap, ChainState, BlockHeader)
connectFrom _ coins st top _ [] = Right (coins, st, top)
connectFrom net coins st top h (b : rest) = do
  let r = processBlock net st (contextAfter top (h + 1)) (utxoMapView coins) b
  p <- either (Left . T.unpack . invalidBlockReason) Right r
  connectFrom net (applyChanges p.changes coins) p.state b.header (h + 1) rest

-- | The context of a block at a height on this parent: no relative lock
-- in the tests needs the median time past of another block.
contextAfter :: BlockHeader -> BlockHeight -> ChainContext
contextAfter parent h = ChainContext {height = h, medianTimePast = parent.timestamp, medianTimeAt = const Nothing}

chainSpec :: Network -> Spec
chainSpec net = describe ("processBlockHybrid on " <> net.name) $ do
  let runOn n tip block = case setup n of
        Left e -> Left e
        Right t ->
          either
            (Left . T.unpack . invalidBlockReason)
            (\p -> Right (p.level, p.validated))
            (processBlockHybrid n tip t.state (contextAfter t.header 102) (utxoMapView t.coins) block)
      run h = runOn net (tipAt h)
      withTip f = either (\e -> it "sets up the chain" (expectationFailure e)) f (setup net)
  withTip $ \t -> do
    -- block 102 spends the coin locked by OP_0: its script fails
    let pay = [TxOut 0 opTrue, TxOut 0 opTrue]
        badScript = blockOn net 1 t.header 102 [(spend (t.locked, 1000)) {outputs = pay}]
        good = blockOn net 1 t.header 102 [(spend t.spare) {outputs = pay}]
        -- a transaction that spends a coin that does not exist
        missing = blockOn net 1 t.header 102 [(spend (OutPoint (txHash emptyTx) 7, 1000)) {outputs = pay}]
        -- transactions that are not those of the header
        badRoot = badScript {txs = take 1 badScript.txs} :: Block
        -- a coinbase that claims one satoshi more than the subsidy and the
        -- fees, the Merkle root made again
        greedy = case good.txs of
          cb : rest ->
            let cb' = cb {outputs = map (\o -> o {value = o.value + 1}) cb.outputs} :: Tx
             in rooted good (cb' : rest)
          [] -> good
    it "refuses the block with a bad script within 100 blocks of the tip, at exactly 100" $
      forM_ [102, 150, 201, 202] $ \tip ->
        fmap (const ()) (run tip badScript) `shouldSatisfy` either (not . null) (const False)
    it "accepts the block with a bad script under 101 blocks, without its scripts" $
      forM_ [203, 204, 100000] $ \tip ->
        run tip badScript `shouldBe` Right (AllButScripts, False)
    it "says that a good block got every rule within the depth, and every rule but the scripts beyond" $ do
      run 202 good `shouldBe` Right (AllRules, True)
      run 203 good `shouldBe` Right (AllButScripts, False)
    it "refuses a block that spends a coin that does not exist, at every depth" $
      forM_ [102, 202, 203, 100000] $ \tip ->
        fmap (const ()) (run tip missing) `shouldSatisfy` either (not . null) (const False)
    it "refuses a block whose transactions are not those of its header, at every depth" $
      forM_ [102, 202, 203, 100000] $ \tip ->
        either id (const "accepted") (run tip badRoot)
          `shouldSatisfy` (`elem` ["bad-txnmrklroot", "bad-txns-duplicate"])
    it "refuses a coinbase that claims too much, at every depth" $
      forM_ [102, 202, 203, 100000] $ \tip ->
        either id (const "accepted") (run tip greedy) `shouldBe` "bad-cb-amount"
    it "refuses the block with a bad script at any depth below the minimum chain work" $ do
      let hard = net {minimumChainWork = 1000}
      fmap (const ()) (runOn hard (workedTip 100000 999) badScript)
        `shouldSatisfy` either (not . null) (const False)
      runOn hard (workedTip 100000 1000) badScript `shouldBe` Right (AllButScripts, False)
      runOn hard (workedTip 100000 999) good `shouldBe` Right (AllRules, True)
  where
    emptyTx = Tx 1 [] [] [] 0

-- | A block with these transactions, and the Merkle root of the header made
-- again. No proof of work: validation does not check it again.
rooted :: Block -> [Tx] -> Block
rooted b txs = Block b.header {merkle = fst (computeMerkleRoot [(txHash t).get | t <- txs])} txs
