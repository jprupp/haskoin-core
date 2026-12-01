{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

module Haskoin.Validation.BitcoinCashNode.BlockSpec (spec) where

import Control.Monad (forM_)
import Data.ByteString qualified as B
import Data.Either (isRight)
import Data.List (sortOn)
import Data.Maybe (fromMaybe)
import Data.Serialize (encode, runGet)
import Data.Bytes.Serial (deserialize)
import Data.Text qualified as T
import Data.Text.IO qualified as TIO
import Data.Word (Word64)
import Haskoin.Block.Common (Block (..), BlockHeader (..), BlockHeight, headerHash)
import Haskoin.Block.Headers (mineBlock)
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Network.Data (LateRules (..), Network (..))
import Haskoin.Script.CashToken (TokenData (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..), nullOutPoint)
import Haskoin.Util.Helpers (decodeHex)
import Haskoin.Validation.BitcoinCashNode.Block
import Haskoin.Validation.BitcoinCashNode.Interpreter (ScriptError (..), ScriptMetrics (..), blockFlags)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
  ( hasFlag,
    verifyCheckLockTimeVerify,
    verifyCheckSequenceVerify,
    verifyDerSig,
  )
import Haskoin.Validation.BitcoinCashNode.Transaction
import Haskoin.Validation.BitcoinCashNode.TransactionSpec hiding (spec)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)
import Test.Hspec

spec :: Spec
spec = describe "BCHN block rules" $ do
  partsSpec
  validSpec
  brokenSpec
  inBlockSpec
  sigChecksSpec
  belowAnchorSpec
  lateRulesSpec

-- | Regtest with every rule of today from block 1, so that the tests at
-- 'height' test those rules: the regtest of the node starts some of them
-- later ('lateRules'), which 'lateRulesSpec' tests on 'bchRegTest' itself.
net :: Network
net = bchRegTest {lateRules = Nothing}

-- | The height of the blocks of the tests: above the first halving of
-- the test network, so that the subsidy is 25 coins.
height :: BlockHeight
height = 200

ctx :: ChainContext
ctx = ctxAt height

limit :: Word64
limit = 32000000

subsidy :: Word64
subsidy = 2500000000

-- | A coinbase for the height, paying this much.
coinbaseTx :: BlockHeight -> Word64 -> Tx
coinbaseTx h v =
  mkTx [TxIn nullOutPoint (coinbaseHeightPrefix h <> "\x00\x00\x00\x00") 0xffffffff] [pay v]

-- | The transactions in the canonical order.
ctor :: [Tx] -> [Tx]
ctor = sortOn (txIdKey . txId)

-- | A mined block of these transactions, in this order, with their root.
blockOf :: [Tx] -> Block
blockOf txs = blockRooted (fst (blockMerkleRoot txs)) txs

blockRooted :: Hash256 -> [Tx] -> Block
blockRooted root txs =
  Block
    { header =
        mined $ mineBlock
          net
          0
          BlockHeader
            { version = 0x20000000,
              prev = headerHash net.genesisHeader,
              merkle = root,
              timestamp = 1700000600,
              bits = 0x207fffff,
              nonce = 0
            },
      txs
    }

-- | A block at 'height' with a coinbase that takes the subsidy and the
-- fees, and these transactions in the canonical order.
goodBlock :: Word64 -> [Tx] -> Block
goodBlock fees txs = blockOf (coinbaseTx height (subsidy + fees) : ctor txs)

-- | Coins of earlier blocks: number n is worth 100,000 satoshis, 10 deep.
fund :: Int -> OutPoint
fund n = OutPoint (hashN (1000 + n)) 0

funds :: [(OutPoint, Utxo)]
funds = [(fund n, coin (height - 10) 100000) | n <- [0 .. 20]]

view :: UtxoView
view op = lookup op funds

-- | A transaction that spends these outputs and pays this much to each of
-- its outputs.
spending :: [OutPoint] -> [Word64] -> Tx
spending ins outs = mkTx (map spend ins) (map pay outs)

validate :: Block -> Either BlockError BlockResult
validate = checkBlockRules noScriptCache net ctx limit view

partsSpec :: Spec
partsSpec = describe "parts" $ do
  it "pushes the height as the node does" $ do
    coinbaseHeightPrefix 0 `shouldBe` "\x00"
    coinbaseHeightPrefix 1 `shouldBe` "\x51"
    coinbaseHeightPrefix 16 `shouldBe` "\x60"
    coinbaseHeightPrefix 17 `shouldBe` "\x01\x11"
    coinbaseHeightPrefix 128 `shouldBe` "\x02\x80\x00"
    coinbaseHeightPrefix 951144 `shouldBe` "\x03\x68\x83\x0e"
  it "halves the subsidy every 150 blocks on regtest" $ do
    blockSubsidy net 149 `shouldBe` 5000000000
    blockSubsidy net 150 `shouldBe` 2500000000
    blockSubsidy net (150 * 64) `shouldBe` 0
  it "computes the size of the block as written" $ do
    let b = goodBlock 1000 [spending [fund 0] [99000]]
    blockSize b `shouldBe` fromIntegral (B.length (encode b))
  it "derives the sigchecks limit from the size limit" $
    maxBlockSigChecks 32000000 `shouldBe` 226950
  it "gives the root of no transaction as zero, as the node does" $
    fst (blockMerkleRoot []) `shouldBe` "0000000000000000000000000000000000000000000000000000000000000000"

validSpec :: Spec
validSpec = describe "a valid block" $ do
  let a = spending [fund 0] [99000]
      b = spending [fund 1, fund 2] [150000, 49000]
      blk = goodBlock 2000 [a, b]
  it "is valid, with its fees, size and changes" $ do
    let r = validate blk
    fmap (.fees) r `shouldBe` Right 2000
    fmap (.size) r `shouldBe` Right (blockSize blk)
    fmap (map (length . (.pending)) . (.scripts)) r `shouldBe` Right [length t.inputs | t <- drop 1 blk.txs]
    fmap (map fst . (.changes.spent)) r
      `shouldBe` Right (concat [map (.outpoint) t.inputs | t <- drop 1 blk.txs])
    fmap (length . (.changes.created)) r `shouldBe` Right 4
  it "takes a coinbase of the subsidy and the fees exactly, and not one more" $ do
    validate (blockOf (coinbaseTx height (subsidy + 2000) : ctor [a, b])) `shouldSatisfy` isRight
    validate (blockOf (coinbaseTx height (subsidy + 2001) : ctor [a, b]))
      `shouldBe` Left (BlockCoinbaseAmount (toInteger subsidy + 2001) (toInteger subsidy + 2000))
  it "takes a block of the size limit, and not one byte over" $ do
    checkBlockRules noScriptCache net ctx (blockSize blk) view blk `shouldSatisfy` isRight
    checkBlockRules noScriptCache net ctx (blockSize blk - 1) view blk
      `shouldBe` Left (BlockLength (blockSize blk - 1))
  it "does not make coins of outputs no one can spend" $ do
    let c = mkTx [spend (fund 3)] [pay 99000, TxOut 0 "\x6a\x01\x01"]
        r = validate (goodBlock 1000 [c])
    fmap (length . (.changes.created)) r `shouldBe` Right 2
  it "takes a coinbase alone" $
    fmap (.fees) (validate (goodBlock 0 [])) `shouldBe` Right 0

brokenSpec :: Spec
brokenSpec = describe "a block that breaks one rule" $ do
  let a = spending [fund 0] [99000]
      b = spending [fund 1] [99000]
      c = spending [fund 2] [99000]
      cb = coinbaseTx height (subsidy + 3000)
      txs = cb : ctor [a, b, c]
  it "has a bad merkle root" $ do
    let blk = (blockOf txs) {header = (blockOf (cb : ctor [a, b])).header}
    validate blk `shouldBe` Left BlockBadMerkleRoot
  it "repeats transactions without changing the root (CVE-2012-2459)" $ do
    -- three transactions, the last repeated: the same root as the three
    let three = cb : ctor [a, b]
        dup = blockRooted (fst (blockMerkleRoot three)) (three <> drop 2 three)
    snd (blockMerkleRoot dup.txs) `shouldBe` True
    validate dup `shouldBe` Left BlockMutated
  it "has no transaction" $ do
    validate (blockOf []) `shouldBe` Left BlockNoTransactions
    blockRejectReason BlockNoTransactions `shouldBe` "bad-cb-missing"
  it "starts with a transaction that is not a coinbase" $
    validate (blockOf (ctor [a, b])) `shouldBe` Left (BlockTx 0 TxNotCoinbase)
  it "has a second coinbase" $
    validate (blockOf [cb, coinbaseTx height 1]) `shouldBe` Left (BlockTx 1 TxIsCoinbase)
  it "has an invalid transaction" $ do
    let bad = mkTx [spend (fund 4)] []
        blk = blockOf (cb : ctor [a, bad])
        i = length (takeWhile (/= bad) blk.txs)
    validate blk `shouldBe` Left (BlockTx i TxOutputsEmpty)
  it "is not in the canonical order" $ do
    let ordered = ctor [a, b, c]
        swapped = case ordered of
          x : y : rest -> y : x : rest
          other -> other
    validate (blockOf (cb : swapped)) `shouldBe` Left (BlockTxOrdering 2)
  it "repeats a transaction" $
    validate (blockOf [cb, a, a]) `shouldBe` Left (BlockTxDuplicate (txId a))
  it "holds a transaction that is not final" $ do
    let late = (spending [fund 5] [99000]) {locktime = height, inputs = [(spend (fund 5)) {sequence = 0}]}
        blk = goodBlock 1000 [late]
    validate blk `shouldBe` Left (BlockTx 1 TxNonFinal)
  it "has a coinbase without the height" $ do
    validate (blockOf [coinbaseTx (height + 1) subsidy]) `shouldBe` Left BlockCoinbaseHeight
  it "spends a coin that is not there, or twice" $ do
    validate (goodBlock 1000 [spending [fund 99] [99000]])
      `shouldBe` Left (BlockTx 1 (TxInputsMissingOrSpent (fund 99)))
    let x = spending [fund 6] [99000]
        y = spending [fund 6, fund 7] [199000]
        blk = goodBlock 2000 [x, y]
        second = if txIdKey (txId x) < txIdKey (txId y) then 2 else 1
    validate blk `shouldBe` Left (BlockTx second (TxInputsMissingOrSpent (fund 6)))
  it "spends a coin under its relative lock time" $ do
    let locked = (spending [fund 8] [99000]) {inputs = [(spend (fund 8)) {sequence = 11}]}
    validate (goodBlock 1000 [locked]) `shouldBe` Left (BlockTx 1 TxSequenceLocked)
    rejectReason TxSequenceLocked `shouldBe` "bad-txns-nonfinal"
  it "has tokens in the coinbase" $ do
    let t = TokenData {category = hashN 5, amount = 1, nft = Nothing}
        tcb = (coinbaseTx height subsidy) {outputs = [tokenOut subsidy t]}
    validate (blockOf [tcb]) `shouldBe` Left (BlockTx 0 TxCoinbaseHasTokens)
  it "spends its own coinbase" $ do
    let cb0 = coinbaseTx height (subsidy + 1000)
        s = spending [OutPoint (txId cb0) 0] [subsidy]
        blk = blockOf (cb0 : [s])
    validate blk `shouldBe` Left (BlockTx 1 (TxPrematureCoinbaseSpend (OutPoint (txId cb0) 0) 0))
  it "has fees that add up to more than MAX_MONEY" $ do
    let rich n = (OutPoint (hashN (5000 + n)) 0, coin 1 1500000000000000)
        richView op = lookup op [rich 1, rich 2]
        x = spending [fst (rich 1)] [1000]
        y = spending [fst (rich 2)] [1000]
        blk = goodBlock 0 [x, y]
    checkBlockRules noScriptCache net ctx limit richView blk `shouldBe` Left BlockAccumulatedFeeOutOfRange

inBlockSpec :: Spec
inBlockSpec = describe "coins made and spent in the same block" $ do
  -- pairs of a parent and its child, until both orders of the canonical
  -- order are found
  let pair n =
        let parent = spending [fund 10] [100000 - 1000 - fromIntegral n]
            child = spending [OutPoint (txId parent) 0] [50000]
         in (parent, child)
      parentFirst = head' [p | n <- [0 :: Int ..], let p@(x, y) = pair n, txIdKey (txId x) < txIdKey (txId y)]
      childFirst = head' [p | n <- [0 :: Int ..], let p@(x, y) = pair n, txIdKey (txId x) > txIdKey (txId y)]
      head' = fromMaybe (error "none") . foldr (const . Just) Nothing
      check (parent, child) = do
        let fees = sum (map (.value) parentIns) - sum (map (.value) child.outputs)
            parentIns = [pay 100000]
            blk = goodBlock fees [parent, child]
            r = validate blk
        r `shouldSatisfy` isRight
        fmap (map fst . (.changes.spent)) r `shouldBe` Right [fund 10]
        fmap (map fst . (.changes.created)) r
          `shouldBe` Right
            ( sortOn
                id
                [OutPoint (txId (coinbaseTx height (subsidy + fees))) 0, OutPoint (txId child) 0]
            )
  it "takes a child after its parent" $ check parentFirst
  it "takes a child before its parent" $ check childFirst

sigChecksSpec :: Spec
sigChecksSpec = describe "finishBlock" $ do
  let result lim n =
        BlockResult
          { changes = BlockChanges [] [],
            fees = 0,
            size = 0,
            limit = lim,
            flags = blockFlags,
            scripts = [TxScripts i [] | i <- [1 .. n]],
            cachedSigChecks = 0
          }
      ok k = Right (ScriptMetrics k 0 0 Nothing)
  it "takes 3000 checks in a transaction, not 3001" $ do
    finishBlock (result limit 1) [[ok 1000, ok 2000]] `shouldBe` Right 3000
    finishBlock (result limit 2) [[ok 1], [ok 1000, ok 2001]] `shouldBe` Left (BlockTxSigChecks 2)
  it "takes the checks of the limit of the block, not one more" $ do
    finishBlock (result (141 * 10) 2) [[ok 5], [ok 5]] `shouldBe` Right 10
    finishBlock (result (141 * 10) 2) [[ok 5], [ok 6]] `shouldBe` Left BlockSigChecks
    finishBlock ((result (141 * 10) 2) {cachedSigChecks = 1}) [[ok 5], [ok 5]] `shouldBe` Left BlockSigChecks
    blockRejectReason BlockSigChecks `shouldBe` "blk-bad-inputs"
  it "gives the first failed script in the order of the block" $ do
    finishBlock (result limit 2) [[ok 1, Left ErrEvalFalse], [Left ErrOpReturn]]
      `shouldBe` Left (BlockBadInputs 1 1 ErrEvalFalse)
    blockRejectReason (BlockBadInputs 1 1 ErrEvalFalse) `shouldBe` "blk-bad-inputs"

belowAnchorSpec :: Spec
belowAnchorSpec = describe "applyBlockBelowAnchor" $ do
  blk100000 <- runIO $ do
    hex <- T.strip <$> TIO.readFile "data/block_100000.hex"
    either error return (runGet deserialize (fromMaybe (error "hex") (decodeHex hex)))
  it "applies block 100000 of the main network" $ do
    let anyCoin = const (Just (coin 1 1)) :: UtxoView
        r = applyBlockBelowAnchor 100000 anyCoin blk100000
        inputs = concatMap (.inputs) (drop 1 blk100000.txs)
        outputs = concatMap (.outputs) blk100000.txs
    fmap (length . (.spent)) r `shouldBe` Right (length inputs)
    fmap (length . (.created)) r `shouldBe` Right (length outputs)
  it "refuses block 100000 without its coins" $
    fmap (const ()) (applyBlockBelowAnchor 100000 (const Nothing) blk100000)
      `shouldSatisfy` either ((== "bad-txns-inputs-missingorspent") . blockRejectReason) (const False)
  it "refuses a bad merkle root, and nothing else" $ do
    let bad = blk100000 {header = blk100000.header {merkle = fst (blockMerkleRoot (take 1 blk100000.txs))}}
    applyBlockBelowAnchor 100000 (const Nothing) bad `shouldBe` Left BlockBadMerkleRoot
  it "applies a block in the old order and in the canonical order alike" $ do
    let parent = spending [fund 0] [90000]
        child = spending [OutPoint (txId parent) 0] [80000]
        cb = coinbaseTx 5 1
        old = applyBlockBelowAnchor 5 view (blockOf [cb, parent, child])
        new = applyBlockBelowAnchor 5 view (blockOf [cb, child, parent])
    old `shouldBe` new
    fmap (map fst . (.spent)) old `shouldBe` Right [fund 0]
  it "replaces a coin with a repeated coinbase, as the two of 2010 did" $ do
    let cb = coinbaseTx 5 1
        op = OutPoint (txId cb) 0
        earlier o = if o == op then Just (coin 1 7) else Nothing
        r = applyBlockBelowAnchor 6 earlier (blockOf [cb])
    r `shouldBe` Right (BlockChanges [] [(op, (coin 6 1) {coinbase = True})])
  it "refuses a transaction repeated in the block" $ do
    let a = spending [fund 0] [90000]
        x = spending [fund 1] [90000]
        cb = coinbaseTx 5 1
        blk = blockOf [cb, a, x, a]
    snd (blockMerkleRoot blk.txs) `shouldBe` False
    applyBlockBelowAnchor 5 view blk `shouldBe` Left (BlockTxDuplicate (txId a))
  it "spends its own coinbase without a rule of maturity" $ do
    let cb = coinbaseTx 5 100000
        s = spending [OutPoint (txId cb) 0] [90000]
        r = applyBlockBelowAnchor 5 view (blockOf [cb, s])
    fmap (.spent) r `shouldBe` Right []
    fmap (map fst . (.created)) r `shouldBe` Right [OutPoint (txId s) 0]

-- | The header that 'mineBlock' found: on regtest a nonce always exists.
mined :: Maybe BlockHeader -> BlockHeader
mined = fromMaybe (error "mineBlock found no nonce")

-- | The rules that the regtest of Bitcoin Cash Node starts late, each just
-- below, at and above its height, on 'bchRegTest'.
lateRulesSpec :: Spec
lateRulesSpec = describe "the rules that regtest starts late" $ do
  let reg = bchRegTest
      -- a block at a height of regtest over coins 10 deep, rules only
      rulesAt h coins txs =
        checkBlockRules noScriptCache reg (ctxAt h) limit (viewOf coins) (blockAt h txs)
      -- the same, scripts included
      wholeAt h coins txs =
        fmap (const ()) (validateBlock reg (ctxAt h) Nothing (viewOf coins) (blockAt h txs))
      blockAt h txs =
        let fees = sum [maybe 0 (.output.value) (lookup i.outpoint (allCoins h)) | t <- txs, i <- t.inputs]
              - sum [o.value | t <- txs, o <- t.outputs]
         in blockOf (coinbaseTx h (blockSubsidy reg h + fees) : ctor txs)
      allCoins h = [(fund n, coin (h - 10) 100000) | n <- [0 .. 3]] <> scriptCoins h
      scriptCoins h = [(fund 50, scriptCoin h csvScript), (fund 51, scriptCoin h cltvScript)]
      scriptCoin h s = Utxo {output = TxOut 100000 s, height = h - 10, coinbase = False}
      -- OP_5 OP_CHECKSEQUENCEVERIFY, and OP_16 OP_CHECKLOCKTIMEVERIFY
      csvScript = B.pack [0x55, 0xb2]
      cltvScript = B.pack [0x60, 0xb1]
      -- an input with no script and the sequence 0: neither lock is met
      bare op = TxIn {outpoint = op, script = B.empty, sequence = 0}
      ok r = fmap (const ()) r `shouldBe` Right ()
  describe "CSVHeight (576): BIP 68, BIP 112, BIP 113" $ do
    let locked = (spending [fund 0] [99000]) {inputs = [(spend (fund 0)) {sequence = 11}]}
        -- a lock time after the median time past of the parent, before
        -- the time of the block
        byTime = (spending [fund 1] [99000]) {locktime = 1700000300, inputs = [(spend (fund 1)) {sequence = 0}]}
        atBlockTime = byTime {locktime = 1700000600}
        csvSpend = mkTx [bare (fund 50)] [pay 99000]
    it "takes a relative lock not passed below 576, not from 576" $ do
      ok (rulesAt 575 (allCoins 575) [locked])
      rulesAt 576 (allCoins 576) [locked] `shouldBe` Left (BlockTx 1 TxSequenceLocked)
      rulesAt 577 (allCoins 577) [locked] `shouldBe` Left (BlockTx 1 TxSequenceLocked)
    it "compares lock times with the time of the block below 576, with the median time past from 576" $ do
      ok (rulesAt 575 (allCoins 575) [byTime])
      rulesAt 575 (allCoins 575) [atBlockTime] `shouldBe` Left (BlockTx 1 TxNonFinal)
      rulesAt 576 (allCoins 576) [byTime] `shouldBe` Left (BlockTx 1 TxNonFinal)
      rulesAt 577 (allCoins 577) [byTime] `shouldBe` Left (BlockTx 1 TxNonFinal)
    it "runs OP_CHECKSEQUENCEVERIFY as a no-op below 576, not from 576" $ do
      wholeAt 575 (allCoins 575) [csvSpend] `shouldBe` Right ()
      wholeAt 576 (allCoins 576) [csvSpend] `shouldBe` Left (BlockBadInputs 1 0 ErrUnsatisfiedLocktime)
      wholeAt 577 (allCoins 577) [csvSpend] `shouldBe` Left (BlockBadInputs 1 0 ErrUnsatisfiedLocktime)
    it "has the flag of OP_CHECKSEQUENCEVERIFY from 576" $
      map (\h -> hasFlag (blockFlagsAt reg h) verifyCheckSequenceVerify) [575, 576, 577] `shouldBe` [False, True, True]
  describe "BIP65Height (1351): OP_CHECKLOCKTIMEVERIFY" $ do
    let cltvSpend = mkTx [bare (fund 51)] [pay 99000]
    it "runs it as a no-op below 1351, not from 1351" $ do
      wholeAt 1350 (allCoins 1350) [cltvSpend] `shouldBe` Right ()
      wholeAt 1351 (allCoins 1351) [cltvSpend] `shouldBe` Left (BlockBadInputs 1 0 ErrUnsatisfiedLocktime)
      wholeAt 1352 (allCoins 1352) [cltvSpend] `shouldBe` Left (BlockBadInputs 1 0 ErrUnsatisfiedLocktime)
    it "has its flag from 1351" $
      map (\h -> hasFlag (blockFlagsAt reg h) verifyCheckLockTimeVerify) [1350, 1351, 1352]
        `shouldBe` [False, True, True]
  describe "BIP66Height (1251): strict DER signatures" $
    it "has the flag from 1251, and every other flag of a block at every height" $ do
      map (\h -> hasFlag (blockFlagsAt reg h) verifyDerSig) [1250, 1251, 1252] `shouldBe` [False, True, True]
      blockFlagsAt reg 1352 `shouldBe` blockFlags
      blockFlagsAt net 1 `shouldBe` blockFlags
  describe "BIP34Height (never on regtest): the height in the coinbase" $ do
    let noHeight h = (coinbaseTx h (blockSubsidy reg h)) {inputs = [TxIn nullOutPoint "\x51\x51" 0xffffffff]}
    it "takes a coinbase without the height at every height of regtest" $
      forM_ [1, 575, 1352] $ \h ->
        ok (checkBlockRules noScriptCache reg (ctxAt h) limit (viewOf []) (blockOf [noHeight h]))
    it "asks for it from the height of a network that has one" $ do
      let at300 = reg {lateRules = fmap (\r -> r {coinbaseHeight = 300}) reg.lateRules}
          check h = checkBlockRules noScriptCache at300 (ctxAt h) limit (viewOf []) (blockOf [noHeight h])
      ok (check 299)
      check 300 `shouldBe` Left BlockCoinbaseHeight
      check 301 `shouldBe` Left BlockCoinbaseHeight
  describe "BIP 30, which regtest checks on every block" $ do
    let h = 700
        cb = coinbaseTx h (blockSubsidy reg h)
        unspentCb = (OutPoint (txId cb) 0, (coin 600 1) {coinbase = True})
        a = spending [fund 0] [99000]
        unspentA = (OutPoint (txId a) 0, coin 600 1)
        check network coins txs =
          checkBlockRules noScriptCache network (ctxAt h) limit (viewOf coins) (blockOf (cb : ctor txs))
    it "refuses a coinbase that is already an unspent coin" $ do
      check reg (unspentCb : allCoins h) [] `shouldBe` Left (BlockBip30 0)
      blockRejectReason (BlockBip30 0) `shouldBe` "bad-txns-BIP30"
    it "takes it again once the first is spent" $
      ok (check reg (allCoins h) [])
    it "refuses a transaction whose output is an unspent coin, before its inputs" $ do
      check reg (unspentA : allCoins h) [a] `shouldBe` Left (BlockBip30 1)
      check reg [unspentA] [a] `shouldBe` Left (BlockBip30 1)
    it "is checked after the size of the block" $
      checkBlockRules noScriptCache reg (ctxAt h) 100 (viewOf (unspentCb : allCoins h)) (blockOf [cb])
        `shouldBe` Left (BlockLength 100)
    it "is not checked where the network has no late rules" $
      ok (check net (unspentCb : allCoins h) [])
