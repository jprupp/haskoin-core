{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The rules of a block, on hand-built blocks of regtest that break one
-- rule at a time, and the bookkeeping of coins on the real block 100,000.
-- The scripts of these blocks are trivial: the rules without scripts are
-- tested with 'validateBlockWithoutScripts', and the script pass with
-- coins whose scripts fail ("scripts" below).
module Haskoin.Validation.BitcoinCore.BlockSpec (spec) where

import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.HashSet qualified as HashSet
import Data.Map.Strict qualified as Map
import Data.Maybe (isJust)
import Data.String.Conversions (cs)
import Data.Text qualified as T
import Data.Word (Word32, Word64, Word8)
import Haskoin.Block.Common
import Haskoin.Crypto (doubleSHA256)
import Haskoin.Network.Constants (btc, btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common
import Haskoin.Util (decodeHex)
import Haskoin.Validation.BitcoinCore.Block
import Haskoin.Validation.BitcoinCore.Interpreter (ScriptError (..))
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common
import Test.Hspec

net :: Network
net = btcRegTest

point :: Word8 -> Word32 -> OutPoint
point n = OutPoint (TxHash (doubleSHA256 (B.singleton n)))

opTrue :: ByteString
opTrue = B.singleton 0x51

-- | A coinbase at a height, paying these outputs.
coinbaseAt :: Word32 -> [TxOut] -> Tx
coinbaseAt h outs = Tx 2 [TxIn nullOutPoint (coinbaseHeightPrefix h <> B.pack [0, 0]) sequenceFinal] outs [] 0

-- | A transaction of version 2 that spends outpoints and pays amounts to
-- @OP_TRUE@. Its scripts are not run here.
spend :: [OutPoint] -> [Word64] -> Tx
spend ops values = Tx 2 [TxIn o B.empty sequenceFinal | o <- ops] [TxOut v opTrue | v <- values] [] 0

-- | A block of these transactions on the regtest genesis, with the Merkle
-- root of its transactions.
blockOf :: [Tx] -> Block
blockOf txs = withRoot (Block header txs)
  where
    header = BlockHeader 4 (headerHash net.genesisHeader) zero 1296700000 0x207fffff 0
    zero = (nullOutPoint.hash).get

withRoot :: Block -> Block
withRoot (Block h txs) = Block h {merkle = fst (blockMerkleRoot (Block h txs))} txs

-- | The block with a witness commitment in its coinbase, and the reserved
-- value of 32 zero bytes in the coinbase witness.
committed :: Block -> Block
committed block = case block.txs of
  (Tx v ins outs _ l : rest) ->
    let root = blockWitnessMerkleRoot block
        commitment = doubleSHA256 (runPutS (serialize root) <> B.replicate 32 0)
        script = B.pack [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed] <> runPutS (serialize commitment)
        coinbase = Tx v ins (outs <> [TxOut 0 script]) [[B.replicate 32 0]] l
     in withRoot (Block block.header (coinbase : rest))
  [] -> block

-- | Where the chain stands for a block at a height.
chainAt :: Word32 -> ChainContext
chainAt h = ChainContext {height = h, medianTimePast = 600000000, medianTimeAt = \x -> Just (10 * x)}

viewOf :: [(OutPoint, Utxo)] -> UtxoView
viewOf coins o = Map.lookup o (Map.fromList coins)

coinOf :: Word64 -> Word32 -> Utxo
coinOf v h = Utxo (TxOut v opTrue) h False

-- | The reject string of a validation at a height with some coins.
verdict :: Word32 -> [(OutPoint, Utxo)] -> Block -> Either T.Text ()
verdict h coins block =
  either (Left . rejectReason) (const (Right ())) (validateBlockWithoutScripts net (chainAt h) (viewOf coins) block)

subsidy :: Word64
subsidy = 5000000000

spec :: Spec
spec = describe "Bitcoin Core rules of a block" $ do
  merkleSpec
  checkBlockSpec
  contextualSpec
  connectSpec
  scriptsSpec
  belowAnchorSpec

merkleSpec :: Spec
merkleSpec = describe "the Merkle tree" $ do
  let h n = doubleSHA256 (B.singleton n)
  it "gives zero for no leaf and the leaf for one" $ do
    computeMerkleRoot [] `shouldBe` ((nullOutPoint.hash).get, False)
    computeMerkleRoot [h 1] `shouldBe` (h 1, False)
  it "does not count the last leaf paired with itself as mutated" $
    snd (computeMerkleRoot [h 1, h 2, h 3]) `shouldBe` False
  it "finds a repeated tail with the root of the shorter list" $ do
    let (r3, _) = computeMerkleRoot [h 1, h 2, h 3]
    computeMerkleRoot [h 1, h 2, h 3, h 3] `shouldBe` (r3, True)
  it "finds equal pairs above the leaves" $ do
    let (r6, m6) = computeMerkleRoot (map h [1 .. 6])
    m6 `shouldBe` False
    computeMerkleRoot (map h [1, 2, 3, 4, 5, 6, 5, 6]) `shouldBe` (r6, True)
  it "takes a block with a 64-byte transaction as mutated only without a coinbase first" $ do
    let tx64 = Tx 1 [TxIn (point 1 0) B.empty 0] [TxOut 0 (B.replicate 4 0)] [] 0
    txStrippedSize tx64 `shouldBe` 64
    isBlockMutated True (blockOf [tx64]) `shouldBe` True
    isBlockMutated True (blockOf [spend [point 1 0] [1]]) `shouldBe` False
    isBlockMutated True (blockOf [coinbaseAt 1 [TxOut 1 opTrue], tx64]) `shouldBe` False
    isBlockMutated True (Block (blockOf []).header [coinbaseAt 1 [TxOut 1 opTrue]]) `shouldBe` True

checkBlockSpec :: Spec
checkBlockSpec = describe "checkBlock" $ do
  let cb = coinbaseAt 1 [TxOut subsidy opTrue]
      a = spend [point 1 0] [1]
      b = spend [point 2 0] [1]
      check = either (Left . rejectReason) Right . checkBlock
  it "takes a good block" $ check (blockOf [cb, a, b]) `shouldBe` Right ()
  it "refuses a wrong Merkle root" $
    check (Block (blockOf [cb, b]).header [cb, a]) `shouldBe` Left "bad-txnmrklroot"
  it "refuses a repeated transaction that keeps the root" $
    check (blockOf [cb, a, b, b]) `shouldBe` Left "bad-txns-duplicate"
  it "refuses a block with no transaction" $ check (blockOf []) `shouldBe` Left "bad-blk-length"
  it "refuses a block over a quarter of the weight without witness" $ do
    let filler n = Tx 1 [TxIn (point 3 0) B.empty 0] [TxOut 0 (B.replicate n 0x6a)] [] 0
        sized n = blockOf [cb, filler n]
        base = blockStrippedSize (sized 100000) - 100000
        exact = 1000000 - base
    blockStrippedSize (sized exact) `shouldBe` 1000000
    check (sized exact) `shouldBe` Right ()
    check (sized (exact + 1)) `shouldBe` Left "bad-blk-length"
  it "refuses a block without a coinbase first" $ check (blockOf [a, cb]) `shouldBe` Left "bad-cb-missing"
  it "refuses a second coinbase" $
    check (blockOf [cb, a, coinbaseAt 2 [TxOut 1 opTrue]]) `shouldBe` Left "bad-cb-multiple"
  it "refuses a bad transaction with its reason" $ do
    check (blockOf [cb, spend [point 1 0] []]) `shouldBe` Left "bad-txns-vout-empty"
    check (blockOf [cb, spend [point 1 0, point 1 0] [1]]) `shouldBe` Left "bad-txns-inputs-duplicate"
  it "takes 20000 legacy signature operations and refuses 20001" $ do
    let ops n = blockOf [coinbaseAt 1 [TxOut 0 (B.replicate n 0xac)]]
    check (ops 20000) `shouldBe` Right ()
    check (ops 20001) `shouldBe` Left "bad-blk-sigops"

contextualSpec :: Spec
contextualSpec = describe "contextualCheckBlock" $ do
  let cb h = coinbaseAt h [TxOut subsidy opTrue]
      check h = either (Left . rejectReason) Right . contextualCheckBlock (chainAt h)
  it "writes the height as the node does" $ do
    coinbaseHeightPrefix 1 `shouldBe` B.singleton 0x51
    coinbaseHeightPrefix 16 `shouldBe` B.singleton 0x60
    coinbaseHeightPrefix 17 `shouldBe` B.pack [1, 17]
    coinbaseHeightPrefix 127 `shouldBe` B.pack [1, 127]
    coinbaseHeightPrefix 128 `shouldBe` B.pack [2, 128, 0]
    coinbaseHeightPrefix 100000 `shouldBe` B.pack [3, 0xa0, 0x86, 0x01]
  it "takes a good block" $ check 5 (blockOf [cb 5]) `shouldBe` Right ()
  it "refuses a coinbase without the height" $ do
    check 6 (blockOf [cb 5]) `shouldBe` Left "bad-cb-height"
    check 17 (blockOf [Tx 2 [TxIn nullOutPoint (B.pack [1, 17]) sequenceFinal] [TxOut 0 opTrue] [] 0])
      `shouldBe` Right ()
    check 17 (blockOf [Tx 2 [TxIn nullOutPoint (B.pack [0x4c, 1, 17]) sequenceFinal] [TxOut 0 opTrue] [] 0])
      `shouldBe` Left "bad-cb-height"
  it "refuses a transaction whose lock time has not passed" $ do
    let locked l = Tx 2 [TxIn (point 1 0) B.empty 0] [TxOut 1 opTrue] [] l
    check 5 (blockOf [cb 5, locked 4]) `shouldBe` Right ()
    check 5 (blockOf [cb 5, locked 5]) `shouldBe` Left "bad-txns-nonfinal"
    check 5 (blockOf [cb 5, locked 599999999]) `shouldBe` Right ()
    check 5 (blockOf [cb 5, locked 600000000]) `shouldBe` Left "bad-txns-nonfinal"
  let witnessTx = Tx 2 [TxIn (point 1 0) B.empty sequenceFinal] [TxOut 1 opTrue] [[B.pack [1, 2, 3]]] 0
  it "takes a witness with its commitment" $ check 5 (committed (blockOf [cb 5, witnessTx])) `shouldBe` Right ()
  it "refuses a witness without a commitment" $
    check 5 (blockOf [cb 5, witnessTx]) `shouldBe` Left "unexpected-witness"
  it "takes a commitment with no witness at all" $ check 5 (committed (blockOf [cb 5])) `shouldBe` Right ()
  it "refuses a reserved value that is not one item of 32 bytes" $ do
    let reserved w block = case block.txs of
          (Tx v ins outs _ l : rest) -> withRoot (Block block.header (Tx v ins outs w l : rest))
          [] -> block
        good = committed (blockOf [cb 5, witnessTx])
    check 5 (reserved [[B.replicate 31 0]] good) `shouldBe` Left "bad-witness-nonce-size"
    check 5 (reserved [[B.replicate 32 0, B.empty]] good) `shouldBe` Left "bad-witness-nonce-size"
    check 5 (reserved [] good) `shouldBe` Left "bad-witness-nonce-size"
    check 5 (reserved [[B.replicate 32 1]] good) `shouldBe` Left "bad-witness-merkle-match"
  it "refuses a commitment to other witnesses" $ do
    let other = Tx 2 [TxIn (point 1 0) B.empty sequenceFinal] [TxOut 1 opTrue] [[B.pack [9]]] 0
        good = committed (blockOf [cb 5, witnessTx])
        swapped = withRoot (Block good.header (take 1 good.txs <> [other]))
    check 5 swapped `shouldBe` Left "bad-witness-merkle-match"
  it "uses the last commitment of the coinbase" $ do
    let good = committed (blockOf [cb 5, witnessTx])
        twice = case good.txs of
          (Tx v ins outs w l : rest) ->
            let junk = TxOut 0 (B.pack [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed] <> B.replicate 32 7)
             in withRoot (Block good.header (Tx v ins (junk : outs) w l : rest))
          [] -> good
    check 5 twice `shouldBe` Right ()
  it "refuses a block over the weight limit" $ do
    let fat n = Tx 2 [TxIn (point 1 0) B.empty sequenceFinal] [TxOut 1 opTrue] [[B.replicate n 0]] 0
        heavy n = committed (blockOf [cb 5, fat n])
        base = blockWeight (heavy 100000) - 100000
        exact = 4000000 - base
    blockWeight (heavy exact) `shouldBe` 4000000
    check 5 (heavy exact) `shouldBe` Right ()
    check 5 (heavy (exact + 1)) `shouldBe` Left "bad-blk-weight"

connectSpec :: Spec
connectSpec = describe "connectBlock" $ do
  let h = 140
      cb claim = coinbaseAt h [TxOut claim opTrue]
      coins = [(point 1 0, coinOf 1000 100), (point 2 0, coinOf 2000 100)]
      a = spend [point 1 0] [900]
      b = spend [point 2 0] [1800]
  it "takes a good block, with its coins, fees and scripts" $ do
    let block = blockOf [cb (subsidy + 300), a, b]
    verdict h coins block `shouldBe` Right ()
    case validateBlockWithoutScripts net (chainAt h) (viewOf coins) block of
      Left e -> expectationFailure (show e)
      Right r -> do
        r.fees `shouldBe` 300
        r.coins.spent `shouldBe` coins
        map fst r.coins.created `shouldBe` [OutPoint (txHash t) 0 | t <- block.txs]
        r.scripts `shouldBe` [PendingScripts a [TxOut 1000 opTrue], PendingScripts b [TxOut 2000 opTrue]]
  it "refuses a coinbase that claims one satoshi too many" $
    verdict h coins (blockOf [cb (subsidy + 301), a, b]) `shouldBe` Left "bad-cb-amount"
  it "halves the subsidy of regtest every 150 blocks" $ do
    blockSubsidy net 149 `shouldBe` subsidy
    blockSubsidy net 150 `shouldBe` subsidy `div` 2
    verdict 300 [] (blockOf [coinbaseAt 300 [TxOut (subsidy `div` 4) opTrue]]) `shouldBe` Right ()
    verdict 300 [] (blockOf [coinbaseAt 300 [TxOut (subsidy `div` 4 + 1) opTrue]]) `shouldBe` Left "bad-cb-amount"
  it "spends an output made earlier in the block, and not one made later" $ do
    let c = spend [OutPoint (txHash a) 0] [800]
    verdict h coins (blockOf [cb subsidy, a, c]) `shouldBe` Right ()
    verdict h coins (blockOf [cb subsidy, c, a]) `shouldBe` Left "bad-txns-inputs-missingorspent"
  it "refuses a second spend of a coin in the block" $ do
    let a' = spend [point 1 0] [800]
    verdict h coins (blockOf [cb subsidy, a, a']) `shouldBe` Left "bad-txns-inputs-missingorspent"
  it "does not count an unspendable output as a coin" $ do
    let burn = Tx 2 [TxIn (point 1 0) B.empty sequenceFinal] [TxOut 0 (B.singleton 0x6a)] [] 0
        c = spend [OutPoint (txHash burn) 0] [0]
    verdict h coins (blockOf [cb subsidy, burn, c]) `shouldBe` Left "bad-txns-inputs-missingorspent"
  it "spends a coinbase 100 blocks deep, and not 99" $ do
    let cbCoin d = [(point 1 0, Utxo (TxOut 1000 opTrue) (h - d) True)]
    verdict h (cbCoin 100) (blockOf [cb subsidy, a]) `shouldBe` Right ()
    verdict h (cbCoin 99) (blockOf [cb subsidy, a]) `shouldBe` Left "bad-txns-premature-spend-of-coinbase"
  it "refuses a relative lock that has not passed" $ do
    let rel s = Tx 2 [TxIn (point 1 0) B.empty s] [TxOut 900 opTrue] [] 0
    verdict h coins (blockOf [cb subsidy, rel 40]) `shouldBe` Right ()
    verdict h coins (blockOf [cb subsidy, rel 41]) `shouldBe` Left "bad-txns-nonfinal"
  it "refuses fees out of range together" $ do
    let rich = [(point 1 0, coinOf 2100000000000000 100), (point 2 0, coinOf 1 100)]
    verdict h rich (blockOf [cb subsidy, spend [point 1 0] [0]]) `shouldBe` Right ()
    verdict h rich (blockOf [cb subsidy, spend [point 1 0] [0], spend [point 2 0] [0]])
      `shouldBe` Left "bad-txns-accumulated-fee-outofrange"
  it "counts the witness signature operations of the block, up to 80000" $ do
    let p2wsh = B.pack [0, 32] <> B.replicate 32 0
        wcoins = [(point 1 0, Utxo (TxOut 1000 p2wsh) 100 False)]
        checks n = Tx 2 [TxIn (point 1 0) B.empty sequenceFinal] [TxOut 0 opTrue] [[B.replicate n 0xac]] 0
        heavy n = committed (blockOf [cb subsidy, checks n])
    verdict h wcoins (heavy 80000) `shouldBe` Right ()
    verdict h wcoins (heavy 80001) `shouldBe` Left "bad-blk-sigops"
  it "checks BIP 30 on regtest" $ do
    let block = blockOf [cb subsidy, a]
        clash = (OutPoint (txHash a) 0, coinOf 1 1)
    verdict h (clash : coins) block `shouldBe` Left "bad-txns-BIP30"
  it "skips BIP 30 where the node skips it" $ do
    let anyHash = headerHash btc.genesisHeader
    bip30Enforced btc 800000 anyHash `shouldBe` False
    bip30Enforced btc 1983702 anyHash `shouldBe` True
    bip30Enforced btc 200000 anyHash `shouldBe` True
    bip30Enforced btc 91842 "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec" `shouldBe` False
    bip30Enforced btc 91880 "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721" `shouldBe` False
    bip30Enforced net 800000 anyHash `shouldBe` True
  it "connects the genesis block with no coins" $ do
    let genesis = Block net.genesisHeader [net.genesisTx]
    fmap (.coins) (validateBlockWithoutScripts net (chainAt 0) (const Nothing) genesis)
      `shouldBe` Right (BlockCoins [] [])
  it "gives the classes of the node" $ do
    blockResult BadTxnMrklRoot `shouldBe` BlockMutated
    blockResult (BadCbAmount 1 0) `shouldBe` BlockConsensus

belowAnchorSpec :: Spec
belowAnchorSpec = describe "applyBlock" $ do
  it "applies block 100000 with the coins of its inputs" $ do
    hex <- B.readFile "data/block_100000.hex"
    block <- either fail return (maybe (Left "hex") Right (decodeHex (T.strip (cs hex))) >>= runGetS deserialize)
    let inputs = [i.outpoint | t <- drop 1 block.txs, i <- t.inputs]
        given = [(o, coinOf 1 99999) | o <- inputs]
    case applyBlock (viewOf given) 100000 block of
      Left e -> expectationFailure (show e)
      Right coins -> do
        map fst coins.spent `shouldBe` inputs
        length coins.created `shouldBe` sum (map (length . (.outputs)) block.txs)
        all (\(_, u) -> u.height == 100000) coins.created `shouldBe` True
        map (\(_, u) -> u.coinbase) (take 1 coins.created) `shouldBe` [True]
    applyBlock (const Nothing) 100000 block `shouldSatisfy` either (const True) (const False)
    let broken = Block block.header (take 3 block.txs)
    applyBlock (viewOf given) 100000 broken `shouldBe` Left BadTxnMrklRoot
  it "keeps the coin of a repeated coinbase, and loses it on undo, as the node" $ do
    let cb = coinbaseAt 1 [TxOut subsidy opTrue]
        first' = blockOf [cb]
        out = OutPoint (txHash cb) 0
        store0 = Map.empty :: Map.Map OutPoint Utxo
        connect :: Map.Map OutPoint Utxo -> BlockCoins -> Map.Map OutPoint Utxo
        connect s c = foldr Map.delete (Map.union (Map.fromList c.created) s) (map fst c.spent)
        undo :: Map.Map OutPoint Utxo -> BlockCoins -> Map.Map OutPoint Utxo
        undo s c = Map.union (Map.fromList c.spent) (foldr Map.delete s (map fst c.created))
    Right c1 <- return (applyBlock (const Nothing) 10 first')
    Right c2 <- return (applyBlock (`Map.lookup` connect store0 c1) 20 first')
    let store2 = Map.union (Map.fromList c2.created) (connect store0 c1)
    Map.toList store2 `shouldBe` [(out, Utxo (TxOut subsidy opTrue) 20 True)]
    c2.spent `shouldBe` []
    Map.toList (undo store2 c2) `shouldBe` []
    isJust (Map.lookup out (connect store0 c1)) `shouldBe` True

scriptsSpec :: Spec
scriptsSpec = describe "scripts" $ do
  let h = 140
      cb claim = coinbaseAt h [TxOut claim opTrue]
      -- the first coin is locked by OP_0, which no input script can spend
      coins = [(point 1 0, Utxo (TxOut 1000 (B.singleton 0)) 100 False), (point 2 0, coinOf 2000 100)]
      bad = spend [point 1 0] [900]
      good = spend [point 2 0] [1800]
      full skip block = either (Left . rejectReason) (const (Right ())) $
        validateBlockSkipping skip net (chainAt h) (viewOf coins) block
      evalFalse =
        "block-script-verify-flag-failed \
        \(Script evaluated without error but finished with a false/empty top stack element)"
  it "refuses a block with a script that fails, with the reject string of the node" $ do
    let block = blockOf [cb (subsidy + 300), good, bad]
    verdict h coins block `shouldBe` Right ()
    full HashSet.empty block `shouldBe` Left evalFalse
    fmap (const ()) (validateBlock net (chainAt h) (viewOf coins) block)
      `shouldBe` Left (BlockTx (txHash bad) (BlockScriptVerifyFlagFailed 0 ErrEvalFalse))
  it "takes it when the caller has verified that transaction" $ do
    let block = blockOf [cb (subsidy + 300), good, bad]
    full (HashSet.singleton (txWitnessHash bad)) block `shouldBe` Right ()
    full (HashSet.singleton (txWitnessHash good)) block `shouldBe` Left evalFalse
  it "reports a failed script after every other refusal, as a node with threads" $ do
    full HashSet.empty (blockOf [cb (subsidy + 301), bad, good]) `shouldBe` Left "bad-cb-amount"
  it "gives one check for each input, in the order of the block, and the first failure" $ do
    let two = spend [point 1 0, point 2 0] [2800]
        block = blockOf [cb (subsidy + 200), two]
    case validateBlockWithoutScripts net (chainAt h) (viewOf coins) block of
      Left e -> expectationFailure (show e)
      Right r -> do
        let checks = blockScriptChecks HashSet.empty r
        map (\c -> (c.txid, c.input)) checks `shouldBe` [(txHash two, 0), (txHash two, 1)]
        map (.result) checks `shouldBe` [Left ErrEvalFalse, Right ()]
        runScriptChecks checks `shouldBe` Left (BlockTx (txHash two) (BlockScriptVerifyFlagFailed 0 ErrEvalFalse))
        runScriptChecks (drop 1 checks) `shouldBe` Right ()
        blockScriptChecks (HashSet.singleton (txWitnessHash two)) r `shouldSatisfy` null
