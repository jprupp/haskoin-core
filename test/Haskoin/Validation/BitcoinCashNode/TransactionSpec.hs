{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

module Haskoin.Validation.BitcoinCashNode.TransactionSpec
  ( spec,
    -- * Helpers shared with the other specs of the same rules
    mkTx,
    spend,
    pay,
    coin,
    viewOf,
    ctxAt,
    tokenOut,
    p2pkh,
    hashN,
    withSig,
    atHeight,
  )
where

import Data.Aeson (Value (..), eitherDecodeFileStrict')
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Either (isRight)
import Data.Foldable (toList)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Serialize (runGet)
import Data.Text qualified as T
import Data.Word (Word64)
import Haskoin.Block.Common (BlockHeight)
import Haskoin.Crypto.Hash (sha256)
import Haskoin.Network.Constants (bch, bchRegTest, btc)
import Haskoin.Network.Data (getNetworkTx)
import Haskoin.Script.CashToken (NFToken (..), TokenCapability (..), TokenData (..), encodeTokenPrefix)
import Haskoin.Transaction.Common
  ( OutPoint (..),
    Tx (..),
    TxHash (..),
    TxIn (..),
    TxOut (..),
    hexToTxHash,
    nullOutPoint,
  )
import Haskoin.Util.Helpers (decodeHex)
import Haskoin.Validation.BitcoinCashNode.InterpreterSpec (parseFlags, parseScript)
import Haskoin.Validation.BitcoinCashNode.Transaction
import Haskoin.Validation.BitcoinCashNode.Interpreter (ScriptFlags)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)
import Test.Hspec

spec :: Spec
spec = describe "BCHN transaction rules" $ do
  vectorsSpec
  endToEndSpec
  checkSpec
  contextualSpec
  sequenceSpec
  inputsSpec
  tokensSpec

-- | A distinct transaction id for each number.
hashN :: Int -> TxHash
hashN n = TxHash (sha256 (B.pack (map (fromIntegral . fromEnum) (show n))))

-- | A pay-to-public-key-hash script.
p2pkh :: ByteString
p2pkh = B.concat [B.pack [0x76, 0xa9, 0x14], B.replicate 20 0x11, B.pack [0x88, 0xac]]

-- | A transaction of version 2 with these inputs and outputs.
mkTx :: [TxIn] -> [TxOut] -> Tx
mkTx inputs outputs = Tx {version = 2, inputs, outputs, witness = [], locktime = 0}

-- | An input that spends this output, with a script of 40 bytes so that
-- every transaction is over the minimum size.
spend :: OutPoint -> TxIn
spend op = TxIn {outpoint = op, script = B.replicate 40 0x01, sequence = 0xffffffff}

-- | The coin at another height.
atHeight :: BlockHeight -> Utxo -> Utxo
atHeight h u = Utxo {output = u.output, height = h, coinbase = u.coinbase}

-- | The input with this script.
withSig :: ByteString -> TxIn -> TxIn
withSig s (TxIn o _ q) = TxIn o s q

-- | An output of this value to 'p2pkh'.
pay :: Word64 -> TxOut
pay v = TxOut {value = v, script = p2pkh}

-- | A coin of this value at this height.
coin :: BlockHeight -> Word64 -> Utxo
coin height v = Utxo {output = pay v, height, coinbase = False}

viewOf :: [(OutPoint, Utxo)] -> UtxoView
viewOf cs = (`Map.lookup` Map.fromList cs)

-- | The context of a block at this height, with a median time past of the
-- parent of 1,700,000,000 and 600 seconds between the blocks before.
ctxAt :: BlockHeight -> ChainContext
ctxAt height =
  ChainContext
    { height,
      medianTimePast = mtp (height - 1),
      medianTimeAt = \h -> if h < height then Just (mtp h) else Nothing
    }
  where
    mtp h = fromIntegral (1700000000 - 600 * (toInteger height - 1 - toInteger h))

-- | An output with tokens.
tokenOut :: Word64 -> TokenData -> TxOut
tokenOut v t = TxOut {value = v, script = fromMaybe (error "bad token") (encodeTokenPrefix t) <> p2pkh}

-- | The tests of @transaction_tests.cpp@ that this module decides: the
-- rules of the transaction alone. The scripts are the interpreter's.
vectorsSpec :: Spec
vectorsSpec = describe "tx_valid.json and tx_invalid.json of the node" $ do
  valid <- runIO (readVectors "data/bchn_tx_valid.json")
  invalid <- runIO (readVectors "data/bchn_tx_invalid.json")
  it "reads 88 valid and 63 invalid transactions" $ do
    length valid `shouldBe` 88
    length invalid `shouldBe` 63
  it "passes each valid transaction, as a coinbase or not" $
    mapM_
      ( \(_, tx) ->
          if isCoinbase tx
            then do
              checkCoinbase tx `shouldBe` Right ()
              checkRegularTransaction tx `shouldBe` Left TxIsCoinbase
            else do
              checkRegularTransaction tx `shouldBe` Right ()
              checkCoinbase tx `shouldBe` Left TxNotCoinbase
      )
      valid
  it "refuses the invalid ones of the section of CheckTransaction, and passes the rest to the scripts" $ do
    let refused = [(c, rejectReason e) | (c, tx) <- invalid, Left e <- [checkRegularTransaction tx]]
    refused
      `shouldBe` [ ("Tests for CheckTransaction()", "bad-txns-vout-empty"),
                   ("Negative output", "bad-txns-vout-negative"),
                   ("MAX_MONEY + 1 output", "bad-txns-vout-toolarge"),
                   ("MAX_MONEY output + 1 output", "bad-txns-txouttotal-toolarge"),
                   ("Duplicate inputs", "bad-txns-inputs-duplicate"),
                   ("Coinbase of size 1", "bad-tx-coinbase"),
                   ("Coinbase of size 101", "bad-tx-coinbase"),
                   ("Null txin, but without being a coinbase (because there are two inputs)", "bad-txns-prevout-null"),
                   ("Null txin, but without being a coinbase (because there are two inputs)", "bad-txns-prevout-null"),
                   -- two transactions with a witness, which the node reads as
                   -- having no input, since it has no witness format
                   (bip143 "71c9cd9b2869b9c70b01b1f0360c148f42dee72297db312638df136f43311f23", "bad-txns-vin-empty"),
                   (bip143 "17c50ec2181ecdfdc85ca081174b248199ba81fff730794d4f69b8ec031f2dce", "bad-txns-vin-empty")
                 ]
  it "refuses the coinbases of the wrong length with bad-cb-length" $ do
    let cbs = [(c, checkCoinbase tx) | (c, tx) <- invalid, isCoinbase tx]
    cbs
      `shouldBe` [ ("Coinbase of size 1", Left (TxCoinbaseLength 1)),
                   ("Coinbase of size 101", Left (TxCoinbaseLength 101))
                 ]

-- | @transaction_tests.cpp@ whole: the rules of the transaction alone,
-- then the script of each input with the flags of the vector, through
-- 'scriptInputs' and 'checkScriptInput'. Each coin is at height 1 and worth
-- the amount of the vector, or zero. Every valid vector passes both; every
-- invalid one fails one of them. No vector is skipped.
endToEndSpec :: Spec
endToEndSpec = describe "tx_valid.json and tx_invalid.json end to end" $ do
  valid <- runIO (readFullVectors "data/bchn_tx_valid.json")
  invalid <- runIO (readFullVectors "data/bchn_tx_invalid.json")
  it "passes every valid transaction, rules and scripts" $ do
    length valid `shouldBe` 88
    let failures =
          [ (c, i, e)
          | (c, coins, tx, flags) <- valid,
            (i, Left e) <- zip [0 :: Int ..] (map (checkScriptInput flags) (scriptInputs tx coins))
          ]
    failures `shouldBe` []
    [c | (c, _, tx, _) <- valid, isRight (if isCoinbase tx then checkRegularTransaction tx else checkCoinbase tx)]
      `shouldBe` []
  it "refuses every invalid transaction, by its rules or by a script" $ do
    length invalid `shouldBe` 63
    let verdict (_, coins, tx, flags) = case checkRegularTransaction tx of
          Left _ -> "rules"
          Right ()
            | any (either (const True) (const False) . checkScriptInput flags) (scriptInputs tx coins) ->
                "script"
            | otherwise -> "valid" :: String
        verdicts = map verdict invalid
    [c | ((c, _, _, _), "valid") <- zip invalid verdicts] `shouldBe` []
    (length (filter (== "rules") verdicts), length (filter (== "script") verdicts)) `shouldBe` (11, 52)

-- | The vectors of a file with their coins and flags, each with the first
-- line of the comment before it.
readFullVectors :: FilePath -> IO [(T.Text, [Utxo], Tx, ScriptFlags)]
readFullVectors path = do
  rows <- either error id <$> eitherDecodeFileStrict' path
  return (go True "" (rows :: [Value]))
  where
    go :: Bool -> T.Text -> [Value] -> [(T.Text, [Utxo], Tx, ScriptFlags)]
    go _ _ [] = []
    go afterTest comment (Array a : rest) = case toList a of
      [String c] -> go False (if afterTest then c else comment) rest
      [Array prevs, String hex, String flags] ->
        let bytes = fromMaybe (error "hex") (decodeHex hex)
            tx = either error id (runGet (getNetworkTx bch) bytes)
            known = Map.fromList (map prevout (toList prevs))
            coinOf :: TxIn -> Utxo
            coinOf i = fromMaybe (error "no coin") (Map.lookup i.outpoint known)
         in (comment, map coinOf tx.inputs, tx, parseFlags (T.unpack flags)) : go True comment rest
      _ -> go afterTest comment rest
    go afterTest comment (_ : rest) = go afterTest comment rest
    prevout :: Value -> (OutPoint, Utxo)
    prevout v = case v of
      Array p -> case toList p of
        String h : Number n : String asm : more ->
          let op = OutPoint (fromMaybe (error "txid") (hexToTxHash h)) (fromIntegral (round n :: Integer))
              amount = case more of
                [Number k] -> fromIntegral (round k :: Integer)
                _ -> 0
           in (op, Utxo {output = TxOut amount (parseScript (T.unpack asm)), height = 1, coinbase = False})
        _ -> error "prevout"
      _ -> error "prevout"

bip143 :: T.Text -> T.Text
bip143 h = "BIP143: wrong sighash (with FindAndDelete) = " <> h

-- | The tests of a file of vectors, each with the first line of the
-- comment before it.
readVectors :: FilePath -> IO [(T.Text, Tx)]
readVectors path = do
  rows <- either error id <$> eitherDecodeFileStrict' path
  return (go True "" (rows :: [Value]))
  where
    -- a comment starts a group when the row before it was a test
    go :: Bool -> T.Text -> [Value] -> [(T.Text, Tx)]
    go _ _ [] = []
    go afterTest comment (Array a : rest) = case toList a of
      [String c] -> go False (if afterTest then c else comment) rest
      [Array _, String hex, String _] ->
        let bytes = fromMaybe (error "hex") (decodeHex hex)
            tx = either error id (runGet (getNetworkTx bch) bytes)
         in (comment, tx) : go True comment rest
      _ -> go afterTest comment rest
    go afterTest comment (_ : rest) = go afterTest comment rest

checkSpec :: Spec
checkSpec = describe "checkRegularTransaction and checkCoinbase" $ do
  let op n = OutPoint (hashN n) 0
      base = mkTx [spend (op 1)] [pay 1000]
  it "passes a plain transaction" $ checkRegularTransaction base `shouldBe` Right ()
  it "refuses no input, then no output, in that order" $ do
    checkRegularTransaction (mkTx [] []) `shouldBe` Left TxInputsEmpty
    checkRegularTransaction (mkTx [spend (op 1)] []) `shouldBe` Left TxOutputsEmpty
  it "takes a transaction of 1,000,000 bytes and refuses one more" $ do
    let sized n = mkTx [withSig (B.replicate n 0) (spend (op 1))] [pay 1]
        pad = txSize (sized 0)
        -- the length of the script takes 5 bytes from 65,536 on
        exact = sized (maxTxSize - pad - 4)
    txSize exact `shouldBe` maxTxSize
    checkRegularTransaction exact `shouldBe` Right ()
    checkRegularTransaction (sized (maxTxSize - pad - 3)) `shouldBe` Left (TxOversize (maxTxSize + 1))
  it "reads an output of 2^63 as negative" $
    checkRegularTransaction (mkTx [spend (op 1)] [pay 1, pay 0x8000000000000000])
      `shouldBe` Left (TxOutputNegative 1)
  it "takes MAX_MONEY in one output and refuses one more" $ do
    checkRegularTransaction (mkTx [spend (op 1)] [pay (fromInteger maxMoney)]) `shouldBe` Right ()
    checkRegularTransaction (mkTx [spend (op 1)] [pay (fromInteger maxMoney + 1)])
      `shouldBe` Left (TxOutputTooLarge 0)
    checkRegularTransaction (mkTx [spend (op 1)] [pay (fromInteger maxMoney), pay 1])
      `shouldBe` Left TxOutputTotalTooLarge
  it "refuses a duplicate input, among many" $ do
    let ins = map (spend . op) [1 .. 200] <> [spend (op 77)]
    checkRegularTransaction (mkTx ins [pay 1]) `shouldBe` Left (TxInputsDuplicate (op 77))
  -- found by the differential fuzzer: Bitcoin Cash Node 29.2.0 answers
  -- bad-txns-inputs-duplicate for the first transaction, where the library
  -- answered bad-txns-prevout-null
  it "walks the inputs once under 120 of them: a duplicate before a null input" $ do
    checkRegularTransaction (mkTx [spend (op 1), spend (op 1), spend nullOutPoint] [pay 1])
      `shouldBe` Left (TxInputsDuplicate (op 1))
    checkRegularTransaction (mkTx [spend (op 1), spend nullOutPoint, spend (op 1)] [pay 1])
      `shouldBe` Left (TxInputsDuplicate (op 1))
    checkRegularTransaction (mkTx [spend (op 2), spend nullOutPoint, spend (op 1), spend (op 1)] [pay 1])
      `shouldBe` Left (TxPrevoutNull 1)
  it "checks every input for the null output first from 120 inputs on" $ do
    let ins n = [spend (op 1), spend (op 1)] <> map (spend . op) [2 .. n - 2] <> [spend nullOutPoint]
    length (ins 120) `shouldBe` 120
    checkRegularTransaction (mkTx (ins 120) [pay 1]) `shouldBe` Left (TxPrevoutNull 119)
    checkRegularTransaction (mkTx (ins 119) [pay 1]) `shouldBe` Left (TxInputsDuplicate (op 1))
  it "checks a coinbase of 2 and 100 bytes of script, and not 1 or 101" $ do
    let cb n = mkTx [TxIn nullOutPoint (B.replicate n 0x51) 0xffffffff] [pay 1]
    checkCoinbase (cb 2) `shouldBe` Right ()
    checkCoinbase (cb 100) `shouldBe` Right ()
    checkCoinbase (cb 1) `shouldBe` Left (TxCoinbaseLength 1)
    checkCoinbase (cb 101) `shouldBe` Left (TxCoinbaseLength 101)
    checkCoinbase (cb 2) {outputs = []} `shouldBe` Left TxOutputsEmpty
    checkRegularTransaction (cb 2) `shouldBe` Left TxIsCoinbase
  it "gives the strings and classes of the node" $ do
    rejectReason TxInputsEmpty `shouldBe` "bad-txns-vin-empty"
    dosScore TxInputsEmpty `shouldBe` 10
    dosScore (TxPrematureCoinbaseSpend (op 1) 3) `shouldBe` 0
    dosScore (TxOversize 0) `shouldBe` 100
    rejectCode (TxDust 0) `shouldBe` RejectNonstandard
    rejectCode (TxMinRelayFeeNotMet 0 1) `shouldBe` RejectInsufficientFee

contextualSpec :: Spec
contextualSpec = describe "contextualCheckTransaction" $ do
  let ctx = ctxAt 1000
      tx = mkTx [spend (OutPoint (hashN 1) 0)] [pay 1]
      locked lt s = tx {locktime = lt, inputs = [(spend (OutPoint (hashN 1) 0)) {sequence = s}]}
  it "passes a lock time below the height, refuses it at the height" $ do
    contextualCheckTransaction ctx (locked 999 0) `shouldBe` Right ()
    contextualCheckTransaction ctx (locked 1000 0) `shouldBe` Left TxNonFinal
  it "takes any lock time when every sequence is final" $
    contextualCheckTransaction ctx (locked 5000 0xffffffff) `shouldBe` Right ()
  it "compares a lock time in seconds with the median time past" $ do
    let t = fromIntegral ctx.medianTimePast
    contextualCheckTransaction ctx (locked (t - 1) 0) `shouldBe` Right ()
    contextualCheckTransaction ctx (locked t 0) `shouldBe` Left TxNonFinal
    isFinalTx 1000 (fromIntegral locktimeThreshold) (locked (locktimeThreshold - 1) 0) `shouldBe` False
  it "takes 65 bytes and refuses 64" $ do
    let sized n = mkTx [withSig (B.replicate n 0) (spend (OutPoint (hashN 1) 0))] [TxOut 1 B.empty]
        pad = txSize (sized 0)
    pad `shouldBe` 60
    contextualCheckTransaction ctx (sized (65 - pad)) `shouldBe` Right ()
    contextualCheckTransaction ctx (sized (64 - pad)) `shouldBe` Left (TxUndersize 64)
  it "takes versions 1 and 2 only, signed" $ do
    contextualCheckTransaction ctx tx {version = 1} `shouldBe` Right ()
    contextualCheckTransaction ctx tx {version = 0} `shouldBe` Left (TxVersion 0)
    contextualCheckTransaction ctx tx {version = 3} `shouldBe` Left (TxVersion 3)
    contextualCheckTransaction ctx tx {version = 0x80000002} `shouldBe` Left (TxVersion 0x80000002)

sequenceSpec :: Spec
sequenceSpec = describe "sequenceLocks" $ do
  let ctx = ctxAt 1000
      withSeq v s = (mkTx [(spend (OutPoint (hashN 1) 0)) {sequence = s}] [pay 1]) {version = v}
  it "takes a lock of 10 blocks on a coin 10 blocks deep, not 9" $ do
    sequenceLocks ctx (withSeq 2 10) [coin 990 5] `shouldBe` Right ()
    sequenceLocks ctx (withSeq 2 10) [coin 991 5] `shouldBe` Left TxSequenceLocked
  it "ignores locks of version 1 and with the disable flag" $ do
    sequenceLocks ctx (withSeq 1 10) [coin 999 5] `shouldBe` Right ()
    sequenceLocks ctx (withSeq 2 (0x80000000 + 10)) [coin 999 5] `shouldBe` Right ()
  it "counts a lock in seconds from the median time past before the coin" $ do
    -- the coin at 990: from the median time past of 989, 10 blocks of 600
    -- seconds before that of 999; 6000 / 512 rounds up to 12 units
    sequenceLocks ctx (withSeq 2 (0x00400000 + 11)) [coin 990 5] `shouldBe` Right ()
    sequenceLocks ctx (withSeq 2 (0x00400000 + 12)) [coin 990 5] `shouldBe` Left TxSequenceLocked
  it "refuses a lock in seconds whose median time is not known" $ do
    let blind = ctx {medianTimeAt = const Nothing}
    sequenceLocks blind (withSeq 2 (0x00400000 + 1)) [coin 990 5] `shouldBe` Left (TxUnknownMedianTime 989)
    -- not a reason of the node, and marked so
    rejectReason (TxUnknownMedianTime 989) `shouldBe` "haskoin-unknown-median-time-past"
    isNodeReason (TxUnknownMedianTime 989) `shouldBe` False
    rejectCode (TxUnknownMedianTime 989) `shouldBe` RejectNone
    dosScore (TxUnknownMedianTime 989) `shouldBe` 0
    isNodeReason TxSequenceLocked `shouldBe` True

inputsSpec :: Spec
inputsSpec = describe "checkTxInputs" $ do
  let op n = OutPoint (hashN n) 0
      tx = mkTx [spend (op 1), spend (op 2)] [pay 1500]
      view = viewOf [(op 1, coin 10 1000), (op 2, coin 10 1000)]
  it "gives the coins and the fee" $
    checkTxInputs view 200 tx `shouldBe` Right ([coin 10 1000, coin 10 1000], 500)
  it "refuses a missing coin" $
    checkTxInputs (viewOf [(op 1, coin 10 1000)]) 200 tx `shouldBe` Left (TxInputsMissingOrSpent (op 2))
  it "takes a coinbase coin 100 blocks deep, not 99" $ do
    let cb = (coin 100 1000) {coinbase = True}
        v = viewOf [(op 1, cb), (op 2, coin 10 1000)]
    checkTxInputs v 200 tx `shouldBe` Right ([cb, coin 10 1000], 500)
    checkTxInputs v 199 tx `shouldBe` Left (TxPrematureCoinbaseSpend (op 1) 99)
  it "refuses a coin locked by OP_RETURN, or by a script over 10,000 bytes" $ do
    let ret = (coin 10 1000) {output = TxOut 1000 (B.pack [0x6a, 0x01, 0x02])}
        long = (coin 10 1000) {output = TxOut 1000 (B.replicate 10001 0x51)}
        ok = (coin 10 1000) {output = TxOut 1000 (B.replicate 10000 0x51)}
    checkTxInputs (viewOf [(op 1, ret), (op 2, coin 10 1000)]) 200 tx `shouldBe` Left (TxInputUnspendable (op 1))
    checkTxInputs (viewOf [(op 1, long), (op 2, coin 10 1000)]) 200 tx `shouldBe` Left (TxInputUnspendable (op 1))
    checkTxInputs (viewOf [(op 1, ok), (op 2, coin 10 1000)]) 200 tx `shouldSatisfy` isRight
  it "refuses coins worth more than MAX_MONEY, one or together" $ do
    let big = coin 10 (fromInteger maxMoney)
    checkTxInputs (viewOf [(op 1, big), (op 2, coin 10 1)]) 200 tx `shouldBe` Left TxInputValuesOutOfRange
    checkTxInputs (viewOf [(op 1, coin 10 (fromInteger maxMoney + 1)), (op 2, coin 10 1)]) 200 tx
      `shouldBe` Left TxInputValuesOutOfRange
    checkTxInputs (viewOf [(op 1, coin 10 0x8000000000000000), (op 2, coin 10 1)]) 200 tx
      `shouldBe` Left TxInputValuesOutOfRange
  it "refuses outputs worth more than the coins, and takes a fee of zero" $ do
    checkTxInputs view 200 tx {outputs = [pay 2001]} `shouldBe` Left TxInBelowOut
    checkTxInputs view 200 tx {outputs = [pay 2000]} `shouldBe` Right ([coin 10 1000, coin 10 1000], 0)

tokensSpec :: Spec
tokensSpec = describe "checkTxTokens" $ do
  let op n i = OutPoint (hashN n) i
      cat n = hashN n
      ft c a = TokenData {category = c, amount = a, nft = Nothing}
      nft c cap com = TokenData {category = c, amount = 0, nft = Just (NFToken cap com)}
      tcoin t = Utxo {output = tokenOut 1000 t, height = 900000, coinbase = False}
      first = firstTokenHeight bch
      check ins outs = checkTxTokens first (mkTx (map (spend . fst) ins) outs) (map snd ins)
  it "creates a category from an input of index 0" $ do
    check [(op 1 0, coin 10 5000)] [tokenOut 1000 (ft (cat 1) 100)] `shouldBe` Right ()
    check [(op 1 1, coin 10 5000)] [tokenOut 1000 (ft (cat 1) 100)] `shouldBe` Left TxTokenInvalidCategory
  it "creates any amount up to 2^63 - 1 at genesis, and no more" $ do
    let half = 0x4000000000000000
    check [(op 1 0, coin 10 5000)] [tokenOut 1000 (ft (cat 1) (2 * half - 1))] `shouldBe` Right ()
    check [(op 1 0, coin 10 5000)] [tokenOut 1000 (ft (cat 1) half), tokenOut 1000 (ft (cat 1) half)]
      `shouldBe` Left TxTokenAmountOverflow
  it "refuses input amounts that overflow" $ do
    let big = 0x7fffffffffffffff
    check [(op 2 1, tcoin (ft (cat 1) big)), (op 3 1, tcoin (ft (cat 1) 1))] [pay 1]
      `shouldBe` Left TxTokenAmountOverflow
  it "moves fungible tokens, and refuses more out than in" $ do
    check [(op 2 1, tcoin (ft (cat 1) 100))] [tokenOut 1000 (ft (cat 1) 60), tokenOut 1000 (ft (cat 1) 40)]
      `shouldBe` Right ()
    check [(op 2 1, tcoin (ft (cat 1) 100))] [tokenOut 1000 (ft (cat 1) 60), tokenOut 1000 (ft (cat 1) 41)]
      `shouldBe` Left TxTokenInBelowOut
  it "refuses two inputs of the same output 0, as checkRegularTransaction does first" $
    check [(op 1 0, coin 10 5), (op 1 0, coin 10 5)] [pay 1] `shouldBe` Left (TxInputsDuplicate (op 1 0))
  it "refuses a new category equal to a spent one" $
    check [(op 1 0, tcoin (ft (cat 1) 5))] [tokenOut 1000 (ft (cat 1) 5)] `shouldBe` Left TxTokenDupeGenesis
  it "spends immutable, then mutable, then minting tokens" $ do
    let imm = nft (cat 1) NoCapability "a"
        mut = nft (cat 1) MutableCapability "b"
        mint = nft (cat 1) MintingCapability ""
    check [(op 2 1, tcoin imm)] [tokenOut 1000 imm] `shouldBe` Right ()
    check [(op 2 1, tcoin imm)] [tokenOut 1000 (nft (cat 1) NoCapability "z")] `shouldBe` Left TxTokenNftExNihilo
    check [(op 2 1, tcoin imm)] [tokenOut 1000 imm, tokenOut 1000 imm] `shouldBe` Left TxTokenNftExNihilo
    check [(op 2 1, tcoin mut)] [tokenOut 1000 (nft (cat 1) NoCapability "z")] `shouldBe` Right ()
    check [(op 2 1, tcoin mut)] [tokenOut 1000 mut, tokenOut 1000 mut] `shouldBe` Left TxTokenNftExNihilo
    check [(op 2 1, tcoin mut)] [tokenOut 1000 mint] `shouldBe` Left TxTokenNftExNihilo
    check [(op 2 1, tcoin mint)] (replicate 3 (tokenOut 1000 mint) <> [tokenOut 1000 mut]) `shouldBe` Right ()
  it "takes a commitment of 128 bytes and refuses 129, in or out" $ do
    let com n = nft (cat 1) NoCapability (B.replicate n 7)
    check [(op 1 0, coin 10 5000)] [tokenOut 1000 (com 128)] `shouldBe` Right ()
    check [(op 1 0, coin 10 5000)] [tokenOut 1000 (com 129)] `shouldBe` Left TxTokenCommitmentOversized
    check [(op 2 1, tcoin (com 129))] [pay 1] `shouldBe` Left TxTokenCommitmentOversized
  it "refuses an unreadable prefix, in an output first, then in a coin" $ do
    let bad = TxOut 1000 (B.cons 0xef p2pkh)
    check [(op 2 1, coin 10 5)] [bad] `shouldBe` Left TxVoutTokenPrefix
    check [(op 2 1, (coin 10 5) {output = bad})] [pay 1] `shouldBe` Left TxVinTokenPrefix
  it "refuses a coin with tokens from before tokens, and takes one from the first block" $ do
    check [(op 2 1, atHeight (first - 1) (tcoin (ft (cat 1) 5)))] [pay 1] `shouldBe` Left TxVinTokenPreActivation
    check [(op 2 1, atHeight first (tcoin (ft (cat 1) 5)))] [pay 1] `shouldBe` Right ()
    firstTokenHeight bchRegTest `shouldBe` 1
    firstTokenHeight btc `shouldBe` 0
  it "refuses tokens in a coinbase" $ do
    let cb outs = mkTx [TxIn nullOutPoint "\x01\x01" 0xffffffff] outs
    checkTxTokens first (cb [pay 1]) [] `shouldBe` Right ()
    checkTxTokens first (cb [tokenOut 1 (ft (cat 1) 1)]) [] `shouldBe` Left TxCoinbaseHasTokens
    checkTxTokens first (cb [TxOut 1 (B.cons 0xef p2pkh)]) [] `shouldBe` Left TxVoutTokenPrefix
  it "reads the locking script after the token prefix" $ do
    lockingScript (tokenOut 1 (ft (cat 1) 1)) `shouldBe` p2pkh
    outputTokens (TxOut 1 (B.cons 0xef p2pkh)) `shouldBe` BadTokenPrefix
    isUnspendable (lockingScript (TxOut 1 (fromMaybe "" (encodeTokenPrefix (ft (cat 1) 1)) <> "\x6a")))
      `shouldBe` True
