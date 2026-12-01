{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The rules of one transaction, against the vectors and the unit tests of
-- Bitcoin Core 32.1, and at every limit, and the script checks of its
-- inputs ('checkInputScripts'), which the vectors of the interpreter test
-- further ("Haskoin.Validation.BitcoinCore.InterpreterSpec").
module Haskoin.Validation.BitcoinCore.TransactionSpec (spec) where

import Data.Aeson (Value (..), eitherDecodeStrict)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Foldable (toList)
import Data.Text (Text)
import Data.Word (Word32, Word64, Word8)
import Haskoin.Crypto (doubleSHA256)
import Haskoin.Transaction
import Haskoin.Util (decodeHex)
import Haskoin.Validation.BitcoinCore.Interpreter
  ( ScriptError (..),
    ScriptFlag (..),
    consensusFlags,
    hasFlag,
    standardFlags,
  )
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common
import Test.Hspec

-- | An outpoint of a made-up transaction, one for each number.
point :: Word8 -> Word32 -> OutPoint
point n = OutPoint (TxHash (doubleSHA256 (B.singleton n)))

-- | A transaction of version 2 that spends these outpoints and pays these
-- amounts to @OP_TRUE@.
simpleTx :: [OutPoint] -> [Word64] -> Tx
simpleTx ops values =
  Tx
    { version = 2,
      inputs = [TxIn o B.empty sequenceFinal | o <- ops],
      outputs = [TxOut v (B.singleton 0x51) | v <- values],
      witness = [],
      locktime = 0
    }

-- | The same transaction with other inputs, outputs or version.
withInputs :: [TxIn] -> Tx -> Tx
withInputs is (Tx v _ os w l) = Tx v is os w l

withOutputs :: [TxOut] -> Tx -> Tx
withOutputs os (Tx v is _ w l) = Tx v is os w l

versioned :: Word32 -> Tx -> Tx
versioned v (Tx _ is os w l) = Tx v is os w l

-- | A coinbase with this input script.
coinbaseTx :: ByteString -> Tx
coinbaseTx script =
  Tx 1 [TxIn nullOutPoint script sequenceFinal] [TxOut 0 (B.singleton 0x51)] [] 0

-- | A coin of value at a height, not of a coinbase.
coinAt :: Word64 -> Word32 -> Utxo
coinAt v h = Utxo (TxOut v (B.singleton 0x51)) h False

viewOf :: [(OutPoint, Utxo)] -> UtxoView
viewOf coins o = lookup o coins

-- | A push of data in its shortest form, for data under 76 bytes.
push :: ByteString -> ByteString
push d = B.cons (fromIntegral (B.length d)) d

-- | A compressed public key; its value does not matter to counting.
pubKey :: ByteString
pubKey = B.cons 0x02 (B.replicate 32 0x11)

-- | The P2SH output of a redeem script. The hash is not that of the script:
-- counting signature operations never looks at it.
p2sh :: ByteString
p2sh = B.concat [B.pack [0xa9, 0x14], B.replicate 20 0, B.singleton 0x87]

-- | A context at a height and a median time past, where the median time
-- past of each earlier block is ten times its height.
chainAt :: Word32 -> Word32 -> ChainContext
chainAt h mtp = ChainContext {height = h, medianTimePast = mtp, medianTimeAt = \x -> Just (10 * x)}

-- | The test vectors of a JSON file of Bitcoin Core: the lines that are
-- tests (an array first) and not comments, as the serialized transaction
-- and the flags.
coreVectors :: FilePath -> IO [(Text, Text)]
coreVectors file = do
  bytes <- B.readFile file
  case eitherDecodeStrict bytes of
    Left err -> fail err
    Right (Array rows) -> return [(t, f) | Array row <- toList rows, [Array _, String t, String f] <- [toList row]]
    Right _ -> fail "not an array"

readTx :: Text -> Tx
readTx hex = case decodeHex hex of
  Nothing -> error "bad hex"
  Just bytes -> either error id (decodeTx bytes)

spec :: Spec
spec = describe "Bitcoin Core rules of a transaction" $ do
  vectorSpec
  checkTransactionSpec
  checkTxInputsSpec
  lockTimeSpec
  sigOpSpec
  rawScriptSpec
  scriptCheckSpec

vectorSpec :: Spec
vectorSpec = describe "the vectors of Bitcoin Core" $ do
  -- data/core_tx_valid.json and data/core_tx_invalid.json are
  -- src/test/data/tx_valid.json and tx_invalid.json of Bitcoin Core 32.1.
  -- Here only what CheckTransaction decides is compared, with its reject
  -- strings; InterpreterSpec runs them end to end, with their scripts.
  it "passes every transaction of tx_valid.json through CheckTransaction" $ do
    vectors <- coreVectors "data/core_tx_valid.json"
    length vectors `shouldBe` 121
    [t | (t, _) <- vectors, checkTransaction (readTx t) /= Right ()] `shouldBe` []
  it "refuses exactly the BADTX transactions of tx_invalid.json, with the reason of the node" $ do
    vectors <- coreVectors "data/core_tx_invalid.json"
    length vectors `shouldBe` 93
    let refused = [(f, rejectReason e) | (t, f) <- vectors, Left e <- [checkTransaction (readTx t)]]
    map fst refused `shouldBe` replicate 9 "BADTX"
    length [() | (_, "BADTX") <- vectors] `shouldBe` 9
    map snd refused
      `shouldBe` [ "bad-txns-vout-empty",
                   "bad-txns-vout-negative",
                   "bad-txns-vout-toolarge",
                   "bad-txns-txouttotal-toolarge",
                   "bad-txns-inputs-duplicate",
                   "bad-cb-length",
                   "bad-cb-length",
                   "bad-txns-prevout-null",
                   "bad-txns-prevout-null"
                 ]

checkTransactionSpec :: Spec
checkTransactionSpec = describe "checkTransaction" $ do
  let one = simpleTx [point 1 0] [1]
  it "takes a simple transaction" $ checkTransaction one `shouldBe` Right ()
  it "refuses no inputs before no outputs" $
    checkTransaction (simpleTx [] []) `shouldBe` Left VinEmpty
  it "refuses no outputs" $ checkTransaction (simpleTx [point 1 0] []) `shouldBe` Left VoutEmpty
  it "takes a transaction of exactly a quarter of the block weight, and refuses one byte more" $ do
    -- 59 bytes, five for the length of the script, and the script
    let sized n = withOutputs [TxOut 1 (B.replicate n 0x51)] one
    txStrippedSize (sized 999936) `shouldBe` 1000000
    checkTransaction (sized 999936) `shouldBe` Right ()
    checkTransaction (sized 999937) `shouldBe` Left Oversize
  it "does not count the witness in the size" $ do
    let big = one {witness = [[B.replicate 2000000 0]]} :: Tx
    checkTransaction big `shouldBe` Right ()
  it "reads output values as signed" $ do
    checkTransaction (simpleTx [point 1 0] [maxBound]) `shouldBe` Left VoutNegative
    checkTransaction (simpleTx [point 1 0] [0x8000000000000000]) `shouldBe` Left VoutNegative
  it "takes MAX_MONEY and refuses one more" $ do
    checkTransaction (simpleTx [point 1 0] [2100000000000000]) `shouldBe` Right ()
    checkTransaction (simpleTx [point 1 0] [2100000000000001]) `shouldBe` Left VoutTooLarge
  it "refuses outputs over MAX_MONEY together" $ do
    checkTransaction (simpleTx [point 1 0] [2100000000000000, 0]) `shouldBe` Right ()
    checkTransaction (simpleTx [point 1 0] [2100000000000000, 1]) `shouldBe` Left TxoutTotalTooLarge
  it "refuses the first fault in the order of the outputs" $
    checkTransaction (simpleTx [point 1 0] [2100000000000000, 1, maxBound]) `shouldBe` Left TxoutTotalTooLarge
  it "refuses duplicate inputs" $
    checkTransaction (simpleTx [point 1 0, point 2 0, point 1 0] [1]) `shouldBe` Left InputsDuplicate
  it "takes a coinbase script of 2 and of 100 bytes, and refuses 1 and 101" $ do
    checkTransaction (coinbaseTx (B.replicate 2 0)) `shouldBe` Right ()
    checkTransaction (coinbaseTx (B.replicate 100 0)) `shouldBe` Right ()
    checkTransaction (coinbaseTx (B.replicate 1 0)) `shouldBe` Left CoinbaseLength
    checkTransaction (coinbaseTx (B.replicate 101 0)) `shouldBe` Left CoinbaseLength
  it "refuses a null outpoint in a transaction that is not a coinbase" $
    checkTransaction (simpleTx [point 1 0, nullOutPoint] [1]) `shouldBe` Left PrevoutNull
  it "gives the reject strings and classes of the node" $ do
    rejectReason VinEmpty `shouldBe` "bad-txns-vin-empty"
    txResult VinEmpty `shouldBe` TxConsensus
    txResult InputsMissingOrSpent `shouldBe` TxMissingInputs
    txResult (PrematureSpendOfCoinbase 1) `shouldBe` TxPrematureSpend

checkTxInputsSpec :: Spec
checkTxInputsSpec = describe "checkTxInputs" $ do
  let tx = simpleTx [point 1 0, point 2 0] [150]
      coins = [(point 1 0, coinAt 100 5), (point 2 0, coinAt 60 5)]
  it "returns the coins and the fee" $
    checkTxInputs (viewOf coins) 10 tx `shouldBe` Right (CheckedInputs (map snd coins) 10)
  it "refuses a missing input" $
    checkTxInputs (viewOf (take 1 coins)) 10 tx `shouldBe` Left InputsMissingOrSpent
  it "spends a coinbase 100 blocks deep, and not 99" $ do
    let cb = [(point 1 0, Utxo (TxOut 200 B.empty) 5 True), (point 2 0, coinAt 0 5)]
    checkTxInputs (viewOf cb) 105 tx `shouldBe` Right (CheckedInputs (map snd cb) 50)
    checkTxInputs (viewOf cb) 104 tx `shouldBe` Left (PrematureSpendOfCoinbase 99)
  it "refuses an input value out of range, and inputs out of range together" $ do
    let big v = [(point 1 0, coinAt v 5), (point 2 0, coinAt 2100000000000000 5)]
    checkTxInputs (viewOf (big maxBound)) 10 tx `shouldBe` Left InputValuesOutOfRange
    checkTxInputs (viewOf (big 1)) 10 tx `shouldBe` Left InputValuesOutOfRange
    checkTxInputs (viewOf (big 0)) 10 tx `shouldBe` Right (CheckedInputs (map snd (big 0)) 2099999999999850)
  it "refuses outputs worth more than the inputs, and takes them equal" $ do
    checkTxInputs (viewOf coins) 10 (simpleTx [point 1 0, point 2 0] [161]) `shouldBe` Left (InBelowOut 160 161)
    checkTxInputs (viewOf coins) 10 (simpleTx [point 1 0, point 2 0] [160])
      `shouldBe` Right (CheckedInputs (map snd coins) 0)

lockTimeSpec :: Spec
lockTimeSpec = describe "lock times" $ do
  let tx = withInputs [TxIn (point 1 0) B.empty 0] (simpleTx [point 1 0] [1])
      locked l = tx {locktime = l} :: Tx
  it "takes a lock time of zero" $ isFinalTx 0 0 (locked 0) `shouldBe` True
  it "takes a height below the block, and not the block's own" $ do
    isFinalTx 100 0 (locked 99) `shouldBe` True
    isFinalTx 100 0 (locked 100) `shouldBe` False
  it "takes a time below the median time past, and not equal" $ do
    isFinalTx 1 600000000 (locked 599999999) `shouldBe` True
    isFinalTx 1 600000000 (locked 600000000) `shouldBe` False
  it "takes 499999999 as a height and 500000000 as a time" $ do
    isFinalTx 500000000 0 (locked 499999999) `shouldBe` True
    isFinalTx 500000000 500000000 (locked 500000000) `shouldBe` False
  it "waives the lock time when every input is final" $
    isFinalTx 100 0 (withInputs [TxIn (point 1 0) B.empty sequenceFinal] (locked 200)) `shouldBe` True
  describe "relative" $ do
    let relative s = withInputs [TxIn (point 1 0) B.empty s] tx
    it "locks in blocks: a coin at 100 with 10 blocks waits until 110" $ do
      calculateSequenceLocks (chainAt 110 0) (relative 10) [100] `shouldBe` Just (SequenceLock 109 (-1))
      sequenceLocks (chainAt 110 0) (relative 10) [100] `shouldBe` True
      sequenceLocks (chainAt 109 0) (relative 10) [100] `shouldBe` False
    it "locks in time from the median time past of the block before the coin" $ do
      -- 990 at height 99, then 512 seconds
      let s = sequenceLocktimeTypeFlag + 1
      calculateSequenceLocks (chainAt 200 0) (relative s) [100] `shouldBe` Just (SequenceLock (-1) 1501)
      sequenceLocks (chainAt 200 1502) (relative s) [100] `shouldBe` True
      sequenceLocks (chainAt 200 1501) (relative s) [100] `shouldBe` False
    it "takes the median time past at height 0 for a coin of height 0" $ do
      let s = sequenceLocktimeTypeFlag + 1
      calculateSequenceLocks (chainAt 200 0) (relative s) [0] `shouldBe` Just (SequenceLock (-1) 511)
    it "refuses a lock in time that the context cannot evaluate" $ do
      let ctx = (chainAt 200 5000) {medianTimeAt = const Nothing}
      sequenceLocks ctx (relative (sequenceLocktimeTypeFlag + 1)) [100] `shouldBe` False
      sequenceLocks ctx (relative 1) [100] `shouldBe` True
    it "ignores the lock of a sequence with the disable flag, and of version 1" $ do
      sequenceLocks (chainAt 1 0) (relative (sequenceLocktimeDisableFlag + 1000)) [0] `shouldBe` True
      sequenceLocks (chainAt 1 0) (versioned 1 (relative 1000)) [0] `shouldBe` True
    it "reads only the low 16 bits of the sequence" $
      calculateSequenceLocks (chainAt 1 0) (relative 0x00010005) [100] `shouldBe` Just (SequenceLock 104 (-1))

sigOpSpec :: Spec
sigOpSpec = describe "signature operations" $ do
  -- sigopcount_tests.cpp, GetSigOpCount
  let dummy = B.replicate 20 0
      s1 = B.concat [B.singleton 0x51, push dummy, push dummy, B.singleton 0x52, B.singleton 0xae]
      s1' = s1 <> B.pack [0x63, 0xac, 0x68]
      s2 = B.concat [B.singleton 0x51, push pubKey, push pubKey, push pubKey, B.pack [0x53, 0xae]]
  it "counts an empty script as none" $ do
    scriptSigOpCount False B.empty `shouldBe` 0
    scriptSigOpCount True B.empty `shouldBe` 0
  it "counts as GetSigOpCount does" $ do
    scriptSigOpCount True s1 `shouldBe` 2
    scriptSigOpCount True s1' `shouldBe` 3
    scriptSigOpCount False s1' `shouldBe` 21
    p2shScriptSigOpCount p2sh (B.singleton 0x00 <> push s1') `shouldBe` 3
    scriptSigOpCount True s2 `shouldBe` 3
    scriptSigOpCount False s2 `shouldBe` 20
    scriptSigOpCount True p2sh `shouldBe` 0
    scriptSigOpCount False p2sh `shouldBe` 0
    p2shScriptSigOpCount p2sh (B.concat [B.singleton 0x51, push dummy, push dummy, B.pack [0x4c, 105], s2])
      `shouldBe` 3
  it "stops at an operation that cannot be read" $
    scriptSigOpCount False (B.pack [0xac, 0xac, 0x4c]) `shouldBe` 2
  it "counts 20 for a multisig after OP_0 or a push, even accurately" $ do
    scriptSigOpCount True (B.pack [0x00, 0xae]) `shouldBe` 20
    scriptSigOpCount True (B.pack [0x60, 0xaf]) `shouldBe` 16
  it "counts no P2SH operations for an input script that does more than push" $
    p2shScriptSigOpCount p2sh (B.pack [0x76] <> push (B.pack [0xac])) `shouldBe` 0
  it "counts none for an input script whose last push is a number" $
    p2shScriptSigOpCount p2sh (push (B.pack [0xac]) <> B.singleton 0x51) `shouldBe` 0
  -- sigopcount_tests.cpp, GetTxSigOpCost
  describe "cost of a transaction" $ do
    let spending script wit = Tx 2 [TxIn (point 9 0) script sequenceFinal] [TxOut 1 (B.singleton 0x51)] [wit] 0
        spendOf spk = [TxOut 1 spk]
        multisig = B.concat [B.singleton 0x51, push pubKey, push pubKey, B.pack [0x52, 0xaf]]
        creation spk = withOutputs [TxOut 1 spk] (simpleTx [nullOutPoint] [1])
    it "counts a bare multisig the legacy way in the transaction that makes it" $ do
      transactionSigOpCost (spending (B.pack [0, 0]) []) (spendOf multisig) `shouldBe` 0
      transactionSigOpCost (creation multisig) [] `shouldBe` 80
    it "counts a multisig in P2SH" $
      transactionSigOpCost (spending (B.pack [0, 0] <> push multisig) []) (spendOf p2sh) `shouldBe` 8
    let p2wpkh = B.pack [0, 20] <> B.replicate 20 0
    it "counts P2WPKH as one, and nothing for another version or a coinbase" $ do
      transactionSigOpCost (spending B.empty [B.empty, B.empty]) (spendOf p2wpkh) `shouldBe` 1
      transactionSigOpCost (spending B.empty [B.empty, B.empty]) (spendOf (B.cons 0x51 (B.drop 1 p2wpkh)))
        `shouldBe` 0
      let cb = withInputs [TxIn nullOutPoint B.empty 0] (spending B.empty [B.empty, B.empty])
      transactionSigOpCost cb (spendOf p2wpkh) `shouldBe` 0
    it "counts P2WPKH in P2SH" $
      transactionSigOpCost (spending (push p2wpkh) [B.empty, B.empty]) (spendOf p2sh) `shouldBe` 1
    let p2wsh = B.pack [0, 32] <> B.replicate 32 0
    it "counts P2WSH from its witness script" $
      transactionSigOpCost (spending B.empty [B.empty, B.empty, multisig]) (spendOf p2wsh) `shouldBe` 2
    it "counts P2WSH in P2SH" $
      transactionSigOpCost (spending (push p2wsh) [B.empty, B.empty, multisig]) (spendOf p2sh) `shouldBe` 2
    it "counts none for P2WSH with an empty witness" $
      transactionSigOpCost (spending B.empty []) (spendOf p2wsh) `shouldBe` 0

rawScriptSpec :: Spec
rawScriptSpec = describe "scripts as bytes" $ do
  it "takes the data of the last push as the redeem script" $ do
    lastPushData (B.pack [0x02, 1, 2, 0x01, 7]) `shouldBe` Just (B.singleton 7)
    lastPushData (B.pack [0x4c, 1, 7]) `shouldBe` Just (B.singleton 7)
    -- a number pushes no data
    lastPushData (B.pack [0x01, 7, 0x51]) `shouldBe` Just B.empty
    lastPushData B.empty `shouldBe` Just B.empty
  it "takes no redeem script from a script that does more than push, or is cut short" $ do
    lastPushData (B.pack [0x01, 7, 0x61]) `shouldBe` Nothing
    lastPushData (B.pack [0x02, 1]) `shouldBe` Nothing
    lastPushData (B.pack [0x4e, 1, 0, 0]) `shouldBe` Nothing
  it "counts signature operations up to the first operation that cannot be read" $ do
    scriptSigOpCount True (B.pack [0xac, 0x02, 1, 0xac]) `shouldBe` 1
    scriptSigOpCount True (B.pack [0xac, 0x4e, 0xff, 0xff, 0xff, 0xff, 0xac]) `shouldBe` 1
    scriptSigOpCount True (B.pack [0x52, 0xae, 0xad]) `shouldBe` 3
    scriptSigOpCount False (B.pack [0x52, 0xae, 0xad]) `shouldBe` 21
  it "knows the pay-to-anchor output by its four bytes" $ do
    isPayToAnchorScript (B.pack [0x51, 0x02, 0x4e, 0x73]) `shouldBe` True
    isPayToAnchorScript (B.pack [0x52, 0x02, 0x4e, 0x73]) `shouldBe` False
    isPayToAnchorScript (B.pack [0x51, 0x02, 0x4e, 0x74]) `shouldBe` False
  it "takes a script over 10000 bytes or starting with OP_RETURN as unspendable" $ do
    isUnspendable (B.singleton 0x6a) `shouldBe` True
    isUnspendable (B.replicate 10000 0x51) `shouldBe` False
    isUnspendable (B.replicate 10001 0x51) `shouldBe` True

scriptCheckSpec :: Spec
scriptCheckSpec = describe "checkInputScripts" $ do
  let tx = simpleTx [point 1 0, point 2 0] [1000]
      true = TxOut 2000 (B.singleton 0x51)
      false = TxOut 2000 (B.singleton 0x00)
      -- two items left on the stack: valid, but not under CLEANSTACK
      two = TxOut 2000 (B.pack [0x51, 0x51])
  it "takes inputs whose scripts pass" $ do
    checkInputScripts standardFlags tx [true, true] `shouldBe` Right ()
    checkInputScripts consensusFlags tx [true, true] `shouldBe` Right ()
  it "gives the first input that fails, with the reject string of the flags" $ do
    let relay = checkInputScripts standardFlags tx [true, false]
        block = checkInputScripts consensusFlags tx [false, false]
    relay `shouldBe` Left (MempoolScriptVerifyFlagFailed 1 ErrEvalFalse)
    block `shouldBe` Left (BlockScriptVerifyFlagFailed 0 ErrEvalFalse)
    either rejectReason (const "") relay
      `shouldBe` "mempool-script-verify-flag-failed \
                 \(Script evaluated without error but finished with a false/empty top stack element)"
    either rejectReason (const "") block
      `shouldBe` "block-script-verify-flag-failed \
                 \(Script evaluated without error but finished with a false/empty top stack element)"
    either txResult (const TxUnknown) relay `shouldBe` TxNotStandard
    either txResult (const TxUnknown) block `shouldBe` TxConsensus
  it "tells a rule of relay from a rule of blocks by the flags alone" $ do
    checkInputScripts standardFlags tx [two, true] `shouldBe` Left (MempoolScriptVerifyFlagFailed 0 ErrCleanStack)
    checkInputScripts consensusFlags tx [two, true] `shouldBe` Right ()
    hasFlag VerifyCleanStack standardNotMandatoryFlags `shouldBe` True
    hasFlag VerifyP2SH standardNotMandatoryFlags `shouldBe` False
    hasFlag VerifyNullDummy standardNotMandatoryFlags `shouldBe` False
  it "passes a coinbase without a look" $
    checkInputScripts consensusFlags (coinbaseTx (B.pack [1, 1])) [] `shouldBe` Right ()
  it "gives one check for each input, which fails without a spent output for each" $ do
    let checks = scriptChecks consensusFlags tx [true, false]
    map (.input) checks `shouldBe` [0, 1]
    map (.result) checks `shouldBe` [Right (), Left ErrEvalFalse]
    map (.txid) checks `shouldBe` [txHash tx, txHash tx]
    map (.result) (scriptChecks consensusFlags tx [true]) `shouldBe` [Left ErrUnknownError, Left ErrUnknownError]
