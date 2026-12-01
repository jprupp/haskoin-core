{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The relay rules that need no mempool, against the unit tests of Bitcoin
-- Core 32.1 (@transaction_tests.cpp@, @script_standard_tests.cpp@) ported
-- by hand, and at every limit.
module Haskoin.Validation.BitcoinCore.PolicySpec (spec) where

import Data.Bits (shiftR)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Text (Text)
import Data.Word (Word32, Word64, Word8)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Haskoin.Crypto (addressHash, doubleSHA256)
import Haskoin.Transaction.Common
import Haskoin.Validation.BitcoinCore.Interpreter (ScriptError (..))
import Haskoin.Validation.BitcoinCore.Policy
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common
import Test.Hspec

point :: Word8 -> Word32 -> OutPoint
point n = OutPoint (TxHash (doubleSHA256 (B.singleton n)))

-- | @CScript() << data@: a push of data in the form the node writes it.
push :: ByteString -> ByteString
push d
  | n < 0x4c = B.cons (fromIntegral n) d
  | n <= 0xff = B.pack [0x4c, fromIntegral n] <> d
  | n <= 0xffff = B.pack [0x4d, fromIntegral n, fromIntegral (n `shiftR` 8)] <> d
  | otherwise = B.pack [0x4e, fromIntegral n, fromIntegral (n `shiftR` 8), fromIntegral (n `shiftR` 16), 0] <> d
  where
    n = B.length d

pubKey :: ByteString
pubKey = B.cons 0x02 (B.replicate 32 0x11)

p2pkh :: ByteString
p2pkh = B.concat [B.pack [0x76, 0xa9, 20], B.replicate 20 0, B.pack [0x88, 0xac]]

-- | A P2SH output; the hash is no real one, which the rules here never
-- compare.
p2sh :: ByteString
p2sh = B.concat [B.pack [0xa9, 0x14], B.replicate 20 0, B.singleton 0x87]

-- | The transaction of @test_IsStandard@: one input with a push of 65
-- bytes, 90 cents to P2PKH, and a second output of zero (the one dust
-- output allowed).
standardTx :: Tx
standardTx =
  Tx 1 [TxIn (point 1 1) (push (B.replicate 65 0)) sequenceFinal] [TxOut 90000000 p2pkh, TxOut 0 p2pkh] [] 0

withOutputs :: [TxOut] -> Tx -> Tx
withOutputs os (Tx v is _ w l) = Tx v is os w l

withInputs :: [TxIn] -> Tx -> Tx
withInputs is (Tx v _ os w l) = Tx v is os w l

versioned :: Word32 -> Tx -> Tx
versioned v (Tx _ is os w l) = Tx v is os w l

firstOutput :: Word64 -> ByteString -> Tx -> Tx
firstOutput v s tx = withOutputs (TxOut v s : drop 1 tx.outputs) tx

standardWith :: Policy -> Tx -> Either Text ()
standardWith p tx = either (Left . rejectReason) Right (isStandardTx p tx)

standard :: Tx -> Either Text ()
standard = standardWith defaultPolicy

carrier :: Int -> Policy
carrier n = defaultPolicy {maxDatacarrierBytes = Just n}

spec :: Spec
spec = describe "Bitcoin Core relay rules" $ do
  solverSpec
  isStandardTxSpec
  inputsSpec
  witnessSpec
  sizeSpec
  preChecksSpec
  acceptSpec

solverSpec :: Spec
solverSpec = describe "solver" $ do
  let k = push pubKey
      ty = fst . solver
  it "recognises each standard form" $ do
    ty (k <> B.singleton 0xac) `shouldBe` PubKey
    ty (push (B.cons 0x04 (B.replicate 64 1)) <> B.singleton 0xac) `shouldBe` PubKey
    ty p2pkh `shouldBe` PubKeyHash
    ty p2sh `shouldBe` ScriptHash
    ty (B.concat [B.singleton 0x51, k, k, B.pack [0x52, 0xae]]) `shouldBe` Multisig
    ty (B.pack [0x6a]) `shouldBe` NullData
    ty (B.pack [0, 20] <> B.replicate 20 0) `shouldBe` WitnessV0KeyHash
    ty (B.pack [0, 32] <> B.replicate 32 0) `shouldBe` WitnessV0ScriptHash
    ty (B.pack [0x51, 32] <> B.replicate 32 0) `shouldBe` WitnessV1Taproot
    ty (B.pack [0x51, 2, 0x4e, 0x73]) `shouldBe` Anchor
    ty (B.pack [0x52, 2, 0, 0]) `shouldBe` WitnessUnknown
  it "gives the solutions of a multisig as the node does" $
    snd (solver (B.concat [B.singleton 0x51, k, k, B.pack [0x52, 0xae]]))
      `shouldBe` [B.singleton 1, pubKey, pubKey, B.singleton 2]
  -- script_standard_Solver_failure
  it "refuses what script_standard_Solver_failure refuses" $ do
    ty (push (B.replicate 30 1) <> B.singleton 0xac) `shouldBe` NonStandard
    ty (B.pack [0x76, 0xa9] <> k <> B.pack [0x88, 0xac]) `shouldBe` NonStandard
    ty (B.singleton 0xa9 <> push (B.replicate 21 1) <> B.singleton 0x87) `shouldBe` NonStandard
    ty (B.concat [B.singleton 0x00, k, B.pack [0x51, 0xae]]) `shouldBe` NonStandard
    ty (B.concat [B.singleton 0x52, k, B.pack [0x51, 0xae]]) `shouldBe` NonStandard
    ty (B.concat [B.singleton 0x51, k, B.pack [0x52, 0xae]]) `shouldBe` NonStandard
    ty (B.pack [0x51, 0x51, 0xae]) `shouldBe` NonStandard
    ty (B.pack [0x6a, 1, 75, 0x93]) `shouldBe` NonStandard
    ty (B.pack [0, 19] <> B.replicate 19 1) `shouldBe` NonStandard
    ty (B.pack [0x51, 31] <> B.replicate 31 1) `shouldBe` WitnessUnknown
    ty (B.pack [0x51, 33] <> B.replicate 33 1) `shouldBe` WitnessUnknown
    ty (B.pack [0x52, 2, 0x4e, 0x73]) `shouldBe` WitnessUnknown
    ty (B.pack [0x51, 2, 0xff, 0xff]) `shouldBe` WitnessUnknown
  it "takes the number of a multisig pushed in its shortest form only" $ do
    ty (B.concat [B.pack [1, 1], k, B.pack [0x51, 0xae]]) `shouldBe` NonStandard
    let keys = B.concat (replicate 17 k)
    ty (B.concat [B.singleton 0x51, keys, B.pack [1, 17, 0xae]]) `shouldBe` Multisig
    ty (B.concat [B.singleton 0x51, keys, B.pack [2, 17, 0, 0xae]]) `shouldBe` NonStandard
  it "takes bare multisig as standard up to three keys" $ do
    isStandard (B.concat [B.singleton 0x51, k, k, k, B.pack [0x53, 0xae]]) `shouldBe` Just Multisig
    isStandard (B.concat [B.singleton 0x51, k, k, k, k, B.pack [0x54, 0xae]]) `shouldBe` Nothing

isStandardTxSpec :: Spec
isStandardTxSpec = describe "isStandardTx (test_IsStandard)" $ do
  it "takes the base transaction" $ standard standardTx `shouldBe` Right ()
  it "has a dust threshold of 546 for P2PKH, and allows one dust output" $ do
    standard (firstOutput 545 p2pkh standardTx) `shouldBe` Left "dust"
    standard (firstOutput 546 p2pkh standardTx) `shouldBe` Right ()
  it "rounds the dust threshold up" $ do
    let odd' = defaultPolicy {dustRelayFee = FeeRate 3702}
    standardWith odd' (firstOutput 673 p2pkh standardTx) `shouldBe` Left "dust"
    standardWith odd' (firstOutput 674 p2pkh standardTx) `shouldBe` Right ()
  it "takes versions 1 to 3 only" $ do
    standard (versioned maxBound standardTx) `shouldBe` Left "version"
    standard (versioned 0 standardTx) `shouldBe` Left "version"
    standard (versioned 4 standardTx) `shouldBe` Left "version"
    standard (versioned 2 standardTx) `shouldBe` Right ()
    standard (versioned 3 standardTx) `shouldBe` Right ()
  it "refuses an output of no standard form" $
    standard (firstOutput 1000 (B.singleton 0x51) standardTx) `shouldBe` Left "scriptpubkey"
  let data80 = B.replicate 80 0x04
      nulldata80 = B.singleton 0x6a <> push data80
  it "limits the bytes of OP_RETURN outputs, the opcodes included" $ do
    B.length (B.singleton 0x6a <> push data80) `shouldBe` 83
    standardWith (carrier 83) (firstOutput 0 nulldata80 standardTx) `shouldBe` Right ()
    standardWith (carrier 82) (firstOutput 0 nulldata80 standardTx) `shouldBe` Left "datacarrier"
    standardWith defaultPolicy {maxDatacarrierBytes = Nothing} (firstOutput 0 (B.singleton 0x6a) standardTx)
      `shouldBe` Left "datacarrier"
  it "takes any pushes after OP_RETURN, OP_RESERVED included, and nothing else" $ do
    let nd s = standard (firstOutput 0 (B.singleton 0x6a <> s) standardTx)
    nd (B.singleton 0x00) `shouldBe` Right ()
    nd (B.pack [1, 0, 1, 1]) `shouldBe` Right ()
    nd (B.pack ([0x50, 0x4f, 0x00, 1, 1] <> [0x52 .. 0x60])) `shouldBe` Right ()
    nd B.empty `shouldBe` Right ()
    nd (B.singleton 0x6a) `shouldBe` Left "scriptpubkey"
  it "counts the OP_RETURN outputs together" $ do
    let two = withOutputs [TxOut 0 nulldata80, TxOut 0 nulldata80] standardTx
    standard two `shouldBe` Right ()
    standardWith (carrier 166) two `shouldBe` Right ()
    standardWith (carrier 165) two `shouldBe` Left "datacarrier"
  it "takes an input script of 1650 bytes, and refuses 1651" $ do
    let sig n = withInputs [TxIn (point 1 1) (push (B.replicate n 0)) sequenceFinal] standardTx
    B.length (push (B.replicate 1647 0)) `shouldBe` 1650
    standard (sig 1647) `shouldBe` Right ()
    standard (sig 1648) `shouldBe` Left "scriptsig-size"
  it "takes input scripts of pushes only" $ do
    let pushes = B.concat [B.pack [0x51, 0x00, 0x4f, 0x60], push (B.replicate 75 0), push (B.replicate 235 0)]
        sig s = withInputs [TxIn (point 1 1) s sequenceFinal] standardTx
    standard (sig (pushes <> B.singleton 0x59)) `shouldBe` Right ()
    mapM_
      (\op -> standard (sig (pushes <> B.singleton op)) `shouldBe` Left "scriptsig-not-pushonly")
      [0x61, 0x69, 0x63, 0x7b, 0x6f, 0x82, 0x87, 0x93, 0x94, 0xaa, 0xab, 0xac, 0xb1]
  it "takes a weight of 400000, and refuses 400004" $ do
    let wide n =
          Tx
            1
            [TxIn (point 1 i) B.empty sequenceFinal | i <- [0 .. 2437]]
            [TxOut 0 (B.singleton 0x6a <> push (B.replicate n 0))]
            []
            0
    transactionWeight (wide 19) `shouldBe` 400000
    standard (wide 19) `shouldBe` Right ()
    transactionWeight (wide 20) `shouldBe` 400004
    standard (wide 20) `shouldBe` Left "tx-size"
  it "takes a bare multisig unless the policy forbids it" $ do
    let bare = firstOutput 1000 (B.concat [B.singleton 0x51, push pubKey, B.pack [0x51, 0xae]]) standardTx
    standard bare `shouldBe` Right ()
    standardWith defaultPolicy {permitBareMultisig = False} bare `shouldBe` Left "bare-multisig"
  it "has the dust thresholds of the node for each form" $ do
    let threshold s v = do
          standard (firstOutput v s standardTx) `shouldBe` Right ()
          standard (firstOutput (v - 1) s standardTx) `shouldBe` Left "dust"
    threshold (push (B.replicate 33 2) <> B.singleton 0xac) 576
    threshold (push (B.replicate 65 4) <> B.singleton 0xac) 672
    threshold p2pkh 546
    threshold p2sh 540
    threshold (B.pack [0, 20] <> B.replicate 20 0) 294
    threshold (B.pack [0, 32] <> B.replicate 32 0) 330
    threshold (B.pack [0x51, 32] <> B.replicate 32 0) 330
    mapM_ (\op -> threshold (B.pack [op, 2, 0, 0]) 240) [0x51 .. 0x60]
    threshold (B.pack [0x51, 2, 0x4e, 0x73]) 240
  it "has no dust threshold for an output that cannot be spent" $
    dustThreshold dustRelayTxFee (TxOut 0 (B.replicate 10001 0x51)) `shouldBe` 0

inputsSpec :: Spec
inputsSpec = describe "validateInputsStandardness" $ do
  -- max_standard_legacy_sigops: a redeem script of 15 signature operations
  let redeem =
        B.concat
          [B.singleton 0x00, push pubKey, B.concat (replicate 14 (B.pack [0x6e, 0xac, 0x75])), B.pack [0xac, 0x91]]
      spendP2sh n = Tx 1 [TxIn (point 1 i) (push redeem) sequenceFinal | i <- [0 .. n - 1]] [TxOut 0 p2pkh] [] 0
      p2pk = push pubKey <> B.singleton 0xac
  it "counts the redeem script of the test as 15" $ scriptSigOpCount True redeem `shouldBe` 15
  it "takes 2490 legacy signature operations and refuses 2505" $ do
    validateInputsStandardness (spendP2sh 166) (replicate 166 (TxOut 1 p2sh)) `shouldBe` Right ()
    validateInputsStandardness (spendP2sh 167) (replicate 167 (TxOut 1 p2sh))
      `shouldBe` Left (NonStandardInputs Bip54SigOps)
  it "takes exactly 2500 with P2PK inputs, and witness inputs do not count, but 2501 not" $ do
    let withP2pk k =
          Tx 1 ((spendP2sh 166).inputs <> [TxIn (point 2 i) B.empty sequenceFinal | i <- [0 .. k + 2]]) [] [] 0
        segwit =
          [ B.pack [0, 20] <> B.replicate 20 0,
            B.pack [0, 32] <> B.replicate 32 0,
            B.pack [0x51, 32] <> B.replicate 32 0
          ]
        spent k = replicate 166 (TxOut 1 p2sh) <> replicate (fromIntegral k) (TxOut 1 p2pk) <> map (TxOut 1) segwit
    validateInputsStandardness (withP2pk 10) (spent (10 :: Int)) `shouldBe` Right ()
    validateInputsStandardness (withP2pk 11) (spent (11 :: Int)) `shouldBe` Left (NonStandardInputs Bip54SigOps)
  let one s = Tx 1 [TxIn (point 1 0) s sequenceFinal] [TxOut 0 p2pkh] [] 0
      check s spk = validateInputsStandardness (one s) [TxOut 1 spk]
  it "refuses an input that spends an output of no known form, or an undefined witness program" $ do
    check B.empty (B.singleton 0x51) `shouldBe` Left (NonStandardInputs (UnknownScript 0))
    check B.empty (B.pack [0x52, 2, 0, 0]) `shouldBe` Left (NonStandardInputs (UndefinedWitnessProgram 0))
  it "takes a redeem script of 15 signature operations, and refuses 16" $ do
    check (push redeem) p2sh `shouldBe` Right ()
    check (push (redeem <> B.singleton 0xac)) p2sh `shouldBe` Left (NonStandardInputs (RedeemScriptSigOps 0 16))
  it "refuses a P2SH input with an empty input script" $
    check B.empty p2sh `shouldBe` Left (NonStandardInputs (RedeemScriptMissing 0))
  it "refuses a P2SH input script that cannot run to a stack" $ do
    check (B.singleton 0x50) p2sh
      `shouldBe` Left (NonStandardInputs (P2shScriptSigMalformed 0 ErrBadOpcode))
    check (push (B.replicate 521 0)) p2sh
      `shouldBe` Left (NonStandardInputs (P2shScriptSigMalformed 0 ErrPushSize))
    check (B.replicate 1001 0x51) p2sh
      `shouldBe` Left (NonStandardInputs (P2shScriptSigMalformed 0 ErrStackSize))
    check (B.replicate 1000 0x51) p2sh `shouldBe` Right ()
  it "takes a push of 520 bytes as a redeem script" $
    check (push (B.replicate 520 0)) p2sh `shouldBe` Right ()

witnessSpec :: Spec
witnessSpec = describe "isWitnessStandard" $ do
  let p2wsh = B.pack [0, 32] <> B.replicate 32 0
      p2tr = B.pack [0x51, 32] <> B.replicate 32 0
      tx s w = Tx 2 [TxIn (point 1 0) s sequenceFinal] [TxOut 0 p2pkh] [w] 0
      ok spk s w = isWitnessStandard (tx s w) [TxOut 1 spk]
  it "refuses a witness for an output that is no witness program, or a P2A" $ do
    ok p2pkh B.empty [B.empty] `shouldBe` False
    ok (B.pack [0x51, 2, 0x4e, 0x73]) B.empty [B.empty] `shouldBe` False
    ok p2pkh B.empty [] `shouldBe` True
  it "limits a P2WSH script to 3600 bytes, its stack to 100 items of 80 bytes" $ do
    ok p2wsh B.empty [B.replicate 3600 0] `shouldBe` True
    ok p2wsh B.empty [B.replicate 3601 0] `shouldBe` False
    ok p2wsh B.empty (replicate 100 B.empty <> [B.empty]) `shouldBe` True
    ok p2wsh B.empty (replicate 101 B.empty <> [B.empty]) `shouldBe` False
    ok p2wsh B.empty [B.replicate 80 0, B.empty] `shouldBe` True
    ok p2wsh B.empty [B.replicate 81 0, B.empty] `shouldBe` False
  it "applies the P2WSH limits inside P2SH" $
    ok p2sh (push p2wsh) [B.replicate 81 0, B.empty] `shouldBe` False
  it "refuses an annex and a big Tapscript item, takes a key path" $ do
    ok p2tr B.empty [B.replicate 64 0] `shouldBe` True
    ok p2tr B.empty [B.replicate 64 0, B.singleton 0x50] `shouldBe` False
    ok p2tr B.empty [B.replicate 80 0, B.empty, B.singleton 0xc0] `shouldBe` True
    ok p2tr B.empty [B.replicate 81 0, B.empty, B.singleton 0xc1] `shouldBe` False
    ok p2tr B.empty [B.replicate 81 0, B.empty, B.singleton 0xc2] `shouldBe` True
    ok p2tr B.empty [B.empty, B.empty] `shouldBe` False
  it "does not apply the Taproot rules inside P2SH" $
    ok p2sh (push p2tr) [B.replicate 64 0, B.singleton 0x50] `shouldBe` True

sizeSpec :: Spec
sizeSpec = describe "sizes and fees" $ do
  it "adjusts the virtual size for signature operations" $ do
    virtualTransactionSize 400 0 20 `shouldBe` 100
    virtualTransactionSize 401 0 20 `shouldBe` 101
    virtualTransactionSize 400 21 20 `shouldBe` 105
  it "rounds fees up, as CFeeRate::GetFee" $ do
    feeRateFee (FeeRate 100) 1 `shouldBe` 1
    feeRateFee (FeeRate 100) 10 `shouldBe` 1
    feeRateFee (FeeRate 100) 11 `shouldBe` 2
    feeRateFee (FeeRate 0) 11 `shouldBe` 0
    feeRateFee (FeeRate (-1)) 11 `shouldBe` -1
    feeRateFee (FeeRate (-1000)) 11 `shouldBe` -11
  it "checks the minimum relay fee" $ do
    checkFeeRate defaultMinRelayTxFee 150 15 `shouldBe` Right ()
    checkFeeRate defaultMinRelayTxFee 151 15 `shouldBe` Left (MinRelayFeeNotMet 15 16)

preChecksSpec :: Spec
preChecksSpec = describe "preChecks" $ do
  let coin = Utxo (TxOut 100000 p2pkh) 50 False
      view o = if o == point 1 1 then Just coin else Nothing
      ctx = ChainContext {height = 200, medianTimePast = 1000000, medianTimeAt = \h -> Just (h * 10)}
      pay v = Tx 2 [TxIn (point 1 1) (push (B.replicate 72 0) <> push pubKey) sequenceFinal] [TxOut v p2pkh] [] 0
      run = either (Left . rejectReason) (Right . (.fee)) . preChecks defaultPolicy ctx view
  it "takes a transaction and gives its fee and scripts" $ do
    run (pay 90000) `shouldBe` Right 10000
    fmap (.scripts) (preChecks defaultPolicy ctx view (pay 90000))
      `shouldBe` Right (PendingScripts (pay 90000) [coin.output])
  it "refuses a loose coinbase" $
    run (Tx 1 [TxIn nullOutPoint (B.pack [1, 1]) sequenceFinal] [TxOut 1000 p2pkh] [] 0) `shouldBe` Left "coinbase"
  it "refuses a transaction under 65 bytes without witness" $
    run (Tx 2 [TxIn (point 1 1) B.empty sequenceFinal] [TxOut 0 (B.pack [0x6a, 1, 0])] [] 0)
      `shouldBe` Left "tx-size-small"
  it "refuses a lock time not passed for the next block" $ do
    let locked l = Tx 2 [TxIn (point 1 1) (push (B.replicate 72 0)) 0] [TxOut 90000 p2pkh] [] l
    run (locked 199) `shouldBe` Right 10000
    run (locked 200) `shouldBe` Left "non-final"
  it "refuses a missing input" $
    run (withInputs [TxIn (point 2 1) B.empty sequenceFinal] (pay 90000))
      `shouldBe` Left "bad-txns-inputs-missingorspent"
  it "refuses a relative lock not passed" $ do
    let rel s = withInputs [TxIn (point 1 1) (push (B.replicate 72 0)) s] (pay 90000)
    run (rel 150) `shouldBe` Right 10000
    run (rel 151) `shouldBe` Left "non-BIP68-final"
  it "refuses more out than in" $ run (pay 100001) `shouldBe` Left "bad-txns-in-belowout"
  it "refuses dust with a fee, and takes it with none" $ do
    let dusty v = withOutputs [TxOut v p2pkh, TxOut 0 p2pkh] (pay 0)
    run (dusty 99999) `shouldBe` Left "dust"
    -- no fee: the minimum relay fee then refuses it, as the node does
    run (dusty 100000) `shouldBe` Left "min relay fee not met"
  it "refuses a fee under the minimum relay fee" $ do
    let vsize = (fromIntegral (transactionWeight (pay 0)) + 3) `div` 4 :: Integer
        needed = (vsize * 100 + 999) `div` 1000
    run (pay (100000 - fromInteger needed)) `shouldBe` Right (fromInteger needed)
    run (pay (100000 - fromInteger needed + 1)) `shouldBe` Left "min relay fee not met"
  it "refuses too many signature operations" $ do
    let sigops = TxOut 0 (B.singleton 0x6a)
        heavy = withOutputs (TxOut 90000 p2pkh : replicate 4001 (TxOut 0 (B.singleton 0xac)) <> [sigops]) (pay 0)
    fmap (const ()) (preChecks defaultPolicy {requireStandard = False} ctx view heavy)
      `shouldBe` Left (TooManySigOps 16008)
  it "refuses a version 3 transaction over 10000 virtual bytes" $ do
    let carrying = TxOut 0 (B.singleton 0x6a <> push (B.replicate 9900 0))
        big = versioned 3 (withOutputs [TxOut 1000 p2pkh, carrying] (pay 0))
        verdict = either (Left . rejectReason) (const (Right ())) . preChecks defaultPolicy ctx view
    verdict big `shouldBe` Left "TRUC-violation"
    verdict (versioned 2 big) `shouldBe` Right ()

acceptSpec :: Spec
acceptSpec = describe "acceptTransaction" $ do
  let -- P2SH of a redeem script, with the real hash
      p2shOf redeem = B.concat [B.pack [0xa9, 0x14], runPutS (serialize (addressHash redeem)), B.singleton 0x87]
      p2wsh = B.pack [0, 32] <> B.replicate 32 3
      anchor = B.pack [0x51, 0x02, 0x4e, 0x73]
      ctx = ChainContext {height = 200, medianTimePast = 1000000, medianTimeAt = \h -> Just (h * 10)}
      spending redeem = Tx 2 [TxIn (point 1 1) (push redeem) sequenceFinal] [TxOut 90000 p2pkh] [] 0
      accept spk tx = acceptTransaction defaultPolicy ctx view tx
        where
          view o = if o == point 1 1 then Just (Utxo (TxOut 100000 spk) 50 False) else Nothing
      verdict spk = either (Left . rejectReason) (const (Right ())) . accept spk
  it "takes a spend whose scripts pass, with its fee" $
    fmap (.fee) (accept (p2shOf (B.singleton 0x51)) (spending (B.singleton 0x51))) `shouldBe` Right 10000
  it "refuses a script that fails, under the flags of relay" $ do
    let redeem = B.singleton 0
    verdict (p2shOf redeem) (spending redeem)
      `shouldBe` Left
        "mempool-script-verify-flag-failed \
        \(Script evaluated without error but finished with a false/empty top stack element)"
    fmap (const ()) (accept (p2shOf redeem) (spending redeem))
      `shouldBe` Left (MempoolScriptVerifyFlagFailed 0 ErrEvalFalse)
  it "refuses a spend that only a rule of relay refuses, which the flags of a block take" $ do
    let redeem = B.pack [0x51, 0x51]
        tx = spending redeem
        scripts = PendingScripts tx [TxOut 100000 (p2shOf redeem)]
    verdict (p2shOf redeem) tx
      `shouldBe` Left "mempool-script-verify-flag-failed (Stack size must be exactly one after execution)"
    policyScriptChecks scripts `shouldBe` Left (MempoolScriptVerifyFlagFailed 0 ErrCleanStack)
    consensusScriptChecks scripts `shouldBe` Right ()
  it "gives the failures of the flags of a block as a block does" $ do
    let scripts = PendingScripts (spending (B.singleton 0)) [TxOut 100000 (p2shOf (B.singleton 0))]
    consensusScriptChecks scripts `shouldBe` Left (BlockScriptVerifyFlagFailed 0 ErrEvalFalse)
  it "tells a witness that may have been stripped" $ do
    let tx = Tx 2 [TxIn (point 1 1) B.empty sequenceFinal] [TxOut 90000 p2pkh] [] 0
        stripped = policyScriptChecks (PendingScripts tx [TxOut 100000 p2wsh])
    stripped `shouldBe` Left (ScriptWitnessStripped 0 ErrWitnessProgramWitnessEmpty)
    either rejectReason (const "") stripped
      `shouldBe` "mempool-script-verify-flag-failed (Witness program was passed an empty witness)"
    either txResult (const TxUnknown) stripped `shouldBe` TxWitnessStripped
    -- with a witness, nothing was stripped
    let withWitness = Tx 2 [TxIn (point 1 1) B.empty sequenceFinal] [TxOut 90000 p2pkh] [[B.singleton 0x51]] 0
    policyScriptChecks (PendingScripts withWitness [TxOut 100000 p2wsh])
      `shouldBe` Left (MempoolScriptVerifyFlagFailed 0 ErrWitnessProgramMismatch)
  it "knows a spend of a witness program, directly or in P2SH, and not of an anchor" $ do
    let one s = Tx 2 [TxIn (point 1 1) s sequenceFinal] [TxOut 90000 p2pkh] [] 0
    spendsNonAnchorWitnessProg (one B.empty) [TxOut 1 p2wsh] `shouldBe` True
    spendsNonAnchorWitnessProg (one B.empty) [TxOut 1 anchor] `shouldBe` False
    spendsNonAnchorWitnessProg (one B.empty) [TxOut 1 p2pkh] `shouldBe` False
    spendsNonAnchorWitnessProg (one (push p2wsh)) [TxOut 1 (p2shOf p2wsh)] `shouldBe` True
    spendsNonAnchorWitnessProg (one (push p2pkh)) [TxOut 1 (p2shOf p2pkh)] `shouldBe` False
    -- an input script that cannot run gives no redeem script
    spendsNonAnchorWitnessProg (one (B.singleton 0x50)) [TxOut 1 (p2shOf p2wsh)] `shouldBe` False
