{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

module Haskoin.Validation.BitcoinCashNode.PolicySpec (spec) where

import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Either (isRight)
import Haskoin.Network.Constants (bch)
import Haskoin.Script.CashToken (NFToken (..), TokenCapability (..), TokenData (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Validation.BitcoinCashNode.Policy
import Haskoin.Validation.BitcoinCashNode.Transaction
import Haskoin.Validation.BitcoinCashNode.TransactionSpec hiding (spec)
import Haskoin.Validation.Common (Utxo (..))
import Test.Hspec

spec :: Spec
spec = describe "BCHN relay rules" $ do
  solverSpec
  standardSpec
  feeSpec
  mempoolSpec

key33, key65 :: ByteString
key33 = B.cons 0x02 (B.replicate 32 0x22)
key65 = B.cons 0x04 (B.replicate 64 0x44)

push :: ByteString -> ByteString
push d = B.cons (fromIntegral (B.length d)) d

multisig :: Int -> [ByteString] -> ByteString
multisig m keys =
  B.concat
    ( [B.singleton (0x50 + fromIntegral m)]
        <> map push keys
        <> [B.pack [0x50 + fromIntegral (length keys), 0xae]]
    )

solverSpec :: Spec
solverSpec = describe "solver" $ do
  it "knows the templates" $ do
    solver p2pkh `shouldBe` PubKeyHash
    solver (push key33 <> "\xac") `shouldBe` PubKey
    solver (push key65 <> "\xac") `shouldBe` PubKey
    solver (B.concat ["\xa9\x14", B.replicate 20 1, "\x87"]) `shouldBe` ScriptHash
    solver (B.concat ["\xaa\x20", B.replicate 32 1, "\x87"]) `shouldBe` ScriptHash
    solver "\x6a" `shouldBe` NullData
    solver (B.concat ["\x6a", push "abc", "\x51"]) `shouldBe` NullData
    solver (multisig 1 [key33, key65]) `shouldBe` Multisig 1 2
  it "takes any other script of 201 bytes as pay to script, and not 202" $ do
    solver (B.replicate 201 0x61) `shouldBe` PayToScript
    solver (B.replicate 202 0x61) `shouldBe` NonStandard
    solver (B.concat ["\x6a", "\x61", B.replicate 300 0x61]) `shouldBe` NonStandard
  it "refuses a key of the wrong size or prefix in a template" $ do
    solver (push (B.cons 0x05 (B.replicate 32 0)) <> "\xac") `shouldBe` PayToScript
    solver (multisig 2 [key33]) `shouldBe` PayToScript
  it "refuses a multisig key pushed in a long form" $
    solver (B.concat ["\x51\x4c\x21", key33, "\x51\xae"]) `shouldBe` PayToScript
  it "allows bare multisig of 3 keys as standard, not 4" $ do
    isStandard (multisig 3 [key33, key33, key33]) `shouldBe` Just (Multisig 3 3)
    isStandard (multisig 1 [key33, key33, key33, key33]) `shouldBe` Nothing
  it "reads push-only scripts as the node does" $ do
    isPushOnly (B.concat [push "abc", "\x00\x4f\x51\x60"]) `shouldBe` True
    isPushOnly "\x61" `shouldBe` False
    isPushOnly "\x4c" `shouldBe` False
    isPushOnly "\x02\x01" `shouldBe` False
    isPushOnly "\x4d\x01\x00\x07" `shouldBe` True

standardSpec :: Spec
standardSpec = describe "isStandardTx" $ do
  let p = defaultPolicy
      op n = OutPoint (hashN n) 0
      tx = mkTx [spend (op 1)] [pay 1000]
  it "passes a plain transaction" $ isStandardTx p tx `shouldBe` Right ()
  it "refuses versions other than 1 and 2" $ do
    isStandardTx p tx {version = 3} `shouldBe` Left (TxNonstandardVersion 3)
    isStandardTx p tx {version = 0xffffffff} `shouldBe` Left (TxNonstandardVersion 0xffffffff)
  it "takes 100,000 bytes and refuses one more" $ do
    let sized n = mkTx [withSig B.empty (spend (op 1))] [TxOut 1000 (B.cons 0x6a (B.replicate n 0x51))]
        p' = p {maxDatacarrierBytes = 200000}
        pad = txSize (sized 0)
        n0 = maxStandardTxSize - pad - 4
    txSize (sized n0) `shouldBe` maxStandardTxSize
    isStandardTx p' (sized n0) `shouldBe` Right ()
    isStandardTx p' (sized (n0 + 1)) `shouldBe` Left (TxNonstandardSize (maxStandardTxSize + 1))
  it "takes a scriptSig of 10,000 bytes and refuses one more" $ do
    let sig n = tx {inputs = [withSig (B.concat (replicate (n `div` 2) "\x01\x07")) (spend (op 1))]}
    isStandardTx p (sig 10000) `shouldBe` Right ()
    isStandardTx p (sig 10002) `shouldBe` Left (TxScriptSigSize 0)
    isStandardTx p tx {inputs = [withSig "\x61" (spend (op 1))]} `shouldBe` Left (TxScriptSigNotPushOnly 0)
  it "refuses a nonstandard output and dust" $ do
    isStandardTx p tx {outputs = [pay 1000, TxOut 1000 (B.replicate 202 0x61)]}
      `shouldBe` Left (TxScriptPubKeyNonstandard 1)
    isStandardTx p tx {outputs = [pay 545]} `shouldBe` Left (TxDust 0)
    isStandardTx p tx {outputs = [pay 546]} `shouldBe` Right ()
  it "refuses bare multisig when told to" $ do
    let ms = tx {outputs = [TxOut 10000 (multisig 1 [key33])]}
    isStandardTx p ms `shouldBe` Right ()
    isStandardTx p {permitBareMultisig = False} ms `shouldBe` Left (TxBareMultisig 0)
  it "takes 223 bytes of data in all outputs and refuses 224" $ do
    let carrier n = TxOut 0 (B.cons 0x6a (B.replicate (n - 1) 0x51))
    isStandardTx p tx {outputs = [pay 1000, carrier 100, carrier 123]} `shouldBe` Right ()
    isStandardTx p tx {outputs = [pay 1000, carrier 100, carrier 124]} `shouldBe` Left TxOversizeOpReturn
  it "counts the token prefix in the dust, not in the data" $ do
    let t = TokenData {category = hashN 1, amount = 0, nft = Just (NFToken NoCapability "x")}
        out v = tokenOut v t
    dustThreshold dustRelayTxFee (out 0) `shouldBe` 3 * getFee 1000 (B.length (out 0).script + 9 + 148)
    dustThreshold dustRelayTxFee (out 0) `shouldBe` 654
    isStandardTx p tx {outputs = [out 653]} `shouldBe` Left (TxDust 0)
    isStandardTx p tx {outputs = [out 654]} `shouldBe` Right ()
  it "refuses the spend of a long script of no template" $ do
    areInputsStandard [coin 1 1] `shouldBe` Right ()
    areInputsStandard [(coin 1 1) {output = TxOut 1 (B.replicate 202 0x61)}] `shouldBe` Left TxNonstandardInputs

feeSpec :: Spec
feeSpec = describe "fees" $ do
  it "rounds the fee down, to at least one satoshi" $ do
    getFee 1000 250 `shouldBe` 250
    getFee 1 999 `shouldBe` 1
    getFee 0 999 `shouldBe` 0
    getFee 1 0 `shouldBe` 0
    getFee 1500 3 `shouldBe` 4
  it "makes 546 satoshis the dust of a P2PKH output" $
    dustThreshold dustRelayTxFee (pay 0) `shouldBe` 546
  it "has no dust for an output no one can spend" $
    dustThreshold dustRelayTxFee (TxOut 0 "\x6a") `shouldBe` 0
  it "weighs signature checks in the virtual size" $ do
    virtualTransactionSize defaultPolicy 200 3 `shouldBe` 200
    virtualTransactionSize defaultPolicy 200 5 `shouldBe` 250

mempoolSpec :: Spec
mempoolSpec = describe "checkMempoolRules" $ do
  let op n = OutPoint (hashN n) 0
      ctx = ctxAt 1000
      view = viewOf [(op 1, coin 900 100000)]
      tx = mkTx [spend (op 1)] [pay 90000]
      accept p = checkMempoolRules p bch ctx view
  it "passes a good transaction and gives the fee" $ do
    let r = accept defaultPolicy tx
    fmap (.fee) r `shouldBe` Right 10000
    fmap (length . (.scripts)) r `shouldBe` Right 1
  it "says a missing coin is missing" $
    accept defaultPolicy tx {inputs = [spend (op 2)]} `shouldBe` Left (TxMissingInputs (op 2))
  it "refuses a fee under the minimum relay fee" $ do
    let size = txSize tx
        rich = tx {outputs = [pay (100000 - fromIntegral size + 1)]}
    accept defaultPolicy rich `shouldBe` Left (TxMinRelayFeeNotMet (fromIntegral size - 1) (fromIntegral size))
    accept defaultPolicy {minRelayTxFee = 0} rich `shouldSatisfy` isRight
  -- found by the differential fuzzer: the node gives "64: bad-txns-nonfinal"
  -- for a lock time of the next block, and "64: bad-txns-undersize"
  it "reports the rules of the next block as nonstandard, with no penalty" $ do
    let locked = tx {locktime = 1000, inputs = [(spend (op 1)) {sequence = 0}]}
        e = TxRelayNonFinal
    accept defaultPolicy locked `shouldBe` Left e
    (rejectCode e, rejectReason e, dosScore e) `shouldBe` (RejectNonstandard, "bad-txns-nonfinal", 0)
    accept defaultPolicy locked {locktime = 999} `shouldSatisfy` isRight
    let small = TxRelayUndersize 64
    (rejectCode small, rejectReason small, dosScore small) `shouldBe` (RejectNonstandard, "bad-txns-undersize", 0)
    (rejectCode TxNonFinal, dosScore TxNonFinal) `shouldBe` (RejectInvalid, 10)
  it "reports BIP 68 as non-BIP68-final" $ do
    let locked = tx {inputs = [(spend (op 1)) {sequence = 200}]}
    accept defaultPolicy locked `shouldBe` Left TxNotBip68Final
    rejectReason TxNotBip68Final `shouldBe` "non-BIP68-final"
  it "skips the standard rules when not required" $ do
    let odd' = tx {version = 3}
    accept defaultPolicy odd' `shouldBe` Left (TxNonstandardVersion 3)
    accept defaultPolicy {requireStandard = False} odd' `shouldBe` Left (TxRelayVersion 3)
