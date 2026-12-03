{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The trusted path of the mempool of Bitcoin Core
-- ("Haskoin.Validation.BitcoinCore.Mempool.Accept#trusted"): a transaction
-- that its source has validated skips the scripts, and still spends coins
-- that exist.
module Haskoin.Validation.BitcoinCore.Mempool.TrustedSpec (spec) where

import Crypto.Secp256k1 (SecKey, secKey)
import Data.Bits (xor)
import Data.ByteString qualified as B
import Data.Map.Strict qualified as Map
import Data.String (fromString)
import Haskoin.Address (addressHash160, pubKeyAddr)
import Haskoin.Crypto.Keys.Common (derivePublicKey, wrapSecKey)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Script (ScriptOutput (..), sigHashAll)
import Haskoin.Transaction (SigInput (..), buildTx, signTx)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..), txHash)
import Haskoin.Util.Marshal (encodeSerial)
import Haskoin.Validation.BitcoinCore.Mempool.Accept
import Haskoin.Validation.BitcoinCore.Mempool.Pool (Pool, existsTxid, newPool)
import Haskoin.Validation.BitcoinCore.Policy (defaultPolicy)
import Haskoin.Validation.BitcoinCore.Transaction (TxError (..))
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import Test.Hspec

spec :: Spec
spec = describe "trusted transactions" $ do
  it "takes a valid transaction either way" $ do
    accepted (offer False signed) `shouldBe` True
    accepted (offer True signed) `shouldBe` True
  it "takes a transaction with a bad signature when trusted, and refuses it when not" $ do
    failure (offer False forged) `shouldSatisfy` scriptFailure
    accepted (offer True forged) `shouldBe` True
    existsTxid (txHash forged) (snd (offer True forged)) `shouldBe` True
  it "refuses a trusted transaction that spends a missing coin" $ do
    let orphan = forged {inputs = [TxIn missing i.script i.sequence | i <- forged.inputs]}
    failure (offer True orphan) `shouldBe` Just InputsMissingOrSpent
  where
    accepted (r, _) = case r of
      Accepted {} -> True
      _ -> False
    failure (r, _) = resultError r
    scriptFailure e = case e of
      Just (MempoolScriptVerifyFlagFailed 0 _) -> True
      Just (BlockScriptVerifyFlagFailed 0 _) -> True
      _ -> False

-- | Offer a transaction to an empty pool, trusted or not.
offer :: Bool -> Tx -> (MempoolAcceptResult, Pool)
offer trusted tx = acceptToMemoryPool defaultPolicy (acceptContext trusted) False False emptyPool tx

emptyPool :: Pool
emptyPool = either (error . show) id (newPool (poolOptionsFor defaultPolicy))

-- | A chain at height 200 whose only coin is 'funding'.
acceptContext :: Bool -> AcceptContext
acceptContext trusted =
  AcceptContext
    { chain = ChainContext {height = 201, medianTimePast = 1700000000, medianTimeAt = const (Just 1700000000)},
      coins = (`Map.lookup` Map.singleton funding (Utxo (TxOut 100000 lockScript) 1 False)),
      blockHashAt = const Nothing,
      now = 1700000000,
      trusted
    }

funding :: OutPoint
funding = OutPoint (fromString (replicate 64 'a')) 0

missing :: OutPoint
missing = OutPoint (fromString (replicate 64 'b')) 0

payTo :: ScriptOutput
payTo = maybe (error "payTo: no hash") PayPKHash (addressHash160 (pubKeyAddr pub))
  where
    pub = derivePublicKey (wrapSecKey True key)

lockScript :: B.ByteString
lockScript = encodeSerial payTo

key :: SecKey
key = maybe (error "no key") id (secKey (B.replicate 31 0 <> B.singleton 7))

-- | 'funding' spent to the same key, with a fee of 10,000 satoshi.
signed :: Tx
signed =
  either error id $
    signTx btcRegTest (buildTx [funding] [(payTo, 90000)]) [SigInput payTo 100000 funding sigHashAll Nothing] [key]

-- | 'signed' with one bit of its signature flipped.
forged :: Tx
forged = signed {inputs = [TxIn i.outpoint (flipAt 8 i.script) i.sequence | i <- signed.inputs]}
  where
    flipAt n bs = case B.splitAt n bs of
      (a, b) -> case B.uncons b of
        Just (x, rest) -> a <> B.cons (x `xor` 1) rest
        Nothing -> error "forged: short script"
