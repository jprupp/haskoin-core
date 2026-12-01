{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The scenarios of "Haskoin.Validation.BitcoinCashNode.ScenarioSpec"
-- against a real Bitcoin Cash Node 29.2.0 on regtest ("BitcoinCashNode"):
-- the verdict and the reject reason of 'acceptToMemoryPool' must be those
-- of @testmempoolaccept@, and those of 'validateBlock' those of
-- @getblocktemplate@ in proposal mode, for the good and the bad spend of
-- each scenario.
--
-- The node mines 101 blocks to key 0; the funding transaction spends the
-- coinbase of block 1 in block 102, which the library builds and checks
-- and the node takes by @submitblock@ (relay would refuse it: one of its
-- outputs is not standard). Each spend then goes into a block 103 over it.
module Haskoin.Validation.BitcoinCashNode.NodeSpec (spec) where

import BitcoinCashNode
import Control.Monad (forM_)
import Data.Aeson (Value (..), object, (.=))
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, deserialize, serialize)
import Data.Maybe (fromMaybe)
import Data.Scientific (toBoundedInteger)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Vector qualified as V
import Haskoin.Address (addrToText, p2pkhAddr)
import Haskoin.Block.Common (Block (..), BlockHeader (..))
import Haskoin.Crypto.Hash (addressHash)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCashNode.Block (blockRejectReason, validateBlock)
import Haskoin.Validation.BitcoinCashNode.Policy (acceptToMemoryPool, defaultPolicy)
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec hiding (spec)
import Haskoin.Validation.BitcoinCashNode.Transaction (RejectCode (..), rejectCode, rejectReason, txId)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import Test.Hspec

-- | What the setup made: the funding block and the coins of each scenario.
data Chain = Chain
  { node :: !Node,
    tip :: !BlockHeader,
    tipTime :: !Integer,
    coins :: ![[(OutPoint, Utxo)]],
    funded :: !(Maybe Text, Value)
  }

-- | The scenarios in groups of six, each group against a node of its own,
-- so that @slow-specs@ of @haskell-dev.toml@ spreads them over the test
-- processes.
spec :: Spec
spec = forM_ (groupsOf 6 (zip [0 ..] scenarios)) $ \group' ->
  describe ("against Bitcoin Cash Node on regtest, scenarios " <> range group') $
    aroundNode setup $ do
      it "takes the funding block, as the library does" $ \chain ->
        chain.funded `shouldBe` (Nothing, Null)
      forM_ group' $ \(i, s) -> describe s.name $ do
        it "gives the verdicts of the node for the good spend" $ \chain -> do
          let (good, _) = s.spends (chain.coins !! i)
          compareTx chain i good
          compareBlock chain i good
        it "gives the verdicts of the node for the bad spend" $ \chain -> do
          let (_, bad) = s.spends (chain.coins !! i)
          compareTx chain i bad
          compareBlock chain i bad
  where
    groupsOf :: Int -> [a] -> [[a]]
    groupsOf n xs = case splitAt n xs of
      ([], _) -> []
      (g, rest) -> g : groupsOf n rest
    range :: [(Int, Scenario)] -> String
    range g = case (g, reverse g) of
      ((first', _) : _, (last', _) : _) -> show (first' + 1) <> " to " <> show (last' + 1)
      _ -> "none"

hexOf :: (Serial a) => a -> Text
hexOf = encodeHex . runPutS . serialize

-- | Mine 101 blocks to key 0, then build, check and submit block 102 with
-- the funding transaction.
setup :: Node -> IO Chain
setup node = do
  let addr = fromMaybe (error "address") (addrToText bchRegTest (p2pkhAddr (addressHash (pubOf 0))))
  _ <- rpc node "generatetoaddress" [Number 101, String addr]
  block1 <- getBlock node =<< rpc node "getblockhash" [Number 1]
  cb <- case block1.txs of
    t : _ -> return t
    [] -> fail "no coinbase"
  let coin = (OutPoint (txId cb) 0, Utxo {output = head' cb.outputs, height = 1, coinbase = True})
      funding = fundingTx [coin]
  (tip, mtp) <- tipOf node
  let blk = blockAt bchRegTest tip 102 10000 [funding]
      ctx = ChainContext {height = 102, medianTimePast = fromInteger mtp, medianTimeAt = const Nothing}
      ours = blockVerdict ctx [coin] blk
  answer <- rpc node "submitblock" [String (hexOf blk)]
  (tip', mtp') <- tipOf node
  return
    Chain
      { node,
        tip = tip',
        tipTime = mtp',
        coins = spendFunding funding 102,
        funded = (ours, answer)
      }
  where
    head' (x : _) = x
    head' [] = error "no output"

-- | The verdict of the library on a block over the tip of the node.
blockVerdict :: ChainContext -> [(OutPoint, Utxo)] -> Block -> Maybe Text
blockVerdict ctx coins blk =
  either (Just . blockRejectReason) (const Nothing) (validateBlock bchRegTest ctx Nothing (`lookup` coins) blk)

getBlock :: Node -> Value -> IO Block
getBlock node hash = do
  hex <- textOf =<< rpc node "getblock" [hash, Number 0]
  either fail return (runGetS deserialize (fromMaybe (error "hex") (decodeHex hex)))

-- | The header of the best block and its median time past.
tipOf :: Node -> IO (BlockHeader, Integer)
tipOf node = do
  hash <- rpc node "getbestblockhash" []
  hex <- textOf =<< rpc node "getblockheader" [hash, Bool False]
  header <- either fail return (runGetS deserialize (fromMaybe (error "hex") (decodeHex hex)))
  verbose <- rpc node "getblockheader" [hash, Bool True]
  mtp <- at "mediantime" verbose
  case mtp of
    Number n | Just t <- toBoundedInteger n -> return (header, toInteger (t :: Int))
    _ -> fail "no median time"

textOf :: Value -> IO Text
textOf (String t) = return t
textOf v = fail ("not text: " <> show v)

-- | The mempool: the verdict of the library and that of the node, with the
-- class of the refusal as the number the node puts before the reason.
compareTx :: Chain -> Int -> Tx -> IO ()
compareTx chain i tx = do
  let ctx = ChainContext {height = 103, medianTimePast = fromInteger chain.tipTime, medianTimeAt = const Nothing}
      view op = lookup op (chain.coins !! i)
      ours = case acceptToMemoryPool defaultPolicy bchRegTest ctx view tx of
        Right _ -> Nothing
        Left e -> Just (codeOf (rejectCode e) <> ": " <> rejectReason e)
  answer <- rpc chain.node "testmempoolaccept" [Array (V.singleton (String (hexOf tx)))]
  theirs <- case answer of
    Array a | Just r <- a V.!? 0 -> do
      allowed <- at "allowed" r
      case allowed of
        Bool True -> return Nothing
        _ -> Just <$> textAt "reject-reason" r
    _ -> fail "testmempoolaccept"
  ours `shouldBe` theirs
  where
    codeOf = \case
      RejectInvalid -> "16"
      RejectNonstandard -> "64"
      RejectInsufficientFee -> "66"
      RejectDuplicate -> "18"
      RejectHighFee -> "256"
      RejectNone -> "0"

-- | A block 103 with the transaction: the verdict of the library and that
-- of the node's proposal mode.
compareBlock :: Chain -> Int -> Tx -> IO ()
compareBlock chain i tx = do
  let coins = chain.coins !! i
      fee = sum [maybe 0 (.output.value) (lookup x.outpoint coins) | x <- tx.inputs] - sum (map (.value) tx.outputs)
      blk = blockAt bchRegTest chain.tip 103 fee [tx]
      ctx = ChainContext {height = 103, medianTimePast = fromInteger chain.tipTime, medianTimeAt = const Nothing}
      ours = blockVerdict ctx coins blk
  answer <- rpc chain.node "getblocktemplate" [object ["mode" .= ("proposal" :: Text), "data" .= hexOf blk]]
  let theirs = case answer of
        Null -> Nothing
        String r -> Just r
        other -> Just (T.pack (show other))
  ours `shouldBe` theirs
