{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The cases of "Haskoin.Validation.BitcoinCashNode.AuditSpec" against a
-- real Bitcoin Cash Node 29.2.0 on regtest ("BitcoinCashNode"): the verdict
-- of the node on each, in its mempool (@testmempoolaccept@) and in a block
-- (@getblocktemplate@ in proposal mode), must be the one kept in
-- @data\/bchn_audit_verdicts.json@, which the other spec holds the library
-- to.
--
-- With @HASKOIN_AUDIT_RECORD@ set to a path, the spec writes there the file
-- of the verdicts that the node gives, instead of comparing: that is how the
-- file is made again after a case is added.
module Haskoin.Validation.BitcoinCashNode.AuditNodeSpec (spec) where

import BitcoinCashNode
import Control.Exception (try)
import Control.Monad (forM, unless)
import Data.Aeson (Value (..), encode, object, (.=))
import Data.ByteString.Lazy.Char8 qualified as LC
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, deserialize, serialize)
import Data.List (intercalate)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Scientific (toBoundedInteger)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Vector qualified as V
import Haskoin.Address (addrToText, p2pkhAddr)
import Haskoin.Block.Common (Block (..), BlockHeader (..))
import Haskoin.Crypto.Hash (addressHash)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..))
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCashNode.AuditSpec hiding (spec)
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec (blockAt, pubOf)
import Haskoin.Validation.BitcoinCashNode.Transaction (txId)
import Haskoin.Validation.Common (Utxo (..))
import System.Environment (lookupEnv)
import Test.Hspec

spec :: Spec
spec = describe "the cases of the audit, against Bitcoin Cash Node on regtest" $
  aroundNode return $
    it "gets from the node the verdict that is kept for every case" $ \node -> do
      let addr = fromMaybe (error "address") (addrToText bchRegTest (p2pkhAddr (addressHash (pubOf 0))))
      _ <- rpc node "generatetoaddress" [Number 1401, String addr]
      block1 <- getBlock node =<< rpc node "getblockhash" [Number 1]
      cb <- case block1.txs of
        t : _ -> return t
        [] -> fail "no coinbase"
      out <- case cb.outputs of
        o : _ -> return o
        [] -> fail "no output"
      let funding = auditFunding (OutPoint (txId cb) 0, Utxo out 1 True)
      (tip0, _) <- tipOf node
      funded <- rpc node "submitblock" [String (hexOf (blockAt bchRegTest tip0 1402 (fundingFees funding) funding))]
      funded `shouldBe` Null
      (tip, _) <- tipOf node
      let allCoins = auditCoins funding
      inBlocks <- forM (zip blockCases (drop (length cases) allCoins)) $ \(b, coins) -> do
        v <- proposal node (planBlock tip (b.plan coins))
        return (b.name, (Nothing, v, Nothing))
      inMempool <- forM (zip cases allCoins) $ \(c, coins) -> do
        let tx = c.spend coins
        m <- mempoolOf node tx
        inBlock <- proposal node (auditBlock tip coins tx)
        return (c.name, (m, inBlock, caseDigest funding c tx))
      let theirs = inMempool <> inBlocks
      record <- lookupEnv "HASKOIN_AUDIT_RECORD"
      case record of
        Just path -> writeFile path (render theirs)
        Nothing -> do
          kept <- readVerdicts
          let wrong = [(n, v, Map.lookup n kept) | (n, v) <- theirs, Map.lookup n kept /= Just v]
          unless (null wrong) $ expectationFailure (unlines (map show (take 20 wrong)))

-- | The file of the verdicts, one case on a line.
render :: [(String, (Verdict, Verdict, Maybe Text))] -> String
render vs = "{\n" <> intercalate ",\n" (map line vs) <> "\n}\n"
  where
    line (n, (m, b, d)) = "  " <> LC.unpack (encode n) <> ": " <> LC.unpack (encode [m, b, d])

hexOf :: (Serial a) => a -> Text
hexOf = encodeHex . runPutS . serialize

-- | The verdict of the node on a block, in proposal mode.
proposal :: Node -> Block -> IO Verdict
proposal node blk = do
  b <- try (rpc node "getblocktemplate" [object ["mode" .= ("proposal" :: Text), "data" .= hexOf blk]])
  return $ case b of
    Right Null -> Nothing
    Right (String r) -> Just r
    Right other -> Just (T.pack (show other))
    Left (RpcError _ e) -> Just ("rpc: " <> T.pack (show e))

mempoolOf :: Node -> Tx -> IO Verdict
mempoolOf node tx = do
  answer <- try (rpc node "testmempoolaccept" [Array (V.singleton (String (hexOf tx)))])
  case answer of
    Left (RpcError _ e) -> return (Just ("rpc: " <> T.pack (show e)))
    Right (Array a) | Just r <- a V.!? 0 -> do
      allowed <- at "allowed" r
      case allowed of
        Bool True -> return Nothing
        _ -> Just <$> textAt "reject-reason" r
    _ -> fail "testmempoolaccept"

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
