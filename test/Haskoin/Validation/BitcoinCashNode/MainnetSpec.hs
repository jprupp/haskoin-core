{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Real blocks of the main network, mined under the rules of May 2026,
-- validated whole by 'validateBlock' with every coin they spend:
-- @data/bchn_mainnet_blocks.json@, made by @scripts/bchn-mainnet-blocks.py@
-- from a public Haskoin Store. A copy with one byte of one signature
-- flipped must fail.
module Haskoin.Validation.BitcoinCashNode.MainnetSpec
  ( spec,
    MainnetBlock (..),
    readMainnetBlocks,
  )
where

import Data.Aeson (FromJSON (..), eitherDecodeFileStrict', withObject, (.:))
import Data.Aeson.Types (Parser)
import Data.Bits (xor)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Serial (Serial, deserialize)
import Data.Either (isRight)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word32)
import Haskoin.Block.Common (Block (..), BlockHeader (..), BlockHeight)
import Haskoin.Network.Constants (bch)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), hexToTxHash)
import Haskoin.Util.Helpers (decodeHex)
import Haskoin.Validation.BitcoinCashNode.Abla (AblaState (..), ablaConfig, nextBlockState)
import Haskoin.Validation.BitcoinCashNode.Block
import Haskoin.Validation.BitcoinCashNode.Interpreter (ScriptError (..))
import Haskoin.Validation.BitcoinCashNode.Transaction (isCoinbase, txId, txIdKey)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)
import Test.Hspec

-- | A block with what its validation needs.
data MainnetBlock = MainnetBlock
  { height :: !BlockHeight,
    medianTimePast :: !Word32,
    parent :: !AblaState,
    block :: !Block,
    coins :: !(Map.Map OutPoint Utxo)
  }

instance FromJSON MainnetBlock where
  parseJSON = withObject "block" $ \o -> do
    height <- o .: "height"
    medianTimePast <- o .: "medianTimePast"
    parent <-
      o .: "parentAbla"
        >>= withObject
          "abla"
          (\a -> AblaState <$> a .: "blockSize" <*> a .: "controlBlockSize" <*> a .: "elasticBufferSize")
    block <- o .: "block" >>= hexValue
    cs <- o .: "coins"
    coins <- Map.fromList <$> mapM coin cs
    return MainnetBlock {height, medianTimePast, parent, block, coins}
    where
      hexValue :: (Serial a) => Text -> Parser a
      hexValue t = either fail return (runGetS deserialize (fromMaybe B.empty (decodeHex t)))
      coin = withObject "coin" $ \c -> do
        txid <- c .: "txid"
        index <- c .: "index"
        output <- c .: "output" >>= hexValue
        h <- c .: "height"
        cb <- c .: "coinbase"
        op <- maybe (fail "txid") (\t -> return (OutPoint t index)) (hexToTxHash txid)
        return (op, Utxo {output, height = h, coinbase = cb})

readMainnetBlocks :: IO [MainnetBlock]
readMainnetBlocks = either error id <$> eitherDecodeFileStrict' "data/bchn_mainnet_blocks.json"

-- | The context of the block: its height and the median time past of its
-- parent. No transaction of these blocks has a relative lock in seconds,
-- so the median times of older blocks are not needed.
contextOf :: MainnetBlock -> ChainContext
contextOf b = ChainContext {height = b.height, medianTimePast = b.medianTimePast, medianTimeAt = const Nothing}

viewOf :: MainnetBlock -> UtxoView
viewOf b op = Map.lookup op b.coins

validate :: MainnetBlock -> Block -> Either BlockError BlockValid
validate b = validateBlock bch (contextOf b) (Just b.parent) (viewOf b)

spec :: Spec
spec = describe "mainnet blocks of 2026" $ do
  blocks <- runIO readMainnetBlocks
  it "reads seven blocks above 951145" $
    map (.height) blocks `shouldBe` [951264, 951267, 951276, 951291, 951293, 951299, 951300]
  mapM_ blockSpec blocks

blockSpec :: MainnetBlock -> Spec
blockSpec b = describe ("block " <> show b.height) $ do
  let r = validate b b.block
  it "is valid, with every coin it spends" $ r `shouldSatisfy` isRight
  it "gives the state of the adaptive block size limit after it" $
    fmap (.abla) r `shouldBe` fmap (\v -> Just (nextBlockState (ablaConfig bch) v.size b.parent)) r
  it "spends every coin of earlier blocks it was given, and counts signature checks" $ do
    let fromEarlier = [op | (op, u) <- Map.toList b.coins, u.height < b.height]
    fmap (length . (.changes.spent)) r `shouldBe` Right (length fromEarlier)
    fmap ((> 0) . (.sigChecks)) r `shouldBe` Right True
  it "refuses a copy with one signature byte flipped" $ case corrupt b.block of
    Nothing -> expectationFailure "no transaction to corrupt"
    Just (i, bad) -> case validate b bad of
      Left (BlockBadInputs ti 0 e) -> do
        ti `shouldBe` i
        e `shouldSatisfy` (`elem` [ErrSigNullFail, ErrSigDer, ErrSigHighS, ErrEvalFalse])
      other -> expectationFailure ("expected blk-bad-inputs, got " <> show (fmap (const ()) other))

-- | Flip a byte inside the signature of the first input of a transaction
-- whose outputs no transaction of the block spends, put the block back in
-- the canonical order, and give the new index of that transaction. The
-- signature is the first push of the input script; the byte is one before
-- its hash type, a byte of @s@.
corrupt :: Block -> Maybe (Int, Block)
corrupt blk = case [t | t <- drop 1 blk.txs, not (txId t `elem` spentIds), signed t] of
  t : _ -> do
    let t' = flipped t
        rest = [x | x <- drop 1 blk.txs, txId x /= txId t] <> [t']
        ordered = take 1 blk.txs <> sortCtor rest
        idx = length (takeWhile ((/= txId t') . txId) ordered)
        txs = ordered
    return (idx, blk {header = blk.header {merkle = fst (blockMerkleRoot txs)}, txs})
  [] -> Nothing
  where
    spentIds = [i.outpoint.hash | t <- blk.txs, not (isCoinbase t), i <- t.inputs]
    signed :: Tx -> Bool
    signed t = case t.inputs of
      i : _ | Just (len, _) <- B.uncons i.script -> len >= 64 && len <= 73
      _ -> False
    flipped :: Tx -> Tx
    flipped t = case t.inputs of
      i : more ->
        let s = i.script
            len = maybe 0 (fromIntegral . fst) (B.uncons s)
            (front, back) = B.splitAt len s
            s' = case B.unsnoc front of
              Just (f, x) -> B.snoc f (x `xor` 1) <> back
              Nothing -> s
         in t {inputs = TxIn i.outpoint s' i.sequence : more}
      [] -> t
    sortCtor :: [Tx] -> [Tx]
    sortCtor = map snd . Map.toAscList . Map.fromList . map (\x -> (txIdKey (txId x), x))
