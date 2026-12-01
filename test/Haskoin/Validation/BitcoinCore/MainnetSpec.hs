{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Whole blocks of the main network, with their real signatures, validated
-- in full by 'validateBlock': @data/core_mainnet_blocks.json@ holds a few
-- small blocks above the Taproot anchor, one of them with spends of
-- Taproot by a script, and every output they spend, as
-- @scripts/fetch-core-blocks.py@ fetched them. Each block must pass, and a
-- copy with one byte of one signature changed must fail at that input, with
-- @block-script-verify-flag-failed@.
module Haskoin.Validation.BitcoinCore.MainnetSpec (spec, Fixture (..), readFixtures) where

import Control.Monad (forM_)
import Data.Aeson (FromJSON (..), withObject, (.:))
import Data.Bits (xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.HashSet qualified as HashSet
import Data.List (find)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Block.Common
import Haskoin.Crypto (doubleSHA256)
import Haskoin.Network.Constants (btc)
import Haskoin.Transaction.Common
import Haskoin.Util (decodeHex)
import Haskoin.Util.Helpers (readTestFile)
import Haskoin.Validation.BitcoinCore.Block
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common
import Test.Hspec

-- | One block of the file, as it is written.
data Entry = Entry
  { height :: !Word32,
    parentMtp :: !Word32,
    mtps :: !(Map.Map Text Word32),
    block :: !Text,
    spent :: ![Maybe (Word64, Text, Word32, Bool)]
  }

instance FromJSON Entry where
  parseJSON = withObject "block" $ \o ->
    Entry <$> o .: "height" <*> o .: "parentMtp" <*> o .: "mtps" <*> o .: "block" <*> o .: "spent"

-- | A block, where the chain stands for it, and the coins it spends.
data Fixture = Fixture
  { height :: !Word32,
    block :: !Block,
    context :: !ChainContext,
    coins :: !(Map.Map OutPoint Utxo)
  }

fixture :: Entry -> Either String Fixture
fixture e = do
  bytes <- maybe (Left "bad hex") Right (decodeHex e.block)
  block <- runGetS deserialize bytes
  let inputs = [i.outpoint | t <- drop 1 block.txs, i <- t.inputs]
  coins <-
    if length inputs /= length e.spent
      then Left "not one spent output for each input"
      else mapM coin [(o, s) | (o, Just s) <- zip inputs e.spent]
  return
    Fixture
      { height = e.height,
        block,
        context =
          ChainContext
            { height = e.height,
              medianTimePast = e.parentMtp,
              medianTimeAt = \h -> Map.lookup (T.pack (show h)) e.mtps
            },
        coins = Map.fromList coins
      }
  where
    coin (o, (value, script, h, cb)) = do
      s <- maybe (Left "bad script") Right (decodeHex script)
      return (o, Utxo (TxOut value s) h cb)

-- | The blocks of the file, ready to validate.
readFixtures :: IO [Fixture]
readFixtures = map (either error id . fixture) <$> (readTestFile "core_mainnet_blocks.json" :: IO [Entry])

validate :: Fixture -> Block -> Either BlockError BlockResult
validate f = validateBlock btc f.context (`Map.lookup` f.coins)

-- | The block with one byte flipped in the first signature of the witness
-- of an input, a DER signature or a Schnorr signature, inside its first
-- number, and the witness commitment and the Merkle root made again, so
-- that only the signature is wrong. The id of the transaction and the index
-- of the input.
corrupt :: Block -> Maybe (Block, TxHash, Int)
corrupt (Block header txs) = case txs of
  coinbase : rest -> do
    let places = [(n, i) | (n, t) <- zip [0 ..] rest, i <- [0 .. length t.inputs - 1]]
    (n, i) <- find (\(n, i) -> signed (inputWitness n i)) places
    let txs' = coinbase : [if m == n then flipAt t i else t | (m, t) <- zip [0 ..] rest]
        target = txs' !! (n + 1)
    Just (recommit (Block header txs'), txHash target, i)
    where
      inputWitness n i = case drop i (inputWitnesses (rest !! n)) of
        w : _ -> w
        [] -> []
  [] -> Nothing
  where
    signed :: [ByteString] -> Bool
    signed (s : _) = B.take 1 s == B.singleton 0x30 || B.length s == 64 || B.length s == 65
    signed [] = False
    flipAt (Tx v is os ws l) i = Tx v is os [if j == i then flipFirst w else w | (j, w) <- zip [0 ..] ws] l
    flipFirst (s : more) = (B.take 10 s <> B.singleton (B.index s 10 `xor` 1) <> B.drop 11 s) : more
    flipFirst [] = []

-- | The witness commitment of the coinbase and the Merkle root made again.
recommit :: Block -> Block
recommit block = case (block.txs, witnessCommitmentIndex block) of
  (Tx v ins outs ws l : rest, Just pos) ->
    let reserved = case ws of
          [r] : _ -> r
          _ -> B.replicate 32 0
        root = runPutS (serialize (blockWitnessMerkleRoot block))
        commitment = runPutS (serialize (doubleSHA256 (root <> reserved)))
        commit :: TxOut -> TxOut
        commit o = TxOut o.value (B.take 6 o.script <> commitment <> B.drop 38 o.script)
        outs' = [if j == pos then commit o else o | (j, o) <- zip [0 ..] outs]
        txs' = Tx v ins outs' ws l : rest
        b = Block block.header txs'
     in Block block.header {merkle = fst (blockMerkleRoot b)} txs'
  _ -> block

spec :: Spec
spec = describe "Bitcoin mainnet blocks" $ do
  entries <- runIO (readTestFile "core_mainnet_blocks.json" :: IO [Entry])
  it "has at least three blocks, above the Taproot anchor" $ do
    length entries `shouldSatisfy` (>= 3)
    map (.height) entries `shouldSatisfy` all (> 709632)
  forM_ entries $ \e -> describe ("block " <> show e.height) $ do
    let f = either error id (fixture e)
    it "is valid, with every script" $
      fmap (.fees) (validate f f.block) `shouldSatisfy` either (const False) (const True)
    it "is valid when its transactions are known to pass, without a script" $ do
      let wtxids = HashSet.fromList (map txWitnessHash f.block.txs)
      fmap (const ()) (validateBlockSkipping wtxids btc f.context (`Map.lookup` f.coins) f.block)
        `shouldBe` Right ()
    it "refuses a copy with one byte of one signature changed, at that input" $
      case corrupt f.block of
        Nothing -> expectationFailure "no signature found"
        Just (bad, txid, i) -> case validate f bad of
          Left err@(BlockTx t (BlockScriptVerifyFlagFailed j _)) -> do
            (t, j) `shouldBe` (txid, i)
            T.unpack (rejectReason err) `shouldStartWith` "block-script-verify-flag-failed ("
          other -> expectationFailure ("not a script failure: " <> show (fmap (const ()) other))
