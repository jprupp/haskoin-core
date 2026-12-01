{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The commitment to the set of coins on Bitcoin Cash, against a regtest
-- node of Bitcoin Cash Node 29.2.0 with its index of coin statistics
-- (@-coinstatsindex=1@).
--
-- The node mines 101 blocks to key 0. Block 102, built here, holds the
-- funding transaction of "Haskoin.Validation.BitcoinCashNode.ScenarioSpec"
-- (outputs of every form of its scenarios: pay to public key hash, pay to
-- script hash of 20 and 32 bytes, bare multisig, fungible and
-- non-fungible tokens, covenants), and block 103 the good spend of every
-- scenario (tokens made, moved and burnt among them) with a spend of the
-- coinbase of block 2 into @OP_RETURN@ data, a script over 10,000 bytes
-- and change. The node mines three more. The library applies every block
-- from the genesis with 'applyBlockBelowAnchor', keeps the set and two
-- 'UtxoHash' (the EC multiset hash and MuHash3072), and at each height
-- they must be what @gettxoutsetinfo ecmh <height>@ (with its state,
-- @ecmh_pubkey@) and @gettxoutsetinfo muhash_testing <height>@ print.
-- Undoing the blocks from the tip must give the value of each height again.
module Haskoin.Validation.BitcoinCashNode.UtxoHashSpec (spec) where

import BitcoinCashNode
import Control.Concurrent (threadDelay)
import Control.Lens ((^?))
import Control.Monad (forM, forM_, unless)
import Data.Aeson (Value (..))
import Data.Aeson.Lens (key, _Bool, _Integer, _String)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, deserialize, serialize)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word32, Word64)
import Haskoin.Address (addrToText, p2pkhAddr)
import Haskoin.Block.Common (Block (..), BlockHeader, headerHash)
import Haskoin.Crypto.Hash (addressHash)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Context (OutputTokens (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCashNode.Block (BlockChanges (..), applyBlockBelowAnchor)
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec
  ( Scenario (..),
    blockAt,
    fundingTx,
    p2pkhOf,
    pubOf,
    scenarios,
    signP2pkh,
    spendFunding,
  )
import Haskoin.Validation.BitcoinCashNode.Transaction (outputTokens, txId)
import Haskoin.Validation.Common (CoinChanges (..), Utxo (..))
import Haskoin.Validation.PinnedSpec (nodePinnedSpec)
import Haskoin.Validation.UtxoHash
import Test.Hspec

-- | What the setup gives the tests.
data Run = Run
  { node :: !Node,
    tip :: !Word32,
    -- | ecmh, ecmh_pubkey and muhash_testing of the node at each height
    nodeValues :: !(Map Word32 (Text, Text, Text)),
    -- | each block with its coins, from the genesis up
    applied :: ![(Word32, Block, CoinChanges)],
    -- | the two states of the library after each height
    states :: !(Map Word32 (UtxoHash, UtxoHash))
  }

-- | Two groups, each with a node of its own, so that the test processes
-- share them: the values at each height, and the values after undoing
-- blocks with the commitments that "Haskoin.Validation" checks.
spec :: Spec
spec = do
  valuesSpec
  undoAndPinSpec

valuesSpec :: Spec
valuesSpec = describe "the commitment to the coins, against Bitcoin Cash Node" $
  aroundNodeWith ["-coinstatsindex=1"] setup $ do
    it "the chain has the outputs it should" $ \run -> do
      let outs = [o | (_, b, _) <- run.applied, t <- b.txs, o <- t.outputs]
          created = [c | (_, _, cs) <- run.applied, c <- cs.created]
          hasTokens :: (OutPoint, Utxo) -> Bool
          hasTokens (_, u) = case outputTokens u.output of
            Tokens _ -> True
            _ -> False
      any ((> 10000) . B.length . (.script)) outs `shouldBe` True
      any ((== B.singleton 0x6a) . B.take 1 . (.script)) outs `shouldBe` True
      length (filter hasTokens created) `shouldSatisfy` (>= 3)
      sum [length cs.spent | (_, _, cs) <- run.applied] `shouldSatisfy` (> 15)
    it "gives the ecmh of the node at every height, and its state" $ \run ->
      forM_ [0 .. run.tip] $ \h -> do
        let ours = do
              (e, _) <- Map.lookup h run.states
              return (commitmentToHex (utxoCommitment e), encodeHex (B.drop 1 (runPutS (serialize e))))
            theirs = (\(e, p, _) -> (e, p)) <$> Map.lookup h run.nodeValues
        (h, ours) `shouldBe` (h, theirs)
    it "gives the muhash_testing of the node at every height" $ \run ->
      forM_ [0 .. run.tip] $ \h ->
        (h, commitmentToHex . utxoCommitment . snd <$> Map.lookup h run.states)
          `shouldBe` (h, (\(_, _, m) -> m) <$> Map.lookup h run.nodeValues)
    it "gives the ecmh of the set of the node at the tip, without the index" $ \run -> do
      r <- rpc run.node "gettxoutsetinfo" [String "ecmh", Null, Bool False]
      theirs <- textAt "ecmh" r
      fmap (commitmentToHex . utxoCommitment . fst) (Map.lookup run.tip run.states) `shouldBe` Just theirs

undoAndPinSpec :: Spec
undoAndPinSpec = describe "the commitment to the coins undone and pinned, against Bitcoin Cash Node" $
  aroundNodeWith ["-coinstatsindex=1"] setup $ do
    it "gives the value of each height again when the blocks are undone" $ \run -> do
      let undo :: (Word32, Block, CoinChanges) -> States -> States
          undo (h, b, changes) ((e, m), acc) =
            let back = disconnectCoins h (headerHash b.header) changes
                st' = (back e, back m)
             in (st', (h - 1, both st') : acc)
          both (e, m) = (commitmentToHex (utxoCommitment e), commitmentToHex (utxoCommitment m))
          top = fromMaybe (error "no state") (Map.lookup run.tip run.states)
          (end, undone) = foldr undo (top, []) [x | x@(h, _, _) <- run.applied, h > 0]
      forM_ undone $ \(h, v) ->
        (h, Just v) `shouldBe` (h, (\(e, _, m) -> (e, m)) <$> Map.lookup h run.nodeValues)
      both end `shouldBe` both (emptyUtxoHash bchRegTest, emptyUtxoHashOf UtxoMuHash)
    nodePinnedSpec bchRegTest (\run -> [b | (_, b, _) <- run.applied]) (fmap (\(e, _, _) -> e) . nodeValuesOf)
  where
    nodeValuesOf :: Run -> Map Word32 (Text, Text, Text)
    nodeValuesOf run = run.nodeValues

hexOf :: (Serial a) => a -> Text
hexOf = encodeHex . runPutS . serialize

fromHex :: (Serial a) => Text -> IO a
fromHex t = either fail return (runGetS deserialize (fromMaybe B.empty (decodeHex t)))

setup :: Node -> IO Run
setup node = do
  let addr = fromMaybe (error "address") (addrToText bchRegTest (p2pkhAddr (addressHash (pubOf 0))))
  _ <- rpc node "generatetoaddress" [Number 101, String addr]
  coinbase1 <- coinbaseCoin node 1
  coinbase2 <- coinbaseCoin node 2
  -- block 102: the funding transaction
  let funding = fundingTx [coinbase1]
  tip101 <- tipHeader node
  submit node (blockAt bchRegTest tip101 102 10000 [funding])
  -- block 103: every good spend, and the coinbase of block 2 spent into
  -- outputs that are not coins
  let coins = spendFunding funding 102
      goods = [fst (s.spends c) | (s, c) <- zip scenarios coins]
      spent = concat coins
      feeOf :: Tx -> Word64
      feeOf tx =
        sum [maybe 0 (.output.value) (lookup i.outpoint spent) | i <- tx.inputs] - sum (map (.value) tx.outputs)
      value2 = (snd coinbase2).output.value
      burn =
        signP2pkh True 0 [snd coinbase2] $
          Tx
            2
            [TxIn (fst coinbase2) B.empty 0xffffffff]
            [ TxOut 0 (B.pack [0x6a, 0x01, 0x07]),
              TxOut 1000 (B.replicate 10001 0x51),
              TxOut (value2 - 6000) (p2pkhOf 0)
            ]
            []
            0
  tip102 <- tipHeader node
  submit node (blockAt bchRegTest tip102 103 (sum (map feeOf goods) + 5000) (burn : goods))
  _ <- rpc node "generatetoaddress" [Number 3, String addr]
  tip <- fromInteger <$> (asInt =<< rpc node "getblockcount" [])
  waitForIndex node tip
  nodeValues <- fmap Map.fromList . forM [0 .. tip] $ \h -> do
    e <- rpc node "gettxoutsetinfo" [String "ecmh", Number (fromIntegral h)]
    m <- rpc node "gettxoutsetinfo" [String "muhash_testing", Number (fromIntegral h)]
    height <- asInt =<< at "height" e
    unless (height == toInteger h) $ fail "the node answered for another height"
    v <- (,,) <$> textAt "ecmh" e <*> textAt "ecmh_pubkey" e <*> textAt "muhash_testing" m
    return (h, v)
  blocks <- forM [0 .. tip] $ \h -> (,) h <$> blockAtHeight node h
  let step (set, (e, m), acc, sts) (h, b) =
        case applyBlockBelowAnchor h (`Map.lookup` set) b of
          Left err -> error ("applyBlockBelowAnchor " <> show h <> ": " <> show err)
          Right found ->
            let changes = CoinChanges found.spent found.created
                gone = foldl (flip Map.delete) set (map fst changes.spent)
                set' = foldl (\x (op, c) -> Map.insert op c x) gone changes.created
                next = connectCoins h (headerHash b.header) changes
                st' = (next e, next m)
             in (set', st', (h, b, changes) : acc, Map.insert h st' sts)
      start = (emptyUtxoHash bchRegTest, emptyUtxoHashOf UtxoMuHash)
      (_, _, appliedRev, states) = foldl step (Map.empty :: Map OutPoint Utxo, start, [], Map.empty) blocks
  return Run {node, tip, nodeValues, applied = reverse appliedRev, states}

-- | The coin of output 0 of the coinbase of a height.
coinbaseCoin :: Node -> Word32 -> IO (OutPoint, Utxo)
coinbaseCoin node h = do
  b <- blockAtHeight node h
  case b.txs of
    cb : _ | o : _ <- cb.outputs -> return (OutPoint (txId cb) 0, Utxo {output = o, height = h, coinbase = True})
    _ -> fail "no coinbase"

blockAtHeight :: Node -> Word32 -> IO Block
blockAtHeight node h = do
  hash <- rpc node "getblockhash" [Number (fromIntegral h)]
  fromHex =<< asText =<< rpc node "getblock" [hash, Number 0]

tipHeader :: Node -> IO BlockHeader
tipHeader node = do
  hash <- rpc node "getbestblockhash" []
  fromHex =<< asText =<< rpc node "getblockheader" [hash, Bool False]

submit :: Node -> Block -> IO ()
submit node b = do
  answer <- rpc node "submitblock" [String (hexOf b)]
  unless (answer == Null) $ fail ("block refused: " <> show answer)

-- | Wait until the index of coin statistics has reached the tip.
waitForIndex :: Node -> Word32 -> IO ()
waitForIndex node tip = go (100 :: Int)
  where
    go 0 = fail "the index of coin statistics did not catch up"
    go n = do
      r <- rpc node "getindexinfo" [String "coinstatsindex"]
      let synced = r ^? key "coinstatsindex" . key "synced" . _Bool
          best = r ^? key "coinstatsindex" . key "best_block_height" . _Integer
      if synced == Just True && best == Just (toInteger tip)
        then return ()
        else threadDelay 100000 >> go (n - 1)

asText :: Value -> IO Text
asText v = maybe (fail ("not text: " <> show v)) return (v ^? _String)

asInt :: Value -> IO Integer
asInt v = maybe (fail ("not a number: " <> show v)) return (v ^? _Integer)


-- | The two states while blocks are undone, and the values met so far.
type States = ((UtxoHash, UtxoHash), [(Word32, (Text, Text))])
