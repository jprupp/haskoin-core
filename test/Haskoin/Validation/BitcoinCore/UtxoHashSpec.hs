{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The commitment to the set of coins on Bitcoin, against a regtest node
-- of Bitcoin Core 32.1 with its index of coin statistics
-- (@-coinstatsindex=1@).
--
-- The node mines a chain with outputs of many forms: coinbases, pay to
-- public key hash, pay to script hash (nested segregated witness and the
-- @OP_TRUE@ script of "Haskoin.Validation.BitcoinCore.CoreSpec"), pay to
-- witness key hash, pay to taproot, @OP_RETURN@ data, the witness
-- commitments of the coinbases, spends of mature coinbases and of change,
-- and a block built here with an output whose script is over 10,000 bytes
-- (never a coin). The library then applies every block from the genesis
-- with 'applyBlock', keeps the set and the 'UtxoHash', and its commitment
-- at each height must be what @gettxoutsetinfo muhash <height>@ prints.
-- Undoing the blocks from the tip must give the value of each height again.
module Haskoin.Validation.BitcoinCore.UtxoHashSpec (spec) where

import BitcoinCore
import Control.Concurrent (threadDelay)
import Control.Lens ((^?))
import Control.Monad (forM, forM_, unless)
import Data.Aeson (Value (..), object, toJSON, (.=))
import Data.Aeson.Lens (key, _Bool, _Integer, _String)
import Data.Aeson.Key qualified as Key
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, deserialize, serialize)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word32)
import Haskoin.Address (addrToText, p2shAddr)
import Haskoin.Block.Common (Block (..), BlockHash, headerHash)
import Haskoin.Block.Headers (mineBlock)
import Haskoin.Crypto (addressHash)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Transaction.Common
import Haskoin.Util (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCore.Block (BlockCoins (..), applyBlock, blockSubsidy)
import Haskoin.Validation.BitcoinCore.CoreSpec (anyoneScript, anyoneSig, coinbaseFor, onTip, readChain)
import Haskoin.Validation.Common (CoinChanges (..), Utxo (..))
import Haskoin.Validation.PinnedSpec (nodePinnedSpec)
import Haskoin.Validation.UtxoHash
import Test.Hspec

-- | What the setup gives the tests: the commitments of the node at each
-- height, and the blocks with the coins that the library found for them.
data Run = Run
  { node :: !Node,
    tip :: !Word32,
    nodeValues :: !(Map Word32 Text),
    -- | each block with its coins, from the genesis up
    applied :: ![(Word32, Block, CoinChanges)],
    -- | the state of the library after each height
    states :: !(Map Word32 UtxoHash)
  }

-- | Two groups, each with a node of its own, so that the test processes
-- share them: the values at each height, and the values after undoing
-- blocks with the commitments that "Haskoin.Validation" checks.
spec :: Spec
spec = do
  valuesSpec
  undoAndPinSpec

valuesSpec :: Spec
valuesSpec = describe "the commitment to the coins, against Bitcoin Core" $
  aroundNodeWith ["-coinstatsindex=1"] setup $ do
    it "the chain has the outputs it should" $ \run -> do
      let outs = [o | (_, b, _) <- run.applied, t <- b.txs, o <- t.outputs]
          created = [c | (_, _, cs) <- run.applied, c <- cs.created]
      any ((> 10000) . B.length . (.script)) outs `shouldBe` True
      any ((== B.singleton 0x6a) . B.take 1 . (.script)) outs `shouldBe` True
      any ((> 0) . length . (.spent)) [cs | (_, _, cs) <- run.applied] `shouldBe` True
      length created `shouldSatisfy` (> 110)
    it "gives the muhash of the node at every height" $ \run ->
      forM_ [0 .. run.tip] $ \h ->
        (h, commitmentToHex . utxoCommitment <$> Map.lookup h run.states) `shouldBe` (h, Map.lookup h run.nodeValues)
    it "gives the muhash of the set of the node at the tip, without the index" $ \run -> do
      r <- rpc run.node "gettxoutsetinfo" [String "muhash", Null, Bool False]
      theirs <- textAt "muhash" r
      fmap (commitmentToHex . utxoCommitment) (Map.lookup run.tip run.states) `shouldBe` Just theirs
    it "a state read back from its bytes gives the same commitment" $ \run ->
      forM_ (Map.elems run.states) $ \st ->
        fmap utxoCommitment (runGetS deserialize (runPutS (serialize st))) `shouldBe` Right (utxoCommitment st)

undoAndPinSpec :: Spec
undoAndPinSpec = describe "the commitment to the coins undone and pinned, against Bitcoin Core" $
  aroundNodeWith ["-coinstatsindex=1"] setup $ do
    it "gives the value of each height again when the blocks are undone" $ \run -> do
      let undo (h, _, coins) (st, acc) =
            let st' = disconnectCoins h (blockHashAt run h) coins st
             in (st', (h - 1, commitmentToHex (utxoCommitment st')) : acc)
          top = fromMaybe (error "no state") (Map.lookup run.tip run.states)
          (end, undone) = foldr undo (top, []) [x | x@(h, _, _) <- run.applied, h > 0]
      forM_ undone $ \(h, v) -> (h, Just v) `shouldBe` (h, Map.lookup h run.nodeValues)
      utxoCommitment end `shouldBe` utxoCommitment (emptyUtxoHash btcRegTest)
    nodePinnedSpec btcRegTest blocksOf (\run -> run.nodeValues)
  where
    blocksOf :: Run -> [Block]
    blocksOf run = [b | (_, b, _) <- run.applied]
    blockHashAt :: Run -> Word32 -> BlockHash
    blockHashAt run h = case [headerHash b.header | (h', b, _) <- run.applied, h' == h] of
      x : _ -> x
      [] -> error "no block"

hexOf :: (Serial a) => a -> Text
hexOf = encodeHex . runPutS . serialize

fromHex :: (Serial a) => Text -> IO a
fromHex t = either fail return (runGetS deserialize (fromMaybe B.empty (decodeHex t)))

setup :: Node -> IO Run
setup node = do
  _ <- rpc node "createwallet" [String "w"]
  let call = walletRpc node "w"
      address kind = call "getnewaddress" [String "", String kind] >>= asText
  legacy <- address "legacy"
  nested <- address "p2sh-segwit"
  segwit <- address "bech32"
  taproot <- address "bech32m"
  let anyone = fromMaybe (error "address") (addrToText btcRegTest (p2shAddr (addressHash (B.singleton 0x51))))
  _ <- rpc node "generatetoaddress" [Number 101, String legacy]
  -- block 102: the wallet spends the coinbase of block 1
  sent <-
    call
      "send"
      [ toJSON
          [ object [Key.fromText legacy .= (1 :: Double)],
            object [Key.fromText nested .= (2 :: Double)],
            object [Key.fromText segwit .= (3 :: Double)],
            object [Key.fromText taproot .= (4 :: Double)],
            object [Key.fromText anyone .= (5 :: Double)],
            object ["data" .= ("68617368" :: Text)]
          ]
      ]
  txid <- textAt "txid" sent
  _ <- rpc node "generatetoaddress" [Number 1, String legacy]
  -- block 103, built here: spends the output of OP_TRUE into an output
  -- of a script over 10,000 bytes, OP_RETURN data and OP_TRUE again
  funding <- fromHex =<< asText =<< rpc node "getrawtransaction" [String txid]
  chain <- readChain node
  let fundingTx = funding :: Tx
      vout = case [i | (i, o) <- zip [0 ..] fundingTx.outputs, o.script == anyoneScript] of
        i : _ -> i
        [] -> error "no output of OP_TRUE"
      spend =
        Tx
          2
          [TxIn (OutPoint (txHash fundingTx) vout) anyoneSig 0xffffffff]
          [ TxOut 1000 (B.replicate 10001 0x51),
            TxOut 0 (B.pack [0x6a, 0x01, 0x07]),
            TxOut 499990000 anyoneScript
          ]
          []
          0
      unmined = onTip chain [coinbaseFor chain (blockSubsidy btcRegTest 103 + 9000), spend]
      header = fromMaybe (error "mineBlock") (mineBlock btcRegTest 0 unmined.header)
  answer <- rpc node "submitblock" [String (hexOf (Block header unmined.txs))]
  unless (answer == Null) $ fail ("block 103 refused: " <> show answer)
  -- block 104: the wallet spends change and more
  forM_ [segwit, legacy, taproot] $ \a -> call "sendtoaddress" [String a, Number 0.5]
  _ <- rpc node "generatetoaddress" [Number 1, String segwit]
  _ <- rpc node "generatetoaddress" [Number 3, String taproot]
  tip <- fromInteger <$> (asInt =<< rpc node "getblockcount" [])
  waitForIndex node tip
  nodeValues <- fmap Map.fromList . forM [0 .. tip] $ \h -> do
    r <- rpc node "gettxoutsetinfo" [String "muhash", Number (fromIntegral h)]
    height <- asInt =<< at "height" r
    unless (height == toInteger h) $ fail "the node answered for another height"
    (,) h <$> textAt "muhash" r
  blocks <- forM [0 .. tip] $ \h -> do
    hash <- rpc node "getblockhash" [Number (fromIntegral h)]
    b <- fromHex =<< asText =<< rpc node "getblock" [hash, Number 0]
    return (h, b)
  let step (set, st, acc, sts) (h, b) =
        case applyBlock (`Map.lookup` set) h b of
          Left e -> error ("applyBlock " <> show h <> ": " <> show e)
          Right found ->
            let coins = CoinChanges found.spent found.created
                gone = foldl' (flip Map.delete) set (map fst coins.spent)
                set' = foldl' (\m (op, c) -> Map.insert op c m) gone coins.created
                st' = connectCoins h (headerHash b.header) coins st
             in (set', st', (h, b, coins) : acc, Map.insert h st' sts)
      (_, _, appliedRev, states) =
        foldl' step (Map.empty :: Map OutPoint Utxo, emptyUtxoHash btcRegTest, [], Map.empty) blocks
  return Run {node, tip, nodeValues, applied = reverse appliedRev, states}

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
