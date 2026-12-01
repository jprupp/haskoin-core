{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The tool @haskoin-node-files@ ("NodeFilesTool", in @tools\/lib@) on
-- the files of the regtest node of @data\/regtest@: its map against the
-- node's own description of the chain, and its hash of a range from the
-- undo records against a replay of the same blocks on a set of coins in
-- memory, which reads no undo record. Only small projections are compared:
-- a commitment, a height, a count.
module Haskoin.Validation.NodeFiles.ToolSpec (spec) where

import Control.Exception (SomeException, bracket, try)
import Control.Monad (foldM)
import Data.Aeson (FromJSON (..), eitherDecodeFileStrict, withObject, (.:))
import Data.Bits (xor)
import Data.ByteString qualified as B
import Data.Either (isLeft)
import Data.Text (Text)
import Haskoin.Block.Common (BlockHash, hexToBlockHash)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Validation.BitcoinCore.Block (BlockCoins (..), applyBlock)
import Haskoin.Validation.Common (CoinChanges (..))
import Haskoin.Validation.NodeFiles (File (..), Place (..), readBlock)
import Haskoin.Validation.NodeFiles.ChainMap
import Haskoin.Validation.UtxoHash
import Haskoin.Validation.UtxoMap (applyChanges, emptyUtxoMap, utxoMapView)
import NodeFilesTool
import System.Directory
  ( copyFile,
    createDirectoryIfMissing,
    getTemporaryDirectory,
    listDirectory,
    removeDirectoryRecursive,
  )
import System.FilePath ((</>))
import Test.Hspec

folder :: FilePath
folder = "data/regtest/blocks"

-- | A block of @chain.json@: its height and hash only.
data NodeBlock = NodeBlock {height :: Int, hash :: Text}

instance FromJSON NodeBlock where
  parseJSON = withObject "block" $ \o -> NodeBlock <$> o .: "height" <*> o .: "hash"

nodeChain :: IO [NodeBlock]
nodeChain = either fail pure =<< eitherDecodeFileStrict "data/regtest/chain.json"

-- | The hash of the node's best block.
nodeTip :: IO BlockHash
nodeTip = do
  chain <- nodeChain
  case reverse chain of
    b : _ -> maybe (fail "bad hash") pure (hexToBlockHash b.hash)
    [] -> fail "empty chain"

mapOf :: FilePath -> Maybe BlockHash -> IO (Folder, Mapped)
mapOf dir tip = do
  f <- openFolder btcRegTest dir
  m <- buildMap f tip
  pure (f, m)

-- | The commitment of a state.
commitment :: HashState -> Text
commitment s = commitmentToHex (utxoCommitment s.hash)

-- | Hash a range, and give its state at the end, or fail.
rangeState :: Folder -> Mapped -> HashState -> Word -> Int -> IO HashState
rangeState f m start to jobs = do
  (_, end, _) <- hashRange f m start (fromIntegral to) jobs (const (pure ()))
  either fail pure end

-- | The hash after each block to a height, by a replay of the blocks of
-- the map on a set of coins in memory: no undo record is read.
replayCommitment :: Folder -> Mapped -> Int -> IO Text
replayCommitment f m to = do
  (_, h) <- foldM step (emptyUtxoMap, emptyUtxoHash btcRegTest) [1 .. to]
  pure (commitmentToHex (utxoCommitment h))
  where
    step (coins, h) height = do
      cb <- maybe (fail "no block") pure (chainBlock m.chain (fromIntegral height))
      bytes <- B.readFile (folder </> blockName cb.block.place.file)
      block <- either fail pure =<< readBlock f.key (memFile bytes) cb.block.place cb.block.hash
      c <- either (fail . show) pure (applyBlock (utxoMapView coins) (fromIntegral height) block)
      let changes = CoinChanges c.spent c.created
      pure (applyChanges changes coins, connectCoins (fromIntegral height) cb.block.hash changes h)
    blockName :: Int -> FilePath
    blockName n = "blk0000" <> show n <> ".dat"
    memFile bytes = File {size = pure (B.length bytes), range = \o n -> pure (B.take n (B.drop o bytes))}

-- | A copy of the regtest folder in a temporary folder, with a change to
-- one of its files.
withCopy :: (FilePath -> IO ()) -> (FilePath -> IO a) -> IO a
withCopy change act = do
  tmp <- getTemporaryDirectory
  let dir = tmp </> "haskoin-node-files-tool-spec"
  bracket (createDirectoryIfMissing True dir >> pure dir) removeDirectoryRecursive $ \d -> do
    names <- listDirectory folder
    mapM_ (\n -> copyFile (folder </> n) (d </> n)) names
    change d
    act d

spec :: Spec
spec = describe "haskoin-node-files" $ do
  describe "map" $ do
    it "finds the node's chain, its stale blocks and every undo record" $ do
      (_, m) <- mapOf folder Nothing
      chain <- nodeChain
      tip <- nodeTip
      chainLength m.chain `shouldBe` length chain
      fmap (.block.hash) (chainTip m.chain) `shouldBe` Just tip
      length (staleBlocks m.chain) `shouldBe` 9
      length (aheadBlocks m.chain) `shouldBe` 0
      (m.counts.blockFiles, m.counts.undoFiles) `shouldBe` (5, 5)
      (m.counts.blockRecords, m.counts.undoRecords) `shouldBe` (250, 246)
      m.counts.recordsByOrder + m.counts.recordsByChecksum `shouldBe` 246
      (m.counts.doubts, m.counts.unmatched) `shouldBe` (0, 0)
    it "takes the chain to the tip it is given" $ do
      chain <- nodeChain
      let at40 = [b | b <- chain, b.height == 39]
      tip <- case at40 of
        b : _ -> maybe (fail "bad hash") pure (hexToBlockHash b.hash)
        [] -> fail "no block 39"
      (_, m) <- mapOf folder (Just tip)
      fmap (.block.hash) (chainTip m.chain) `shouldBe` Just tip
      chainLength m.chain `shouldBe` 40
      chainLength m.best `shouldBe` length chain
    it "refuses a tip that is not in the files" $ do
      tip <- maybe (fail "bad hash") pure (hexToBlockHash (mconcat (replicate 8 "00000001")))
      found <- try (mapOf folder (Just tip)) :: IO (Either SomeException (Folder, Mapped))
      isLeft found `shouldBe` True
  describe "hash" $ do
    it "gives the hash of a replay of the blocks on a set of coins" $ do
      (f, m) <- mapOf folder Nothing
      end <- rangeState f m (genesisState btcRegTest) 240 1
      replayed <- replayCommitment f m 240
      commitment end `shouldBe` replayed
      end.height `shouldBe` 240
    it "gives the same hash on several threads" $ do
      (f, m) <- mapOf folder Nothing
      one <- rangeState f m (genesisState btcRegTest) 240 1
      three <- rangeState f m (genesisState btcRegTest) 240 3
      commitment three `shouldBe` commitment one
    it "continues a range from the state that another wrote" $ do
      (f, m) <- mapOf folder Nothing
      whole <- rangeState f m (genesisState btcRegTest) 240 2
      half <- rangeState f m (genesisState btcRegTest) 100 2
      tmp <- getTemporaryDirectory
      let path = tmp </> "haskoin-node-files-state-100"
      writeHashState path half
      back <- readHashState path
      back `shouldBe` half
      rest <- rangeState f m back 240 2
      commitment rest `shouldBe` commitment whole
      replayed <- replayCommitment f m 100
      commitment half `shouldBe` replayed
    it "counts the blocks and coins of a range" $ do
      (f, m) <- mapOf folder Nothing
      (t, _, _) <- hashRange f m (genesisState btcRegTest) 240 2 (const (pure ()))
      (t.blocks, t.failures, t.oldFormat, t.bip30) `shouldBe` (240, [], [], [])
      t.txs `shouldSatisfy` (> 240)
      t.created `shouldSatisfy` (>= 240)
    it "refuses a start that is not a block of the chain" $ do
      (f, m) <- mapOf folder Nothing
      other <- rangeState f m (genesisState btcRegTest) 100 1
      let wrong = HashState {network = other.network, height = 99, block = other.block, hash = other.hash}
      found <- try (hashRange f m wrong 240 1 (const (pure ())))
      either (const True) (const False) (found :: Either SomeException (Tally, Either String HashState, Double))
        `shouldBe` True
    it "reports a damaged undo record and gives no state" $
      withCopy damage $ \dir -> do
        (f, m) <- mapOf dir Nothing
        (t, end, _) <- hashRange f m (genesisState btcRegTest) 240 2 (const (pure ()))
        map fst t.failures `shouldSatisfy` (not . null)
        isLeft end `shouldBe` True
  where
    -- a byte flipped near the end of the first undo record of rev00002.dat,
    -- in its checksum: the pairing by order reads no undo data, the hash
    -- checks it
    damage dir = do
      let path = dir </> "rev00002.dat"
      bytes <- B.readFile path
      (_, m) <- mapOf folder Nothing
      case [p | Just p <- map (.undo) (chainBlocks m.chain), p.file == 2] of
        p : _ -> do
          let at = p.offset + p.size + 5
              (front, back) = B.splitAt at bytes
          B.writeFile path (front <> B.map (xor 0x55) (B.take 1 back) <> B.drop 1 back)
        [] -> fail "no record in rev00002.dat"
