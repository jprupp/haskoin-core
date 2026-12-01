{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}

-- | Builds the map of the chain ("Haskoin.Validation.NodeFiles.ChainMap")
-- of a made-up chain of N blocks (1,000,000 by default) in files of 170
-- blocks, about as many files as a node of the main network of Bitcoin
-- has for a million blocks, each block file with its undo file of one
-- record for each block but the first. The headers are chained by hash
-- and nothing else: the map checks no proof of work.
--
-- It prints the time of each step and the memory that the map holds once
-- built (the live bytes after a major collection, for each block). Run it
-- with a small heap, as @scripts/chainmap-memory.sh@ does
-- (@+RTS -M512m -s@): it must end, and the runtime reports the maximum
-- residency.
module Main (main) where

import Control.DeepSeq (force)
import Control.Exception (evaluate)
import Control.Monad (forM, when)
import Data.List (foldl')
import Data.Time.Clock (diffUTCTime, getCurrentTime)
import GHC.Stats (GCDetails (..), RTSStats (..), getRTSStats, getRTSStatsEnabled)
import Haskoin.Block.Common (BlockHash, BlockHeader (..), headerHash)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Validation.NodeFiles (BlockRecord (..), Place (..), UndoRecord (..))
import Haskoin.Validation.NodeFiles.BlockTable (BlockTable, blockTable)
import Haskoin.Validation.NodeFiles.ChainMap
import System.Environment (getArgs)
import System.Mem (performMajorGC)
import Text.Printf (printf)

-- | Blocks in a file.
perFile :: Int
perFile = 170

main :: IO ()
main = do
  args <- getArgs
  let n = case args of
        a : _ -> read a
        [] -> 1000000
      files = (n + perFile - 1) `div` perFile
  start <- getCurrentTime
  -- The tables of the files, one after the other, each from the hash of
  -- the last block of the file before
  (_, tables) <- foldlM' (fileTable n) (headerHash btcRegTest.genesisHeader, []) [0 .. files - 1]
  table <- evaluate (mconcat (reverse tables))
  walked <- getCurrentTime
  tree <- either (fail . describeMapError) pure (linkBlocks btcRegTest table)
  _ <- evaluate (linkedCount tree)
  linked <- getCurrentTime
  pairings <- forM [0 .. files - 1] $ \f -> do
    let blocks = blocksOfFile tree f
        records = [UndoRecord (Place f (8 + 41 * k) 1) 0 | k <- [0 .. length blocks - 1]]
    maybe (fail ("file " <> show f <> " not paired by order")) (evaluate . force) (pairByOrder tree blocks records)
  let chainMap = bestChain tree (mconcat pairings)
  len <- evaluate (chainLength chainMap)
  let tip = show (fmap (.block.height) (chainTip chainMap))
  chosen <- getCurrentTime
  performMajorGC
  enabled <- getRTSStatsEnabled
  live <- if enabled then (\s -> fromIntegral (gcdetails_live_bytes (gc s))) <$> getRTSStats else pure (0 :: Int)
  printf "%d blocks in %d files; chain of %d blocks, tip at %s\n" n files len tip
  printf "tables %.1f s, link %.1f s, pair and choose %.1f s\n"
    (secs start walked) (secs walked linked) (secs linked chosen)
  when enabled $
    printf "live after a major collection: %d MB, %d bytes a block\n" (live `div` 1000000) (live `div` n)
  -- Keep the map alive to the measure
  _ <- evaluate (length (chainByFile chainMap))
  pure ()
  where
    secs a b = realToFrac (diffUTCTime b a) :: Double

-- | The table of the block file of this number, from the hash of the last
-- block before it, and the hash of its last block. File 0 starts with the
-- first block of regtest.
fileTable :: Int -> (BlockHash, [BlockTable]) -> Int -> IO (BlockHash, [BlockTable])
fileTable n (parent, tables) f = do
  let first = f * perFile
      heights = [first .. min n (first + perFile) - 1]
      headers = drop 1 (scanl next (parent, Nothing) heights)
      next (p, _) h
        | h == 0 = (headerHash btcRegTest.genesisHeader, Just btcRegTest.genesisHeader)
        | otherwise =
            let header = BlockHeader 1 p btcRegTest.genesisHeader.merkle (fromIntegral h) 0x207fffff 0
             in (headerHash header, Just header)
      records = [BlockRecord (Place f (8 + 208 * k) 200) hd 1 | (k, (_, Just hd)) <- zip [0 ..] headers]
      lastHash = foldl' (\_ (hash, _) -> hash) parent headers
  table <- evaluate (blockTable records)
  pure (lastHash, table : tables)

-- | A strict fold in IO.
foldlM' :: (b -> a -> IO b) -> b -> [a] -> IO b
foldlM' _ acc [] = pure acc
foldlM' step acc (x : xs) = do
  acc' <- step acc x
  acc' `seq` foldlM' step acc' xs
