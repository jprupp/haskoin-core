{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Writes a snapshot of N coins to a file and reads it back, both through
-- the conduits of "Haskoin.Validation.Snapshot", to show that neither
-- holds the coins: run it with a small heap (@+RTS -M64m -s@), as
-- @scripts/snapshot-memory.sh@ does. It must end with the count, and the
-- runtime must report a maximum residency of a few megabytes, whatever N.
--
-- Arguments: the number of coins, the file, and @muhash@ to compute the
-- running hash too.
module Main (main) where

import Conduit (fuseBoth, fuseUpstream, runConduitRes, sinkFile, sourceFile, yieldMany, (.|))
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Serial (deserialize)
import Data.Conduit.List qualified as CL
import Data.Word (Word64)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Transaction.Common (OutPoint (..), TxHash (..), TxOut (..))
import Haskoin.Validation.Common (Utxo (..))
import Haskoin.Validation.Snapshot
import System.Environment (getArgs)

main :: IO ()
main = do
  args <- getArgs
  let (n, path, hashing) = case args of
        [a, b, c] -> (read a, b, c == "muhash")
        [a, b] -> (read a, b, False)
        _ -> (3000000, "/tmp/snapshot-memory.dat", False)
      base = "0000000000000000000000000000000000000000000000000000000000000001"
      meta = snapshotMetadata btcRegTest base n Nothing
  written <- runConduitRes (yieldMany (coins n) .| writeSnapshotC btcRegTest 1000 meta `fuseUpstream` sinkFile path)
  either (fail . show) return written
  let opts = ReadOptions (givenBase 1000) hashing 0
      count = CL.fold (\k cs -> k + fromIntegral (length cs)) (0 :: Word64)
  (summary, counted) <- runConduitRes (sourceFile path .| readSnapshotC btcRegTest opts `fuseBoth` count)
  s <- either (fail . show) return summary
  putStrLn ("coins in the metadata, read, and counted: " <> show (s.metadata.coinCount, s.coins, counted))

-- | N coins in the order of the node: the transaction id is a counter
-- written big-endian, with two coins for every other transaction.
coins :: Word64 -> [(OutPoint, Utxo)]
coins n = take (fromIntegral n) [(OutPoint (txid i) j, coin i) | i <- [1 ..], j <- if even i then [0, 1] else [0]]
  where
    counter i = B.pack [fromIntegral (i `div` (256 ^ k)) | k <- [7, 6 .. 0 :: Int]]
    txid i = either error TxHash (runGetS deserialize (B.replicate 24 0 <> counter i))
    script i = B.pack [0x76, 0xa9, 0x14] <> B.replicate 20 (fromIntegral i) <> B.pack [0x88, 0xac]
    coin i = Utxo (TxOut (i * 1000) (script i)) 900 False
