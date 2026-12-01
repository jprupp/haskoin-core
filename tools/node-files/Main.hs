{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}

-- | @haskoin-node-files@: the readers of the node files and the hashes of
-- the coin set of haskoin-core, run over the @blocks@ folder of a real
-- node. Built only with the flag @tools@:
--
-- > stack build --flag haskoin-core:tools
--
-- > haskoin-node-files map NETWORK FOLDER [--tip HASH]
-- > haskoin-node-files hash NETWORK FOLDER FROM TO [--jobs N] [--tip HASH]
-- >     [--start FILE] [--out FILE] [--expect HEX]
--
-- @map@ prints the map of the chain of the files. @hash@ hashes the
-- change to the coin set of the blocks of heights FROM+1 to TO from their
-- undo records, applies it to the state after FROM (the empty set for 0,
-- or the file of @--start@ that an earlier range wrote with @--out@), and
-- prints the commitment at TO, to compare with @gettxoutsetinfo muhash TO@
-- (Bitcoin) or @gettxoutsetinfo ecmh TO@ (Bitcoin Cash); @--expect@ makes
-- the comparison. @--tip@ takes the node's @getbestblockhash@: the chain
-- is then the one to that block. See "NodeFilesTool" and the section
-- "Checked against mainnet" of @doc\/validation\/README.md@.
module Main (main) where

import Control.Concurrent (setNumCapabilities)
import Control.Monad (forM_, unless)
import Data.Text qualified as T
import Haskoin.Block.Common (hexToBlockHash)
import NodeFilesTool
import System.Environment (getArgs)
import System.Exit (exitFailure)
import System.IO (BufferMode (..), hPutStrLn, hSetBuffering, stderr, stdout)
import Text.Read (readMaybe)

main :: IO ()
main = do
  hSetBuffering stdout LineBuffering
  hSetBuffering stderr LineBuffering
  args <- getArgs
  case args of
    "map" : name : folder : rest -> do
      opts <- options rest
      net <- either fail pure (networkOf name)
      tip <- traverse tipHash (lookup "--tip" opts)
      f <- openFolder net folder
      m <- buildMap f tip
      mapM_ putStrLn (mapReport m tip)
      putStrLn . ("peak memory: " <>) =<< peakMemory
    "hash" : name : folder : from : to : rest -> do
      opts <- options rest
      net <- either fail pure (networkOf name)
      fromHeight <- maybe (fail "FROM is not a height") pure (readMaybe from)
      toHeight <- maybe (fail "TO is not a height") pure (readMaybe to)
      jobs <- maybe (pure 1) (maybe (fail "--jobs is not a number") pure . readMaybe) (lookup "--jobs" opts)
      setNumCapabilities (max 1 jobs)
      tip <- traverse tipHash (lookup "--tip" opts)
      start <- case lookup "--start" opts of
        Just path -> readHashState path
        Nothing
          | fromHeight == 0 -> pure (genesisState net)
          | otherwise -> fail "a range that does not start at 0 needs --start"
      unless (start.height == fromHeight) $
        fail ("the state of --start is at height " <> show start.height <> ", not " <> from)
      f <- openFolder net folder
      m <- buildMap f tip
      mapM_ putStrLn (mapReport m tip)
      (tally, end, seconds) <- hashRange f m start toHeight jobs (hPutStrLn stderr)
      mapM_ putStrLn (hashReport start toHeight tally end seconds (T.pack <$> lookup "--expect" opts))
      putStrLn . ("peak memory: " <>) =<< peakMemory
      case (end, lookup "--out" opts) of
        (Right s, Just path) -> do
          writeHashState path s
          putStrLn ("state written to " <> path)
        (Right s, Nothing) -> putStr (T.unpack (hashStateText s))
        (Left _, _) -> exitFailure
    _ -> do
      forM_ usage (hPutStrLn stderr)
      exitFailure
  where
    tipHash t = maybe (fail "--tip is not a block hash") pure (hexToBlockHash (T.pack t))

-- | The options after the arguments: pairs of a name and a value.
options :: [String] -> IO [(String, String)]
options args = case args of
  [] -> pure []
  name : value : rest
    | name `elem` ["--tip", "--jobs", "--start", "--out", "--expect"] -> ((name, value) :) <$> options rest
  other : _ -> fail ("unknown option " <> other)

usage :: [String]
usage =
  [ "haskoin-node-files map NETWORK FOLDER [--tip HASH]",
    "haskoin-node-files hash NETWORK FOLDER FROM TO [--jobs N] [--tip HASH]",
    "    [--start FILE] [--out FILE] [--expect HEX]"
  ]
