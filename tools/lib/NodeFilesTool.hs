{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : NodeFilesTool
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The work of the tool @haskoin-node-files@: the readers of the block and
-- undo files of a node ("Haskoin.Validation.NodeFiles" and its map of the
-- chain) and the hashes of the coin set ("Haskoin.Validation.UtxoHash"),
-- run over the folder of a real node, so that their results can be
-- compared with what the node itself says (@getbestblockhash@,
-- @gettxoutsetinfo muhash@ or @ecmh@).
--
-- = Why a tool, and why here
--
-- The specs of the library run those readers on regtest chains of a few
-- hundred blocks. A main network has a million blocks, years of formats,
-- the repeated coinbases of BIP 30 and blocks of hundreds of megabytes of
-- undo data: only a run over the files of a real node shows that the
-- readers hold there, and how fast they are. The tool uses the public API
-- of the library alone, as Haskoin Store would.
--
-- The logic is in this module, and @Main.hs@ only reads the command line,
-- so that the test suite compiles this module too (its source folder is
-- one of the suite's) and runs it on @data\/regtest@: the tool is tested
-- by @haskell-dev test@ although the executable is built only with the
-- flag @tools@, which normal users of the library never turn on.
--
-- = The two passes
--
-- * 'buildMap' walks every undo file, then every block file (the order
--   that is safe while the node runs, see "Haskoin.Validation.NodeFiles"),
--   links the blocks and pairs the undo records: the map of the chain.
-- * 'hashRange' reads each block of the main chain in a range of heights
--   with its undo record, checks it ('blockUndoChanges' checks the Merkle
--   root and the shape of the undo data), and combines the change of
--   each block to the coin set ('utxoDelta') in any order, on several
--   threads, one block file at a time for each: the memory is that of the
--   map and of one block for each thread, whatever the range.
module NodeFilesTool
  ( -- * A folder of a node
    Folder (..),
    openFolder,
    networkOf,

    -- * The map
    Mapped (..),
    MapCounts (..),
    buildMap,
    mapReport,

    -- * The hash of a range
    HashState (..),
    readHashState,
    writeHashState,
    hashStateText,
    genesisState,
    Tally (..),
    hashRange,
    hashReport,

    -- * Measures
    peakMemory,
  )
where

import Control.Concurrent (forkFinally)
import Control.Concurrent.MVar (MVar, newEmptyMVar, newMVar, putMVar, takeMVar, withMVar)
import Control.DeepSeq (force)
import Control.Exception (evaluate, throwIO)
import Control.Monad (foldM, forM, replicateM, unless)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.IORef (IORef, atomicModifyIORef', newIORef)
import Data.List (sortOn)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, mapMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeUtf8, encodeUtf8)
import Data.Vector.Unboxed qualified as VU
import Data.Word (Word32)
import GHC.Clock (getMonotonicTime)
import GHC.Stats (RTSStats (..), getRTSStats, getRTSStatsEnabled)
import Haskoin.Block.Common
  ( Block (..),
    BlockHash,
    BlockHeader (..),
    BlockHeight,
    blockHashToHex,
    headerHash,
    hexToBlockHash,
  )
import Haskoin.Network.Constants (netByName)
import Haskoin.Network.Data (ChainFamily (..), Network (..))
import Haskoin.Transaction.Common (Tx (..))
import Haskoin.Util (decodeHex, encodeHex)
import Haskoin.Validation.Common (CoinChanges (..))
import Haskoin.Validation.NodeFiles
import Haskoin.Validation.NodeFiles.BlockTable (blockTable)
import Haskoin.Validation.NodeFiles.ChainMap
import Haskoin.Validation.UtxoHash
import System.Directory (doesFileExist, listDirectory)
import System.FilePath ((</>))
import System.IO (Handle, IOMode (..), SeekMode (..), hFileSize, hSeek, withBinaryFile)
import Text.Printf (printf)

-------------------------------------------------------------------------------
-- A folder of a node
-------------------------------------------------------------------------------

-- | The @blocks@ folder of a node, as the tool reads it.
data Folder = Folder
  { net :: !Network,
    dir :: !FilePath,
    key :: !XorKey,
    magic :: !Word32,
    -- | the numbers of the block files, in order
    blockFiles :: ![Int],
    -- | the numbers of the undo files, in order
    undoFiles :: ![Int]
  }

-- | The network of a name of the command line: a name of the library
-- (@btc@, @bch@, @btcreg@...).
networkOf :: String -> Either String Network
networkOf name = maybe (Left ("no network is named " <> name)) Right (netByName name)

-- | The folder: its files, and its key (@xor.dat@ on Bitcoin when it is
-- there, no mask otherwise).
openFolder :: Network -> FilePath -> IO Folder
openFolder net dir = do
  names <- listDirectory dir
  magic <- maybe (fail ("no disk magic for the network " <> net.name)) pure (diskMagic net)
  let xorPath = dir </> "xor.dat"
  hasXor <- doesFileExist xorPath
  key <-
    if net.chain == Bitcoin && hasXor
      then either fail pure . xorKey =<< B.readFile xorPath
      else pure noXorKey
  let numbers prefix = sortOn id (mapMaybe (numberOf prefix) names)
  pure Folder {net, dir, key, magic, blockFiles = numbers "blk", undoFiles = numbers "rev"}

-- | The number of a file from its name: 12 for @blk00012.dat@ with the
-- prefix @blk@.
numberOf :: String -> String -> Maybe Int
numberOf prefix name = case (take 3 name, reads (take 5 (drop 3 name)), drop 8 name) of
  (p, [(n, "")], ".dat") | p == prefix && length name == 12 -> Just n
  _ -> Nothing

-- | The path of a block file (@blk@) or an undo file (@rev@).
filePath :: Folder -> String -> Int -> FilePath
filePath folder prefix n = folder.dir </> printf "%s%05d.dat" prefix n

-- | A file on disk as "Haskoin.Validation.NodeFiles" reads it.
handleFile :: Handle -> File IO
handleFile h =
  File
    { size = fromIntegral <$> hFileSize h,
      range = \offset count -> do
        hSeek h AbsoluteSeek (fromIntegral offset)
        B.hGet h count
    }

-- | Run an action on a file of the folder.
withNodeFile :: Folder -> String -> Int -> (File IO -> IO a) -> IO a
withNodeFile folder prefix n act = withBinaryFile (filePath folder prefix n) ReadMode (act . handleFile)

-------------------------------------------------------------------------------
-- The map
-------------------------------------------------------------------------------

-- | What the walks and the pairing found, in numbers.
data MapCounts = MapCounts
  { blockFiles :: !Int,
    undoFiles :: !Int,
    -- | every block record of the block files
    blockRecords :: !Int,
    undoRecords :: !Int,
    -- | the walks that ended in reserved zeros, and in bytes that are no
    -- record
    reservedEnds :: !Int,
    badEnds :: !Int,
    -- | the undo files paired by order, and their records; the same by
    -- checksum
    filesByOrder :: !Int,
    recordsByOrder :: !Int,
    filesByChecksum :: !Int,
    recordsByChecksum :: !Int,
    doubts :: !Int,
    unmatched :: !Int,
    -- | seconds of the walks of the undo files, of the block files, and of
    -- the linking and pairing
    undoSeconds :: !Double,
    blockSeconds :: !Double,
    pairSeconds :: !Double
  }
  deriving (Show)

-- | The map of the chain of a folder, with what it took.
data Mapped = Mapped
  { tree :: !BlockTree,
    pairing :: !Pairing,
    -- | the chain: 'chainTo' the tip given, or 'bestChain' without one
    chain :: !ChainMap,
    -- | 'bestChain', for a comparison with the tip given
    best :: !ChainMap,
    counts :: !MapCounts
  }

-- | Walk a file, again if it is cut (a record being written).
walkFile :: Folder -> String -> Int -> (File IO -> IO (Either FileError (Walk a))) -> IO (Walk a)
walkFile folder prefix n walk = go (3 :: Int)
  where
    go tries = do
      found <- withNodeFile folder prefix n walk
      case found of
        Right w -> pure w
        Left e
          | tries > 1 -> go (tries - 1)
          | otherwise -> fail ("cannot walk " <> filePath folder prefix n <> ": " <> show e)

-- | The map of the chain of a folder: the undo files walked first, then
-- the block files, as is safe while the node runs; each undo file paired
-- by order when the order decides, by checksum otherwise. With a tip (the
-- node's @getbestblockhash@), the chain is the one to that block.
buildMap :: Folder -> Maybe BlockHash -> IO Mapped
buildMap folder tip = do
  t0 <- getMonotonicTime
  undoWalks <- forM folder.undoFiles $ \n -> do
    w <- walkFile folder "rev" n (undoRecords folder.magic folder.key n 0)
    _ <- evaluate (length w.records)
    pure (n, w)
  t1 <- getMonotonicTime
  blockWalks <- forM folder.blockFiles $ \n -> do
    w <- walkFile folder "blk" n (blockRecords folder.magic folder.key n 0)
    table <- evaluate (blockTable w.records)
    pure (table, length w.records, w.end)
  t2 <- getMonotonicTime
  tree <- either (fail . describeMapError) pure (linkBlocks folder.net (mconcat [t | (t, _, _) <- blockWalks]))
  pairings <- forM undoWalks $ \(n, w) -> case pairByOrder tree (blocksOfFile tree n) w.records of
    Just p -> (,) True <$> evaluate (force p)
    Nothing -> do
      stored <- withNodeFile folder "rev" n $ \file ->
        forM w.records $ \r -> do
          bytes <- file.range r.place.offset (r.place.size + 32)
          pure (r, unmask folder.key r.place.offset bytes)
      (,) False <$> evaluate (force (pairByChecksum (blocksOfFile tree n) stored))
  let pairing = mconcat (map snd pairings)
      best = bestChain tree pairing
  chain <- case tip of
    Nothing -> pure best
    Just h -> either (fail . describeMapError) pure (chainTo h tree pairing)
  _ <- evaluate (chainLength chain)
  _ <- evaluate (chainLength best)
  t3 <- getMonotonicTime
  let ends = map (\(_, w) -> w.end) undoWalks <> [e | (_, _, e) <- blockWalks]
      byOrder = [n | ((n, _), (True, _)) <- zip undoWalks pairings]
      recordsOf ns = sum [length w.records | (n, w) <- undoWalks, n `elem` ns]
      checksumFiles = [n | ((n, _), (False, _)) <- zip undoWalks pairings]
      counts =
        MapCounts
          { blockFiles = length folder.blockFiles,
            undoFiles = length folder.undoFiles,
            blockRecords = sum [c | (_, c, _) <- blockWalks],
            undoRecords = sum [length w.records | (_, w) <- undoWalks],
            reservedEnds = length [() | Reserved _ <- ends],
            badEnds = length [() | NotARecord _ <- ends],
            filesByOrder = length byOrder,
            recordsByOrder = recordsOf byOrder,
            filesByChecksum = length checksumFiles,
            recordsByChecksum = recordsOf checksumFiles,
            doubts = length pairing.doubts,
            unmatched = length pairing.unmatched,
            undoSeconds = t1 - t0,
            blockSeconds = t2 - t1,
            pairSeconds = t3 - t2
          }
  pure Mapped {tree, pairing, chain, best, counts}

-- | The report of a map, one fact a line, with the tip the node gave.
mapReport :: Mapped -> Maybe BlockHash -> [String]
mapReport m tip =
  [ printf "block files: %d, undo files: %d" c.blockFiles c.undoFiles,
    printf "block records: %d, undo records: %d" c.blockRecords c.undoRecords,
    printf "walks ending in reserved zeros: %d, in bytes that are no record: %d" c.reservedEnds c.badEnds,
    printf "linked blocks: %d, unlinked: %d, duplicates: %d" (linkedCount m.tree) unlinkedCount dupCount,
    printf
      "main chain: %d blocks, stale blocks: %d, blocks ahead of the chain: %d"
      (chainLength m.chain)
      staleCount
      aheadCount,
    "tip: " <> tipOf m.chain,
    "best chain without the node (bestChain): " <> tipOf m.best,
    printf "undo files paired by order: %d (%d records)" c.filesByOrder c.recordsByOrder,
    printf "undo files paired by checksum: %d (%d records)" c.filesByChecksum c.recordsByChecksum,
    printf "records in doubt: %d families, records without a block: %d" c.doubts c.unmatched,
    printf "seconds: undo walks %.1f, block walks %.1f, link and pair %.1f" c.undoSeconds c.blockSeconds c.pairSeconds
  ]
    <> maybe [] (\h -> ["node's best block: " <> T.unpack (blockHashToHex h) <> sameTip h]) tip
  where
    c = m.counts
    unlinkedCount = length (unlinked m.tree)
    dupCount = length (duplicates m.tree)
    staleCount = length (staleBlocks m.chain)
    aheadCount = length (aheadBlocks m.chain)
    tipOf chain = case chainTip chain of
      Just b -> printf "height %d, hash %s" b.block.height (T.unpack (blockHashToHex b.block.hash))
      Nothing -> "none"
    sameTip h = case chainTip m.best of
      Just b | b.block.hash == h -> " (the same as bestChain)"
      _ -> " (bestChain differs)"

-------------------------------------------------------------------------------
-- The state of the hash at a height
-------------------------------------------------------------------------------

-- | The running hash of the coin set after a block of the main chain: what
-- a range starts from and what it ends with, kept in a small file so that
-- the next range continues from it.
data HashState = HashState
  { network :: !String,
    height :: !BlockHeight,
    block :: !BlockHash,
    hash :: !UtxoHash
  }
  deriving (Eq, Show)

-- | The state after the first block: the empty set, since the coinbase of
-- the genesis block is not in the set of the node ('utxoDelta' gives
-- nothing for height 0).
genesisState :: Network -> HashState
genesisState net =
  HashState
    { network = net.name,
      height = 0,
      block = headerHash net.genesisHeader,
      hash = emptyUtxoHash net
    }

-- | The text of a state: one field a line, the commitment to compare with
-- the node, and the state itself in hex (its 'Serial' form).
hashStateText :: HashState -> Text
hashStateText s =
  T.unlines
    [ "network " <> T.pack s.network,
      "height " <> T.pack (show s.height),
      "block " <> blockHashToHex s.block,
      "commitment " <> commitmentToHex (utxoCommitment s.hash),
      "state " <> encodeHex (runPutS (serialize s.hash))
    ]

-- | Write a state to a file.
writeHashState :: FilePath -> HashState -> IO ()
writeHashState path s = B.writeFile path (encodeUtf8 (hashStateText s))

-- | Read a state that 'writeHashState' wrote.
readHashState :: FilePath -> IO HashState
readHashState path = do
  text <- decodeUtf8 <$> B.readFile path
  let fields = [(k, T.strip v) | l <- T.lines text, let (k, v) = T.breakOn " " l, not (T.null k)]
      field k = maybe (fail ("no " <> T.unpack k <> " in " <> path)) pure (lookup k fields)
  network <- T.unpack <$> field "network"
  height <- maybe (fail "bad height") pure . readMaybe' . T.unpack =<< field "height"
  block <- maybe (fail "bad block hash") pure . hexToBlockHash =<< field "block"
  bytes <- maybe (fail "bad state hex") pure . decodeHex =<< field "state"
  hash <- either fail pure (runGetS deserialize bytes)
  pure HashState {network, height, block, hash}
  where
    readMaybe' s = case reads s of
      [(v, "")] -> Just v
      _ -> Nothing

-------------------------------------------------------------------------------
-- The hash of a range
-------------------------------------------------------------------------------

-- | What a range of blocks held, and the change it makes to the coin set.
-- Tallies of parts of the range add up with '<>', in any order.
data Tally = Tally
  { blocks :: !Int,
    txs :: !Int,
    -- | the inputs of the transactions but the coinbases
    inputs :: !Int,
    outputs :: !Int,
    -- | the coins made and left in the set, and the coins of earlier
    -- blocks spent (t'CoinChanges')
    created :: !Int,
    spent :: !Int,
    -- | the bytes of the blocks and of their undo data
    bytes :: !Int,
    -- | the blocks of BIP 30 met: the two whose coinbases were repeated,
    -- and the two that repeated them
    bip30 :: ![BlockHeight],
    -- | the blocks whose undo data has coins without a height (written
    -- before Bitcoin Core 0.15): they cannot be hashed
    oldFormat :: ![BlockHeight],
    -- | the blocks that could not be read or checked, and why
    failures :: ![(BlockHeight, String)],
    delta :: !UtxoDelta
  }

instance Semigroup Tally where
  a <> b =
    Tally
      { blocks = a.blocks + b.blocks,
        txs = a.txs + b.txs,
        inputs = a.inputs + b.inputs,
        outputs = a.outputs + b.outputs,
        created = a.created + b.created,
        spent = a.spent + b.spent,
        bytes = a.bytes + b.bytes,
        bip30 = a.bip30 <> b.bip30,
        oldFormat = a.oldFormat <> b.oldFormat,
        failures = a.failures <> b.failures,
        delta = a.delta <> b.delta
      }

instance Monoid Tally where
  mempty = Tally 0 0 0 0 0 0 0 [] [] [] mempty

-- | The tally of a block that failed.
failed :: BlockHeight -> String -> Tally
failed height why = mempty {failures = [(height, why)]}

-- | Hash the blocks of the main chain of heights above the height of the
-- start and up to a height, from the state at the start, on this many
-- threads (one block file at a time for each). The progress goes to the
-- action given, a line for each block file done. Gives the tally of the
-- range, the state at its end ('Left' when a block failed: the state
-- would mean nothing), and the seconds it took.
hashRange ::
  Folder ->
  Mapped ->
  HashState ->
  BlockHeight ->
  Int ->
  (String -> IO ()) ->
  IO (Tally, Either String HashState, Double)
hashRange folder m start to jobs progress = do
  let net = folder.net
  unless (start.network == net.name) $
    fail ("the start is a state of " <> start.network <> ", not of " <> net.name)
  unless (start.height < to) (fail "the end of the range must be above its start")
  case chainBlock m.chain start.height of
    Just b | b.block.hash == start.block -> pure ()
    _ -> fail "the block of the start is not the block of its height in the main chain of the files"
  endBlock <-
    maybe (fail "the main chain of the files does not reach the end of the range") pure (chainBlock m.chain to)
  let work =
        [ (file, inRange)
        | (file, heights) <- chainByFile m.chain,
          let inRange = filter (\h -> h > start.height && h <= to) (VU.toList heights),
          not (null inRange)
        ]
      total = sum (map (length . snd) work)
      doubts = Map.fromListWith (<>) [(b, d.records) | d <- m.pairing.doubts, b <- d.blocks]
  queue <- newIORef work
  done <- newIORef (0 :: Int)
  lock <- newMVar ()
  t0 <- getMonotonicTime
  results <- replicateM (max 1 jobs) $ do
    result <- newEmptyMVar
    _ <- forkFinally (worker queue done lock total t0 doubts) (putMVar result)
    pure result
  tallies <- forM results $ \r -> takeMVar r >>= either throwIO pure
  t1 <- getMonotonicTime
  let tally = mconcat tallies
      end = case (tally.failures, tally.oldFormat) of
        ([], []) -> case applyDelta tally.delta start.hash of
          Just h -> Right HashState {network = net.name, height = to, block = endBlock.block.hash, hash = h}
          Nothing -> Left "the change of the range is not of the kind of the start"
        _ -> Left "blocks failed: no state at the end"
  pure (tally, end, t1 - t0)
  where
    worker ::
      IORef [(Int, [BlockHeight])] ->
      IORef Int ->
      MVar () ->
      Int ->
      Double ->
      Map.Map BlockHash [Place] ->
      IO Tally
    worker queue done lock total t0 doubts = go mempty
      where
        go !acc = do
          next <- atomicModifyIORef' queue (\case [] -> ([], Nothing); w : ws -> (ws, Just w))
          case next of
            Nothing -> pure acc
            Just (file, heights) -> do
              t <- oneFile folder m doubts file heights
              n <- atomicModifyIORef' done (\k -> (k + length heights, k + length heights))
              now <- getMonotonicTime
              withMVar lock $ \_ ->
                progress $
                  printf "file %d: %d blocks; %d of %d done, %.0f s" file (length heights) n total (now - t0)
              go (acc <> t)

-- | The tally of the blocks of one block file, each read with its undo
-- record from the undo file of the same number.
oneFile :: Folder -> Mapped -> Map.Map BlockHash [Place] -> Int -> [BlockHeight] -> IO Tally
oneFile folder m doubts file heights =
  withNodeFile folder "blk" file $ \blk ->
    withNodeFile folder "rev" file $ \rev ->
      foldM (\acc h -> (acc <>) <$> oneBlock folder m doubts blk rev h) mempty heights

-- | The tally of one block: read it and its undo record (another record
-- of its doubt when the files gave one, see
-- "Haskoin.Validation.NodeFiles.ChainMap"), check them together, and hash
-- its change to the coin set.
oneBlock :: Folder -> Mapped -> Map.Map BlockHash [Place] -> File IO -> File IO -> BlockHeight -> IO Tally
oneBlock folder m doubts blk rev height = case chainBlock m.chain height of
  Nothing -> pure (failed height "not in the map")
  Just cb -> do
    found <- readBlock folder.key blk cb.block.place cb.block.hash
    case found of
      Left e -> pure (failed height e)
      Right block -> do
        let others = filter ((/= cb.undo) . Just) (Map.findWithDefault [] cb.block.hash doubts)
        tryPlaces cb block (maybe [] pure cb.undo <> others) Nothing
  where
    net = folder.net
    tryPlaces :: ChainBlock -> Block -> [Place] -> Maybe Tally -> IO Tally
    tryPlaces _ _ [] lastError = pure (fromMaybe (failed height "no undo record") lastError)
    tryPlaces cb block (p : ps) _ = do
      undo <- readUndo folder.key rev p cb.block.header.prev
      case undo of
        Left e -> tryPlaces cb block ps (Just (failed height e))
        Right bytes -> case decodeUndo net bytes >>= blockUndoChanges net height block of
          Left (HeightUnknown _ _) -> pure mempty {oldFormat = [height]}
          Left e -> tryPlaces cb block ps (Just (failed height (show e)))
          Right changes -> do
            -- forced here, so that the hashing is done by this thread
            d <- evaluate (force (utxoDelta net height cb.block.hash changes))
            let nonCoinbase = drop 1 block.txs
            pure
              Tally
                { blocks = 1,
                  txs = length block.txs,
                  inputs = sum (map (\t -> length t.inputs) nonCoinbase),
                  outputs = sum (map (\t -> length t.outputs) block.txs),
                  created = length changes.created,
                  spent = length changes.spent,
                  bytes = cb.block.place.size + p.size,
                  bip30 = [height | isBip30Unspendable height cb.block.hash || isRepeat cb.block.hash],
                  oldFormat = [],
                  failures = [],
                  delta = d
                }
    -- the blocks whose coinbases repeated those of 91812 and 91722
    isRepeat h =
      (height == 91842 && Just h == hexToBlockHash repeat91842)
        || (height == 91880 && Just h == hexToBlockHash repeat91880)
    repeat91842 = "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec"
    repeat91880 = "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721"

-- | The report of a range: the counts, the throughput, the commitment at
-- the end and whether it is the one the node gave.
hashReport :: HashState -> BlockHeight -> Tally -> Either String HashState -> Double -> Maybe Text -> [String]
hashReport start to t end seconds expected =
  [ printf "range: heights %d to %d (from the state after block %d)" (start.height + 1) to start.height,
    printf "blocks: %d, transactions: %d, inputs: %d, outputs: %d" t.blocks t.txs t.inputs t.outputs,
    printf "coins created: %d, spent: %d, spent in their own block: %d" t.created t.spent inBlock,
    printf "outputs that are no coin (unspendable): %d" (t.outputs - t.created - inBlock),
    "BIP 30 blocks met: " <> show (sortOn id t.bip30),
    printf "old-format undo records (no height): %d %s" (length t.oldFormat) (show (take 10 (sortOn id t.oldFormat))),
    printf "failures: %d" (length t.failures)
  ]
    <> [printf "  block %d: %s" h why | (h, why) <- take 20 (sortOn fst t.failures)]
    <> [ printf
           "seconds: %.1f; blocks/s: %.1f; MB/s: %.1f (%.1f MB); coins/s: %.0f"
           seconds
           (rate t.blocks)
           (mb / max 1e-9 seconds)
           mb
           (rate (t.created + t.spent))
       ]
    <> case end of
      Left why -> ["no commitment: " <> why]
      Right s ->
        let value = commitmentToHex (utxoCommitment s.hash)
         in [ "commitment at " <> show to <> ": " <> T.unpack value,
              "block at " <> show to <> ": " <> T.unpack (blockHashToHex s.block)
            ]
              <> case expected of
                Nothing -> []
                Just e
                  | T.toLower e == value -> ["node's value: " <> T.unpack e <> " EQUAL"]
                  | otherwise -> ["node's value: " <> T.unpack e <> " DIFFERENT"]
  where
    inBlock = t.inputs - t.spent
    rate :: Int -> Double
    rate n = fromIntegral n / max 1e-9 seconds
    mb = fromIntegral t.bytes / 1e6 :: Double

-------------------------------------------------------------------------------
-- Measures
-------------------------------------------------------------------------------

-- | The peak memory of the process: the most the runtime held (with
-- @+RTS -T@), and the peak resident set of Linux (@VmHWM@).
peakMemory :: IO String
peakMemory = do
  enabled <- getRTSStatsEnabled
  rts <-
    if enabled
      then (\s -> printf "runtime %.0f MB" (fromIntegral s.max_mem_in_use_bytes / 1e6 :: Double)) <$> getRTSStats
      else pure "runtime: no statistics (+RTS -T)"
  status <- doesFileExist "/proc/self/status"
  hwm <-
    if status
      then do
        text <- decodeUtf8 <$> B.readFile "/proc/self/status"
        pure
          ( concat
              [ "; resident peak " <> T.unpack (T.strip v)
              | l <- T.lines text,
                Just v <- [T.stripPrefix "VmHWM:" l]
              ]
          )
      else pure ""
  pure (rts <> hwm)
