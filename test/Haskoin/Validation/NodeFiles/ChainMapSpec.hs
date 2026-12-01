{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The map of the chain ("Haskoin.Validation.NodeFiles.ChainMap") on the
-- files of a regtest node of Bitcoin Core 32.1 (@data\/regtest@, see its
-- README), against the chain that the node gives in @chain.json@, the
-- blocks it left in @stale.json@, and the places of @files.json@. Ported
-- from the spec of haskoin-indexer.
module Haskoin.Validation.NodeFiles.ChainMapSpec
  ( spec,

    -- * The regtest data, for the other specs of the node files
    loadBlockRecords,
    loadAllUndoRecords,

    -- * The files of a node in Podman, for the @SnapshotSpec@ of each chain
    chainOfFiles,
    mapMatchesNode,
  )
where

import Control.DeepSeq (force)
import Control.Exception (evaluate)
import Control.Monad (forM, forM_)
import Data.Aeson (FromJSON (..), eitherDecodeFileStrict, withObject, (.:), (.:?))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Functor.Identity (Identity (..))
import Data.List (sort)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, mapMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Vector.Unboxed qualified as VU
import Data.Word (Word32)
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Block.Common (Block (..), BlockHash, BlockHeader (..), blockHashToHex, headerHash, hexToBlockHash)
import Haskoin.Network.Constants (btc, btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Util (encodeHex)
import Haskoin.Validation.Common (CoinChanges)
import Haskoin.Validation.NodeFiles
import Haskoin.Validation.NodeFiles.BlockTable (blockTable)
import Haskoin.Validation.NodeFiles.ChainMap
import System.Timeout (timeout)
import Test.Hspec
import Text.Printf (printf)

spec :: Spec
spec = do
  linkSpec
  orderSpec
  checksumSpec
  replaceSpec
  bestSpec
  chainToSpec

-------------------------------------------------------------------------------
-- The regtest data
-------------------------------------------------------------------------------

-- | A block as the node describes it.
data NodeBlock = NodeBlock
  { height :: !Int,
    hash :: !Text,
    header :: !Text,
    txCount :: !Int
  }

instance FromJSON NodeBlock where
  parseJSON = withObject "block" $ \o ->
    NodeBlock <$> o .: "height" <*> o .: "hash" <*> o .: "header" <*> o .: "tx_count"

-- | Where the blocks and undo records are, from @files.json@.
newtype Placed = Placed [(Text, [(Int, Int, Text)], [(Int, Int, Text)])]

instance FromJSON Placed where
  parseJSON = withObject "files" $ \o -> do
    blockFiles <- o .: "block_files"
    undoFiles <- o .: "undo_files"
    let entry name x = (,,) <$> x .: "offset" <*> x .: "size" <*> x .: name
    blocks <- forM blockFiles $ \f -> f .: "blocks" >>= mapM (entry "hash")
    undos <- forM undoFiles $ \f -> f .: "records" >>= mapM (entry "block")
    key <- fromMaybe "" <$> o .:? "xor_key"
    pure (Placed [(key, b, u) | (b, u) <- zip blocks (undos <> repeat [])])

folder :: FilePath
folder = "data/regtest/"

loadJson :: (FromJSON a) => FilePath -> IO a
loadJson name = either fail pure =<< eitherDecodeFileStrict (folder <> name)

loadChain :: IO [NodeBlock]
loadChain = loadJson "chain.json"

loadStale :: IO [NodeBlock]
loadStale = loadJson "stale.json"

loadKey :: IO XorKey
loadKey = either fail pure . xorKey =<< B.readFile (folder <> "blocks/xor.dat")

magic :: IO Word32
magic = maybe (fail "no disk magic") pure (diskMagic btcRegTest)

-- | The blocks of the regtest block file with this number, 0 to 4, as its
-- walk gives them.
loadBlockRecords :: Int -> IO [BlockRecord]
loadBlockRecords number = do
  key <- loadKey
  m <- magic
  bytes <- B.readFile (printf "%sblocks/blk%05d.dat" folder number)
  either (fail . show) (pure . (.records)) (runIdentity (blockRecords m key number 0 (bytesFile bytes)))

-- | The blocks of the five block files.
loadAllBlockRecords :: IO [BlockRecord]
loadAllBlockRecords = concat <$> forM [0 .. 4] loadBlockRecords

-- | The records of each of the five undo files, each with its undo data
-- and checksum, unmasked.
loadAllUndoRecords :: IO [[(UndoRecord, ByteString)]]
loadAllUndoRecords = do
  key <- loadKey
  m <- magic
  forM [0 .. 4 :: Int] $ \number -> do
    masked <- B.readFile (printf "%sblocks/rev%05d.dat" folder number)
    walk <- either (fail . show) pure (runIdentity (undoRecords m key number 0 (bytesFile masked)))
    let stored :: UndoRecord -> ByteString
        stored r = unmask key r.place.offset (B.take (r.place.size + 32) (B.drop r.place.offset masked))
    pure [(r, stored r) | r <- walk.records]

-- | The undo records of one file.
undoOf :: [[(UndoRecord, ByteString)]] -> Int -> [(UndoRecord, ByteString)]
undoOf undo number = concat (take 1 (drop number undo))

-- | The tree of the blocks of the five block files.
loadTree :: IO BlockTree
loadTree = either (fail . show) pure . linkBlocks btcRegTest . blockTable =<< loadAllBlockRecords

-- | The pairing of each of the five files by the checksums, as one.
loadPairing :: IO Pairing
loadPairing = do
  tree <- loadTree
  undo <- loadAllUndoRecords
  pure (mconcat [pairByChecksum (blocksOfFile tree n) records | (n, records) <- zip [0 ..] undo])

loadChainMap :: IO ChainMap
loadChainMap = bestChain <$> loadTree <*> loadPairing

-- | The place of each of the 250 blocks, by its hash, from @files.json@.
loadPlacedBlocks :: IO (Map BlockHash Place)
loadPlacedBlocks = do
  Placed files <- loadJson "files.json"
  pure (Map.fromList [(hashOf h, Place n o s) | (n, (_, bs, _)) <- zip [0 ..] files, (o, s, h) <- bs])

-- | The place of the undo data of each of the 246 blocks that have some.
loadPlacedUndo :: IO (Map BlockHash Place)
loadPlacedUndo = do
  Placed files <- loadJson "files.json"
  pure (Map.fromList [(hashOf h, Place n o s) | (n, (_, _, us)) <- zip [0 ..] files, (o, s, h) <- us])

-- | A block hash from its hex; a test with a wrong literal fails on it.
hashOf :: Text -> BlockHash
hashOf t = fromMaybe (headerHash btcRegTest.genesisHeader) (hexToBlockHash t)

blockOf :: BlockTree -> Text -> IO LinkedBlock
blockOf tree h = maybe (fail ("no block " <> show h)) pure (findBlock (hashOf h) tree)

undoByHash :: BlockTree -> Pairing -> Map BlockHash Place
undoByHash tree pairing =
  Map.fromList [(b.hash, p) | b <- linkedBlocks tree, Just p <- [undoPlace pairing.undo b]]

paired :: BlockTree -> Pairing -> (Map BlockHash Place, [Doubt], [Place])
paired tree pairing = (undoByHash tree pairing, pairing.doubts, pairing.unmatched)

hashesAt :: [Int] -> IO [Text]
hashesAt heights = do
  chainMap <- loadChainMap
  pure [maybe "" (blockHashToHex . (.block.hash)) (chainBlock chainMap (fromIntegral h)) | h <- heights]

-- The blocks of the reorganisations, from the README of the data
block40, stale40, stale41, stale50, stale51, block210, stale210, stale212, block240, block131 :: Text
block40 = "3eb9d366b6260602a3b1ee388dcefa6462b154576f2534e47438e227af7223b2"
stale40 = "2f1043c4ef8bb764e93c9d9c3c64feb6dc4385d20e131d95a0d3d4369503b788"
stale41 = "1c8e5d6979a7ea0ace7a5654e0e53a4f256c65b2516c19e4d878b75b64d338b4"
stale50 = "652400bb5650d738a99283a0a34bff664ea5eecf649f06c37813062e9dd021f8"
stale51 = "31d65a0809d3d52919ed3bf7de7db36076b75b9570e33c3f6775e7890b585923"
block210 = "19d8e4857c950efbddb7e9cd95f09baf53fcbcda2983f73547798d315817b6a7"
stale210 = "3ae79920d50f053cf17d50f470c19766566c2c727a8e5387c90b5a575693add1"
stale212 = "764f4ff621139d46e848709e36aa5b57330904d2cdc659ebf3f29f36cc3b96ef"
block240 = "612cbab6a6daba43b63cd2e85eedb12afb4521941ea8a4131f6308b7136ffeb0"
block131 = "2ebc434c515e8ca944f1366fc3d2380724f63d2a396bfaaf96a7668a36ecd9c2"

-------------------------------------------------------------------------------
-- The files of a node in Podman
-------------------------------------------------------------------------------

-- | The number of a block or undo file from its name: 12 for
-- @blk00012.dat@ with the prefix @blk@.
numberOf :: String -> String -> Maybe Int
numberOf prefix name = case (take 3 name, reads (take 5 (drop 3 name)), drop 8 name) of
  (p, [(n, "")], ".dat") | p == prefix -> Just n
  _ -> Nothing

-- | The map of the chain of the files of a node, by name (@blk00000.dat@,
-- @rev00000.dat@, ...), as a program builds it: the tables of the block
-- files, then each undo file paired by order, or by checksum when the
-- order does not decide. Then 'bestChain', which needs nothing from the
-- node.
chainOfFiles :: Network -> XorKey -> Map String ByteString -> IO (BlockTree, Pairing, ChainMap)
chainOfFiles net key files = do
  m <- maybe (fail "no disk magic") pure (diskMagic net)
  tables <- forM [(n, b) | (name, b) <- Map.toList files, Just n <- [numberOf "blk" name]] $ \(n, bytes) ->
    either (fail . show) (pure . blockTable . (.records)) (runIdentity (blockRecords m key n 0 (bytesFile bytes)))
  tree <- either (fail . describeMapError) pure (linkBlocks net (mconcat tables))
  pairings <- forM [(n, b) | (name, b) <- Map.toList files, Just n <- [numberOf "rev" name]] $ \(n, bytes) -> do
    walk <- either (fail . show) pure (runIdentity (undoRecords m key n 0 (bytesFile bytes)))
    let stored :: UndoRecord -> ByteString
        stored r = unmask key r.place.offset (B.take (r.place.size + 32) (B.drop r.place.offset bytes))
    pure $ case pairByOrder tree (blocksOfFile tree n) walk.records of
      Just p -> p
      Nothing -> pairByChecksum (blocksOfFile tree n) [(r, stored r) | r <- walk.records]
  let pairing = mconcat pairings
  pure (tree, pairing, bestChain tree pairing)

-- | The map of the files of a node against the node's own chain (its
-- blocks by height, from @getblock@, and the t'CoinChanges' of the replay
-- of each by 'Haskoin.Validation.processBlock'): the same blocks, at
-- least one stale block, the same chain from the node's best block with
-- 'chainTo', no doubt and no record without a block, and for each block
-- but the first an undo record at the place the map gives that reads,
-- checks against the parent, and gives the changes of the replay.
mapMatchesNode ::
  Network -> XorKey -> Map String ByteString -> [(Word32, Block)] -> Map Word32 CoinChanges -> Expectation
mapMatchesNode net key files blocks changes = do
  (tree, pairing, chainMap) <- chainOfFiles net key files
  let ours = [(fromIntegral b.block.height, b.block.hash) | b <- chainBlocks chainMap]
      theirs = [(h, headerHash b.header) | (h, b) <- blocks]
  (length ours, ours == theirs) `shouldBe` (length theirs, True)
  null (staleBlocks chainMap) `shouldBe` False
  (pairing.doubts, pairing.unmatched) `shouldBe` ([], [])
  case reverse theirs of
    (_, tip) : _ -> do
      let hashes c = [b.block.hash | b <- chainBlocks c]
      fmap hashes (chainTo tip tree pairing) `shouldBe` Right (hashes chainMap)
    [] -> expectationFailure "no block"
  forM_ (zip (drop 1 (chainBlocks chainMap)) (drop 1 blocks)) $ \(cb, (h, b)) -> do
    let name = printf "rev%05d.dat" cb.block.place.file
        file = bytesFile (fromMaybe B.empty (Map.lookup name files))
    found <- case cb.undo of
      Nothing -> pure (Left "no undo record")
      Just place -> do
        checked <- readUndo key file place b.header.prev
        pure $ do
          undo <- checked
          coins <- either (Left . show) Right (decodeUndo net undo)
          either (Left . show) Right (blockUndoChanges net h b coins)
    (h, fmap (Just . (== Map.lookup h changes) . Just) found) `shouldBe` (h, Right (Just True))

-------------------------------------------------------------------------------
-- Tests
-------------------------------------------------------------------------------

linkSpec :: Spec
linkSpec = describe "linkBlocks" $ do
  it "links the 250 blocks of the five block files: 241 of the main chain and 9 stale" $ do
    tree <- loadTree
    (linkedCount tree, length (unlinked tree), length (duplicates tree)) `shouldBe` (250, 0, 0)
  it "gives each block the height that the node gives" $ do
    tree <- loadTree
    described <- (<>) <$> loadChain <*> loadStale
    Map.fromList [(blockHashToHex b.hash, fromIntegral b.height :: Int) | b <- linkedBlocks tree]
      `shouldBe` Map.fromList [(b.hash, b.height) | b <- described]
  it "starts at the first block of regtest, at height 0" $ do
    tree <- loadTree
    fmap (\b -> (blockHashToHex b.hash, b.height, b.place)) (firstBlock tree)
      `shouldBe` Just ("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206", 0, Place 0 8 285)
  it "refuses files without the first block of the network" $ do
    records <- loadAllBlockRecords
    fmap (const ()) (linkBlocks btcRegTest (blockTable (drop 1 records))) `shouldBe` Left NoFirstBlock
  it "refuses the files of another network" $ do
    records <- loadAllBlockRecords
    fmap (const ()) (linkBlocks btc (blockTable records)) `shouldBe` Left NoFirstBlock
  it "gives no height to a block whose parent is missing, nor to the blocks after it" $ do
    records <- loadAllBlockRecords
    chain <- loadChain
    let block100 = [b.header | b <- chain, b.height == 100]
        kept = [r | r <- records, encodeHex (runPutS (serialize r.header)) `notElem` block100]
    tree <- either (fail . show) pure (linkBlocks btcRegTest (blockTable kept))
    -- Linked: heights 0 to 99 and the 4 stale blocks of heights 40 to 51.
    -- Not linked: heights 101 to 240 and the 5 stale blocks of heights 205
    -- to 212.
    (length block100, linkedCount tree, length (unlinked tree)) `shouldBe` (1, 104, 145)
  it "keeps the first place of a block that is in the files twice" $ do
    records <- loadAllBlockRecords
    case reverse records of
      original : _ -> do
        -- Block 240, the last of blk00004.dat, once more in a later file
        let copy = BlockRecord (Place 5 8 252) original.header original.txCount
        tree <- either (fail . show) pure (linkBlocks btcRegTest (blockTable (copy : records)))
        map (.place) (duplicates tree) `shouldBe` [copy.place]
        b <- blockOf tree block240
        b.place `shouldBe` Place 4 3174 252
      [] -> expectationFailure "no record"

orderSpec :: Spec
orderSpec = describe "pairByOrder" $ do
  it "pairs the 21 records of rev00002.dat with blocks 128 to 130 and 132 to 149, though block 130 came first" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    placed <- loadPlacedUndo
    fmap (undoByHash tree) (pairByOrder tree (blocksOfFile tree 2) (map fst (undoOf undo 2)))
      `shouldBe` Just (Map.filter ((== 2) . (.file)) placed)
  it "pairs the record of rev00001.dat with block 131, which came before blocks 128 to 130" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    fmap (undoByHash tree) (pairByOrder tree (blocksOfFile tree 1) (map fst (undoOf undo 1)))
      `shouldBe` Just (Map.singleton (hashOf block131) (Place 1 8 7649))
  it "pairs the lowest blocks when the node has not connected the others yet" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    chain <- loadChain
    -- The first 5 records of rev00002.dat, and blocks 128, 129, 130, 132
    -- and 133: block 131 is in another file
    case pairByOrder tree (blocksOfFile tree 2) (take 5 (map fst (undoOf undo 2))) of
      Just pairing ->
        sort (map blockHashToHex (Map.keys (undoByHash tree pairing)))
          `shouldBe` sort [b.hash | b <- chain, b.height `elem` [128, 129, 130, 132, 133]]
      Nothing -> expectationFailure "no pairing"
  it "does not decide for blk00000.dat and blk00003.dat, which hold blocks of two branches" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    forM_ [0, 3] $ \n ->
      fmap (const ()) (pairByOrder tree (blocksOfFile tree n) (map fst (undoOf undo n))) `shouldBe` Nothing
  it "does not decide when a record has not the count of entries of its block" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    -- Without the record of block 128, which has one entry, the first
    -- record is the one of block 129, which has none
    fmap (const ()) (pairByOrder tree (blocksOfFile tree 2) (drop 1 (map fst (undoOf undo 2)))) `shouldBe` Nothing
  it "does not decide when the undo file has more records than the block file has blocks" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    -- blk00004.dat has 13 blocks and rev00002.dat has 21 records
    fmap (const ()) (pairByOrder tree (blocksOfFile tree 4) (drop 1 (map fst (undoOf undo 2)))) `shouldBe` Nothing
  it "pairs nothing when the undo file has no record" $ do
    tree <- loadTree
    fmap (paired tree) (pairByOrder tree (blocksOfFile tree 0) []) `shouldBe` Just (Map.empty, [], [])

checksumSpec :: Spec
checksumSpec = describe "pairByChecksum" $ do
  it "gives each of the 246 records of the five files to the block that files.json gives it to" $ do
    tree <- loadTree
    undo <- undoByHash tree <$> loadPairing
    placed <- loadPlacedUndo
    Map.size placed `shouldBe` 246
    Map.intersectionWith (,) undo placed `shouldBe` Map.map (\p -> (p, p)) placed
  it "gives block 40 and stale block 40 one each of their two records, which are the same bytes" $ do
    tree <- loadTree
    undo <- undoByHash tree <$> loadPairing
    map ((undo Map.!?) . hashOf) [block40, stale40] `shouldBe` [Just (Place 0 1607 1), Just (Place 0 1648 1)]
  it "gives stale block 210 and block 210 one each of their two records, which are the same bytes" $ do
    tree <- loadTree
    undo <- undoByHash tree <$> loadPairing
    map ((undo Map.!?) . hashOf) [stale210, block210] `shouldBe` [Just (Place 3 10049 27), Just (Place 3 10116 27)]
  it "gives no record to stale blocks 51 and 212, which the node never connected" $ do
    tree <- loadTree
    undo <- undoByHash tree <$> loadPairing
    map ((undo Map.!?) . hashOf) [stale51, stale212] `shouldBe` [Nothing, Nothing]
  it "gives stale block 50, never connected, the record of block 50: same parent, a coinbase only" $ do
    tree <- loadTree
    undo <- undoByHash tree <$> loadPairing
    chain <- loadChain
    map ((undo Map.!?) . hashOf) ([b.hash | b <- chain, b.height == 50] <> [stale50])
      `shouldBe` [Just (Place 0 2099 1), Just (Place 0 2099 1)]
  it "leaves no doubt and no record without a block in the regtest files" $ do
    pairing <- loadPairing
    (pairing.doubts, pairing.unmatched) `shouldBe` ([], [])
  it "reports as a doubt two blocks with the same parent and count of transactions whose records differ" $ do
    tree <- loadTree
    -- Stale block 210 and block 210 have 2 transactions each and the same
    -- parent. Two made-up records of 26 bytes that differ, each with the
    -- checksum of that parent.
    s210 <- blockOf tree stale210
    b210 <- blockOf tree block210
    let parent = b210.header.prev
        record offset undo = (UndoRecord (Place 3 offset (B.length undo)) 1, undo <> sumOf parent undo)
    paired tree (pairByChecksum [s210, b210] [record 100 (B.replicate 26 0xaa), record 200 (B.replicate 26 0xbb)])
      `shouldBe` ( Map.fromList [(hashOf stale210, Place 3 100 26), (hashOf block210, Place 3 200 26)],
                   [Doubt [hashOf stale210, hashOf block210] [Place 3 100 26, Place 3 200 26]],
                   []
                 )
  it "reports a record that fits no block of the file" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    -- The one block of blk00001.dat, and the first record of rev00002.dat
    -- with the record of that block
    paired tree (pairByChecksum (blocksOfFile tree 1) (take 1 (undoOf undo 2) <> undoOf undo 1))
      `shouldBe` (Map.singleton (hashOf block131) (Place 1 8 7649), [], [Place 2 8 26])
  it "reports a record with one changed bit, and leaves its block without a record" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    case undoOf undo 1 of
      [(record, stored)] -> do
        let changed = B.map (+ 1) (B.take 1 stored) <> B.drop 1 stored
        paired tree (pairByChecksum (blocksOfFile tree 1) [(record, changed)])
          `shouldBe` (Map.empty, [], [Place 1 8 7649])
      _ -> expectationFailure "not one record"
  it "reports the record of a block with a coinbase only whose parent is no block of the file" $ do
    let (blocks, records) = madeUpFile 3 []
        -- The byte 00 with the checksum of a parent that the file has not
        stray = (UndoRecord (Place 0 500 1) 0, B.singleton 0 <> sumOf (hashOf stale212) (B.singleton 0))
    tree <- either (fail . show) pure (linkBlocks btcRegTest (blockTable blocks))
    let pairing = pairByChecksum (blocksOfFile tree 0) (stray : records)
    -- Records 1 to 3 of the file are at offsets 8, 8 + 41 = 49 and
    -- 8 + 2 × 41 = 90
    [(b.height, p) | b <- linkedBlocks tree, Just p <- [undoPlace pairing.undo b]]
      `shouldBe` [(1, Place 0 8 1), (2, Place 0 49 1), (3, Place 0 90 1)]
    (pairing.doubts, pairing.unmatched) `shouldBe` ([], [Place 0 500 1])
  it "pairs 100,000 made-up blocks with a coinbase only, and 3 rivals never connected, within a minute" $ do
    let (blocks, records) = madeUpFile 100000 [25000, 50000, 75000]
    tree <- either (fail . show) pure (linkBlocks btcRegTest (blockTable blocks))
    -- A step that grows with the square of the count of blocks took two
    -- minutes in haskoin-indexer, with optimisation. The right one takes
    -- seconds.
    found <- timeout 60000000 (evaluate (force (pairByChecksum (blocksOfFile tree 0) records)))
    case found of
      Nothing -> expectationFailure "over a minute"
      Just pairing -> do
        (pairing.doubts, pairing.unmatched) `shouldBe` ([], [])
        let given = [(b.height, p) | b <- linkedBlocks tree, Just p <- [undoPlace pairing.undo b]]
        -- The record of the block of height k is record k of the file, at
        -- offset 8 + 41 × (k − 1), and a rival has the height of its
        -- sibling.
        length given `shouldBe` 100003
        [x | x@(h, p) <- given, p /= Place 0 (8 + 41 * (fromIntegral h - 1)) 1] `shouldBe` []
        [x | x@(h, _) <- given, h `elem` [1, 50000, 100000]]
          `shouldBe` [ (1, Place 0 8 1),
                       (50000, Place 0 2049967 1),
                       (50000, Place 0 2049967 1),
                       (100000, Place 0 4099967 1)
                     ]

replaceSpec :: Spec
replaceSpec = describe "replacePairing" $
  it "puts the new pairing of a file in the place of the old one, and keeps the other files" $ do
    tree <- loadTree
    b40 <- blockOf tree block40
    s40 <- blockOf tree stale40
    b210 <- blockOf tree block210
    let old =
          Pairing
            (undoPlaces [(b40, Place 0 10 1), (s40, Place 1 20 1)])
            [Doubt [hashOf stale40] [Place 1 20 1]]
            [Place 0 30 1, Place 1 40 1]
        new = Pairing (undoPlaces [(b210, Place 1 50 1)]) [] [Place 1 60 1]
    paired tree (replacePairing 1 new old)
      `shouldBe` ( Map.fromList [(hashOf block40, Place 0 10 1), (hashOf block210, Place 1 50 1)],
                   [],
                   [Place 1 60 1, Place 0 30 1]
                 )

bestSpec :: Spec
bestSpec = describe "bestChain" $ do
  it "gives the 241 blocks of chain.json, in height order, with their hash, header and count of transactions" $ do
    chainMap <- loadChainMap
    chain <- loadChain
    [ ( fromIntegral b.block.height,
        blockHashToHex b.block.hash,
        encodeHex (runPutS (serialize b.block.header)),
        b.block.txCount
      )
      | b <- chainBlocks chainMap
      ]
      `shouldBe` [(b.height, b.hash, b.header, b.txCount) | b <- chain]
  it "gives each block of the main chain the place that files.json has for it" $ do
    chainMap <- loadChainMap
    placed <- loadPlacedBlocks
    [Just b.block.place | b <- chainBlocks chainMap]
      `shouldBe` [placed Map.!? b.block.hash | b <- chainBlocks chainMap]
  it "gives each block of the main chain but the first the undo record that files.json has for it" $ do
    chainMap <- loadChainMap
    placed <- loadPlacedUndo
    [b.undo | b <- chainBlocks chainMap]
      `shouldBe` Nothing : [placed Map.!? b.block.hash | b <- drop 1 (chainBlocks chainMap)]
  it "ends at block 240" $ do
    chainMap <- loadChainMap
    (chainLength chainMap, fmap (\b -> (b.block.height, blockHashToHex b.block.hash)) (chainTip chainMap))
      `shouldBe` (241, Just (240, block240))
  it "gives the 9 blocks of stale.json as stale, and no block ahead of the best block" $ do
    chainMap <- loadChainMap
    stale <- loadStale
    length stale `shouldBe` 9
    sort [(fromIntegral b.height, blockHashToHex b.hash) | b <- staleBlocks chainMap]
      `shouldBe` sort [(b.height, b.hash) | b <- stale]
    length (aheadBlocks chainMap) `shouldBe` 0
  it "puts block 131 in blk00001.dat and blocks 128 to 130 after it in blk00002.dat, as they came" $ do
    chainMap <- loadChainMap
    [(b.block.place, b.undo) | b <- mapMaybe (chainBlock chainMap) [128 .. 131]]
      `shouldBe` [ (Place 2 51097 8740, Just (Place 2 8 26)),
                   (Place 2 50828 261, Just (Place 2 74 1)),
                   (Place 2 8 50812, Just (Place 2 115 13003)),
                   (Place 1 8 49350, Just (Place 1 8 7649))
                 ]
  it "gives the heights of the main chain by file, in the order of each file" $ do
    chainMap <- loadChainMap
    [(f, take 3 (VU.toList hs)) | (f, hs) <- chainByFile chainMap]
      `shouldBe` [(0, [0, 1, 2]), (1, [131]), (2, [130, 129, 128]), (3, [150, 151, 152]), (4, [228, 229, 230])]
  it "takes blocks 40 and 41 of the main chain, not the two rivals that replaced block 40 for a time" $
    hashesAt [40, 41] `shouldReturn` [block40, "4c572785906f1006aacb61dfea686cd5761fb6cd86c366e98cc8e80173f0362f"]
  it "takes blocks 205 to 207 that replaced three connected blocks" $
    hashesAt [205, 206, 207]
      `shouldReturn` [ "68c4b79e66e7c36f67e0c04c3b820d04819dded6b3a2e963e53d601a2fb9a157",
                       "1ce3f24ce4a3c68451f315a8ca12ad1767ead0c9463f5229807956a6f9257372",
                       "06b8cf5a791e175dcf6be22b644cd90289ccba9cac99a2d1cabbb3e617a33da0"
                     ]
  it "takes block 210 that replaced a connected block, and block 212 that a rival never replaced" $
    hashesAt [210, 212] `shouldReturn` [block210, "74a570f50fca2b0e27934072be5225af44a9e52bf7b76e5c454cb203e7f73385"]
  it "ends at block 127 when the node has connected the blocks of the first file only" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    let chainMap = bestChain tree (pairByChecksum (blocksOfFile tree 0) (undoOf undo 0))
    fmap (\b -> (b.block.height, blockHashToHex b.block.hash)) (chainTip chainMap)
      `shouldBe` Just (127, "649d7a86f77a1b73a21e530901d1d8efe9ec64bc65bab28a5263069222f7cda1")
    -- Ahead: blocks 128 to 240 and the 5 stale blocks above 127. Stale:
    -- the 4 stale blocks of heights 40 to 51.
    (length (aheadBlocks chainMap), length (staleBlocks chainMap)) `shouldBe` (118, 4)
  it "ends at the first block when the node has connected nothing" $ do
    tree <- loadTree
    let chainMap = bestChain tree mempty
    [(b.block.height, b.undo) | b <- chainBlocks chainMap] `shouldBe` [(0, Nothing)]
    (length (aheadBlocks chainMap), length (staleBlocks chainMap)) `shouldBe` (249, 0)
  it "takes, of two chains with the same work, the one whose last block is first in the files" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    -- The first 41 records of rev00000.dat: blocks 1 to 40, then stale
    -- block 40. Both blocks 40 have 40 blocks before them, and block 40 is
    -- before its rival in blk00000.dat.
    let chainMap = bestChain tree (pairByChecksum (blocksOfFile tree 0) (take 41 (undoOf undo 0)))
    fmap (blockHashToHex . (.block.hash)) (chainTip chainMap) `shouldBe` Just block40
  it "takes the chain with more work over a longer one" $ do
    -- Three blocks of the lowest work on the first block, and two of twice
    -- that work on it: the two win
    let genesis = btcRegTest.genesisHeader
        mk parent bits n = BlockHeader 1 (headerHash parent) zeroRoot (fromIntegral n) bits 0
        light = take 3 (tail' (iterate (\h -> mk h 0x207fffff (1 :: Int)) genesis))
        heavy = take 2 (tail' (iterate (\h -> mk h 0x203fffff (2 :: Int)) genesis))
        records = zipWith (\k h -> BlockRecord (Place 0 (8 + 100 * k) 90) h 1) [0 ..] (genesis : light <> heavy)
    tree <- either (fail . show) pure (linkBlocks btcRegTest (blockTable records))
    let records' = [(UndoRecord (Place 0 (1000 + k) 1) 0, emptyRecord h.prev) | (k, h) <- zip [0 ..] (light <> heavy)]
        undo = pairByChecksum (blocksOfFile tree 0) records'
        chainMap = bestChain tree undo
    fmap (\b -> (b.block.height, b.block.hash)) (chainTip chainMap)
      `shouldBe` fmap (\h -> (2, headerHash h)) (lastOf heavy)

chainToSpec :: Spec
chainToSpec = describe "chainTo" $ do
  it "gives for the hash of block 240 the chain that bestChain gives" $ do
    tree <- loadTree
    pairing <- loadPairing
    let hashes m = [(b.block.hash, b.undo) | b <- chainBlocks m]
    fmap hashes (chainTo (hashOf block240) tree pairing) `shouldBe` Right (hashes (bestChain tree pairing))
  it "gives for stale block 41 the chain that the node had for a time: 42 blocks, through stale block 40" $ do
    tree <- loadTree
    pairing <- loadPairing
    chainMap <- either (fail . show) pure (chainTo (hashOf stale41) tree pairing)
    chainLength chainMap `shouldBe` 42
    [(b.block.height, blockHashToHex b.block.hash, b.undo) | b <- drop 40 (chainBlocks chainMap)]
      `shouldBe` [(40, stale40, Just (Place 0 1648 1)), (41, stale41, Just (Place 0 1689 1))]
    -- Ahead of it, nothing. Stale: the 241 − 40 blocks of the main chain
    -- from height 40, and the 7 other stale blocks.
    (length (aheadBlocks chainMap), length (staleBlocks chainMap)) `shouldBe` (0, 208)
  it "refuses a best block that is not in the files" $ do
    tree <- loadTree
    pairing <- loadPairing
    let unknown = hashOf "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    fmap (const ()) (chainTo unknown tree pairing) `shouldBe` Left (UnknownTip unknown)
  it "describes a best block that is not in the files by its hash" $
    describeMapError (UnknownTip (hashOf block240))
      `shouldBe` unwords
        ["Block", T.unpack block240, "is not in the node's block files, or does not link to the first block."]
  it "refuses stale blocks 51 and 212 as best block, as the node never connected them" $ do
    tree <- loadTree
    pairing <- loadPairing
    forM_ [stale51, stale212] $ \stale ->
      fmap (const ()) (chainTo (hashOf stale) tree pairing) `shouldBe` Left (NoUndoRecord (hashOf stale))
  it "refuses block 240 as best block when the node has connected the first file only: 128 has no undo record" $ do
    tree <- loadTree
    undo <- loadAllUndoRecords
    chain <- loadChain
    let at h = concat [[hashOf b.hash] | b <- chain, b.height == h]
    case (at 240, at 128) of
      ([tip], [missing]) ->
        fmap (const ()) (chainTo tip tree (pairByChecksum (blocksOfFile tree 0) (undoOf undo 0)))
          `shouldBe` Left (NoUndoRecord missing)
      _ -> expectationFailure "no blocks 240 and 128"

-------------------------------------------------------------------------------
-- Made-up files
-------------------------------------------------------------------------------

-- | The checksum of undo data for a parent, as the bytes of a record.
sumOf :: BlockHash -> ByteString -> ByteString
sumOf parent undo = runPutS (serialize (undoChecksum parent undo))

-- | The record of a block with a coinbase only: the byte 00 and its
-- checksum.
emptyRecord :: BlockHash -> ByteString
emptyRecord parent = B.singleton 0 <> sumOf parent (B.singleton 0)

zeroRoot :: Hash256
zeroRoot = btcRegTest.genesisHeader.merkle

tail' :: [a] -> [a]
tail' = drop 1

lastOf :: [a] -> Maybe a
lastOf xs = case reverse xs of
  x : _ -> Just x
  [] -> Nothing

-- | A made-up block file and its undo file, as their walks give them: the
-- first block of regtest, then a chain of this count of blocks with a
-- coinbase only, with a rival of the block at each of these heights. The
-- node connected the chain and never the rivals: record k of the undo
-- file is the one of the block of height k. A block is 200 bytes, and an
-- undo record is the byte 00 and its checksum.
madeUpFile :: Int -> [Int] -> ([BlockRecord], [(UndoRecord, ByteString)])
madeUpFile count rivals =
  (zipWith block [0 ..] (btcRegTest.genesisHeader : concat headers), zipWith record [0 ..] parents)
  where
    (headers, parents) = unzip (chainFrom (headerHash btcRegTest.genesisHeader) 1)
    chainFrom parent height
      | height > count = []
      | otherwise =
          let header = BlockHeader 1 parent zeroRoot (fromIntegral height) 0x207fffff
           in (header 0 : [header 1 | height `elem` rivals], parent) : chainFrom (headerHash (header 0)) (height + 1)
    block :: Int -> BlockHeader -> BlockRecord
    block k header = BlockRecord (Place 0 (8 + 208 * k) 200) header 1
    record :: Int -> BlockHash -> (UndoRecord, ByteString)
    record k parent = (UndoRecord (Place 0 (8 + 41 * k) 1) 0, emptyRecord parent)
