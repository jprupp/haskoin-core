{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Snapshots and the node's own files on Bitcoin, against a regtest node
-- of Bitcoin Core 32.1 with its index of coin statistics.
--
-- The node mines a chain with outputs of many forms (those of the
-- @UtxoHashSpec@ of Bitcoin Core, and a block built here with pay to a
-- public key compressed, uncompressed and not on the curve), then a
-- reorganisation that leaves a stale block in its files. It writes a
-- snapshot of its tip and one of an earlier height with @dumptxoutset@,
-- and the tests read them with the library: the count, @txoutset_hash@ and
-- @hash_serialized_3@, the MuHash against @gettxoutsetinfo muhash@, every
-- coin against the set the library builds by replaying the blocks with
-- 'processBlock', the bytes of the library's writer against the node's
-- file, and each refusal on a corrupted copy.
--
-- Then the files of the node: its block and undo files, masked with
-- @xor.dat@, walked and decoded; each block of the main chain matched with
-- its undo record by checksum; the 'CoinChanges' from block and undo data
-- equal to those of the replay; and the changes of the blocks, combined in
-- a shuffled order, equal to @gettxoutsetinfo muhash@ at several heights.
module Haskoin.Validation.BitcoinCore.SnapshotSpec (spec) where

import BitcoinCore
import Control.Concurrent (threadDelay)
import Control.Exception (try)
import Control.Lens ((^?))
import Control.Monad (forM, forM_, unless)
import Data.Aeson (Value (..), object, toJSON, (.=))
import Data.Aeson.Key qualified as Key
import Data.Aeson.Lens (key, _Bool, _Integer, _String)
import Data.Bits (xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, deserialize, serialize)
import Data.Either (isLeft, isRight)
import Data.List (isInfixOf, sortOn)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.String (fromString)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Address (addrToText, p2shAddr)
import Haskoin.Block.Common (Block (..), BlockHash, BlockHeader (..), headerHash, hexToBlockHash)
import Haskoin.Block.Headers (mineBlock)
import Haskoin.Crypto (addressHash)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common
import Haskoin.Util (decodeHex, encodeHex)
import Haskoin.Validation
import Haskoin.Validation.BitcoinCore.Assumeutxo
import Haskoin.Validation.BitcoinCore.Block (blockSubsidy)
import Haskoin.Validation.BitcoinCore.CoreSpec (Chain (..), anyoneScript, anyoneSig, coinbaseFor, onTip, readChain)
import Haskoin.Validation.NodeFiles
import Haskoin.Validation.NodeFiles.ChainMapSpec (mapMatchesNode)
import Haskoin.Validation.Snapshot
import Haskoin.Validation.SnapshotSpec (readAll, writeAll)
import Haskoin.Validation.UtxoHash (deltaUtxoHash, utxoDelta)
import Haskoin.Validation.UtxoMap
import System.Directory (createDirectoryIfMissing, getTemporaryDirectory, listDirectory, removeDirectoryRecursive)
import System.FilePath ((</>))
import Test.Hspec

-- | A snapshot that the node wrote, and what it said of it.
data Dump = Dump
  { bytes :: !ByteString,
    height :: !Word32,
    hash :: !BlockHash,
    coins :: !Word64,
    txoutsetHash :: !Text,
    nchaintx :: !Word64
  }

-- | What the setup gives the tests.
data Run = Run
  { node :: !Node,
    tip :: !Word32,
    -- | muhash of the node at each height
    muhashes :: !(Map Word32 Text),
    -- | hash_serialized_3 of the node at its tip
    serializedAtTip :: !Text,
    tipDump :: !Dump,
    earlyDump :: !Dump,
    -- | the main chain, from the genesis
    blocks :: ![(Word32, Block)],
    -- | the changes of each block of the main chain, from processBlock
    changes :: !(Map Word32 CoinChanges),
    -- | the set of the replay at the heights of the dumps
    sets :: !(Map Word32 UtxoMap),
    -- | the block files, undo files and xor.dat, by name
    files :: !(Map String ByteString)
  }

spec :: Spec
spec = describe "snapshots and node files, against Bitcoin Core" $
  aroundNodeWith ["-coinstatsindex=1"] setup $ do
    snapshotTests
    fileTests

snapshotTests :: SpecWith Run
snapshotTests = do
  it "reads the snapshot of the tip: count, txoutset_hash, hash_serialized_3 and muhash of the node" $ \run -> do
    s <- summaryOf run.tipDump
    s.coins `shouldBe` run.tipDump.coins
    fmap serializedHashToHex s.hashSerialized `shouldBe` Just run.tipDump.txoutsetHash
    run.tipDump.txoutsetHash `shouldBe` run.serializedAtTip
    fmap (commitmentToHex . utxoCommitment) s.utxoHash `shouldBe` Map.lookup run.tip run.muhashes
  it "reads the same coins as the replay of the blocks, at the tip and at an earlier height" $ \run ->
    forM_ [run.tipDump, run.earlyDump] $ \d -> do
      (coins, s) <- either (fail . show) return (readAll btcRegTest (optionsAt d.height) 65536 d.bytes)
      let replay = maybe [] utxoMapToList (Map.lookup d.height run.sets)
      (d.height, length coins, coins == replay) `shouldBe` (d.height, length replay, True)
      fmap (commitmentToHex . utxoCommitment) s.utxoHash `shouldBe` Map.lookup d.height run.muhashes
  it "writes the bytes of the node's files from the replayed coins" $ \run ->
    forM_ [run.tipDump, run.earlyDump] $ \d -> do
      let replay = maybe [] utxoMapToList (Map.lookup d.height run.sets)
          ours = writeAll btcRegTest d.height d.hash Nothing replay
      (d.height, B.length ours, ours == d.bytes) `shouldBe` (d.height, B.length d.bytes, True)
  it "verifies the snapshot against the node's own values, and gives the state to go on from" $ \run -> do
    let d = run.tipDump
    s <- summaryOf d
    entry <- entryOf d
    let r = verifyBitcoinSnapshotWith [entry] btcRegTest s
    fmap (\x -> (x.height, x.trust, x.pinCheck, x.chainTxCount)) r
      `shouldBe` Right (d.height, TrustNodeConstant, NoPinAtHeight, Just d.nchaintx)
    fmap (fmap (commitmentToHex . utxoCommitment) . chainStateUtxoHash . (.state)) r
      `shouldBe` Right (Map.lookup d.height run.muhashes)
    -- with the node's muhash pinned at that height, the pin is checked too
    pin <- maybe (fail "no muhash") return (Map.lookup d.height run.muhashes >>= hexToCommitment)
    let pinned = btcRegTest {utxoCommitments = [(d.height, d.hash, pin)]}
    fmap (.pinCheck) (verifyBitcoinSnapshotWith [entry] pinned s) `shouldBe` Right PinMatched
  it "refuses the snapshot against the constants of the node, which are for another chain" $ \run -> do
    s <- summaryOf run.tipDump
    verifyBitcoinSnapshot btcRegTest s `shouldBe` Left (UnknownBase run.tipDump.hash)
    let refused = readAll btcRegTest (defaultReadOptions btcRegTest) 65536 run.tipDump.bytes
    fmap (const ()) refused `shouldBe` Left (UnknownBase run.tipDump.hash)
  it "refuses each corruption of the file for its own reason" $ \run -> do
    let d = run.tipDump
        f = d.bytes
        n = d.coins
        readIt b = readAll btcRegTest (optionsAt d.height) 4096 b
        firstErr b = either Just (const Nothing) (readIt b)
    entry <- entryOf d
    (coins, _) <- either (fail . show) return (readIt f)
    let -- the coins of the last transaction of the file, which are in a
        -- random order of transaction ids from one run to the next
        lastGroup = case reverse coins of
          (op, _) : _ -> length (takeWhile (\(o, _) -> o.hash == op.hash) (reverse coins))
          [] -> 0
        -- one coin fewer in the metadata: a last transaction of one coin
        -- leaves its bytes over; one of more claims more coins than are left
        oneFewer = if lastGroup == 1 then CoinsLeftOver (n - 1) else CoinCountMismatch
    firstErr (B.pack [0xf0, 0x0f, 0x00, 0xf0, 0x00] <> B.drop 5 f) `shouldBe` Just BadMagicBytes
    firstErr (B.take 5 f <> B.pack [3, 0] <> B.drop 7 f) `shouldBe` Just (UnsupportedVersion 3)
    firstErr (B.take 7 f <> B.pack [0xf9, 0xbe, 0xb4, 0xd9] <> B.drop 11 f) `shouldBe` Just (WrongNetwork "btc")
    firstErr (B.take 7 f <> B.replicate 4 0 <> B.drop 11 f) `shouldBe` Just (UnknownNetwork 0)
    firstErr (B.take 43 f <> le64 (n - 1) <> B.drop 51 f) `shouldBe` Just oneFewer
    firstErr (B.take 43 f <> le64 (n + 1) <> B.drop 51 f) `shouldBe` Just (BadOrTruncated n "end of data")
    firstErr (B.take (B.length f - 1) f) `shouldSatisfy` maybe False isTruncated
    firstErr (f <> B.singleton 0) `shouldBe` Just (CoinsLeftOver n)
    firstErr (B.take 83 f <> B.pack [0xfd, 0xff, 0xff] <> B.drop 84 f) `shouldBe` Just CoinCountMismatch
    -- a byte of the first transaction id: read, out of order or another
    -- hash, and refused by the verification
    let txidFlip = flipAt 60 f
    fmap (const ()) (readIt txidFlip >>= verifyBitcoinSnapshotWith [entry] btcRegTest . snd) `shouldSatisfy` isLeft
    -- one amount changed, the file still well formed: another hash
    let changed = case coins of
          (op, u) : rest -> (op, u {output = u.output {value = u.output.value + 1}}) : rest
          [] -> []
    case readIt (writeAll btcRegTest d.height d.hash Nothing changed) of
      Right (_, s) -> case verifyBitcoinSnapshotWith [entry] btcRegTest s of
        Left (HashSerializedMismatch expected _) -> expected `shouldBe` entry.hashSerialized
        other -> expectationFailure ("not a hash mismatch: " <> show (fmap (.height) other))
      Left e -> expectationFailure ("refused when read: " <> show e)
  it "the node refuses its own snapshot only for its base block, which is not one of its constants" $ \run -> do
    r <- tryRpc run.node "loadtxoutset" [String "/tmp/utxo.dat"]
    case r of
      Left e -> ("not recognized" `isInfixOf` show e) `shouldBe` True
      Right v -> expectationFailure ("the node loaded it: " <> show v)
  where
    isTruncated = \case
      BadOrTruncated _ _ -> True
      _ -> False

-- | The options of a regtest snapshot at a height of the caller's chain.
optionsAt :: Word32 -> ReadOptions
optionsAt h = ReadOptions (givenBase h) True 0

summaryOf :: Dump -> IO ReadSummary
summaryOf d = either (fail . show) (return . snd) (readAll btcRegTest (optionsAt d.height) 65536 d.bytes)

-- | The node's values of a dump as an entry of the constants.
entryOf :: Dump -> IO AssumeutxoData
entryOf d = do
  unless (T.length d.txoutsetHash == 64) (fail "txoutset_hash")
  return (AssumeutxoData d.height (fromString (T.unpack d.txoutsetHash)) d.nchaintx d.hash)

fileTests :: SpecWith Run
fileTests = do
  it "finds every block of the main chain and a stale block in the block files" $ \run -> do
    blocks <- fileBlocks run
    let hashes = Map.fromList [(headerHash b.header, b) | b <- blocks]
        main = [headerHash b.header | (_, b) <- run.blocks]
    all (`Map.member` hashes) main `shouldBe` True
    (Map.size hashes > length main) `shouldBe` True
  it "chooses the main chain from the headers of the files" $ \run -> do
    blocks <- fileBlocks run
    let chosen = longestChain [b.header | b <- blocks]
    (length chosen, chosen == [headerHash b.header | (_, b) <- run.blocks]) `shouldBe` (length run.blocks, True)
  it "maps the chain of the files: the node's best chain, past the stale block, each block with its undo record" $
    \run -> do
      mask <- either fail return (xorKey (fromMaybe B.empty (Map.lookup "xor.dat" run.files)))
      mapMatchesNode btcRegTest mask run.files run.blocks run.changes
  it "matches each block of the main chain with an undo record, and gives the changes of the replay" $ \run -> do
    undos <- fileUndos run
    forM_ [(h, b) | (h, b) <- run.blocks, h > 0] $ \(h, b) -> do
      let r = changesOf undos h b
          expected = Map.lookup h run.changes
      (h, either (const Nothing) (Just . (== expected) . Just) r) `shouldBe` (h, Just True)
  it "gives the muhash of the node at several heights from the changes of the blocks in any order" $ \run -> do
    undos <- fileUndos run
    let deltaOf h b = either (error . show) (utxoDelta btcRegTest h (headerHash b.header)) (changesOf undos h b)
        deltas = [(h, deltaOf h b) | (h, b) <- run.blocks, h > 0]
    forM_ [50, 101, 103, run.earlyDump.height, run.tip] $ \upTo -> do
      let shuffled = sortOn (\(h, _) -> (h * 7919) `mod` 104729) [d | d@(h, _) <- deltas, h <= upTo]
          total = mconcat (map snd shuffled)
      (upTo, commitmentToHex . utxoCommitment <$> deltaUtxoHash btcRegTest total)
        `shouldBe` (upTo, Map.lookup upTo run.muhashes)
  it "writes the block and undo records of the node byte for byte, from processBlock, masked as on disk" $ \run -> do
    let mask = either (error . show) id (xorKey (fromMaybe B.empty (Map.lookup "xor.dat" run.files)))
    magic <- maybe (fail "magic") return (diskMagic btcRegTest)
    blockPlaces <- recordPlaces run "blk" (\n b -> blockRecords magic mask n 0 (bytesFile b))
    undoPlaces <- recordPlaces run "rev" (\n b -> undoRecords magic mask n 0 (bytesFile b))
    forM_ run.blocks $ \(h, b) -> do
      -- the block record: the bytes of the file at its place
      let hash = headerHash b.header
          onDisk = [(r.place, recordOnDisk file r.place 0) | (file, r) <- blockPlaces, recordHash r == hash]
          ours = blockRecordBytes magic b
      (h, map (== ours) [unmask mask (offsetOf p) d | (p, d) <- onDisk]) `shouldSatisfy` (\(_, xs) -> or xs)
      -- the undo record, from the changes of processBlock
      unless (h == 0) $ do
        changes <- maybe (fail "no changes") return (Map.lookup h run.changes)
        undo <- either (fail . show) return (undoFromChanges h b changes)
        let record = undoRecordBytes magic b.header.prev undo
            matching =
              [ unmask mask (r.place.offset - 8) record == recordOnDisk file r.place 32
              | (file, r) <- undoPlaces,
                r.txCount == length b.txs - 1,
                isRight (checkUndo b.header.prev (B.drop 8 (unmask mask (offsetOf r.place) (onDisk' file r))))
              ]
        (h, or matching) `shouldBe` (h, True)
        decodeUndo btcRegTest (B.take (B.length record - 40) (B.drop 8 record)) `shouldBe` Right undo
  it "fails the commitment when an undo record lies about an amount, and the checksum on other bytes" $ \run -> do
    undos <- fileUndos run
    let spending = [(h, b) | (h, b) <- run.blocks, length b.txs > 1]
    case spending of
      (h, b) : _ -> do
        (undo, raw) <- either (fail . show) return (findUndo undos b)
        let lie = case undo of
              (c : cs) : rest -> (c {output = c.output {value = c.output.value + 1}} : cs) : rest
              other -> other
            hash = headerHash b.header
            deltaOf u = either (error . show) (utxoDelta btcRegTest h hash) (blockUndoChanges btcRegTest h b u)
            honest = deltaOf undo
            lying = deltaOf lie
        (honest == lying) `shouldBe` False
        checkUndo b.header.prev (flipAt 3 raw) `shouldSatisfy` isLeft
        checkUndo b.header.prev raw `shouldSatisfy` isRight
      [] -> expectationFailure "no block that spends"
  it "refuses undo data of another block, and the merkle root of other ids" $ \run -> do
    undos <- fileUndos run
    case [(h, b) | (h, b) <- run.blocks, length b.txs > 1] of
      (h, b) : _ -> do
        (undo, _) <- either (fail . show) return (findUndo undos b)
        blockUndoChanges btcRegTest h b (undo <> [[]]) `shouldSatisfy` isLeft
        checkTxIds b.header (map txHash b.txs) `shouldBe` Right ()
        checkTxIds b.header (reverse (map txHash b.txs)) `shouldBe` Left "bad-txnmrklroot"
      [] -> expectationFailure "no block that spends"

-- | The blocks of the block files.
fileBlocks :: Run -> IO [Block]
fileBlocks run = do
  mask <- either fail return (xorKey (fromMaybe B.empty (Map.lookup "xor.dat" run.files)))
  magic <- maybe (fail "magic") return (diskMagic btcRegTest)
  let numbered = [(n, b) | (name, b) <- Map.toList run.files, Just n <- [fileNumber "blk" name]]
  fmap concat . forM numbered $ \(n, bytes) -> do
    walk <- either (fail . show) return =<< blockRecords magic mask n 0 (bytesFile bytes)
    forM walk.records $ \r -> do
      let hash = headerHash r.header
      either fail return =<< readBlock mask (bytesFile bytes) r.place hash

-- | The undo records of the undo files: the record and its bytes with the
-- checksum.
fileUndos :: Run -> IO [(UndoRecord, ByteString)]
fileUndos run = do
  mask <- either fail return (xorKey (fromMaybe B.empty (Map.lookup "xor.dat" run.files)))
  magic <- maybe (fail "magic") return (diskMagic btcRegTest)
  let numbered = [(n, b) | (name, b) <- Map.toList run.files, Just n <- [fileNumber "rev" name]]
  fmap concat . forM numbered $ \(n, bytes) -> do
    walk <- either (fail . show) return =<< undoRecords magic mask n 0 (bytesFile bytes)
    let raw :: UndoRecord -> ByteString
        raw r = unmask mask r.place.offset (B.take (r.place.size + 32) (B.drop r.place.offset bytes))
    return [(r, raw r) | r <- walk.records]

-- | The records of every file of a kind, with the bytes of their file.
recordPlaces ::
  Run ->
  String ->
  (Int -> ByteString -> Maybe (Either FileError (Walk a))) ->
  IO [(ByteString, a)]
recordPlaces run prefix walk =
  fmap concat . forM [(n, b) | (name, b) <- Map.toList run.files, Just n <- [fileNumber prefix name]] $ \(n, bytes) ->
    case walk n bytes of
      Just (Right w) -> return [(bytes, r) | r <- w.records]
      other -> fail ("walk: " <> show (fmap (fmap (.end)) other))

-- | The bytes of a record as they are on disk: its frame, its content and
-- a tail of so many bytes.
recordOnDisk :: ByteString -> Place -> Int -> ByteString
recordOnDisk file p tl = B.take (8 + p.size + tl) (B.drop (p.offset - 8) file)

recordHash :: BlockRecord -> BlockHash
recordHash r = headerHash r.header

-- | An undo record with its checksum as it is on disk.
onDisk' :: ByteString -> UndoRecord -> ByteString
onDisk' file r = recordOnDisk file r.place 32

offsetOf :: Place -> Int
offsetOf p = p.offset - 8

fileNumber :: String -> String -> Maybe Int
fileNumber prefix name
  | take 3 name == prefix && drop 8 name == ".dat" = Just (read (take 5 (drop 3 name)))
  | otherwise = Nothing

-- | The undo data of a block: the record whose checksum is right for its
-- parent and whose count of entries is that of the block.
findUndo :: [(UndoRecord, ByteString)] -> Block -> Either String ([[Utxo]], ByteString)
findUndo undos b =
  case [(u, raw) | (r, raw) <- undos, r.txCount == length b.txs - 1, Right u <- [checkUndo b.header.prev raw]] of
    (u, raw) : _ -> either (Left . show) (\d -> Right (d, raw)) (decodeUndo btcRegTest u)
    [] -> Left "no undo record"

changesOf :: [(UndoRecord, ByteString)] -> Word32 -> Block -> Either String CoinChanges
changesOf undos h b = do
  (undo, _) <- findUndo undos b
  either (Left . show) Right (blockUndoChanges btcRegTest h b undo)

-- | The longest chain of headers from the genesis block, by the hash of
-- the parent: on regtest every block has the same work.
longestChain :: [BlockHeader] -> [BlockHash]
longestChain headers = reverse (walk tipHash)
  where
    byHash = Map.fromList [(headerHash h, h) | h <- headers]
    heightOf = Map.fromList [(headerHash h, depth h) | h <- headers]
    depth h = maybe (0 :: Int) (\p -> 1 + depth p) (Map.lookup h.prev byHash)
    deeper (b, d) (k, v) = if v > d then (k, v) else (b, d)
    tipHash = fst (foldl deeper (headerHash (headOf headers), -1) (Map.toList heightOf))
    walk h = h : maybe [] (\hd -> if Map.member hd.prev byHash then walk hd.prev else []) (Map.lookup h byHash)
    headOf (x : _) = x
    headOf [] = error "no header"

le64 :: Word64 -> ByteString
le64 w = B.pack [fromIntegral (w `div` (256 ^ i)) | i <- [0 .. 7 :: Int]]

flipAt :: Int -> ByteString -> ByteString
flipAt i b = B.take i b <> B.map (xor 1) (B.take 1 (B.drop i b)) <> B.drop (i + 1) b

tryRpc :: Node -> Text -> [Value] -> IO (Either RpcError Value)
tryRpc node method params = try (rpc node method params)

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
  -- block 103, built here: outputs to public keys of every form
  funding <- fromHex =<< asText =<< rpc node "getrawtransaction" [String txid]
  chain <- readChain node
  let fundingTx = funding :: Tx
      vout = case [i | (i, o) <- zip [0 ..] fundingTx.outputs, o.script == anyoneScript] of
        i : _ -> i
        [] -> error "no output of OP_TRUE"
      pubKey c = fromMaybe B.empty (decodeHex (if c then compressedKey else uncompressedKey))
      p2pk k = B.singleton (fromIntegral (B.length k)) <> k <> B.singleton 0xac
      offCurve = B.pack [65, 4] <> B.replicate 31 0 <> B.singleton 5 <> B.replicate 32 0 <> B.singleton 0xac
      spend =
        Tx
          2
          [TxIn (OutPoint (txHash fundingTx) vout) anyoneSig 0xffffffff]
          [ TxOut 1000 (p2pk (pubKey True)),
            TxOut 2000 (p2pk (pubKey False)),
            TxOut 3000 offCurve,
            TxOut 4000 (B.replicate 10001 0x51),
            TxOut 0 (B.pack [0x6a, 0x01, 0x07]),
            TxOut 499980000 anyoneScript
          ]
          []
          0
      unmined = onTip chain [coinbaseFor chain (blockSubsidy btcRegTest 103 + 10000), spend]
      header = fromMaybe (error "mineBlock") (mineBlock btcRegTest 0 unmined.header)
  answer <- rpc node "submitblock" [String (hexOf (Block header unmined.txs))]
  unless (answer == Null) $ fail ("block 103 refused: " <> show answer)
  forM_ [segwit, legacy, taproot] $ \a -> call "sendtoaddress" [String a, Number 0.5]
  _ <- rpc node "generatetoaddress" [Number 1, String segwit]
  _ <- rpc node "generatetoaddress" [Number 2, String taproot]
  -- block 107 with a transaction, then a reorganisation: the node
  -- connected 107 and wrote its undo record, and 107 is stale after
  _ <- call "sendtoaddress" [String nested, Number 0.25]
  _ <- rpc node "generatetoaddress" [Number 1, String legacy]
  stale <- rpc node "getbestblockhash" []
  _ <- rpc node "invalidateblock" [stale]
  _ <- rpc node "generatetoaddress" [Number 2, String segwit]
  tip <- fromInteger <$> (asInt =<< rpc node "getblockcount" [])
  waitForIndex node tip
  muhashes <- fmap Map.fromList . forM [0 .. tip] $ \h -> do
    r <- rpc node "gettxoutsetinfo" [String "muhash", Number (fromIntegral h)]
    (,) h <$> textAt "muhash" r
  serializedAtTip <-
    textAt "hash_serialized_3" =<< rpc node "gettxoutsetinfo" [String "hash_serialized_3", Null, Bool False]
  tmp <- getTemporaryDirectory
  let dir = tmp </> ("haskoin-snapshot-" <> nodeName node)
  createDirectoryIfMissing True dir
  tipDump <- dump node dir "/tmp/utxo.dat" [String "/tmp/utxo.dat", String "latest"]
  let rollback = object ["rollback" .= (104 :: Int)]
  earlyDump <- dump node dir "/tmp/utxo104.dat" [String "/tmp/utxo104.dat", String "rollback", rollback]
  copyFromNode node "/chain/regtest/blocks" (dir </> "blocks")
  names <- listDirectory (dir </> "blocks")
  let wanted n = n == "xor.dat" || fileNumber "blk" n /= Nothing || fileNumber "rev" n /= Nothing
  files <- fmap Map.fromList . forM (filter wanted names) $ \n ->
    (,) n <$> B.readFile (dir </> "blocks" </> n)
  removeDirectoryRecursive dir
  chain' <- readChain node
  blocks <- forM [0 .. tip] $ \h -> do
    hash <- rpc node "getblockhash" [Number (fromIntegral h)]
    b <- fromHex =<< asText =<< rpc node "getblock" [hash, Number 0]
    return (h, b)
  let ctxOf h =
        ChainContext
          { height = h,
            medianTimePast = fromMaybe 0 (Map.lookup (h - 1) chain'.mtps),
            medianTimeAt = \k -> Map.lookup k chain'.mtps
          }
      step (set, st, chs, kept) (h, b) =
        case processBlock btcRegTest st (ctxOf h) (utxoMapView set) b of
          Left e -> error ("processBlock " <> show h <> ": " <> show e)
          Right p ->
            let set' = applyChanges p.changes set
                keep = if h == tip || h == earlyDump.height then Map.insert h set' kept else kept
             in (set', p.state, Map.insert h p.changes chs, keep)
      (_, _, changes, sets) = foldl step (emptyUtxoMap, genesisState btcRegTest, Map.empty, Map.empty) blocks
  return Run {node, tip, muhashes, serializedAtTip, tipDump, earlyDump, blocks, changes, sets, files}
  where
    compressedKey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    uncompressedKey =
      "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
      \483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"

-- | Ask the node for a snapshot, and read its file.
dump :: Node -> FilePath -> FilePath -> [Value] -> IO Dump
dump node dir path params = do
  r <- rpc node "dumptxoutset" params
  let local = dir </> "dump.dat"
  copyFromNode node path local
  bytes <- B.readFile local
  height <- fromInteger <$> (asInt =<< at "base_height" r)
  hash <- maybe (fail "base_hash") return . hexToBlockHash =<< textAt "base_hash" r
  coins <- fromInteger <$> (asInt =<< at "coins_written" r)
  txoutsetHash <- textAt "txoutset_hash" r
  nchaintx <- fromInteger <$> (asInt =<< at "nchaintx" r)
  return Dump {bytes, height, hash, coins, txoutsetHash, nchaintx}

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
