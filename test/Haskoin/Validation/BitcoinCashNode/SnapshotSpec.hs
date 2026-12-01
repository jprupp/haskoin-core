{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Snapshots and the node's own files on Bitcoin Cash, against a regtest
-- node of Bitcoin Cash Node 29.2.0 with its index of coin statistics.
--
-- The chain is that of the @UtxoHashSpec@ of Bitcoin Cash Node (outputs of
-- every form, tokens made, moved and burnt), then a reorganisation that
-- leaves a stale block in the files. The library replays it with
-- 'processBlock', writes a snapshot of its set at a height in the format
-- of Bitcoin Cash of the library, reads it back, checks it against the
-- @ecmh@ and the @ablastate@ that the node gives for that height, and
-- continues with 'processBlock' from the state of the snapshot to the tip:
-- the set and the state must be those of the full replay.
--
-- Then the block and undo files of the node (no mask, the disk magic of
-- Bitcoin Cash Node), as in the spec of Bitcoin Core.
module Haskoin.Validation.BitcoinCashNode.SnapshotSpec (spec) where

import BitcoinCashNode
import Control.Concurrent (threadDelay)
import Control.Lens ((^?))
import Control.Monad (forM, forM_, unless)
import Data.Aeson (Value (..))
import Data.Aeson.Lens (key, _Bool, _Integer, _String)
import Data.Bits (xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, deserialize, serialize)
import Data.Either (isLeft, isRight)
import Data.List (sortOn)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word32, Word64)
import Haskoin.Address (addrToText, p2pkhAddr)
import Haskoin.Block.Common (Block (..), BlockHash, BlockHeader (..), headerHash)
import Haskoin.Crypto.Hash (addressHash)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation
import Haskoin.Validation.BitcoinCashNode.Abla (AblaState (..))
import Haskoin.Validation.BitcoinCashNode.Interpreter.Context (OutputTokens (..))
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
import Haskoin.Validation.NodeFiles
import Haskoin.Validation.NodeFiles.ChainMapSpec (mapMatchesNode)
import Haskoin.Validation.Snapshot
import Haskoin.Validation.SnapshotSpec (readAll, writeAll)
import Haskoin.Validation.UtxoHash (deltaUtxoHash, utxoDelta)
import Haskoin.Validation.UtxoMap
import System.Directory (createDirectoryIfMissing, getTemporaryDirectory, listDirectory, removeDirectoryRecursive)
import System.FilePath ((</>))
import Test.Hspec

data Run = Run
  { node :: !Node,
    tip :: !Word32,
    ecmhs :: !(Map Word32 Text),
    ablas :: !(Map Word32 AblaState),
    blocks :: ![(Word32, Block)],
    mtps :: !(Map Word32 Word32),
    changes :: !(Map Word32 CoinChanges),
    -- | the set and the state of the replay after each height
    sets :: !(Map Word32 (UtxoMap, ChainState)),
    files :: !(Map String ByteString)
  }

-- | The height of the snapshot: after the block of tokens.
snapHeight :: Word32
snapHeight = 104

spec :: Spec
spec = describe "snapshots and node files, against Bitcoin Cash Node" $
  aroundNodeWith ["-coinstatsindex=1"] setup $ do
    it "the replay has the state of the size limit of the node at every height" $ \run ->
      forM_ [1 .. run.tip] $ \h ->
        (h, Map.lookup h run.sets >>= chainStateAbla . snd) `shouldBe` (h, Map.lookup h run.ablas)
    it "the set at the snapshot holds coins with tokens" $ \run -> do
      let coins = maybe [] (utxoMapToList . fst) (Map.lookup snapHeight run.sets)
          tokens = [() | (_, u) <- coins, Tokens _ <- [outputTokens u.output]]
      length tokens `shouldSatisfy` (>= 2)
    it "writes, reads and verifies a snapshot against the ecmh and the ablastate of the node" $ \run -> do
      (file, s, start) <- snapshotOf run
      s.coins `shouldBe` fromIntegral (maybe 0 (utxoMapSize . fst) (Map.lookup snapHeight run.sets))
      B.length file `shouldSatisfy` (> 76)
      fmap (commitmentToHex . utxoCommitment) s.utxoHash `shouldBe` Map.lookup snapHeight run.ecmhs
      (start.trust, start.height) `shouldBe` (TrustCaller, snapHeight)
    it "takes the snapshot against a pin, and refuses it without one" $ \run -> do
      (_, s, _) <- snapshotOf run
      c <- callerOf run
      let pinned = bchRegTest {utxoCommitments = [(snapHeight, c.blockHash, c.commitment)]}
      fmap (.trust) (verifyCashSnapshotWith (\h -> if h == snapHeight then c.ablaState else Nothing) pinned s)
        `shouldBe` Right TrustLibraryPin
      verifyCashSnapshot bchRegTest s `shouldBe` Left (NoPinnedCommitmentAt snapHeight)
      let noAbla = CallerCommitment c.height c.blockHash c.commitment Nothing
      fmap (const ()) (verifyCashSnapshotAgainst noAbla bchRegTest s)
        `shouldSatisfy` isLeft
    it "continues from the snapshot to the tip as the full replay does" $ \run -> do
      (file, _, start) <- snapshotOf run
      (coins, _) <- either (fail . show) return (readAll bchRegTest (optionsAt snapHeight) 1000 file)
      let later = [(h, b) | (h, b) <- run.blocks, h > snapHeight]
          step (set, st) (h, b) = case processBlock bchRegTest st (ctxOf run h) (utxoMapView set) b of
            Left e -> error ("processBlock " <> show h <> ": " <> show e)
            Right p -> (applyChanges p.changes set, p.state)
          (endSet, endState) = foldl step (utxoMapFromList coins, start.state) later
      Just full <- return (Map.lookup run.tip run.sets)
      (utxoMapSize endSet, utxoMapToList endSet == utxoMapToList (fst full)) `shouldBe` (utxoMapSize (fst full), True)
      fmap utxoCommitment (chainStateUtxoHash endState) `shouldBe` (hexToCommitment =<< Map.lookup run.tip run.ecmhs)
      chainStateAbla endState `shouldBe` chainStateAbla (snd full)
    it "finds the main chain and a stale block in the files, without a mask" $ \run -> do
      blocks <- fileBlocks run
      let hashes = Map.fromList [(headerHash b.header, ()) | b <- blocks]
      all (\(_, b) -> Map.member (headerHash b.header) hashes) run.blocks `shouldBe` True
      (Map.size hashes > length run.blocks) `shouldBe` True
      Map.member "xor.dat" run.files `shouldBe` False
    it "maps the chain of the files: the node's best chain, past the stale block, each block with its undo record" $
      \run -> mapMatchesNode bchRegTest noXorKey run.files run.blocks run.changes
    it "gives the changes of the replay from each block and its undo record" $ \run -> do
      undos <- fileUndos run
      forM_ [(h, b) | (h, b) <- run.blocks, h > 0] $ \(h, b) ->
        (h, either (const Nothing) (Just . (== Map.lookup h run.changes) . Just) (changesOf undos h b))
          `shouldBe` (h, Just True)
    it "gives the ecmh of the node at several heights from the changes in any order" $ \run -> do
      undos <- fileUndos run
      let deltaOf h b = either (error . show) (utxoDelta bchRegTest h (headerHash b.header)) (changesOf undos h b)
          deltas = [(h, deltaOf h b) | (h, b) <- run.blocks, h > 0]
      forM_ [101, 102, 103, snapHeight, run.tip] $ \upTo -> do
        let total = mconcat (map snd (sortOn (\(h, _) -> (h * 7919) `mod` 104729) [d | d@(h, _) <- deltas, h <= upTo]))
        (upTo, commitmentToHex . utxoCommitment <$> deltaUtxoHash bchRegTest total)
          `shouldBe` (upTo, Map.lookup upTo run.ecmhs)
    it "writes the block and undo records of the node byte for byte, from processBlock, masked as on disk" $ \run -> do
      let mask = noXorKey
      magic <- maybe (fail "magic") return (diskMagic bchRegTest)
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
          decodeUndo bchRegTest (B.take (B.length record - 40) (B.drop 8 record)) `shouldBe` Right undo
    it "fails the commitment when an undo record lies about an amount or a token" $ \run -> do
      undos <- fileUndos run
      case [(h, b) | (h, b) <- run.blocks, h == 103] of
        (h, b) : _ -> do
          (undo, raw) <- either fail return (findUndo undos b)
          let lie = case undo of
                (c : cs) : rest -> (c {output = c.output {value = c.output.value + 1}} : cs) : rest
                other -> other
              hash = headerHash b.header
              delta u = either (error . show) (utxoDelta bchRegTest h hash) (blockUndoChanges bchRegTest h b u)
          (delta undo == delta lie) `shouldBe` False
          checkUndo b.header.prev (flipAt 5 raw) `shouldSatisfy` isLeft
          checkUndo b.header.prev raw `shouldSatisfy` isRight
        [] -> expectationFailure "no block 103"

optionsAt :: Word32 -> ReadOptions
optionsAt h = ReadOptions (givenBase h) True 0

ctxOf :: Run -> Word32 -> ChainContext
ctxOf run h =
  ChainContext
    { height = h,
      medianTimePast = fromMaybe 0 (Map.lookup (h - 1) run.mtps),
      medianTimeAt = \k -> Map.lookup k run.mtps
    }

-- | What the caller reads from its node for the snapshot height.
callerOf :: Run -> IO CallerCommitment
callerOf run = do
  hash <- maybe (fail "no block") (return . headerHash . (.header)) (lookup snapHeight run.blocks)
  c <- maybe (fail "no ecmh") return (Map.lookup snapHeight run.ecmhs >>= hexToCommitment)
  return (CallerCommitment snapHeight hash c (Map.lookup snapHeight run.ablas))

-- | The snapshot of the replay at 'snapHeight', written, read and verified.
snapshotOf :: Run -> IO (ByteString, ReadSummary, SnapshotStart)
snapshotOf run = do
  (set, st) <- maybe (fail "no set") return (Map.lookup snapHeight run.sets)
  c <- callerOf run
  let file = writeAll bchRegTest snapHeight c.blockHash (chainStateAbla st) (utxoMapToList set)
  s <- either (fail . show) (return . snd) (readAll bchRegTest (optionsAt snapHeight) 777 file)
  start <- either (fail . show) return (verifyCashSnapshotAgainst c bchRegTest s)
  return (file, s, start)

fileBlocks :: Run -> IO [Block]
fileBlocks run = do
  magic <- maybe (fail "magic") return (diskMagic bchRegTest)
  let numbered = [(n, b) | (name, b) <- Map.toList run.files, Just n <- [fileNumber "blk" name]]
  fmap concat . forM numbered $ \(n, bytes) -> do
    walk <- either (fail . show) return =<< blockRecords magic noXorKey n 0 (bytesFile bytes)
    forM walk.records $ \r -> either fail return =<< readBlock noXorKey (bytesFile bytes) r.place (headerHash r.header)

fileUndos :: Run -> IO [(UndoRecord, ByteString)]
fileUndos run = do
  magic <- maybe (fail "magic") return (diskMagic bchRegTest)
  let numbered = [(n, b) | (name, b) <- Map.toList run.files, Just n <- [fileNumber "rev" name]]
  fmap concat . forM numbered $ \(n, bytes) -> do
    walk <- either (fail . show) return =<< undoRecords magic noXorKey n 0 (bytesFile bytes)
    return [(r, B.take (r.place.size + 32) (B.drop r.place.offset bytes)) | r <- walk.records]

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

findUndo :: [(UndoRecord, ByteString)] -> Block -> Either String ([[Utxo]], ByteString)
findUndo undos b =
  case [(u, raw) | (r, raw) <- undos, r.txCount == length b.txs - 1, Right u <- [checkUndo b.header.prev raw]] of
    (u, raw) : _ -> either (Left . show) (\d -> Right (d, raw)) (decodeUndo bchRegTest u)
    [] -> Left "no undo record"

changesOf :: [(UndoRecord, ByteString)] -> Word32 -> Block -> Either String CoinChanges
changesOf undos h b = do
  (undo, _) <- findUndo undos b
  either (Left . show) Right (blockUndoChanges bchRegTest h b undo)

flipAt :: Int -> ByteString -> ByteString
flipAt i b = B.take i b <> B.map (xor 1) (B.take 1 (B.drop i b)) <> B.drop (i + 1) b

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
  let funding = fundingTx [coinbase1]
  tip101 <- tipHeader node
  submit node (blockAt bchRegTest tip101 102 10000 [funding])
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
            [TxOut 0 (B.pack [0x6a, 0x01, 0x07]), TxOut (value2 - 6000) (p2pkhOf 0)]
            []
            0
  tip102 <- tipHeader node
  submit node (blockAt bchRegTest tip102 103 (sum (map feeOf goods) + 6000) (burn : goods))
  _ <- rpc node "generatetoaddress" [Number 4, String addr]
  -- a reorganisation: block 107 is connected, then replaced
  stale <- rpc node "getbestblockhash" []
  _ <- rpc node "invalidateblock" [stale]
  _ <- rpc node "generatetoaddress" [Number 2, String addr]
  tip <- fromInteger <$> (asInt =<< rpc node "getblockcount" [])
  waitForIndex node tip
  info <- forM [0 .. tip] $ \h -> do
    e <- rpc node "gettxoutsetinfo" [String "ecmh", Number (fromIntegral h)]
    hash <- rpc node "getblockhash" [Number (fromIntegral h)]
    hdr <- rpc node "getblockheader" [hash, Bool True]
    ecmh <- textAt "ecmh" e
    mtp <- fromInteger <$> (asInt =<< at "mediantime" hdr)
    let int k = hdr ^? key "ablastate" . key k . _Integer
        num k = fromInteger <$> int k
        abla = AblaState <$> num "blocksize" <*> num "epsilon" <*> num "beta"
    b <- fromHex =<< asText =<< rpc node "getblock" [hash, Number 0]
    return (h, ecmh, mtp, abla, b)
  tmp <- getTemporaryDirectory
  let dir = tmp </> ("haskoin-snapshot-" <> nodeName node)
  createDirectoryIfMissing True dir
  copyFromNode node "/chain/regtest/blocks" (dir </> "blocks")
  names <- listDirectory (dir </> "blocks")
  let wanted n = n == "xor.dat" || fileNumber "blk" n /= Nothing || fileNumber "rev" n /= Nothing
  files <- fmap Map.fromList . forM (filter wanted names) $ \n ->
    (,) n <$> B.readFile (dir </> "blocks" </> n)
  removeDirectoryRecursive dir
  let blocks = [(h, b) | (h, _, _, _, b) <- info]
      mtps = Map.fromList [(h, m) | (h, _, m, _, _) <- info]
      ecmhs = Map.fromList [(h, e) | (h, e, _, _, _) <- info]
      ablas = Map.fromList [(h, a) | (h, _, _, Just a, _) <- info]
      run0 = Run {node, tip, ecmhs, ablas, blocks, mtps, changes = Map.empty, sets = Map.empty, files}
      step (set, st, chs, kept) (h, b) =
        case processBlock bchRegTest st (ctxOf run0 h) (utxoMapView set) b of
          Left e -> error ("processBlock " <> show h <> ": " <> show e)
          Right p ->
            let set' = applyChanges p.changes set
             in (set', p.state, Map.insert h p.changes chs, Map.insert h (set', p.state) kept)
      start = withUtxoHash (emptyUtxoHash bchRegTest) (genesisState bchRegTest)
      (_, _, changes, sets) = foldl step (emptyUtxoMap, start, Map.empty, Map.empty) blocks
  return run0 {changes, sets}

coinbaseCoin :: Node -> Word32 -> IO (OutPoint, Utxo)
coinbaseCoin node h = do
  hash <- rpc node "getblockhash" [Number (fromIntegral h)]
  b <- fromHex =<< asText =<< rpc node "getblock" [hash, Number 0]
  case (b :: Block).txs of
    cb : _ | o : _ <- cb.outputs -> return (OutPoint (txId cb) 0, Utxo {output = o, height = h, coinbase = True})
    _ -> fail "no coinbase"

tipHeader :: Node -> IO BlockHeader
tipHeader node = do
  hash <- rpc node "getbestblockhash" []
  fromHex =<< asText =<< rpc node "getblockheader" [hash, Bool False]

submit :: Node -> Block -> IO ()
submit node b = do
  answer <- rpc node "submitblock" [String (hexOf b)]
  unless (answer == Null) $ fail ("block refused: " <> show answer)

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
