{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# OPTIONS_GHC -Wno-deprecations #-}

-- | The commitments to the coin set that a network pins, through
-- "Haskoin.Validation" only: a network of the regtest family of each chain,
-- with its anchor at block 103 and commitments pinned at heights 50 (below
-- the anchor), 102 (the parent of the anchor) and 105 (above it), on a
-- chain of 106 blocks built here.
--
-- The pinned values are computed from the coin set of a replay without the
-- hash ('hashUtxoMap' of the set at each height), so they check the running
-- hash that 'processBlock' carries against a hash of the whole set. Their
-- values against a node are checked by the differential tests of
-- "Haskoin.Validation.BitcoinCore.UtxoHashSpec" and
-- "Haskoin.Validation.BitcoinCashNode.UtxoHashSpec".
module Haskoin.Validation.PinnedSpec
  ( spec,
    Step (..),
    replay,
    nodePinnedSpec,
  )
where

import Control.Monad (forM_)
import Data.Containers.ListUtils (nubOrd)
import Data.List (sort)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word32)
import Haskoin.Block.Common (Block (..), BlockHash, BlockHeader (..), BlockHeight, headerHash)
import Haskoin.Network.Constants (bch, bchRegTest, bchTest3, btc, btcRegTest, btcTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common (OutPoint (..), TxOut (..), txHash)
import Haskoin.Validation
import Haskoin.Validation.BitcoinCore.Assumeutxo (AssumeutxoData (..), assumeutxoData)
import Haskoin.Validation.UtxoMap
import Haskoin.ValidationSpec (blockOn, coinbaseCoin, emptyBlocks, opTrue, spend, spendWith, txCoin)
import Test.Hspec

-- | One block connected: its height, the block, what 'processBlock' gave,
-- and the coins after it.
data Step = Step
  { height :: !BlockHeight,
    block :: !Block,
    processed :: !ProcessedBlock,
    coins :: !UtxoMap
  }
  deriving (Eq, Show)

-- | Connect blocks in order over a parent at the height before the first,
-- from a state and its coins, with the median time past taken as the time
-- of the parent (the blocks have no lock time). The first refusal, with its
-- height.
replay ::
  Network ->
  BlockHeader ->
  BlockHeight ->
  ChainState ->
  UtxoMap ->
  [Block] ->
  Either (BlockHeight, InvalidBlock) [Step]
replay net parent0 h0 st0 coins0 = go parent0 h0 st0 coins0
  where
    go :: BlockHeader -> BlockHeight -> ChainState -> UtxoMap -> [Block] -> Either (BlockHeight, InvalidBlock) [Step]
    go _ _ _ _ [] = Right []
    go parent h st coins (b : rest) = do
      let ctx = ChainContext {height = h, medianTimePast = parent.timestamp, medianTimeAt = const Nothing}
      p <- either (Left . (,) h) Right (processBlock net st ctx (utxoMapView coins) b)
      let coins' = applyChanges p.changes coins
      (Step h b p coins' :) <$> go b.header (h + 1) p.state coins' rest

-- | The refusal of a replay, or the number of blocks it connected: what a
-- test compares, small enough for a failure to print.
refusal :: Either (BlockHeight, InvalidBlock) [Step] -> Either (BlockHeight, InvalidBlock) Int
refusal = fmap length

-- | The block at a height of a chain that starts at height 1.
blockAt :: [Block] -> BlockHeight -> Block
blockAt chain h = case drop (fromIntegral h - 1) chain of
  b : _ -> b
  [] -> error ("no block at " <> show h)

-- | The step of a height.
stepAt :: [Step] -> BlockHeight -> Step
stepAt steps h = case [s | s <- steps, s.height == h] of
  s : _ -> s
  [] -> error ("no step at " <> show h)

-- | 106 blocks over the genesis block: 100 of coinbases, then six that
-- spend coinbases and outputs of each other.
chainOf :: Network -> [Block]
chainOf net = base <> [b101, b102, b103, b104, b105, b106]
  where
    base = emptyBlocks net net.genesisHeader 1 100
    cb = coinbaseCoin . blockAt base
    top = blockAt base 100
    b101 = blockOn net 1 top.header 101 [spend (cb 1)]
    b102 = blockOn net 1 b101.header 102 [spend (cb 2)]
    b103 = blockOn net 1 b102.header 103 [spend (txCoin 0 b101)]
    b104 = blockOn net 1 b103.header 104 [spend (cb 3)]
    b105 = blockOn net 1 b104.header 105 [spend (txCoin 1 b102)]
    b106 = blockOn net 1 b105.header 106 [spend (cb 4)]

anchorAt, tipAt :: BlockHeight
anchorAt = 103
tipAt = 106

pinnedHeights :: [BlockHeight]
pinnedHeights = [50, 102, 105]

-- | A set with one coin changed: the value of the coinbase of block 30.
changeOne, dropOne, addOne :: [Block] -> UtxoMap -> UtxoMap
changeOne chain coins = utxoMapFromList [(op, f op u) | (op, u) <- utxoMapToList coins]
  where
    target = fst (coinbaseCoin (blockAt chain 30))
    f op u
      | op == target = Utxo (TxOut (u.output.value + 1) u.output.script) u.height u.coinbase
      | otherwise = u

-- | A set without the coinbase of block 31.
dropOne chain coins = utxoMapFromList [c | c <- utxoMapToList coins, fst c /= fst (coinbaseCoin (blockAt chain 31))]

-- | A set with a coin that no block made.
addOne chain coins = utxoMapFromList (extra : utxoMapToList coins)
  where
    extra = (OutPoint (txHash (spend (coinbaseCoin (blockAt chain 1)))) 7, Utxo (TxOut 1234 opTrue) 60 False)

corruptions :: [(String, [Block] -> UtxoMap -> UtxoMap)]
corruptions = [("one amount changed", changeOne), ("one coin missing", dropOne), ("one coin too many", addOne)]

spec :: Spec
spec = describe "Haskoin.Validation, pinned commitments to the coin set" $ do
  pinnedSpec btcRegTest
  pinnedSpec bchRegTest
  describe "with no network" $ do
    it "the parent of the anchor of a network whose anchor is the genesis block is the genesis block" $
      anchorParentHeight btcRegTest `shouldBe` 0
    it "checks a snapshot at the genesis block against the empty set, with no entry pinned" $ do
      verifySnapshot btcRegTest 0 (emptyUtxoHash btcRegTest) `shouldBe` Right (headerHash btcRegTest.genesisHeader)
      let one = hashCoins btcRegTest [(fst (coinbaseCoin (blockAt block1 1)), Utxo (TxOut 1 opTrue) 1 False)]
          block1 = emptyBlocks btcRegTest btcRegTest.genesisHeader 1 1
      verifySnapshot btcRegTest 0 one
        `shouldBe` Left (SnapshotMismatch 0 (utxoCommitment (emptyUtxoHash btcRegTest)) (utxoCommitment one))
      fmap chainStateUtxoHash (anchorStateFromSnapshot bchRegTest (emptyUtxoHash bchRegTest))
        `shouldBe` Right (Just (emptyUtxoHash bchRegTest))
    it "the regtest networks pin nothing" $
      map (.utxoCommitments) [btcRegTest, bchRegTest] `shouldBe` [[], []]
    it "the testnet3 networks are the built-in networks that still pin nothing" $
      map (.utxoCommitments) [btcTest, bchTest3] `shouldBe` [[], []]
  describe "the built-in main networks" $ do
    forM_ [btc, bch] $ \net -> describe net.name $ do
      let heights = [h | (h, _, _) <- net.utxoCommitments]
      it "pin entries, in strictly increasing order of height" $ do
        null heights `shouldBe` False
        and (zipWith (<) heights (drop 1 heights)) `shouldBe` True
      it "pin the parent of the anchor first, and no entry below it" $
        take 1 heights `shouldBe` [fst net.anchor - 1]
      it "pin distinct block hashes and distinct commitments" $ do
        let distinct xs = length (nubOrd xs) == length xs
        distinct [b | (_, b, _) <- net.utxoCommitments] `shouldBe` True
        distinct [c | (_, _, c) <- net.utxoCommitments] `shouldBe` True
    it "Bitcoin pins the block hash of each snapshot of Bitcoin Core as Haskoin.Validation.BitcoinCore.Assumeutxo" $ do
      let pinnedAt = [(h, b) | (h, b, _) <- btc.utxoCommitments]
      forM_ (assumeutxoData btc) $ \d ->
        lookup d.height pinnedAt `shouldBe` Just d.blockHash
    it "Bitcoin Cash pins only the parent of its anchor so far" $
      map (\(h, _, _) -> h) bch.utxoCommitments `shouldBe` [951144]

pinnedSpec :: Network -> Spec
pinnedSpec net = describe net.name $ do
  let chain = chainOf net
      hashOf :: BlockHeight -> BlockHash
      hashOf h = headerHash (blockAt chain h).header
      anchored = net {anchor = (anchorAt, hashOf anchorAt)}
      run n st = replay n net.genesisHeader 1 st emptyUtxoMap chain
      plain = either (error . show) id (run anchored (genesisState net))
      pinned =
        anchored
          { utxoCommitments =
              [(h, hashOf h, utxoCommitment (hashUtxoMap net (stepAt plain h).coins)) | h <- pinnedHeights]
          }
      carrying = withUtxoHash (emptyUtxoHash net) (genesisState net)
      carried = either (error . show) id (run pinned carrying)
      stateAt :: [Step] -> BlockHeight -> ChainState
      stateAt steps h = (stepAt steps h).processed.state
      commitmentOf :: ChainState -> Maybe UtxoCommitment
      commitmentOf = fmap utxoCommitment . chainStateUtxoHash
      pinnedValue h = maybe (error "not pinned") snd (pinnedCommitment pinned h)
      -- the coins and the state after a height, with the coins changed and
      -- the hash of the changed set carried
      corruptedAt c h =
        let coins = c chain (stepAt carried h).coins
         in (coins, withUtxoHash (hashUtxoMap net coins) (stateAt carried h))
      from :: BlockHeight -> [Block]
      from h = drop (fromIntegral h) chain
      headerAt h = (blockAt chain h).header
  it "names the parent of the anchor, and the entries pinned" $ do
    anchorParentHeight pinned `shouldBe` 102
    map fst' pinned.utxoCommitments `shouldBe` pinnedHeights
    fmap fst (pinnedCommitment pinned 102) `shouldBe` Just (hashOf 102)
    pinnedCommitment pinned 103 `shouldBe` Nothing
  it "replays from the genesis block with the hash, through each pinned height" $ do
    length carried `shouldBe` fromIntegral tipAt
    map (.processed.validated) carried `shouldBe` [h >= anchorAt | h <- [1 .. tipAt]]
    forM_ carried $ \s ->
      (s.height, commitmentOf s.processed.state) `shouldBe` (s.height, Just (utxoCommitment (hashUtxoMap net s.coins)))
  it "gives the results of a replay without the hash, the hash aside" $ do
    let strip :: Step -> (BlockHeight, CoinChanges, Integer, Bool, ChainState, UtxoMap)
        strip s =
          ( s.height,
            s.processed.changes,
            toInteger s.processed.fees,
            s.processed.validated,
            withoutUtxoHash s.processed.state,
            s.coins
          )
    (map strip carried == map strip plain) `shouldBe` True
  it "without the hash, gives the same results whether entries are pinned or not" $ do
    -- compared with (==): a failure of 'shouldBe' would print and diff
    -- every step, gigabytes of text
    (run pinned (genesisState net) == Right plain) `shouldBe` True
    map (chainStateUtxoHash . (.processed.state)) plain `shouldBe` map (const Nothing) plain
  forM_ corruptions $ \(name, c) -> do
    it ("refuses a set with " <> name <> " at the next pinned height") $ do
      let (coins, st) = corruptedAt c 60
          theirs = either (error . show) id (replay anchored (headerAt 60) 61 (withoutUtxoHash st) coins (from 60))
          actual = utxoCommitment (hashUtxoMap net (stepAt theirs 102).coins)
      refusal (replay pinned (headerAt 60) 61 st coins (from 60))
        `shouldBe` Left (102, PinnedCommitmentMismatch 102 (pinnedValue 102) actual)
      refusal (replay pinned (headerAt 60) 61 st coins (take 41 (from 60))) `shouldBe` Right 41
    it ("refuses a set with " <> name <> " above the anchor, at the next pinned height") $ do
      let (coins, st) = corruptedAt c anchorAt
      fmap (const ()) (replay pinned (headerAt anchorAt) 104 st coins (from anchorAt))
        `shouldSatisfy` either
          (\(h, e) -> (h, invalidBlockReason e) == (105, "utxo-commitment-mismatch"))
          (const False)
    it ("refuses a snapshot with " <> name <> " at the parent of the anchor") $ do
      let (coins, _) = corruptedAt c 102
          h = hashUtxoMap net coins
      verifySnapshot pinned 102 h `shouldBe` Left (SnapshotMismatch 102 (pinnedValue 102) (utxoCommitment h))
      fmap (const ()) (anchorStateFromSnapshot pinned h)
        `shouldBe` Left (SnapshotMismatch 102 (pinnedValue 102) (utxoCommitment h))
  it "refuses in every variant of processBlock, after the scripts" $ do
    let (coins, st) = corruptedAt changeOne 101
        ctx = ChainContext {height = 102, medianTimePast = (headerAt 101).timestamp, medianTimeAt = const Nothing}
        view = utxoMapView coins
        b = blockAt chain 102
        direct = processBlock pinned st ctx view b
    fmap (const ()) direct `shouldSatisfy` either (not . isNodeBlockReason) (const False)
    processBlockParallel noKnownScripts pinned st ctx view b `shouldBe` direct
    processBlockSkipping (const (Just 0)) pinned st ctx view b `shouldBe` direct
    (prepareBlock noKnownScripts pinned st ctx view b >>= finishPreparedBlock) `shouldBe` direct
    fmap (const ()) (prepareBlock noKnownScripts pinned st ctx view b) `shouldBe` Right ()
  it "gives the reason of the node first, for a block that breaks a rule at a pinned height" $ do
    let (coins, st) = corruptedAt changeOne 104
        early = blockOn net 3 (headerAt 104) 105 [spend (coinbaseCoin (blockAt chain 100))]
        ctx = ChainContext {height = 105, medianTimePast = (headerAt 104).timestamp, medianTimeAt = const Nothing}
        r = processBlock pinned st ctx (utxoMapView coins) early
    fmap (const ()) r `shouldSatisfy` either isNodeBlockReason (const False)
    either invalidBlockReason (const "") r `shouldBe` "bad-txns-premature-spend-of-coinbase"
  it "takes a snapshot at the parent of the anchor, and continues to the state of the replay" $ do
    let coins = (stepAt plain 102).coins
        h = hashUtxoMap net coins
    verifySnapshot pinned 102 h `shouldBe` Right (hashOf 102)
    start <- case net.chain of
      Bitcoin -> either (fail . show) return (anchorStateFromSnapshot pinned h)
      BitcoinCash -> do
        -- the library knows no state of the size limit at the anchor of a
        -- network made by hand: the caller gives it
        anchorStateFromSnapshot pinned h `shouldBe` Left NoAnchorState
        return (withUtxoHash h (chainStateFromAbla (chainStateAbla (stateAt plain 102))))
    case replay pinned (headerAt 102) 103 start coins (from 102) of
      Left e -> expectationFailure (show e)
      Right steps -> do
        map (.height) steps `shouldBe` [103 .. tipAt]
        (stepAt steps tipAt).coins `shouldBe` (stepAt carried tipAt).coins
        stateAt steps tipAt `shouldBe` stateAt carried tipAt
  it "refuses a snapshot where no commitment is pinned" $ do
    verifySnapshot pinned 77 (hashUtxoMap net (stepAt plain 77).coins) `shouldBe` Left (NoPinnedCommitment 77)
    fmap (const ()) (anchorStateFromSnapshot anchored (hashUtxoMap net (stepAt plain 102).coins))
      `shouldBe` Left (NoPinnedCommitment 102)
  it "undoes blocks across a pinned height, and refuses another branch there" $ do
    let undo (st, coins) h =
          let s = stepAt carried h
           in ( undoBlockState h (hashOf h) s.processed.changes (withoutUtxoHash (stateAt carried (h - 1))) st,
                undoChanges s.processed.changes coins
              )
        top = (stateAt carried tipAt, (stepAt carried tipAt).coins)
        undone = scanl undo top [tipAt, tipAt - 1 .. 101]
    forM_ (zip [tipAt, tipAt - 1 .. 100] undone) $ \(h, (st, coins)) -> do
      (h, st) `shouldBe` (h, stateAt carried h)
      (h, coins) `shouldBe` (h, (stepAt carried h).coins)
    let (st100, coins100) = (stateAt carried 100, (stepAt carried 100).coins)
        cb = coinbaseCoin . blockAt chain
        a101 = blockOn net 2 (headerAt 100) 101 [spendWith 0xfffffffe (cb 1)]
        a102 = blockOn net 2 a101.header 102 [spend (txCoin 0 a101)]
    refusal (replay pinned (headerAt 100) 101 st100 coins100 [a101, a102])
      `shouldBe` Left (102, PinnedBlockMismatch 102 (hashOf 102) (headerHash a102.header))
    fmap (map (commitmentOf . (.processed.state))) (replay pinned (headerAt 100) 101 st100 coins100 (from 100))
      `shouldBe` Right [commitmentOf (stateAt carried h) | h <- [101 .. tipAt]]
  where
    fst' (a, _, _) = a

-- | The differential test of a chain mined by a node with its index of
-- coin statistics: a network of the chain whose commitments are pinned
-- from what the node printed (@gettxoutsetinfo@) at heights 50, 102, 104
-- and the tip. The blocks of the node, from the genesis block up, must
-- pass 'processBlock' with the hash carried; a set with one coin too many
-- after block 104 is refused at the tip; the set of the library at 102 is
-- a snapshot that the value of the node there verifies.
--
-- Takes the blocks from the genesis up, and the commitment that the node
-- printed at each height, of the kind of the chain.
nodePinnedSpec :: Network -> (a -> [Block]) -> (a -> Map Word32 Text) -> SpecWith a
nodePinnedSpec net blocksOf valuesOf = do
  it "passes the commitments pinned from the node, with the hash carried" $ \run -> do
    let (pinned, blocks) = setUp run
    case follow pinned blocks (withUtxoHash (emptyUtxoHash net) (genesisState net)) emptyUtxoMap 1 of
      Left e -> expectationFailure (show e)
      Right steps -> do
        let tip = fromIntegral (length blocks - 1)
        commitmentToHex . utxoCommitment <$> chainStateUtxoHash (stepAt steps tip).processed.state
          `shouldBe` Map.lookup tip (valuesOf run)
  it "refuses a set with a coin too many at the next commitment pinned from the node" $ \run -> do
    let (pinned, blocks) = setUp run
        tip = fromIntegral (length blocks - 1)
        steps = either (error . show) id (follow pinned blocks (genesisState net) emptyUtxoMap 1)
        after104 = stepAt steps 104
        extra = (OutPoint (txHash (spend (coinbaseCoin (blockAt (drop 1 blocks) 1)))) 9, Utxo (TxOut 1 opTrue) 9 False)
        coins = utxoMapFromList (extra : utxoMapToList after104.coins)
        st = withUtxoHash (hashUtxoMap net coins) after104.processed.state
    fmap (const ()) (follow pinned blocks st coins 105)
      `shouldSatisfy` either (\(h, e) -> h == tip && invalidBlockReason e == "utxo-commitment-mismatch") (const False)
  it "verifies the set of the library at 102 with the value of the node" $ \run -> do
    let (pinned, blocks) = setUp run
        steps = either (error . show) id (follow pinned blocks (genesisState net) emptyUtxoMap 1)
    verifySnapshot pinned 102 (hashUtxoMap net (stepAt steps 102).coins)
      `shouldBe` Right (headerHash (blockAt (drop 1 blocks) 102).header)
  where
    setUp run =
      let blocks = blocksOf run
          tip = fromIntegral (length blocks - 1)
          valueAt h = fromMaybe (error ("no value at " <> show h)) (Map.lookup h (valuesOf run) >>= hexToCommitment)
          hashAt h = headerHash (blockAt (drop 1 blocks) h).header
       in (net {utxoCommitments = [(h, hashAt h, valueAt h) | h <- [50, 102, 104, tip]]}, blocks)

-- | Connect the blocks of a chain (from the genesis block up) from this
-- height to the tip, with the median time past of the chain.
follow :: Network -> [Block] -> ChainState -> UtxoMap -> BlockHeight -> Either (BlockHeight, InvalidBlock) [Step]
follow net blocks st0 coins0 start = go st0 coins0 (drop (fromIntegral start) blocks) start
  where
    times = map (\b -> b.header.timestamp) blocks
    mtpAt h = case sort (take (fromIntegral (min h 10) + 1) (drop (fromIntegral h - fromIntegral (min h 10)) times)) of
      [] -> 0
      ts -> ts !! (length ts `div` 2)
    go _ _ [] _ = Right []
    go st coins (b : rest) h = do
      let ctx = ChainContext {height = h, medianTimePast = mtpAt (h - 1), medianTimeAt = Just . mtpAt}
      p <- either (Left . (,) h) Right (processBlock net st ctx (utxoMapView coins) b)
      let coins' = applyChanges p.changes coins
      (Step h b p coins' :) <$> go p.state coins' rest (h + 1)
