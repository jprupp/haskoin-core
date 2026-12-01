{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The rules that the regtest of Bitcoin Cash Node 29.2.0 starts late
-- ('Haskoin.Network.Data.lateRules' of 'bchRegTest'), against a real node
-- ("BitcoinCashNode"): each rule just below, at and above its height, in a
-- block (@getblocktemplate@ in proposal mode against 'validateBlock', and
-- 'validVersion' for the version of the header) and in the mempool
-- (@testmempoolaccept@ against 'acceptToMemoryPool').
--
-- The setup walks one chain: 101 blocks mined by the node, the funding
-- transaction in block 102, two coinbases without the height in blocks 103
-- and 104, the second spent in block 205, then the node mines to just below
-- each height of 'heights' and every case is asked of both sides there.
-- Each verdict is compared with the other side and with what the node is
-- known to answer at that height ('Case'), so that a case that both sides
-- got wrong in the same way still fails. The mempool of the node applies
-- every rule at every height: its verdicts must not change from one height
-- to the next.
module Haskoin.Validation.BitcoinCashNode.RegtestHeightsSpec (spec) where

import BitcoinCashNode
import Control.Monad (forM, forM_, when)
import Data.Aeson (Value (..), object, (.=))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, deserialize, serialize)
import Data.List (nub)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Scientific (toBoundedInteger)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Vector qualified as V
import Data.Word (Word32, Word64, Word8)
import Haskoin.Address (addrToText, p2pkhAddr)
import Haskoin.Block.Common (Block (..), BlockHeader (..), BlockHeight, headerHash)
import Haskoin.Block.Headers (mineBlock, validVersion)
import Haskoin.Crypto.Hash (addressHash)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..), nullOutPoint)
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCashNode.Block (blockMerkleRoot, blockRejectReason, blockSubsidy, validateBlock)
import Haskoin.Validation.BitcoinCashNode.Policy (acceptToMemoryPool, defaultPolicy)
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec (coinbaseAt, ctorOrder, p2pkhOf, pubOf, signP2pkh)
import Haskoin.Validation.BitcoinCashNode.Transaction (RejectCode (..), rejectCode, rejectReason, txId)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import Numeric (showHex)
import Test.Hspec

-- | The heights of the blocks asked about: each late rule just below, at
-- and above its height (576, 1251, 1351).
heights :: [BlockHeight]
heights = [575, 576, 577, 1250, 1251, 1252, 1350, 1351, 1352]

-- | What the node answers: 'Nothing' when it takes the block or the
-- transaction, or its reject reason.
type Verdict = Maybe Text

-- | The answer of the library and that of the node to one case.
type Outcome = (Verdict, Verdict)

-- | Where the chain stands when the cases of a height are asked.
data Tip = Tip
  { header :: !BlockHeader,
    height :: !BlockHeight,
    mtp :: !Word32
  }

-- | What the setup made, and the outcome of every case at every height.
data Walk = Walk
  { blocks :: !(Map (BlockHeight, String) Outcome),
    mempool :: !(Map (BlockHeight, String) Outcome),
    -- | the setup blocks: what the library and the node said of each
    setup :: ![(String, Outcome)]
  }

-- | A case in a block: its name, what the node answers at a height, and
-- the block over a tip.
data BlockCase = BlockCase
  { name :: !String,
    expected :: BlockHeight -> Verdict,
    build :: Coins -> Tip -> Block
  }

-- | A case in the mempool: its name and the transaction.
data TxCase = TxCase
  { name :: !String,
    build :: Coins -> Tip -> Tx
  }

-- | The coins that the cases spend or repeat.
data Coins = Coins
  { -- | the outputs of the funding transaction, at height 102
    funded :: ![(OutPoint, Utxo)],
    -- | the coinbase of block 103, never spent
    unspentCoinbase :: !Tx,
    -- | the coinbase of block 104, spent in block 205
    spentCoinbase :: !Tx,
    -- | the median time past of block 101, which the relative lock in
    -- seconds of a coin of block 102 counts from
    mtp101 :: !Word32
  }

spec :: Spec
spec = describe "the late rules of regtest, against Bitcoin Cash Node" $
  aroundNode walk $ do
    it "takes the blocks of the setup, as the library does" $ \w ->
      forM_ w.setup $ \(n, (ours, theirs)) -> (n, ours, theirs) `shouldBe` (n, Nothing, Nothing)
    forM_ heights $ \h -> describe ("a block at height " <> show h) $
      forM_ blockCases $ \c -> it c.name $ \w ->
        Map.lookup (h, c.name) w.blocks `shouldBe` Just (c.expected h, c.expected h)
    describe "the mempool" $ do
      forM_ txCases $ \c -> it (c.name <> ": the verdict of the node at every height") $ \w ->
        forM_ heights $ \h -> do
          let r = Map.lookup (h, c.name) w.mempool
          (h, fmap fst r) `shouldBe` (h, fmap snd r)
      it "answers alike at every height, as the node applies every rule there" $ \w ->
        forM_ txCases $ \c ->
          length (nub [Map.lookup (h, c.name) w.mempool | h <- heights]) `shouldBe` 1

-- | The cases in a block, with what the node answers at each height.
blockCases :: [BlockCase]
blockCases =
  [ BlockCase "a relative lock in blocks not passed" (from 576 "bad-txns-nonfinal") $ \c t ->
      withSpend t (relativeBlocks c),
    BlockCase "a relative lock in seconds not passed" (from 576 "bad-txns-nonfinal") $ \c t ->
      withSpend t (relativeSeconds c),
    BlockCase "a lock time after the median time past, before the time of the block" (from 576 "bad-txns-nonfinal") $
      \c t -> withSpend t (lockTimeBefore c t),
    BlockCase "a lock time at the time of the block" (always "bad-txns-nonfinal") $ \c t ->
      withSpend t ((lockTimeBefore c t) {locktime = blockTime t}),
    BlockCase "an OP_CHECKSEQUENCEVERIFY not met" (from 576 "blk-bad-inputs") $ \c t ->
      withSpend t (csvSpend c),
    BlockCase "an OP_CHECKLOCKTIMEVERIFY not met" (from 1351 "blk-bad-inputs") $ \c t ->
      withSpend t (cltvSpend c),
    BlockCase "a signature that is not strict DER" (always "blk-bad-inputs") $ \c t ->
      withSpend t (nonDer c),
    BlockCase "a coinbase without the height" (const Nothing) $ \_ t ->
      blockOn t 0x20000000 (bareCoinbase 0x53 (blockSubsidy bchRegTest (t.height + 1))) [],
    BlockCase "a coinbase that repeats an unspent coinbase" (always "bad-txns-BIP30") $ \c t ->
      blockOn t 0x20000000 c.unspentCoinbase [],
    BlockCase "a coinbase that repeats a spent coinbase" (const Nothing) $ \c t ->
      blockOn t 0x20000000 c.spentCoinbase []
  ]
    <> [ BlockCase ("a header of version " <> show v) (versionVerdict v) $ \_ t ->
           blockOn t v (coinbaseAt (t.height + 1) (blockSubsidy bchRegTest (t.height + 1))) []
       | v <- [1, 2, 3, 4]
       ]
  where
    from h reason height = if height >= h then Just reason else Nothing
    always reason = const (Just reason)
    versionVerdict v h
      | (v < 3 && h >= 1251) || (v < 4 && h >= 1351) = Just (badVersion v)
      | otherwise = Nothing

-- | The cases in the mempool: the spends of the cases in a block.
txCases :: [TxCase]
txCases =
  [ TxCase "a relative lock in blocks not passed" (const . relativeBlocks),
    TxCase "a relative lock in seconds not passed" (const . relativeSeconds),
    TxCase "a lock time after the median time past" lockTimeBefore,
    TxCase "an OP_CHECKSEQUENCEVERIFY not met" (const . csvSpend),
    TxCase "an OP_CHECKLOCKTIMEVERIFY not met" (const . cltvSpend),
    TxCase "a signature that is not strict DER" (const . nonDer)
  ]

-- | The reject reason of the node for a header of an old version.
badVersion :: Word32 -> Text
badVersion v = "bad-version(0x" <> T.pack (pad (showHex v "")) <> ")"
  where
    pad s = replicate (8 - length s) '0' <> s

{- The funding transaction and the spends -}

-- | Each funded output.
amount, fee :: Word64
amount = 1000000
fee = 2000

-- | @OP_5 OP_CHECKSEQUENCEVERIFY@ and @OP_16 OP_CHECKLOCKTIMEVERIFY@, as
-- redeem scripts.
csvRedeem, cltvRedeem :: ByteString
csvRedeem = B.pack [0x55, 0xb2]
cltvRedeem = B.pack [0x60, 0xb1]

-- | Pay to the hash of a redeem script of 20 bytes.
p2sh :: ByteString -> ByteString
p2sh redeem = B.pack [0xa9, 0x14] <> runPutS (serialize (addressHash redeem)) <> B.singleton 0x87

-- | The outputs of the funding transaction, in order: the two redeem
-- scripts, then five coins of key 1 (a relative lock in blocks, one in
-- seconds, a lock time, a lock time at the time of the block, a signature
-- that is not DER), then the change to key 0.
fundingOutputs :: Word64 -> [TxOut]
fundingOutputs total =
  [TxOut amount (p2sh csvRedeem), TxOut amount (p2sh cltvRedeem)]
    <> replicate 5 (TxOut amount (p2pkhOf 1))
    <> [TxOut (total - 7 * amount - 10000) (p2pkhOf 0)]

-- | The coin number i of the funding transaction.
fundedCoin :: Coins -> Int -> (OutPoint, Utxo)
fundedCoin c i = case drop i c.funded of
  x : _ -> x
  [] -> error "no such coin"

-- | A transaction of version 2 that spends one coin to key 99, with this
-- sequence.
spendOf :: (OutPoint, Utxo) -> Word32 -> Tx
spendOf (op, _) sq = Tx 2 [TxIn op B.empty sq] [TxOut (amount - fee) (p2pkhOf 99)] [] 0

-- | Spend a coin of key 1, signed.
signed :: (OutPoint, Utxo) -> Tx -> Tx
signed (_, u) = signP2pkh False 1 [u]

relativeBlocks :: Coins -> Tx
relativeBlocks c = let x = fundedCoin c 2 in signed x (spendOf x 0xffff)

relativeSeconds :: Coins -> Tx
relativeSeconds c = let x = fundedCoin c 3 in signed x (spendOf x 0x40ffff)

-- | A lock time one second before the time of the next block, which is
-- after the median time past of the tip.
lockTimeBefore :: Coins -> Tip -> Tx
lockTimeBefore c t = let x = fundedCoin c 4 in signed x ((spendOf x 0) {locktime = blockTime t - 1})

csvSpend :: Coins -> Tx
csvSpend c = withScript (B.cons 2 csvRedeem) (spendOf (fundedCoin c 0) 0)

cltvSpend :: Coins -> Tx
cltvSpend c = withScript (B.cons 2 cltvRedeem) (spendOf (fundedCoin c 1) 0)

-- | An ECDSA signature with a byte added after its DER encoding, before
-- the hash type: the node checks the encoding (strict encoding and low S
-- ask for DER from block 1), and refuses it.
nonDer :: Coins -> Tx
nonDer c =
  let x = fundedCoin c 6
      tx = signed x (spendOf x sequenceFinal)
   in case tx.inputs of
        i : _ | Just s <- longer i.script -> withScript s tx
        _ -> error "no signature"
  where
    longer s = case B.uncons s of
      Just (len, rest)
        | len >= 9 && len <= 74 ->
            let (sig, others) = B.splitAt (fromIntegral len) rest
             in Just (B.cons (len + 1) (B.init sig <> B.pack [0, B.last sig]) <> others)
      _ -> Nothing

sequenceFinal :: Word32
sequenceFinal = 0xffffffff

withScript :: ByteString -> Tx -> Tx
withScript s tx = tx {inputs = [TxIn i.outpoint s i.sequence | i <- take 1 tx.inputs] <> drop 1 tx.inputs}

{- Blocks -}

-- | The time of the block over a tip.
blockTime :: Tip -> Word32
blockTime t = t.header.timestamp + 600

-- | A block over the tip, of this version, with this coinbase and these
-- transactions in the canonical order, mined.
blockOn :: Tip -> Word32 -> Tx -> [Tx] -> Block
blockOn t v cb txs = Block {header = fromMaybe h (mineBlock bchRegTest 0 h), txs = all'}
  where
    all' = cb : ctorOrder txs
    h =
      BlockHeader
        { version = v,
          prev = headerHash t.header,
          merkle = fst (blockMerkleRoot all'),
          timestamp = blockTime t,
          bits = 0x207fffff,
          nonce = 0
        }

-- | A block with one spend of a funded coin, and a coinbase that takes its
-- fee.
withSpend :: Tip -> Tx -> Block
withSpend t tx = plainBlock t fee [tx]

-- | A block over the tip with a coinbase that holds the height and takes
-- these fees.
plainBlock :: Tip -> Word64 -> [Tx] -> Block
plainBlock t fees = blockOn t 0x20000000 (coinbaseAt (t.height + 1) (blockSubsidy bchRegTest (t.height + 1) + fees))

-- | A coinbase whose script is a byte twice, not the height, paying this
-- much to key 0.
bareCoinbase :: Word8 -> Word64 -> Tx
bareCoinbase b v = Tx 2 [TxIn nullOutPoint (B.pack [b, b]) sequenceFinal] [TxOut v (p2pkhOf 0)] [] 0

{- The walk -}

hexOf :: (Serial a) => a -> Text
hexOf = encodeHex . runPutS . serialize

walk :: Node -> IO Walk
walk node = do
  let addr = fromMaybe (error "address") (addrToText bchRegTest (p2pkhAddr (addressHash (pubOf 0))))
      generate :: Int -> IO ()
      generate n = when (n > 0) (() <$ rpc node "generatetoaddress" [Number (fromIntegral n), String addr])
  generate 101
  block1 <- getBlock node =<< rpc node "getblockhash" [Number 1]
  cb1 <- case block1.txs of
    t : _ -> return t
    [] -> fail "no coinbase"
  out1 <- case cb1.outputs of
    o : _ -> return o
    [] -> fail "no output"
  let coin1 = Utxo out1 1 True
      spendCb1 = Tx 2 [TxIn (OutPoint (txId cb1) 0) B.empty sequenceFinal] (fundingOutputs out1.value) [] 0
      funding = signP2pkh False 0 [coin1] spendCb1
      funded =
        [ (OutPoint (txId funding) (fromIntegral i), Utxo o 102 False)
        | (i, o) <- zip [0 :: Int ..] funding.outputs
        ]
      unspentCb = bareCoinbase 0x51 amount
      spentCb = bareCoinbase 0x52 amount
  mtp101 <- mtpAt node 101
  -- block 102: the funding; 103 and 104: the two coinbases without height
  t101 <- tipOf node
  s102 <- submit node [(OutPoint (txId cb1) 0, coin1)] t101 (plainBlock t101 10000 [funding])
  t102 <- tipOf node
  s103 <- submit node [] t102 (blockOn t102 0x20000000 unspentCb [])
  t103 <- tipOf node
  s104 <- submit node [] t103 (blockOn t103 0x20000000 spentCb [])
  t104 <- tipOf node
  generate (fromIntegral (204 - t104.height))
  t204 <- tipOf node
  let spentCoin = (OutPoint (txId spentCb) 0, Utxo (TxOut amount (p2pkhOf 0)) 104 True)
      spendCb = signP2pkh False 0 [snd spentCoin] (spendOf spentCoin sequenceFinal)
  s205 <- submit node [spentCoin] t204 (plainBlock t204 fee [spendCb])
  let coins =
        Coins
          { funded,
            unspentCoinbase = unspentCb,
            spentCoinbase = spentCb,
            mtp101
          }
      view = funded <> [(OutPoint (txId unspentCb) 0, Utxo (TxOut amount (p2pkhOf 0)) 103 True)]
  rows <- forM heights $ \h -> do
    previous <- tipOf node
    generate (fromIntegral (h - 1 - previous.height))
    tip <- tipOf node
    when (tip.height /= h - 1) $ fail ("the tip is not at " <> show (h - 1))
    let ctx =
          ChainContext
            { height = h,
              medianTimePast = tip.mtp,
              medianTimeAt = \x -> if x == 101 then Just mtp101 else Nothing
            }
    bs <- forM blockCases $ \c -> do
      let blk = c.build coins tip
          ours
            | not (validVersion bchRegTest h blk.header.version) = Just (badVersion blk.header.version)
            | otherwise = blockVerdict ctx view blk
      theirs <- proposal node blk
      return ((h, c.name), (ours, theirs))
    ms <- forM txCases $ \c -> do
      let tx = c.build coins tip
          ours =
            either
              (\e -> Just (codeOf (rejectCode e) <> ": " <> rejectReason e))
              (const Nothing)
              (acceptToMemoryPool defaultPolicy bchRegTest ctx (`lookup` view) tx)
      theirs <- mempoolOf node tx
      return ((h, c.name), (ours, theirs))
    return (bs, ms)
  return
    Walk
      { blocks = Map.fromList (concatMap fst rows),
        mempool = Map.fromList (concatMap snd rows),
        setup = [("block 102", s102), ("block 103", s103), ("block 104", s104), ("block 205", s205)]
      }

-- | Submit a block over the tip: the verdict of the library, then that of
-- @submitblock@.
submit :: Node -> [(OutPoint, Utxo)] -> Tip -> Block -> IO Outcome
submit node coins t blk = do
  let h = t.height + 1
      ctx = ChainContext {height = h, medianTimePast = t.mtp, medianTimeAt = const Nothing}
  answer <- rpc node "submitblock" [String (hexOf blk)]
  return (blockVerdict ctx coins blk, verdictOf answer)

-- | The verdict of the library on a block, given the coins it may ask for.
blockVerdict :: ChainContext -> [(OutPoint, Utxo)] -> Block -> Verdict
blockVerdict ctx coins blk =
  either (Just . blockRejectReason) (const Nothing) (validateBlock bchRegTest ctx Nothing (`lookup` coins) blk)

verdictOf :: Value -> Verdict
verdictOf = \case
  Null -> Nothing
  String r -> Just r
  other -> Just (T.pack (show other))

codeOf :: RejectCode -> Text
codeOf = \case
  RejectInvalid -> "16"
  RejectNonstandard -> "64"
  RejectInsufficientFee -> "66"
  RejectDuplicate -> "18"
  RejectHighFee -> "256"
  RejectNone -> "0"

proposal :: Node -> Block -> IO Verdict
proposal node blk =
  verdictOf <$> rpc node "getblocktemplate" [object ["mode" .= ("proposal" :: Text), "data" .= hexOf blk]]

mempoolOf :: Node -> Tx -> IO Verdict
mempoolOf node tx = do
  answer <- rpc node "testmempoolaccept" [Array (V.singleton (String (hexOf tx)))]
  case answer of
    Array a | Just r <- a V.!? 0 -> do
      allowed <- at "allowed" r
      case allowed of
        Bool True -> return Nothing
        _ -> Just <$> textAt "reject-reason" r
    _ -> fail "testmempoolaccept"

getBlock :: Node -> Value -> IO Block
getBlock node hash = do
  hex <- textAt' =<< rpc node "getblock" [hash, Number 0]
  either fail return (runGetS deserialize (fromMaybe (error "hex") (decodeHex hex)))

-- | The best block, its height and its median time past.
tipOf :: Node -> IO Tip
tipOf node = do
  hash <- rpc node "getbestblockhash" []
  hex <- textAt' =<< rpc node "getblockheader" [hash, Bool False]
  header <- either fail return (runGetS deserialize (fromMaybe (error "hex") (decodeHex hex)))
  verbose <- rpc node "getblockheader" [hash, Bool True]
  height <- intAt "height" verbose
  mtp <- intAt "mediantime" verbose
  return Tip {header, height = fromIntegral height, mtp = fromIntegral mtp}

-- | The median time past of the block at a height.
mtpAt :: Node -> Int -> IO Word32
mtpAt node h = do
  hash <- rpc node "getblockhash" [Number (fromIntegral h)]
  verbose <- rpc node "getblockheader" [hash, Bool True]
  fromIntegral <$> intAt "mediantime" verbose

intAt :: Text -> Value -> IO Int
intAt k v =
  at k v >>= \case
    Number n | Just i <- toBoundedInteger n -> return i
    other -> fail ("not a number: " <> show other)

textAt' :: Value -> IO Text
textAt' (String t) = return t
textAt' v = fail ("not text: " <> show v)
