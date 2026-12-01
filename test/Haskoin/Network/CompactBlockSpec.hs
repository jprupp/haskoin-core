{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Compact blocks made from blocks and rebuilt from a mempool and the
-- transactions of a @blocktxn@ ("Haskoin.Network.CompactBlock").
module Haskoin.Network.CompactBlockSpec (spec) where

import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.List (nub)
import Data.Word (Word32, Word64)
import Haskoin.Block
import Haskoin.Network.CompactBlock
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

-- | A transaction like a coinbase, distinct for each tag and number.
coinbaseTx :: Word32 -> Int -> Tx
coinbaseTx tag i =
  Tx
    { version = 1,
      inputs =
        [ TxIn
            { outpoint = OutPoint {hash = zero, index = maxBound},
              script = runPutS (serialize tag >> serialize (fromIntegral i :: Word64)),
              sequence = maxBound
            }
        ],
      outputs = [TxOut {value = 5000000000, script = B.singleton 0x51}],
      witness = [],
      locktime = 0
    }
  where
    zero = "0000000000000000000000000000000000000000000000000000000000000000"

-- | A block of so many transactions with distinct ids, whose header commits
-- to them.
blockOf :: Int -> Block
blockOf n =
  let txs = [coinbaseTx 5 i | i <- [0 .. n - 1]]
      g = btcRegTest.genesisHeader
      root = either (const g.merkle) id (buildMerkleRoot (map txHash txs))
   in Block (BlockHeader g.version g.prev root g.timestamp g.bits g.nonce) txs

-- | What a verdict says, without the block it may hold.
data Told = Whole [TxHash] | Lacking [Int] | Failed | Malformed
  deriving (Eq, Show)

told :: CompactVerdict -> Told
told = \case
  CompactComplete b -> Whole (map txHash b.txs)
  CompactMissing is -> Lacking (map fromIntegral is)
  CompactFailed -> Failed
  CompactInvalid -> Malformed

spec :: Spec
spec = describe "a compact block" $ do
  it "takes its short ids from witness ids on Bitcoin and txids on Bitcoin Cash" $ do
    shortIdKind btcRegTest `shouldBe` ByWitnessId
  prop "carries the coinbase and a short id of six bytes for each other transaction" $
    forAll (choose (1, 40)) $ \n -> \nonce ->
      let blk = blockOf n
          cb = compactBlock ByWitnessId nonce blk
       in conjoin
            [ map (.index) cb.prefilled === [0],
              map (txHash . (.tx)) cb.prefilled === map txHash (take 1 blk.txs),
              length cb.shortIds === n - 1,
              property (all (<= maxShortId) cb.shortIds)
            ]
  prop "is rebuilt into its block from a mempool that has its transactions" $
    forAll (choose (1, 40)) $ \n -> \nonce ->
      forAll (elements [ByTxId, ByWitnessId]) $ \kind ->
        let blk = blockOf n
            others = [coinbaseTx 6 i | i <- [0 .. 9]]
         in told (rebuild kind (others <> drop 1 blk.txs) (compactBlock kind nonce blk))
              === Whole (map txHash blk.txs)
  prop "names the positions that the mempool lacks, and takes them from the peer" $
    forAll (choose (2, 40)) $ \n -> \nonce ->
      forAll (sublistOf [1 .. n - 1]) $ \gone ->
        let blk = blockOf n
            cb = compactBlock ByWitnessId nonce blk
            pool = [tx | (i, tx) <- zip [0 :: Int ..] blk.txs, i `notElem` (0 : gone)]
            sent = [tx | (i, tx) <- zip [0 ..] blk.txs, i `elem` gone]
         in conjoin
              [ told (rebuild ByWitnessId pool cb)
                  === if null gone then Whole (map txHash blk.txs) else Lacking gone,
                told (fill ByWitnessId pool cb sent) === Whole (map txHash blk.txs)
              ]
  it "refuses transactions that are not those of the header" $ do
    let blk = blockOf 4
        cb = compactBlock ByWitnessId 9 blk
        pool = drop 2 blk.txs
    told (fill ByWitnessId pool cb [coinbaseTx 8 1]) `shouldBe` Failed
    told (fill ByWitnessId pool cb []) `shouldBe` Malformed
    told (fill ByWitnessId pool cb (take 2 (drop 1 blk.txs))) `shouldBe` Malformed
  it "fails without blame when two transactions of the block have one short id" $ do
    let blk = blockOf 4
        cb = compactBlock ByWitnessId 9 blk
        twice = cb {shortIds = take 1 cb.shortIds <> take 1 cb.shortIds <> drop 2 cb.shortIds}
    told (rebuild ByWitnessId (drop 1 blk.txs) twice) `shouldBe` Failed
  it "finds a transaction that the mempool lists twice" $ do
    let blk = blockOf 3
        cb = compactBlock ByWitnessId 9 blk
    told (rebuild ByWitnessId (drop 1 blk.txs <> drop 1 blk.txs) cb)
      `shouldBe` Whole (map txHash blk.txs)
  it "refuses a compact block with a transaction placed wrong, or none at all" $ do
    let blk = blockOf 3
        cb = compactBlock ByWitnessId 9 blk
        coinbase = take 1 blk.txs
    told (rebuild ByWitnessId [] cb {prefilled = [PrefilledTx 7 tx | tx <- coinbase]})
      `shouldBe` Malformed
    told (rebuild ByWitnessId [] cb {prefilled = [PrefilledTx 0 tx | tx <- coinbase <> coinbase]})
      `shouldBe` Malformed
    told (rebuild ByWitnessId [] cb {shortIds = [], prefilled = []}) `shouldBe` Malformed
    told (rebuild ByWitnessId [] cb {prefilled = [PrefilledTx 0 (Tx 1 [] [] [] 0)]}) `shouldBe` Malformed
  it "refuses a null header" $ do
    let blk = blockOf 2
        cb = compactBlock ByWitnessId 9 blk
        h = cb.header
        nullHeader = BlockHeader h.version h.prev h.merkle h.timestamp 0 h.nonce
    told (rebuild ByWitnessId (drop 1 blk.txs) (CompactBlock nullHeader cb.nonce cb.shortIds cb.prefilled))
      `shouldBe` Malformed
  prop "gives distinct short ids to distinct transactions, here" $ \nonce ->
    let cb = compactBlock ByTxId nonce (blockOf 30)
     in length (nub cb.shortIds) === 29
