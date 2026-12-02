{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}

-- | The table of block records and the groups of its rows
-- ("Haskoin.Validation.NodeFiles.BlockTable"), on the block files of the
-- regtest node and on a few made-up records. Ported from the spec of
-- haskoin-indexer.
module Haskoin.Validation.NodeFiles.BlockTableSpec (spec) where

import Control.Exception (evaluate)
import Control.Monad (forM)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Vector.Unboxed qualified as VU
import Haskoin.Block.Common (headerHash)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Validation.NodeFiles (BlockRecord (..), Place (..))
import Haskoin.Validation.NodeFiles.BlockTable
import Haskoin.Validation.NodeFiles.ChainMapSpec (loadBlockRecords)
import Test.Hspec

spec :: Spec
spec = do
  describe "blockTable" $ do
    it "holds the 132 records of blk00000.dat, each at its row" $ do
      records <- loadBlockRecords 0
      let table = blockTable records
      rowCount table `shouldBe` 132
      map (recordAt table) [0 .. 131] `shouldBe` map Just records
    it "gives the place, count, header and hash of row 131 of blk00000.dat as its record has them" $ do
      records <- loadBlockRecords 0
      let table = blockTable records
      case drop 131 records of
        r : _ ->
          (placeAt table 131, txCountAt table 131, headerBytesAt table 131, hashBytesAt table 131)
            `shouldBe` ( Just r.place,
                         Just r.txCount,
                         runPutS (serialize r.header),
                         runPutS (serialize (headerHash r.header))
                       )
        [] -> expectationFailure "no row 131"
    it "gives nothing for a row out of the table, or an error for its bytes" $ do
      table <- blockTable <$> loadBlockRecords 0
      (recordAt table 132, placeAt table (-1)) `shouldBe` (Nothing, Nothing)
      evaluate (headerBytesAt table 132) `shouldThrow` anyErrorCall
      evaluate (hashBytesAt table (-1)) `shouldThrow` anyErrorCall

  describe "mconcat" $
    it "puts the tables of the five block files one after the other: 250 rows, block 131 at row 132" $ do
      tables <- map blockTable <$> forM [0 .. 4] loadBlockRecords
      let table = mconcat tables
      (rowCount table, placeAt table 132) `shouldBe` (250, Just (Place 1 8 49350))

  describe "inFileOrder" $ do
    it "puts the records by file, then by offset, whatever their order was" $
      map (.place) (rowsOfTable (inFileOrder (blockTable [madeUp 1 8, madeUp 0 300, madeUp 0 8])))
        `shouldBe` [Place 0 8 100, Place 0 300 100, Place 1 8 100]
    it "changes nothing in a table that is by place already" $ do
      table <- blockTable <$> loadBlockRecords 3
      inFileOrder table `shouldBe` table

  describe "groupRows" $ do
    it "gives the rows of each key, rising" $ do
      let groups = groupRows (VU.fromList [2, 0, 2, 0, 1])
      map (VU.toList . rowsOf groups) [0, 1, 2] `shouldBe` [[1, 3], [4], [0, 2]]
    it "lists every row that has a key, by key" $
      VU.toList (groupedRows (groupRows (VU.fromList [2, 0, 2, 0, 1]))) `shouldBe` [1, 3, 4, 0, 2]
    it "puts a row with a key below 0 in no group" $ do
      let groups = groupRows (VU.fromList [0, -1, 0])
      (VU.toList (rowsOf groups 0), VU.toList (groupedRows groups)) `shouldBe` ([0, 2], [0, 2])
    it "gives no row for a key that no row has" $ do
      let groups = groupRows (VU.fromList [0, 2])
      map (VU.toList . rowsOf groups) [-1, 1, 3] `shouldBe` [[], [], []]
    it "gives no group for no row" $
      VU.toList (rowsOf (groupRows VU.empty) 0) `shouldBe` []

-- | The records of a table, by row.
rowsOfTable :: BlockTable -> [BlockRecord]
rowsOfTable table = [r | Just r <- map (recordAt table) [0 .. rowCount table - 1]]

-- | A made-up record of 100 bytes at this offset of the block file with
-- this number, with the header of the first block of regtest and one
-- transaction.
madeUp :: Int -> Int -> BlockRecord
madeUp file offset = BlockRecord (Place file offset 100) btcRegTest.genesisHeader 1
