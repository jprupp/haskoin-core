{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The JSON codecs of "Haskoin.Store.Api.Json" and
-- "Haskoin.Store.Api.Json.Binfo": for every generated value, what the codec
-- writes is what the store's encoder writes, byte for byte, validates
-- against the codec's schema, and decodes back to the value. A failure of
-- the schema means that the schema is wrong: the encoders are the store's.
module Haskoin.Store.Api.JsonSpec (spec) where

import Data.Aeson qualified as A
import Data.Aeson.Encoding qualified as E
import Haskoin
import Haskoin.Store.Api.Json
import Haskoin.Store.Api.Json.Binfo
import Haskoin.Store.Data
import Haskoin.Store.Gen
import Haskoin.Store.Laws (codecLaws, codecMarshalLaws)
import Haskoin.Util.Arbitrary
import Test.Hspec
import Test.QuickCheck
import Warpy.Json (Json (..), booleanJson, conforms, nullableJson)

spec :: Spec
spec = do
  describe "Codecs of JSON with schemas" $ do
    codecLaws txHashJson A.toEncoding arbitraryTxHash
    codecLaws booleanJson A.toEncoding arbitrary
    codecLaws (nullableJson booleanJson) A.toEncoding arbitrary
    codecLaws (serialListJson txHashJson) A.toEncoding (SerialList <$> listOf arbitraryTxHash)
    codecLaws (genericResultJson "BooleanResult" booleanJson) A.toEncoding (GenericResult <$> arbitrary)
    codecLaws
      (genericResultJson "NullableBooleanResult" (nullableJson booleanJson))
      A.toEncoding
      (GenericResult <$> arbitrary)
    codecLaws (rawResultJson "RawBlock") A.toEncoding (RawResult <$> anyNet arbitraryBlock)
    codecLaws (rawResultJson "RawTx") A.toEncoding (RawResult <$> anyNet arbitraryTx)
    codecLaws (rawResultListJson "RawBlocks") A.toEncoding (RawResultList <$> small (anyNet arbitraryBlock))
    codecLaws (rawResultListJson "RawTxs") A.toEncoding (RawResultList <$> small (anyNet arbitraryTx))
    codecLaws txIdJson A.toEncoding arbitrary
    codecLaws blockRefJson A.toEncoding arbitrary
    codecLaws txRefJson A.toEncoding arbitrary
    codecLaws spenderJson A.toEncoding arbitrary
    codecLaws xPubSummaryJson A.toEncoding arbitrary
    codecLaws blockHealthJson A.toEncoding arbitrary
    codecLaws timeHealthJson A.toEncoding arbitrary
    codecLaws maxHealthJson A.toEncoding arbitrary
    codecLaws databaseWritesJson A.toEncoding arbitrary
    codecLaws databaseHealthJson A.toEncoding arbitrary
    codecLaws mempoolHealthJson A.toEncoding arbitrary
    codecLaws nodeHealthJson A.toEncoding arbitrary
    codecLaws priceServiceJson A.toEncoding arbitrary
    codecLaws priceHealthJson A.toEncoding arbitrary
    codecLaws healthCheckJson A.toEncoding arbitrary
    codecLaws openFilesLimitJson A.toEncoding arbitrary
    codecLaws dbBlockCacheJson A.toEncoding arbitrary
    codecLaws dbFamilyStatsJson A.toEncoding arbitrary
    codecLaws dbTotalsJson A.toEncoding (dbTotals <$> arbitrary)
    codecLaws dbStatsJson A.toEncoding arbitrary
    codecLaws eventJson A.toEncoding arbitrary
    codecLaws exceptJson A.toEncoding arbitrary

  describe "The law of a codec" $
    it "catches a schema that the encoder does not fit" $
      forAll arbitrary $ \x ->
        conforms blockRefJson {schema = blockHashSchema} (x :: BlockRef) `shouldNotBe` []

  describe "Codecs of JSON with schemas, of a network" $ do
    codecMarshalLaws blockDataJson marshalEncoding arbitraryBlockData
    codecMarshalLaws storeInputJson marshalEncoding arbitraryStoreInput
    codecMarshalLaws storeOutputJson marshalEncoding arbitraryStoreOutput
    codecMarshalLaws transactionJson marshalEncoding arbitraryTransaction
    codecMarshalLaws balanceJson marshalEncoding arbitraryBalance
    codecMarshalLaws tokenBalanceJson marshalEncoding arbitraryTokenBalance
    codecMarshalLaws unspentJson marshalEncoding arbitraryUnspent
    codecMarshalLaws xPubBalJson marshalEncoding arbitraryXPubBal
    codecMarshalLaws xPubUnspentJson marshalEncoding arbitraryXPubUnspent
    codecMarshalLaws eventCommandJson marshalEncoding arbitraryEventCommand
    codecMarshalLaws
      (serialListJson . transactionJson)
      (\net -> E.list (marshalEncoding net) . (.get))
      (fmap SerialList . small . arbitraryTransaction)

  describe "Codecs of JSON with schemas, of Blockchain.info" $ do
    codecLaws binfoTxIdJson A.toEncoding arbitrary
    codecLaws binfoShortBalJson A.toEncoding arbitrary
    codecLaws binfoWalletJson A.toEncoding arbitrary
    codecLaws binfoSpenderJson A.toEncoding arbitrary
    codecLaws binfoInfoJson A.toEncoding arbitrary
    codecLaws binfoBlockInfoJson A.toEncoding arbitrary
    codecLaws binfoRateJson A.toEncoding arbitrary
    codecLaws binfoHistoryJson A.toEncoding arbitrary
    codecLaws binfoTickerJson A.toEncoding arbitrary
    codecLaws binfoSymbolJson A.toEncoding arbitrary
    codecLaws binfoHeaderJson A.toEncoding arbitrary
    codecLaws binfoBlockInfosJson A.toEncoding arbitrary
    codecMarshalLaws binfoMultiAddrJson marshalEncoding arbitraryBinfoMultiAddr
    codecMarshalLaws binfoRawAddrJson marshalEncoding arbitraryBinfoRawAddr
    codecMarshalLaws binfoBalanceJson marshalEncoding arbitraryBinfoBalance
    codecMarshalLaws binfoBalancesJson marshalEncoding (small . arbitraryBinfoBalance)
    codecMarshalLaws binfoUnspentJson marshalEncoding arbitraryBinfoUnspent
    codecMarshalLaws binfoUnspentsJson marshalEncoding arbitraryBinfoUnspents
    codecMarshalLaws binfoBlockJson marshalEncoding arbitraryBinfoBlock
    codecMarshalLaws binfoBlocksJson marshalEncoding (small . arbitraryBinfoBlock)
    codecMarshalLaws binfoTxJson marshalEncoding arbitraryBinfoTx
    codecMarshalLaws binfoTxsJson marshalEncoding (small . arbitraryBinfoTx)
    codecMarshalLaws binfoTxInputJson marshalEncoding arbitraryBinfoTxInput
    codecMarshalLaws binfoTxOutputJson marshalEncoding arbitraryBinfoTxOutput
    codecMarshalLaws binfoXPubPathJson marshalEncoding arbitraryBinfoXPubPath
    codecMarshalLaws binfoMempoolJson marshalEncoding arbitraryBinfoMempool
  where
    anyNet g = elements allNets >>= g
