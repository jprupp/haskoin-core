{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The JSON codecs of "Haskoin.Store.Api.Json" and
-- "Haskoin.Store.Api.Json.Binfo": for every generated value, what the codec
-- writes is what the store's encoder writes, byte for byte, validates
-- against the codec's schema, and decodes back to the value. A failure of
-- the schema means that the schema is wrong: the encoders are the store's.
module Haskoin.Store.Api.JsonSpec (spec) where

import Chains
import Data.Aeson qualified as A
import Data.Aeson.Encoding qualified as E
import Data.ByteString.Builder qualified as B
import Haskoin.Network.Data (Network)
import Haskoin.Store.Api.Binfo (binfoBlockForm, binfoBlockParts, binfoBlocksOfParts)
import Haskoin.Store.Api.Json
import Haskoin.Store.Api.Json.Binfo
import Haskoin.Store.Data
import Haskoin.Store.Gen
import Haskoin.Store.Laws (Codec (..), codecLaws, netCodecLaws, netCodecWith)
import Haskoin.Util.Arbitrary
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck
import Warpy.Json (Json (..), booleanJson, conforms, encodeJson, nullableJson)
import Warpy.Stream (Form (..), JsonForm (..), wholeItems, written)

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
    netCodecWith $ \(_ :: Network n) -> Codec (rawResultJson "RawBlock") A.toEncoding (RawResult <$> arbitraryBlock @n)
    netCodecWith $ \(_ :: Network n) -> Codec (rawResultJson "RawTx") A.toEncoding (RawResult <$> arbitraryTx @n)
    netCodecWith $ \(_ :: Network n) ->
      Codec (rawResultListJson "RawBlocks") A.toEncoding (RawResultList <$> small (arbitraryBlock @n))
    netCodecWith $ \(_ :: Network n) ->
      Codec (rawResultListJson "RawTxs") A.toEncoding (RawResultList <$> small (arbitraryTx @n))
    codecLaws blockRefJson A.toEncoding arbitrary
    codecLaws txRefJson A.toEncoding arbitrary
    codecLaws spenderJson A.toEncoding arbitrary
    codecLaws xPubSummaryJson A.toEncoding arbitrary
    codecLaws healthJson A.toEncoding arbitrary
    codecLaws checkJson A.toEncoding arbitrary
    codecLaws serviceHealthJson A.toEncoding arbitrary
    codecLaws preparePhaseJson A.toEncoding arbitrary
    codecLaws preparationHealthJson A.toEncoding arbitrary
    codecLaws nodeHealthJson A.toEncoding arbitrary
    codecLaws blocksHealthJson A.toEncoding arbitrary
    codecLaws databaseWritesJson A.toEncoding arbitrary
    codecLaws databaseHealthJson A.toEncoding arbitrary
    codecLaws mempoolHealthJson A.toEncoding arbitrary
    codecLaws fleetHealthJson A.toEncoding arbitrary
    codecLaws priceServiceJson A.toEncoding arbitrary
    codecLaws priceHealthJson A.toEncoding arbitrary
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
    netCodecLaws blockDataJson arbitraryBlockData
    netCodecLaws storeInputJson arbitraryStoreInput
    netCodecLaws storeOutputJson arbitraryStoreOutput
    netCodecLaws transactionJson arbitraryTransaction
    netCodecLaws balanceJson arbitraryBalance
    netCodecLaws tokenBalanceJson arbitraryTokenBalance
    netCodecLaws unspentJson arbitraryUnspent
    netCodecLaws xPubBalJson arbitraryXPubBal
    netCodecLaws xPubUnspentJson arbitraryXPubUnspent
    netCodecLaws eventCommandJson arbitraryEventCommand
    netCodecWith $ \net ->
      Codec
        (serialListJson (transactionJson))
        (E.list A.toEncoding . (.get))
        (SerialList <$> small (arbitraryTransaction net))

  describe "Codecs of JSON with schemas, of Blockchain.info" $ do
    codecLaws binfoTxIdJson A.toEncoding arbitrary
    codecLaws binfoShortBalJson A.toEncoding arbitrary
    codecLaws binfoWalletJson A.toEncoding arbitrary
    codecLaws binfoSpenderJson A.toEncoding arbitrary
    codecLaws binfoInfoJson A.toEncoding arbitrary
    codecLaws binfoBlockInfoJson A.toEncoding arbitrary
    codecLaws binfoHistoryJson A.toEncoding arbitrary
    codecLaws binfoSymbolJson A.toEncoding arbitrary
    codecLaws binfoHeaderJson A.toEncoding arbitrary
    netCodecLaws binfoMultiAddrJson arbitraryBinfoMultiAddr
    netCodecLaws binfoRawAddrJson arbitraryBinfoRawAddr
    netCodecLaws binfoBalanceJson arbitraryBinfoBalance
    netCodecLaws binfoUnspentJson arbitraryBinfoUnspent
    netCodecLaws binfoUnspentsJson arbitraryBinfoUnspents
    netCodecLaws binfoBlockJson arbitraryBinfoBlock
    -- the blocks in the field blocks, as the instance of a list of them
    -- wrote them before the networks were types
    netCodecWith $ \net ->
      Codec
        binfoBlocksJson
        (\bs -> E.pairs (E.pair "blocks" (E.list A.toEncoding bs)))
        (small (arbitraryBinfoBlock net))
    -- the head of a block has no transactions: they are streamed after it
    netCodecWith $ \net ->
      Codec (binfoBlockHeadJson) (E.pairs . binfoBlockHead) (binfoBlockWithTxs [] <$> arbitraryBinfoBlock net)
    describe "a block of Blockchain.info streamed in parts" $ do
      prop "has the bytes of the block written whole" $ eachChain $ \net ->
        forAll (arbitraryBinfoBlock net) $ \b ->
          (B.toLazyByteString <$> written (binfoBlockForm) (binfoBlockParts b))
            === Right (E.encodingToLazyByteString (A.toEncoding b))
      prop "and blocks in a field, those of the list written whole" $ eachChain $ \net ->
        forAll (small (arbitraryBinfoBlock net)) $ \bs ->
          ( B.toLazyByteString
              <$> written (InField "blocks" (ArrayOfParts (binfoBlockForm))) (concatMap binfoBlockParts bs)
          )
            === Right (encodeJson (binfoBlocksJson) bs)
      prop "is read back to the same blocks" $ eachChain $ \net ->
        forAll (small (arbitraryBinfoBlock net)) $ \bs ->
          let form = FormJson (InField "blocks" (ArrayOfParts (binfoBlockForm)))
           in (wholeItems form (encodeJson (binfoBlocksJson) bs) >>= binfoBlocksOfParts) === Right bs
    netCodecLaws binfoTxJson arbitraryBinfoTx
    netCodecLaws binfoTxInputJson arbitraryBinfoTxInput
    netCodecLaws binfoTxOutputJson arbitraryBinfoTxOutput
    netCodecLaws binfoXPubPathJson arbitraryBinfoXPubPath
    netCodecLaws binfoMempoolJson arbitraryBinfoMempool
