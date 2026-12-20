{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# OPTIONS_GHC -Wno-orphans #-}

-- |
-- Generators of the data of the store, for property tests. Collections of
-- large values (transactions, blocks, inputs, outputs) are kept to three
-- elements: a round trip of one element tests the encoding as well as a round
-- trip of a hundred, and big values made the tests take minutes.
module Haskoin.Store.Gen
  ( small,
    small1,
    arbitraryTxData,
    arbitraryStoreInput,
    arbitraryStoreOutput,
    arbitraryTransaction,
    arbitraryXPubSpec,
    arbitraryEventCommand,
    arbitraryDeriveType,
    arbitraryBalance,
    arbitraryTokenBalance,
    arbitraryUnspent,
    arbitraryBlockData,
    arbitraryXPubBal,
    arbitraryXPubUnspent,
    arbitraryBinfoMultiAddr,
    arbitraryBinfoRawAddr,
    arbitraryBinfoBalance,
    arbitraryBinfoBlock,
    arbitraryBinfoTx,
    arbitraryBinfoTxInput,
    arbitraryBinfoTxOutput,
    arbitraryBinfoXPubPath,
    arbitraryBinfoUnspent,
    arbitraryBinfoUnspents,
    arbitraryBinfoMempool,
  )
where

import Data.Aeson qualified as A
import Data.Aeson.Key (fromText)
import Data.ByteString qualified as B
import Data.String.Conversions (cs)
import Data.Text (Text)
import Haskoin
import Haskoin.Store.Data
import Haskoin.Util.Arbitrary
import Test.QuickCheck hiding (witness)
-- The fields of the records of the API, which record wildcards bind, have
-- the names of these functions.
import Prelude hiding (head, last, sequence)

-- | Up to three values.
small :: Gen a -> Gen [a]
small g = choose (0, 3) >>= (`vectorOf` g)

-- | One to three values.
small1 :: Gen a -> Gen [a]
small1 g = choose (1, 3) >>= (`vectorOf` g)

instance Arbitrary BlockRef where
  arbitrary =
    oneof [BlockRef <$> arbitrary <*> arbitrary, MemRef <$> arbitrary]

-- | A height that fits 32 bits, or one above, up to 31 digits.
instance Arbitrary BinfoHeight where
  arbitrary =
    oneof
      [ BinfoHeightAt <$> arbitrary,
        BinfoHeightPast . cs . show . (4294967296 +) <$> chooseInteger (0, 10 ^ (30 :: Int))
      ]

instance Arbitrary Prev where
  arbitrary = Prev <$> arbitraryBS1 <*> genSatoshi

arbitraryTxData :: (KnownNetwork n) => Gen (TxData n)
arbitraryTxData =
  TxData
    <$> arbitrary
    <*> arbitraryTx
    <*> arbitrary
    <*> arbitrary
    <*> arbitrary
    <*> arbitrary
    <*> arbitrary

arbitraryStoreInput :: (KnownNetwork n) => Network n -> Gen (StoreInput n)
arbitraryStoreInput net = do
  store <-
    oneof
      [ StoreCoinbase
          <$> arbitraryOutPoint
          <*> (Sequence <$> arbitrary)
          <*> arbitraryBS1
          <*> listOf arbitraryBS1,
        StoreInput
          <$> arbitraryOutPoint
          <*> (Sequence <$> arbitrary)
          <*> arbitraryBS1
          <*> arbitraryBS1
          <*> genSatoshi
          <*> listOf arbitraryBS1
          <*> arbitraryMaybe arbitraryAddress
      ]
  let res
        | net.segWit = store
        | otherwise = witless store
  return res
  where
    witless StoreInput {..} = StoreInput {witness = [], ..}
    witless StoreCoinbase {..} = StoreCoinbase {witness = [], ..}

instance Arbitrary Spender where
  arbitrary = Spender <$> arbitraryTxHash <*> arbitrary

arbitraryStoreOutput :: (KnownNetwork n) => Network n -> Gen (StoreOutput n)
arbitraryStoreOutput _ =
  StoreOutput
    <$> genSatoshi
    <*> arbitraryBS1
    <*> arbitrary
    <*> arbitraryMaybe arbitraryAddress

arbitraryTransaction :: (KnownNetwork n) => Network n -> Gen (Transaction n)
arbitraryTransaction net =
  Transaction
    <$> arbitrary
    <*> arbitrary
    <*> (LockTime <$> arbitrary)
    <*> small1 (arbitraryStoreInput net)
    <*> small1 (arbitraryStoreOutput net)
    <*> arbitrary
    <*> arbitrary
    <*> arbitrary
    <*> arbitraryTxHash
    <*> arbitrary
    <*> arbitrary
    <*> genSatoshi

instance Arbitrary DatabaseWrites where
  arbitrary = arbitraryBoundedEnum

instance Arbitrary DatabaseHealth where
  arbitrary =
    DatabaseHealth
      <$> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary

instance Arbitrary PriceService where
  arbitrary = oneof [return PriceNotAsked, PriceUp <$> arbitrary, PriceDown <$> arbitrary]

instance Arbitrary PriceHealth where
  arbitrary = PriceHealth <$> arbitrary <*> arbitrary

instance Arbitrary ServiceHealth where
  arbitrary = ServiceHealth <$> arbitraryText <*> arbitraryText <*> arbitrary

instance Arbitrary PreparePhase where
  arbitrary = arbitraryBoundedEnum

instance Arbitrary PreparationHealth where
  arbitrary =
    PreparationHealth
      <$> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> maybeText
      <*> maybeText
      <*> maybeText

instance Arbitrary NodeHealth where
  arbitrary =
    NodeHealth
      <$> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> frequency [(1, Just <$> arbitraryText), (3, return Nothing)]
      <*> frequency [(1, Just <$> ((,) <$> chooseInt (0, 3000) <*> chooseInt (0, 3000))), (3, return Nothing)]
      <*> arbitrary

instance Arbitrary BlocksHealth where
  arbitrary =
    BlocksHealth
      <$> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> oneof [pure Nothing, Just <$> arbitrary]

instance Arbitrary MempoolHealth where
  arbitrary =
    MempoolHealth
      <$> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary

instance Arbitrary FleetHealth where
  arbitrary = FleetHealth <$> arbitrary <*> arbitrary <*> arbitrary <*> arbitrary

instance Arbitrary CheckStatus where
  arbitrary = arbitraryBoundedEnum

-- | Each known type, and others: types that this version does not know,
-- and known types whose data it cannot read, which it keeps as they are.
instance Arbitrary Detail where
  arbitrary =
    oneof
      [ ServiceDetail <$> arbitrary,
        PreparationDetail <$> arbitrary,
        NodeDetail <$> arbitrary,
        BlocksDetail <$> arbitrary,
        DatabaseDetail <$> arbitrary,
        MempoolDetail <$> arbitrary,
        FleetDetail <$> arbitrary,
        PricesDetail <$> arbitrary,
        OtherDetail <$> elements ["disk", "peers", "cpu-load"] <*> arbitraryObject,
        -- data that no known type reads, under a known name
        OtherDetail <$> elements knownTypes <*> (A.object . pure . ("unread" A..=) <$> arbitraryText)
      ]
    where
      knownTypes = ["service", "preparation", "node", "blocks", "database", "mempool", "fleet", "prices"]

instance Arbitrary Check where
  arbitrary = Check <$> arbitrary <*> arbitraryText <*> arbitrary

instance Arbitrary Health where
  arbitrary = Health <$> arbitraryText <*> small arbitrary

-- | Some text, of any characters that print.
arbitraryText :: Gen Text
arbitraryText = cs <$> listOf arbitraryPrintableChar

-- | Some text or none.
maybeText :: Gen (Maybe Text)
maybeText = oneof [return Nothing, Just <$> arbitraryText]

-- | A JSON object of a few fields, of any JSON values: the data of a check
-- of a type that this version does not know.
arbitraryObject :: Gen A.Value
arbitraryObject = sized $ \n -> A.object <$> small ((,) <$> (fromText <$> arbitraryText) <*> value (n `div` 4))
  where
    value :: Int -> Gen A.Value
    value n =
      oneof $
        [ return A.Null,
          A.Bool <$> arbitrary,
          A.Number . fromInteger <$> arbitrary,
          A.String <$> arbitraryText
        ]
          <> [A.toJSON <$> small (value (n `div` 2)) | n > 0]
          <> [A.object <$> small ((,) <$> (fromText <$> arbitraryText) <*> value (n `div` 2)) | n > 0]

instance Arbitrary OpenFilesLimit where
  arbitrary = oneof [return OpenFilesUnlimited, OpenFilesAtMost <$> arbitrary]

instance Arbitrary DbBlockCache where
  arbitrary = DbBlockCache <$> arbitrary <*> arbitrary <*> arbitrary

instance Arbitrary DbFamilyStats where
  arbitrary =
    DbFamilyStats
      <$> (cs <$> listOf1 arbitraryPrintableChar)
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> frequency [(1, return Nothing), (3, Just <$> small arbitrary)]
      <*> arbitrary

-- | Column families with names of their own: the parser refuses a name
-- given twice.
instance Arbitrary DbStats where
  arbitrary =
    DbStats
      <$> (named <$> small (arbitrary :: Gen DbFamilyStats))
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
    where
      named = zipWith (\i DbFamilyStats {..} -> DbFamilyStats {name = name <> "-" <> cs (show i), ..}) [0 :: Int ..]

arbitraryXPubSpec :: Network n -> Gen XPubSpec
arbitraryXPubSpec net = XPubSpec <$> arbitraryXPubKey <*> arbitraryDeriveType net

arbitraryDeriveType :: Network n -> Gen DeriveType
arbitraryDeriveType net =
  if net.segWit
    then elements [minBound .. maxBound]
    else return DeriveNormal

instance Arbitrary TxId where
  arbitrary = TxId <$> arbitraryTxHash

instance Arbitrary TxRef where
  arbitrary = TxRef <$> arbitrary <*> arbitraryTxHash

arbitraryBalance :: (KnownNetwork n) => Network n -> Gen (Balance n)
arbitraryBalance _ =
  Balance
    <$> arbitraryAddress
    <*> genSatoshi
    <*> genSatoshi
    <*> arbitrary
    <*> arbitrary
    <*> genSatoshi

arbitraryTokenBalance :: (KnownNetwork n) => Network n -> Gen (TokenBalance n)
arbitraryTokenBalance _ =
  TokenBalance
    <$> arbitraryAddress
    <*> arbitraryTxHash
    <*> held
    <*> held
    <*> arbitrary
    <*> arbitrary
    <*> arbitrary
    <*> genTokenAmount
  where
    -- an address holds at most the whole supply of a category, and the
    -- parser refuses more; the bounds themselves too
    held = TokenAmount <$> oneof [choose (0, bound), elements [0, bound]]
    bound = maxTokenAmount.get

arbitraryUnspent :: (KnownNetwork n) => Network n -> Gen (Unspent n)
arbitraryUnspent _ =
  Unspent
    <$> arbitrary
    <*> arbitraryOutPoint
    <*> genSatoshi
    <*> arbitraryBS1
    <*> arbitraryMaybe arbitraryAddress

instance Arbitrary (BlockData n) where
  arbitrary =
    BlockData
      <$> arbitrary
      <*> arbitrary
      <*> (fromInteger <$> suchThat arbitrary (0 <=))
      <*> arbitraryBlockHeader
      <*> arbitrary
      <*> arbitrary
      <*> listOf1 arbitraryTxHash
      <*> genSatoshi
      <*> genSatoshi
      <*> genSatoshi

arbitraryBlockData :: Network n -> Gen (BlockData n)
arbitraryBlockData net = do
  dat@BlockData {..} <- arbitrary
  return $ if net.segWit then dat else BlockData {weight = 0, ..}

instance (Arbitrary a) => Arbitrary (GenericResult a) where
  arbitrary = GenericResult <$> arbitrary

instance (Arbitrary a) => Arbitrary (RawResult a) where
  arbitrary = RawResult <$> arbitrary

instance (Arbitrary a) => Arbitrary (RawResultList a) where
  arbitrary = RawResultList <$> arbitrary

arbitraryXPubBal :: (KnownNetwork n) => Network n -> Gen (XPubBal n)
arbitraryXPubBal net = XPubBal <$> arbitrary <*> arbitraryBalance net

arbitraryXPubUnspent :: (KnownNetwork n) => Network n -> Gen (XPubUnspent n)
arbitraryXPubUnspent net = XPubUnspent <$> arbitraryUnspent net <*> arbitrary

instance Arbitrary XPubSummary where
  arbitrary =
    XPubSummary
      <$> genSatoshi
      <*> genSatoshi
      <*> genSatoshi
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary

instance Arbitrary Event where
  arbitrary =
    oneof
      [ EventBlock <$> arbitraryBlockHash,
        EventTx <$> arbitraryTxHash
      ]

-- | A command for the events of a network, of every kind.
arbitraryEventCommand :: (KnownNetwork n) => Network n -> Gen (EventCommand n)
arbitraryEventCommand net =
  oneof
    [ EventWatch <$> listOf arbitraryAddress,
      EventUnwatch <$> listOf arbitraryAddress,
      EventWatchXPub <$> arbitraryXPubSpec net,
      EventUnwatchXPub <$> arbitraryXPubSpec net,
      EventFilterLoad <$> arbitraryBloomFilter,
      EventFilterAdd . B.pack <$> (choose (0, maxFilterAddSize) >>= vector),
      return EventFilterClear,
      return EventAll,
      return EventNone
    ]

instance Arbitrary Except where
  arbitrary =
    oneof
      [ return ThingNotFound,
        return ServerError,
        return BadRequest,
        UserError <$> arbitrary,
        StringError <$> arbitrary,
        TxIndexConflict <$> listOf1 arbitraryTxHash,
        return ServerTimeout,
        return RequestTooLarge,
        return BehindFleet,
        KeyExposure <$> arbitrary
      ]

---------------------------------------
-- Blockchain.info API Compatibility --
---------------------------------------

instance Arbitrary BinfoTxId where
  arbitrary =
    oneof
      [ BinfoTxIdHash <$> arbitraryTxHash,
        BinfoTxIdIndex <$> arbitrary
      ]

arbitraryBinfoMultiAddr :: (KnownNetwork n) => Network n -> Gen (BinfoMultiAddr n)
arbitraryBinfoMultiAddr net = do
  -- on Bitcoin Cash the answer is in CashAddr or in the legacy form, which
  -- has only the addresses of Base58: those of public key and script hashes
  cashAddr <- if net.chain == BitcoinCash then arbitrary else return False
  let addrs
        | net.chain == BitcoinCash && not cashAddr =
            oneof [arbitraryPubKeyAddress, arbitraryScriptAddress]
        | otherwise = arbitraryAddress
  b <- binfoBalanceOf addrs
  let addresses = [b]
  wallet <- arbitrary
  txs <- small (binfoTxOf addrs)
  info <- arbitrary
  recommendFee <- arbitrary
  return BinfoMultiAddr {..}

arbitraryBinfoRawAddr :: (KnownNetwork n) => Network n -> Gen (BinfoRawAddr n)
arbitraryBinfoRawAddr net = do
  address <-
    oneof
      [ BinfoAddr <$> arbitraryAddress,
        BinfoXpub <$> arbitraryXPubKey
      ]
  balance <- genSatoshi
  ntx <- arbitrary
  utxo <- arbitrary
  received <- genSatoshi
  sent <- arbitrary
  txs <- small (arbitraryBinfoTx net)
  return $ BinfoRawAddr {..}

instance Arbitrary BinfoShortBal where
  arbitrary = BinfoShortBal <$> genSatoshi <*> arbitrary <*> genSatoshi

arbitraryBinfoBalance :: (KnownNetwork n) => Network n -> Gen (BinfoBalance n)
arbitraryBinfoBalance _ = binfoBalanceOf arbitraryAddress

-- | 'arbitraryBinfoBalance' with addresses of the generator given.
binfoBalanceOf :: Gen (Address n) -> Gen (BinfoBalance n)
binfoBalanceOf addrs = do
  address <- addrs
  txs <- arbitrary
  received <- genSatoshi
  sent <- genSatoshi
  balance <- genSatoshi
  xpub <- arbitraryXPubKey
  external <- arbitrary
  change <- arbitrary
  elements [BinfoAddrBalance {..}, BinfoXPubBalance {..}]

instance Arbitrary BinfoWallet where
  arbitrary = do
    balance <- genSatoshi
    txs <- arbitrary
    filtered <- arbitrary
    received <- genSatoshi
    sent <- genSatoshi
    return BinfoWallet {..}

arbitraryBinfoBlock :: (KnownNetwork n) => Network n -> Gen (BinfoBlock n)
arbitraryBinfoBlock net = do
  hash <- arbitraryBlockHash
  version <- arbitrary
  prev <- arbitraryBlockHash
  merkle <- (.get) <$> arbitraryTxHash
  timestamp <- arbitrary
  bits <- arbitrary
  next <- small arbitraryBlockHash
  ntx <- arbitrary
  fee <- genSatoshi
  nonce <- arbitrary
  size <- arbitrary
  index <- arbitrary
  main <- arbitrary
  height <- arbitrary
  weight <- arbitrary
  txs <- small (arbitraryBinfoTx net)
  return BinfoBlock {..}

arbitraryBinfoTx :: (KnownNetwork n) => Network n -> Gen (BinfoTx n)
arbitraryBinfoTx _ = binfoTxOf arbitraryAddress

-- | 'arbitraryBinfoTx' with addresses of the generator given.
binfoTxOf :: Gen (Address n) -> Gen (BinfoTx n)
binfoTxOf addrs = do
  txid <- arbitraryTxHash
  version <- arbitrary
  inputs <- small1 (binfoTxInputOf addrs)
  outputs <- small1 (binfoTxOutputOf addrs)
  let inputCount = fromIntegral $ length inputs
      outputCount = fromIntegral $ length outputs
  size <- arbitrary
  weight <- arbitrary
  fee <- genSatoshi
  relayed <- cs <$> listOf arbitraryUnicodeChar
  locktime <- LockTime <$> arbitrary
  index <- arbitrary
  doubleSpend <- arbitrary
  rbf <- arbitrary
  timestamp <- arbitrary
  blockIndex <- arbitrary
  blockHeight <- arbitrary
  balance <- arbitrary
  return BinfoTx {..}

arbitraryBinfoTxInput :: (KnownNetwork n) => Network n -> Gen (BinfoTxInput n)
arbitraryBinfoTxInput _ = binfoTxInputOf arbitraryAddress

-- | 'arbitraryBinfoTxInput' with addresses of the generator given.
binfoTxInputOf :: Gen (Address n) -> Gen (BinfoTxInput n)
binfoTxInputOf addrs = do
  sequence <- Sequence <$> arbitrary
  witness <- B.pack <$> listOf arbitrary
  script <- B.pack <$> listOf arbitrary
  index <- arbitrary
  output <- binfoTxOutputOf addrs
  return BinfoTxInput {..}

arbitraryBinfoTxOutput :: (KnownNetwork n) => Network n -> Gen (BinfoTxOutput n)
arbitraryBinfoTxOutput _ = binfoTxOutputOf arbitraryAddress

-- | 'arbitraryBinfoTxOutput' with addresses of the generator given.
binfoTxOutputOf :: Gen (Address n) -> Gen (BinfoTxOutput n)
binfoTxOutputOf addrs = do
  typ <- arbitrary
  spent <- arbitrary
  value <- genSatoshi
  index <- arbitrary
  txidx <- arbitrary
  script <- B.pack <$> listOf arbitrary
  spenders <- arbitrary
  address <- arbitraryMaybe addrs
  xpub <- arbitraryMaybe binfoXPubPath
  return BinfoTxOutput {..}

instance Arbitrary BinfoSpender where
  arbitrary = do
    txidx <- arbitrary
    input <- arbitrary
    return BinfoSpender {..}

arbitraryBinfoXPubPath :: Network n -> Gen (BinfoXPubPath n)
arbitraryBinfoXPubPath _ = binfoXPubPath

-- | 'arbitraryBinfoXPubPath': the path of a key is the same on every network.
binfoXPubPath :: Gen (BinfoXPubPath n)
binfoXPubPath = do
  key <- arbitraryXPubKey
  deriv <- arbitrarySoftPath
  return BinfoXPubPath {..}

instance Arbitrary BinfoInfo where
  arbitrary = do
    connected <- arbitrary
    conversion <- arbitrary
    fiat <- arbitrary
    crypto <- arbitrary
    head <- arbitrary
    return BinfoInfo {..}

instance Arbitrary BinfoBlockInfo where
  arbitrary = do
    hash <- arbitraryBlockHash
    height <- arbitrary
    timestamp <- arbitrary
    index <- arbitrary
    return BinfoBlockInfo {..}

instance Arbitrary BinfoSymbol where
  arbitrary = do
    code <- cs <$> listOf1 arbitraryUnicodeChar
    symbol <- cs <$> listOf1 arbitraryUnicodeChar
    name <- cs <$> listOf1 arbitraryUnicodeChar
    conversion <- arbitrary
    after <- arbitrary
    local <- arbitrary
    return BinfoSymbol {..}

instance Arbitrary BinfoRate where
  arbitrary = BinfoRate <$> arbitrary <*> arbitrary <*> arbitrary

instance Arbitrary BinfoTicker where
  arbitrary = do
    fifteen <- arbitrary
    sell <- arbitrary
    buy <- arbitrary
    last <- arbitrary
    symbol <- cs <$> listOf1 arbitraryUnicodeChar
    return BinfoTicker {..}

instance Arbitrary BinfoHistory where
  arbitrary = do
    date <- cs <$> listOf1 arbitraryUnicodeChar
    time <- cs <$> listOf1 arbitraryUnicodeChar
    typ <- cs <$> listOf1 arbitraryUnicodeChar
    amount <- arbitrary
    valueThen <- arbitrary
    valueNow <- arbitrary
    rateThen <- arbitrary
    txid <- arbitraryTxHash
    fee <- arbitrary
    return BinfoHistory {..}

arbitraryBinfoUnspent :: Network n -> Gen (BinfoUnspent n)
arbitraryBinfoUnspent net = do
  txid <- arbitraryTxHash
  index <- arbitrary
  script <- B.pack <$> listOf arbitrary
  value <- genSatoshi
  confirmations <- arbitrary
  txidx <- arbitrary
  xpub <- arbitraryMaybe $ arbitraryBinfoXPubPath net
  return BinfoUnspent {..}

arbitraryBinfoUnspents :: Network n -> Gen (BinfoUnspents n)
arbitraryBinfoUnspents net =
  BinfoUnspents <$> small (arbitraryBinfoUnspent net)

instance Arbitrary BinfoHeader where
  arbitrary =
    BinfoHeader
      <$> arbitraryBlockHash
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary
      <*> arbitrary

arbitraryBinfoMempool :: (KnownNetwork n) => Network n -> Gen (BinfoMempool n)
arbitraryBinfoMempool net =
  BinfoMempool <$> small (arbitraryBinfoTx net)

-- | An amount of satoshi of any size.
genSatoshi :: Gen Satoshi
genSatoshi = Satoshi <$> arbitrary

-- | An amount of tokens of any size.
genTokenAmount :: Gen TokenAmount
genTokenAmount = TokenAmount <$> arbitrary
