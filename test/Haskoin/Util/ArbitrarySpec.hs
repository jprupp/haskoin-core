{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}

-- | What the generators of "Haskoin.Util.Arbitrary" make. The properties of
-- the other specs draw their cases from these generators, and they pass as
-- well on a generator that never makes a kind of value: a change that takes
-- the witness out of every transaction leaves the codec of a SegWit
-- transaction untested, and no test says so.
--
-- So each test here states which kinds of value a generator makes, and that
-- each comes up often enough for a property of 100 cases to meet it. A
-- share is checked with 'checkCoverage', which runs as many cases as it
-- needs to be sure of it: a test fails when the share is too small, and not
-- by bad luck. The shares asked are at most half of what the generators
-- give: near the true share, the check would need thousands of cases to
-- decide.
module Haskoin.Util.ArbitrarySpec (spec) where

import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C8
import Haskoin.Address
import Haskoin.Block
import Haskoin.Network
import Haskoin.Script
import Haskoin.Transaction
import Haskoin.Util.Arbitrary
import Test.Hspec
import Test.Hspec.QuickCheck
import Test.QuickCheck

spec :: Spec
spec = do
  scriptSpec
  addressSpec
  transactionSpec
  messageSpec

scriptSpec :: Spec
scriptSpec = do
  describe "arbitraryScriptOutput" $ do
    prop "makes each kind of output of Bitcoin, Taproot among them, and no other" $
      makesEach 5 (outputKind <$> arbitraryScriptOutput btc) $
        [ "pay to key",
          "pay to key hash",
          "multisig",
          "pay to script hash",
          "data carrier",
          "witness key hash",
          "witness script hash",
          "taproot",
          "other witness program"
        ]
    prop "makes each kind of output of Bitcoin Cash, and no other" $
      makesEach 5 (outputKind <$> arbitraryScriptOutput bch) $
        [ "pay to key",
          "pay to key hash",
          "multisig",
          "pay to script hash",
          "data carrier",
          "pay to 32-byte script hash"
        ]
  describe "arbitraryScriptInput" $ do
    prop "makes each kind of input of Bitcoin, and no other" $
      makesEach 5 (inputKind <$> arbitraryScriptInput btc) $
        [ "spend a key",
          "spend a key hash",
          "spend a multisig",
          "spend a script hash",
          "spend a nested witness program"
        ]
    prop "makes each kind of input of Bitcoin Cash, and no other" $
      makesEach 5 (inputKind <$> arbitraryScriptInput bch) $
        [ "spend a key",
          "spend a key hash",
          "spend a multisig",
          "spend a script hash"
        ]

addressSpec :: Spec
addressSpec =
  describe "arbitraryAddress" $ do
    prop "makes each kind of address of Bitcoin, Taproot among them, and no other" $
      makesEach 5 (addressKind <$> arbitraryAddress btc) $
        [ "pay to key hash",
          "pay to script hash",
          "witness key hash",
          "witness script hash",
          "taproot",
          "other witness program"
        ]
    prop "makes each kind of address of Bitcoin Cash, and no other" $
      makesEach 5 (addressKind <$> arbitraryAddress bch) $
        [ "pay to key hash",
          "pay to script hash",
          "pay to 32-byte script hash",
          "token-aware",
          "other CashAddr type"
        ]

transactionSpec :: Spec
transactionSpec = do
  describe "arbitraryTx" $ do
    prop "makes transactions with a witness and transactions without one" $
      makesEach 30 (witnessKind <$> arbitraryTx btc) ["with a witness", "without a witness"]
    prop "writes the witness list of some transactions another way than a read gives it" $
      checkCoverage . forAll (arbitraryTx btc) $ \tx ->
        cover 3 (otherSpelling tx) "another spelling" True
  describe "arbitraryWitnessTx" $
    prop "makes only transactions with a witness" $
      forAll (arbitraryWitnessTx btc) hasWitness
  describe "arbitraryLegacyTx" $
    prop "makes no transaction with a witness" $
      forAll (arbitraryLegacyTx btc) (not . hasWitness)
  describe "arbitraryNetworkTx" $ do
    prop "makes transactions with a witness and without one on a network with SegWit" $
      makesEach 30 (witnessKind <$> arbitraryNetworkTx btc) ["with a witness", "without a witness"]
    prop "makes no transaction with a witness on a network without SegWit" $
      forAll (arbitraryNetworkTx bch) (not . hasWitness)
  describe "arbitraryBlock" $ do
    prop "makes blocks that hold a transaction with a witness on a network with SegWit" $
      checkCoverage . forAll (arbitraryBlock btc) $ \block ->
        cover 30 (any hasWitness block.txs) "a transaction with a witness" True
    prop "makes no block that holds a transaction with a witness on a network without SegWit" $
      forAll (arbitraryBlock bch) $ \block -> not (any hasWitness block.txs)

messageSpec :: Spec
messageSpec =
  describe "arbitraryMessage" $
    prop "makes a message of each command, and of a command the library does not know" $
      makesEach 1 (command <$> arbitraryMessage btc) $
        [ "version",
          "verack",
          "addr",
          "addrv2",
          "sendaddrv2",
          "inv",
          "getdata",
          "notfound",
          "getblocks",
          "getheaders",
          "tx",
          "block",
          "merkleblock",
          "headers",
          "getaddr",
          "filterload",
          "filteradd",
          "filterclear",
          "ping",
          "pong",
          "alert",
          "mempool",
          "reject",
          "sendheaders",
          "feefilter",
          "sendcmpct",
          "cmpctblock",
          "getblocktxn",
          "blocktxn",
          "getcfilters",
          "cfilter",
          "getcfheaders",
          "cfheaders",
          "getcfcheckpt",
          "cfcheckpt",
          "wtxidrelay",
          "sendtxrcncl",
          "a command the library does not know"
        ]

-- | Each of the kinds is at least the given percentage of what the
-- generator makes, and the generator makes no other kind.
makesEach :: Double -> Gen String -> [String] -> Property
makesEach share gen expected =
  checkCoverage . forAll gen $ \kind ->
    coverTable "kind" [(k, share) | k <- expected] $
      tabulate "kind" [kind] $
        counterexample ("a kind that is not listed: " <> kind) (kind `elem` expected)

-- | The kind of an output. A Taproot output is a witness program of
-- version 1 with 32 bytes, and has no constructor of its own.
outputKind :: ScriptOutput -> String
outputKind = \case
  PayPK {} -> "pay to key"
  PayPKHash {} -> "pay to key hash"
  PayMulSig {} -> "multisig"
  PayScriptHash {} -> "pay to script hash"
  PayScript32Hash {} -> "pay to 32-byte script hash"
  PayWitnessPKHash {} -> "witness key hash"
  PayWitnessScriptHash {} -> "witness script hash"
  PayWitness 1 bytes | B.length bytes == 32 -> "taproot"
  PayWitness {} -> "other witness program"
  DataCarrier {} -> "data carrier"

inputKind :: ScriptInput -> String
inputKind = \case
  RegularInput SpendPK {} -> "spend a key"
  RegularInput SpendPKHash {} -> "spend a key hash"
  RegularInput SpendMulSig {} -> "spend a multisig"
  ScriptHashInput {} -> "spend a script hash"
  NestedWitnessInput {} -> "spend a nested witness program"

-- | The kind of an address, named as the kind of its output. A CashAddr of
-- the types 2 and 3 is token-aware.
addressKind :: Address -> String
addressKind = \case
  PubKeyAddress {} -> "pay to key hash"
  ScriptAddress {} -> "pay to script hash"
  Script32Address {} -> "pay to 32-byte script hash"
  WitnessPubKeyAddress {} -> "witness key hash"
  WitnessScriptAddress {} -> "witness script hash"
  WitnessAddress 1 bytes | B.length bytes == 32 -> "taproot"
  WitnessAddress _ _ -> "other witness program"
  CashAddress version _ | version `elem` [2, 3] -> "token-aware"
  CashAddress _ _ -> "other CashAddr type"

witnessKind :: Tx -> String
witnessKind tx
  | hasWitness tx = "with a witness"
  | otherwise = "without a witness"

-- | The witness list is not the one a read gives: one stack for each input
-- when the transaction has a witness, and no stack when it has none.
otherSpelling :: Tx -> Bool
otherSpelling tx
  | hasWitness tx = length tx.witness /= length tx.inputs
  | otherwise = not (null tx.witness)

-- | The command of a message as it is sent, or a name for every command
-- that the library does not know.
command :: Message -> String
command = \case
  MOther {} -> "a command the library does not know"
  message -> C8.unpack (commandToString (msgType message))
