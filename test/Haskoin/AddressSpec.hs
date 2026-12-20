{-# LANGUAGE DataKinds #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeOperators #-}
{-# OPTIONS_GHC -Wno-deprecations #-}

module Haskoin.AddressSpec (spec) where

import Chains
import Control.Exception (evaluate)
import Control.Monad
import Data.Aeson (Value (Null, String), encode, toJSON)
import Data.Aeson.Types (parseJSON, parseMaybe)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Default (def)
import Data.Either (isLeft)
import Data.List (isInfixOf)
import Data.Maybe (fromJust, isJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word8)
import Haskoin.Address
import Haskoin.Crypto
import Haskoin.Network.Constants
import Haskoin.Network.Data
import Haskoin.Script
import Haskoin.Util
import Haskoin.Util.Arbitrary
import System.Timeout (timeout)
import Test.HUnit
import Test.Hspec
import Test.Hspec.QuickCheck
import Test.QuickCheck
import Text.Read (readMaybe)

-- The network of an address is in its type. These give the functions of
-- addresses the network as a value, so that a table can name it.

toText :: (KnownNetwork n) => Network n -> Address n -> Maybe Text
toText _ = Just . addrToText

fromText :: (KnownNetwork n) => Network n -> Text -> Maybe (Address n)
fromText _ = textToAddr

scriptAddrOn :: (KnownNetwork n) => Network n -> ByteString -> Either String (Address n)
scriptAddrOn _ = scriptToAddressBS

scriptASTAddrOn :: (KnownNetwork n) => Network n -> Script -> Either String (Address n)
scriptASTAddrOn _ = scriptToAddress

outputAddrOn :: (KnownNetwork n) => Network n -> ScriptOutput -> Maybe (Address n)
outputAddrOn _ = outputAddress

base58On :: (KnownNetwork n) => Network n -> Address n -> Maybe Text
base58On _ = addrToBase58

-- | An address of some network.
data AnyAddress = forall n. AnyAddress (Address n)

-- | A network, an address of it and a text.
data Row = forall n. (KnownNetwork n) => Row (Network n) (Address n) Text

-- | A network and a text.
data NetText = forall n. (KnownNetwork n) => NetText (Network n) Text

-- | A network of Bitcoin Cash.
data CashNet = forall n. (KnownNetwork n, ChainOf n ~ 'BitcoinCash) => CashNet (Network n)

-- | The test and regression networks of Bitcoin Cash.
cashTestNets :: [CashNet]
cashTestNets = [CashNet bchTest3, CashNet bchTest4, CashNet bchChip, CashNet bchRegTest]

-- | The forms of an address do not depend on the network: one box for each
-- kind of address of either chain, so that each run reaches every kind
-- with the few cases of a property.
identityTests :: IdentityTests
identityTests =
  def
    { readTests = addressKinds,
      serialTests = serialKinds
    }
  where
    -- The kinds of Bitcoin, then those of Bitcoin Cash, each on its main
    -- network: a box holds one type.
    addressKinds =
      map ReadBox bitcoinKinds <> map ReadBox cashKinds
    serialKinds =
      map SerialBox bitcoinKinds <> map SerialBox cashKinds
    bitcoinKinds :: [Gen (Address 'Btc)]
    bitcoinKinds =
      [ arbitraryPubKeyAddress,
        arbitraryScriptAddress,
        arbitraryWitnessPubKeyAddress,
        arbitraryWitnessScriptAddress,
        arbitraryTaprootAddress,
        arbitraryWitnessAddress
      ]
    cashKinds :: [Gen (Address 'Bch)]
    cashKinds =
      [ arbitraryPubKeyAddress,
        arbitraryScriptAddress,
        arbitraryScript32Address,
        arbitraryTokenAddress,
        arbitraryCashAddress
      ]

spec :: Spec
spec = do
  testIdentity identityTests
  describe "Address properties" $ do
    prop "encodes and decodes base58 bytestring" $
      forAll arbitraryBS $ \bs ->
        decodeBase58 (encodeBase58 bs) `shouldBe` Just bs
    prop "encodes and decodes base58 bytestring with checksum" $
      forAll arbitraryBS $ \bs ->
        decodeBase58Check (encodeBase58Check bs) `shouldBe` Just bs
    prop "textToAddr . addrToText identity" $
      onEachChain $ \(net :: Network n) -> forAll (arbitraryAddress @n) $ \a ->
        (fromText net =<< toText net a) `shouldBe` Just a
    prop "an address of a network is the address of its own output script on that network" $
      -- A generic CashAddr is left out. A token-aware one pays the script of
      -- its plain form, and the others have no script. Both have a test below.
      onEachChain $ \(net :: Network n) -> forAll (arbitraryAddress @n) $ \a ->
        not (isCashAddress a) ==>
          (scriptAddrOn net =<< maybeToEither "no script" (addressToScriptBS a))
            `shouldBe` Right a
    prop "an address that outputAddress gives always has a text form on that network" $
      -- The output is of a kind of any network, not only of the one asked
      onEachChain $ \net -> forAll (oneof (chains arbitraryScriptOutput)) $ \out ->
        case outputAddrOn net out of
          Nothing -> property True
          Just a -> property (isJust (toText net a))
  describe "Address vectors" $ do
    it "Passes Base58 vectors 1" $
      mapM_ testVector vectors
    it "Passes Base58 vectors 2" $
      mapM_ testBase58Vector base58Vectors
    it "Passes Base58 invalid decoding vectors" $
      mapM_ testBase58InvalidVector base58InvalidVectors
    it "Passes Base58Check invalid decoding vectors" $
      mapM_ testBase58ChkInvalidVector base58ChkInvalidVectors
    it "Passes addresses witness p2sh(pwpkh) vectors" $
      mapM_ testCompatWitnessVector compatWitnessVectors
  describe "Base58" $ do
    it "decodes digits by their position in the alphabet" $
      -- 2 is digit 1 and 1 is digit 0, so 1 × 58 + 0 = 58
      decodeBase58 "21" `shouldBe` Just (B.pack [58])
    it "rejects a character outside the alphabet" $
      decodeBase58 "0" `shouldBe` Nothing
    it "rejects a non-ASCII character whose code point ends in a digit byte" $
      -- U+0131 is 0x131. Its low byte 0x31 is the digit 1.
      decodeBase58 "2\x0131" `shouldBe` Nothing
    it "rejects a checked string shorter than a checksum" $
      decodeBase58Check "1" `shouldBe` Nothing
    prop "writes what the plain conversion through one big number writes" $
      -- leading zero bytes, which are written as 1, and lengths either
      -- side of the eight bytes of a machine word
      forAll ((<>) <$> (B.pack <$> listOf (pure 0)) <*> arbitraryBS) $ \bs ->
        encodeBase58 bs `shouldBe` slowBase58 bs
    prop "writes long input as the plain conversion does" $
      -- longer than anything in Bitcoin, where the digits come from many
      -- divisions by 58^10
      forAll (choose (100, 1500) >>= arbitraryBSn) $ \bs ->
        encodeBase58 bs `shouldBe` slowBase58 bs
    it "writes the numbers around the edges of a machine word and of the powers of 58^10" $ do
      let edges = [58, 58 ^ (5 :: Int), 2 ^ (32 :: Int), 58 ^ (10 :: Int), 2 ^ (64 :: Int), 58 ^ (20 :: Int), 2 ^ (200 :: Int)]
      forM_ ([0, 1, 57] <> concat [[n - 1, n, n + 1] | n <- edges]) $ \n -> do
        let bs = integerToBS n
        assertEqual (show n) (slowBase58 bs) (encodeBase58 bs)
    it "writes digits that are all zero after the first as the plain conversion does" $
      -- multiples of 58^10 and of 58^20: every group of ten digits but the first is zero
      forM_ [k * 58 ^ e | k <- [1, 57, 58, 12345], e <- [10, 20, 30 :: Int]] $ \n -> do
        let bs = integerToBS n
        assertEqual (show n) (slowBase58 bs) (encodeBase58 bs)
  describe "Smart constructors" $ do
    it "witnessAddress builds a P2WPKH address from version 0 and 20 bytes" $
      witnessAddress @'Btc 0 hash20Bytes `shouldBe` Just (WitnessPubKeyAddress hash20)
    it "witnessAddress builds a P2WSH address from version 0 and 32 bytes" $
      witnessAddress @'Btc 0 hash32Bytes `shouldBe` Just (WitnessScriptAddress hash32)
    it "witnessAddress rejects version 0 with another program length" $
      witnessAddress @'Btc 0 (B.replicate 21 1) `shouldBe` Nothing
    it "witnessAddress keeps version 1 with 32 bytes as a Taproot address" $ do
      Just a <- pure (witnessAddress @'Btc 1 hash32Bytes)
      isWitnessAddress a `shouldBe` True
      addressVersion a `shouldBe` 1
      addressBytes a `shouldBe` hash32Bytes
    it "witnessAddress rejects a version above 16" $
      witnessAddress @'Btc 17 hash32Bytes `shouldBe` Nothing
    it "witnessAddress rejects a program shorter than 2 bytes" $
      witnessAddress @'Btc 1 (B.pack [1]) `shouldBe` Nothing
    it "witnessAddress rejects a program longer than 40 bytes" $
      witnessAddress @'Btc 1 (B.replicate 41 1) `shouldBe` Nothing
    it "cashAddress builds a P2PKH address from type 0 and 20 bytes" $
      cashAddress @'Bch 0 hash20Bytes `shouldBe` Just (PubKeyAddress hash20)
    it "cashAddress builds a P2SH address from type 1 and 20 bytes" $
      cashAddress @'Bch 1 hash20Bytes `shouldBe` Just (ScriptAddress hash20)
    it "cashAddress builds a P2SH32 address from type 1 and 32 bytes" $
      cashAddress @'Bch 1 hash32Bytes `shouldBe` Just (Script32Address hash32)
    it "cashAddress keeps a token-aware address as a generic CashAddr" $ do
      Just a <- pure (cashAddress @'Bch 2 hash20Bytes)
      isCashAddress a `shouldBe` True
      addressVersion a `shouldBe` 2
      addressBytes a `shouldBe` hash20Bytes
    it "cashAddress rejects a type above 15" $
      cashAddress @'Bch 16 hash20Bytes `shouldBe` Nothing
    it "cashAddress rejects a hash length the standard does not allow" $
      cashAddress @'Bch 0 (B.replicate 21 1) `shouldBe` Nothing
  describe "Address predicates" $
    it "each predicate is true only for its own kind of address" $
      forM_ predicateTable $ \(name, AnyAddress a, kind) ->
        assertEqual name [k == kind | k <- [0 .. 6]] (map ($ a) predicates)
  describe "Address accessors" $ do
    it "addressHash160 gives the hash of every address paying to a 160-bit hash" $ do
      addressHash160 p2pkh `shouldBe` Just hash20
      addressHash160 p2sh `shouldBe` Just hash20
      addressHash160 (p2wpkh @'Btc) `shouldBe` Just hash20
      addressHash160 (tokenP2pkh @'Bch) `shouldBe` Just hash20
      addressHash160 (tokenP2sh @'Bch) `shouldBe` Just hash20
    it "addressHash160 gives nothing for other kinds" $ do
      addressHash160 (p2wsh @'Btc) `shouldBe` Nothing
      addressHash160 (p2tr @'Btc) `shouldBe` Nothing
      addressHash160 (cash15 @'Bch) `shouldBe` Nothing
    it "addressHash256 gives the hash of every address paying to a 256-bit hash" $ do
      addressHash256 (p2wsh @'Btc) `shouldBe` Just hash32
      addressHash256 (p2sh32 @'Bch) `shouldBe` Just hash32
      addressHash256 (tokenP2sh32 @'Bch) `shouldBe` Just hash32
    it "addressHash256 gives nothing for other kinds" $ do
      addressHash256 p2pkh `shouldBe` Nothing
      addressHash256 (p2tr @'Btc) `shouldBe` Nothing
    it "addressVersion is the witness version of SegWit kinds" $ do
      addressVersion (p2wpkh @'Btc) `shouldBe` 0
      addressVersion (p2wsh @'Btc) `shouldBe` 0
      addressVersion (p2tr @'Btc) `shouldBe` 1
      addressVersion (witness16 @'Btc) `shouldBe` 16
    it "addressVersion is the CashAddr type of other kinds" $ do
      addressVersion p2pkh `shouldBe` 0
      addressVersion p2sh `shouldBe` 1
      addressVersion (p2sh32 @'Bch) `shouldBe` 1
      addressVersion (tokenP2pkh @'Bch) `shouldBe` 2
      addressVersion (tokenP2sh @'Bch) `shouldBe` 3
      addressVersion (cash15 @'Bch) `shouldBe` 15
    it "addressBytes is the raw hash or program without any prefix" $ do
      addressBytes p2pkh `shouldBe` hash20Bytes
      addressBytes p2sh `shouldBe` hash20Bytes
      addressBytes (p2wpkh @'Btc) `shouldBe` hash20Bytes
      addressBytes (p2wsh @'Btc) `shouldBe` hash32Bytes
      addressBytes (p2sh32 @'Bch) `shouldBe` hash32Bytes
      addressBytes (p2tr @'Btc) `shouldBe` hash32Bytes
      addressBytes (witness16 @'Btc) `shouldBe` B.pack [1 .. 40]
      addressBytes (tokenP2pkh @'Bch) `shouldBe` hash20Bytes
      addressBytes (cash15 @'Bch) `shouldBe` B.pack [1 .. 24]
  describe "addrToText" $ do
    it "encodes every address kind on every network" $
      forM_ textTable $ \(Row net a txt) ->
        assertEqual (net.name <> " " <> T.unpack txt) (Just txt) (toText net a)
    it "uses the testnet prefixes on every test and regression network" $ do
      toText btcTest4 p2pkh `shouldBe` Just "mrLC19Je2BuWQDkWSTriGYPyQJXKkkBmCx"
      toText btcRegTest p2sh `shouldBe` Just "2N44ThNe8NXHyv4bsX8AoVCXquBRW94Ls7W"
      toText btcTest4 p2wpkh `shouldBe` Just "tb1qw6syq5aa5z5ghkj3w7ux59wrk204txrn0swsqg"
      toText btcRegTest p2wpkh `shouldBe` Just "bcrt1qw6syq5aa5z5ghkj3w7ux59wrk204txrndehahp"
      toText bchTest4 p2pkh `shouldBe` Just "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap"
      toText bchChip p2pkh `shouldBe` Just "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap"
      toText bchRegTest p2pkh `shouldBe` Just "bchreg:qpm2qsznhks23z7629mms6s4cwef74vcwv6ycwvz78"
  -- A SegWit address on a Bitcoin Cash network, and a P2SH32 or CashAddr
  -- kind on a Bitcoin network, are type errors: no test can hold them.
  describe "addrToBase58, addrToBech32 and addrToCash" $ do
    it "addrToBase58 gives the legacy form of a Bitcoin Cash address" $ do
      base58On bch p2pkh `shouldBe` Just "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu"
      base58On bch p2sh `shouldBe` Just "3CWFddi6m4ndiGyKqzYvsFYagqDLPVMTzC"
      base58On bchTest3 p2sh `shouldBe` Just "2N44ThNe8NXHyv4bsX8AoVCXquBRW94Ls7W"
    it "addrToBase58 gives the legacy form of a P2SH32 address on the Bitcoin Cash networks" $ do
      -- What Bitcoin Cash Node 29.2.0 writes with -usecashaddr=0 for the
      -- script OP_HASH256, the push of hash32, OP_EQUAL
      base58On bch p2sh32 `shouldBe` Just "AuTpKqgd4jFk1bvGSPahaJT9xdug41sAds2jJeBxWdfoeGMM7a"
      forM_ cashTestNets $ \(CashNet net) ->
        base58On net p2sh32 `shouldBe` Just "7aBeWcZnPKuWVhbdR9wRsppN4kG4qYy7TiPbKv2Qpfuk4TJzq1h"
    it "addrToBase58 has no form for other kinds" $ do
      base58On btc p2wpkh `shouldBe` Nothing
      base58On bch tokenP2pkh `shouldBe` Nothing
      base58On bch tokenP2sh32 `shouldBe` Nothing
    it "addrToBech32 encodes SegWit kinds on SegWit networks only" $ do
      addrToBech32 (p2wpkh :: Address 'Btc) `shouldBe` Just "bc1qw6syq5aa5z5ghkj3w7ux59wrk204txrn9k4rmm"
      addrToBech32 (p2pkh :: Address 'Btc) `shouldBe` Nothing
    it "addrToCash encodes on Bitcoin Cash networks only" $ do
      Just (addrToCash (p2pkh :: Address 'Bch))
        `shouldBe` Just "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"
  describe "textToAddr" $ do
    it "decodes every form that addrToText encodes" $
      forM_ textTable $ \(Row net a txt) ->
        assertEqual (net.name <> " " <> T.unpack txt) (Just a) (fromText net txt)
    it "accepts a CashAddr without prefix" $
      fromText bch "qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a" `shouldBe` Just p2pkh
    it "accepts a CashAddr in all uppercase" $
      fromText bch "BITCOINCASH:QPM2QSZNHKS23Z7629MMS6S4CWEF74VCWVY22GDX6A" `shouldBe` Just p2pkh
    it "accepts a Bech32 address in all uppercase" $
      fromText btc "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"
        `shouldBe` Just (WitnessPubKeyAddress "751e76e8199196d454941c45d1b3a323f1433bd6")
    it "accepts a legacy Base58 address on a Bitcoin Cash network" $
      fromText bch "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu" `shouldBe` Just p2pkh
    it "reads the legacy Base58 form of a P2SH32 address on the Bitcoin Cash networks" $ do
      -- The texts that Bitcoin Cash Node 29.2.0 writes and reads back
      fromText bch "AuTpKqgd4jFk1bvGSPahaJT9xdug41sAds2jJeBxWdfoeGMM7a" `shouldBe` Just p2sh32
      forM_ cashTestNets $ \(CashNet net) ->
        fromText net "7aBeWcZnPKuWVhbdR9wRsppN4kG4qYy7TiPbKv2Qpfuk4TJzq1h" `shouldBe` Just p2sh32
    it "rejects the legacy form of a P2SH32 address of another Bitcoin Cash network" $ do
      fromText bchTest3 "AuTpKqgd4jFk1bvGSPahaJT9xdug41sAds2jJeBxWdfoeGMM7a" `shouldBe` Nothing
      fromText bch "7aBeWcZnPKuWVhbdR9wRsppN4kG4qYy7TiPbKv2Qpfuk4TJzq1h" `shouldBe` Nothing
    it "rejects the legacy form of a P2SH32 address on a Bitcoin network" $ do
      -- Bitcoin has no such address, and Bitcoin Core refuses the text
      fromText btc "AuTpKqgd4jFk1bvGSPahaJT9xdug41sAds2jJeBxWdfoeGMM7a" `shouldBe` Nothing
      fromText btcTest "7aBeWcZnPKuWVhbdR9wRsppN4kG4qYy7TiPbKv2Qpfuk4TJzq1h" `shouldBe` Nothing
    it "rejects a 32-byte hash under the version byte of a key hash" $
      -- version byte 0 and hash32: a key hash has 20 bytes only
      fromText bch "1BjwAbXMwM84uhPjYHavyJaaPZKRXoVESWVWZChzEbjLc2A4oD" `shouldBe` Nothing
    it "rejects a legacy script hash that is neither 20 nor 32 bytes long" $ do
      -- version byte 5 and the first 31 bytes of hash32
      fromText bch "3F9o4pHEA14LiNWHe23CTaQbeyr6DvDGn4BMuwC6KwyoH22Y1" `shouldBe` Nothing
      -- version byte 5, hash32 and one byte more
      fromText bch "kiZMt9stBTW4qf8794fk5z2SYZuVNJpRXhpdis9N1nrGwrx1XM1" `shouldBe` Nothing
    it "rejects a CashAddr with a mixed case prefix" $
      fromText bch "BitcoinCash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a" `shouldBe` Nothing
    it "rejects a CashAddr with mixed case data" $
      fromText bch "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdX6A" `shouldBe` Nothing
    it "rejects a Bech32 address with mixed case" $
      fromText btcTest "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7" `shouldBe` Nothing
    it "rejects a CashAddr whose padding bits are not zero" $
      fromText bch "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcw0c0g40rx7" `shouldBe` Nothing
    it "rejects a CashAddr with an extra zero group" $
      fromText bch "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvq5xhgekz9" `shouldBe` Nothing
    it "rejects a Bech32 address whose padding bits are not zero" $
      fromText btc "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf308468nf" `shouldBe` Nothing
    it "rejects a Bech32 address with an extra zero group" $
      fromText btc "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qqnuhcm0" `shouldBe` Nothing
    it "rejects a Base58 address with a non-ASCII look-alike character" $
      -- U+0141 in place of A
      fromText btc "1BpEi6DfD\x0141UFd7GtittLSdBeYJvcoaVggu" `shouldBe` Nothing
    it "rejects a Bech32 address with a non-ASCII look-alike character" $
      -- U+017F in place of s
      fromText btcTest "tb1qrp33g0q5c5tx\x017Fp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7" `shouldBe` Nothing
    it "rejects a CashAddr with a non-ASCII look-alike character" $
      -- U+212A in place of K
      fromText bch "BITCOINCASH:QPM2QSZNH\x212AS23Z7629MMS6S4CWEF74VCWVY22GDX6A" `shouldBe` Nothing
    it "rejects an address of another network" $
      forM_ otherNetworkTable $ \(NetText net txt) ->
        assertEqual (net.name <> " " <> T.unpack txt) Nothing (fromText net txt)
    it "rejects a Base58 address with a bad checksum" $
      fromText btc "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggv" `shouldBe` Nothing
    it "rejects a Base58 payload that is not 21 bytes" $ do
      -- version byte, the hash and one extra byte
      fromText btc "1pjVWN2segoHYNh9Hv1ap6hzhC7eqEpz8oy" `shouldBe` Nothing
      -- version byte and 19 bytes of hash
      fromText btc "13T7H7AfZfPwWvz51tBGjWVhDz5TJEMr9" `shouldBe` Nothing
    it "rejects a Base58 version byte that is neither P2PKH nor P2SH" $
      -- version byte 1 and the hash
      fromText btc "b9qhCWwvLw8SYQykKDevkTSApBZZqXzeV" `shouldBe` Nothing
    it "rejects surrounding whitespace" $
      fromText btc " 1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu\n" `shouldBe` Nothing
    it "reads a CashAddr kind that has no output script, which is not payable" $ do
      -- type 4 with the 20-byte hash 01 … 01: Bitcoin Cash Node gives it no
      -- destination. Encoded with a Python transcription of its encoder.
      let unknownKind = fromText bch "bitcoincash:yqqszqgpqyqszqgpqyqszqgpqyqszqgpqyds8d3dsw"
      (isCashAddress <$> unknownKind) `shouldBe` Just True
      (addressToOutput =<< unknownKind) `shouldBe` Nothing
    it "reads the longest CashAddr, with a 64-byte hash" $
      -- 11 characters of prefix, the colon, and 112 of data and checksum
      (addressBytes <$> fromText bch longestCashAddr) `shouldBe` Just (B.pack [0 .. 63])
    it "refuses a string longer than any CashAddr without decoding it" $ do
      -- One character more than the longest address: 125
      fromText bch (longestCashAddr <> "q") `shouldBe` Nothing
      timeout 2000000 (evaluate (fromText bch ("bitcoincash:" <> T.replicate 20000000 "q")))
        `shouldReturn` Just Nothing
    it "rejects a long string of Base58 characters without decoding it" $
      timeout 2000000 (evaluate (fromText btc (T.replicate 500000 "z")))
        `shouldReturn` Just Nothing
    it "rejects a long string of Base58 characters without decoding it on Bitcoin Cash" $
      timeout 2000000 (evaluate (fromText bch (T.replicate 500000 "z")))
        `shouldReturn` Just Nothing
  describe "Addresses from public keys" $ do
    it "pubKeyAddr hashes a compressed key" $
      toText btc (pubKeyAddr compressedKey)
        `shouldBe` Just "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    it "pubKeyAddr hashes an uncompressed key in its uncompressed form" $
      toText btc (pubKeyAddr uncompressedKey)
        `shouldBe` Just "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"
    -- The SegWit address of an uncompressed key is a type error: the
    -- functions take a CompressedKey, which toCompressed gives or refuses.
    it "pubKeyWitnessAddr gives the P2WPKH address of a compressed key" $
      (toText btc . pubKeyWitnessAddr =<< toCompressed compressedKey)
        `shouldBe` Just "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    it "pubKeyCompatWitnessAddr gives the P2SH-P2WPKH address of a compressed key" $
      (toText btc . pubKeyCompatWitnessAddr =<< toCompressed compressedKey)
        `shouldBe` Just "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN"
    it "toCompressed refuses an uncompressed key, so it has no SegWit address" $
      toCompressed uncompressedKey `shouldBe` Nothing
    it "toCompressed takes a key whose flag says compressed, and fromCompressed gives it back" $
      (fromCompressed <$> toCompressed compressedKey) `shouldBe` Just compressedKey
    prop "toCompressed gives a key exactly when the flag says compressed" $
      forAll arbitraryPublicKey $ \pk ->
        (fromCompressed <$> toCompressed pk) === if pk.compress then Just pk else Nothing
    it "a CompressedKey of the point of an uncompressed key is the compressed key of the point" $ do
      let ck = CompressedKey uncompressedKey.point
      fromCompressed ck `shouldBe` compressedKey
      B.length (encodeSerial (fromCompressed ck)) `shouldBe` 33
      toText btc (pubKeyWitnessAddr ck) `shouldBe` Just "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    -- A P2SH-P2WPKH address on a network without SegWit is a type error.
    it "p2pkhAddr, p2shAddr, p2wpkhAddr and p2wshAddr wrap a hash" $ do
      toText btc (p2pkhAddr hash20) `shouldBe` Just "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu"
      toText btc (p2shAddr hash20) `shouldBe` Just "3CWFddi6m4ndiGyKqzYvsFYagqDLPVMTzC"
      toText btc (p2wpkhAddr hash20) `shouldBe` Just "bc1qw6syq5aa5z5ghkj3w7ux59wrk204txrn9k4rmm"
      toText btc (p2wshAddr hash32) `shouldBe` Just "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"
  describe "Addresses from scripts" $ do
    it "payToScriptAddress hashes the output script with HASH160" $
      (toText btc <$> payToScriptAddress multisig)
        `shouldBe` Right (Just "38fEX6RbBBMmpu3nbbuULku1xyrrzqqqnE")
    it "payToWitnessScriptAddress hashes the output script with SHA256" $
      (toText btc <$> payToWitnessScriptAddress multisig)
        `shouldBe` Right (Just "bc1qd6e6c86xp56gw8pty8suuqhscpttea2c5m2fggzjkxzk5nl9faks5pehxu")
    it "payToNestedScriptAddress wraps the P2WSH script in P2SH" $
      (toText btc <$> payToNestedScriptAddress multisig)
        `shouldBe` Right (Just "3JSuZ22mPR2aD5bf77KsGi36V5ar3p87LX")
    -- A nested SegWit address on a network without SegWit is a type error.
    it "p2shP2wpkhAddr is the P2SH address of the witness program of a key hash" $
      -- The P2SH-P2WPKH example of BIP 143: redeem script 0014 79091972…,
      -- script hash 4733f37cf4db86fbc2efed2500b4f4e49f312023.
      (toText btc =<< Just (p2shP2wpkhAddr "79091972186c449eb1ded22b78e40d009bdf0089"))
        `shouldBe` Just "38BW8nqpHSWpkf5sXrQd2xYwvnPJwP59ic"
  describe "Script size limits of script hash addresses" $ do
    -- The expected addresses were computed with Python (hashlib, embit,
    -- base58) from the script bytes, not with this library.
    it "gives the P2SH address of a 1-of-15 multisig of compressed keys" $
      -- 3 + 15 × 34 = 513 bytes, which fits the 520 bytes of a push
      (toText btc <$> payToScriptAddress (multisigOf 15))
        `shouldBe` Right (Just "32vPTRtH3XPKgBxBtEoiQdGzVEZydYKduQ")
    it "has no P2SH address for a 1-of-16 multisig of compressed keys" $
      -- 3 + 16 × 34 = 547 bytes: on Bitcoin no input can push that redeem
      -- script. Bitcoin Cash takes it since May 2025, and the limit stays
      -- the same on every network.
      payToScriptAddress (multisigOf 16)
        `shouldBe` Left "The redeem script is 547 bytes long, and a pay-to-script-hash redeem script can have at most 520"
    it "has no P2SH address for a 1-of-20 multisig of compressed keys" $
      -- 3 + 20 × 34 + 1 = 684 bytes: the count 20 takes a one-byte push
      payToScriptAddress (multisigOf 20)
        `shouldBe` Left "The redeem script is 684 bytes long, and a pay-to-script-hash redeem script can have at most 520"
    it "gives the P2SH address of a redeem script of exactly 520 bytes" $
      -- OP_RETURN, the three bytes of OP_PUSHDATA2 and its length, 516 bytes
      (toText btc <$> payToScriptAddress (DataCarrier [B.replicate 516 0xab]))
        `shouldBe` Right (Just "35xAkh7KgcziTpgBWPAoXGzGDgLujKCnLL")
    it "has no P2SH address for a redeem script of 521 bytes" $
      payToScriptAddress (DataCarrier [B.replicate 517 0xab])
        `shouldBe` Left "The redeem script is 521 bytes long, and a pay-to-script-hash redeem script can have at most 520"
    it "gives the P2WSH and the P2SH-P2WSH address of a 1-of-20 multisig" $ do
      (toText btc <$> payToWitnessScriptAddress (multisigOf 20))
        `shouldBe` Right (Just "bc1q5yfkferfc5w4t3chd0ghw6ume447rey75v8df4z6sjrhnegv50ysg5v7a5")
      (toText btc <$> payToNestedScriptAddress (multisigOf 20))
        `shouldBe` Right (Just "3KHeFzKKQySyJSVTdqkkxxaMGRUCNdPfay")
    it "gives the P2WSH and the P2SH-P2WSH address of a witness script of exactly 10,000 bytes" $ do
      -- OP_RETURN, the three bytes of OP_PUSHDATA2 and its length, 9996 bytes
      (toText btc <$> payToWitnessScriptAddress (DataCarrier [B.replicate 9996 0xab]))
        `shouldBe` Right (Just "bc1q5w9futq5wnymeh5wfrak2388u0cmup9nhkwxsq56rraaxvfy22pqrzp44n")
      (toText btc <$> payToNestedScriptAddress (DataCarrier [B.replicate 9996 0xab]))
        `shouldBe` Right (Just "34v1ZTik6F9PmGBTcXnmbHF1NfTjufPgvv")
    it "has no P2WSH and no P2SH-P2WSH address for a witness script of 10,001 bytes" $ do
      (payToWitnessScriptAddress (DataCarrier [B.replicate 9997 0xab]) :: Either String (Address 'Btc))
        `shouldBe` Left "The witness script is 10001 bytes long, and a pay-to-witness-script-hash witness script can have at most 10000"
      (payToNestedScriptAddress (DataCarrier [B.replicate 9997 0xab]) :: Either String (Address 'Btc))
        `shouldBe` Left "The witness script is 10001 bytes long, and a pay-to-witness-script-hash witness script can have at most 10000"
    it "gives an error value, not an exception, for a multisig that no script can express" $ do
      payToScriptAddress (PayMulSig [compressedKey, secondKey] 3)
        `shouldBe` Left "encodeOutput: multisig requires more signatures than it has keys"
      payToScriptAddress (PayMulSig [compressedKey] 0)
        `shouldBe` Left "encodeOutput: multisig must require at least one signature"
      (payToWitnessScriptAddress (PayMulSig [] 1) :: Either String (Address 'Btc))
        `shouldBe` Left "encodeOutput: multisig requires more signatures than it has keys"
      (payToNestedScriptAddress (PayMulSig (replicate 21 compressedKey) 1) :: Either String (Address 'Btc))
        `shouldBe` Left "encodeOutput: multisig has more than 20 keys"
  describe "addressToOutput, addressToScript and addressToScriptBS" $ do
    it "builds the locking script of every address kind" $
      forM_ scriptTable $ \(Row _ a hex) ->
        assertEqual (T.unpack hex) (Just hex) (encodeHex <$> addressToScriptBS a)
    it "pays a token-aware address and its plain form with the same script" $ do
      let script = Just "76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac"
      (encodeHex <$> (addressToScriptBS =<< fromText bch "bitcoincash:zpm2qsznhks23z7629mms6s4cwef74vcwvrqekrq9w"))
        `shouldBe` script
      (encodeHex <$> (addressToScriptBS =<< fromText bch "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"))
        `shouldBe` script
    it "the script of a token-aware address has the plain address, which is another value" $ do
      -- An index keyed by address must look a token-aware address up by its
      -- script, or by its plain form
      (scriptAddrOn bch =<< maybeToEither "no script" (addressToScriptBS (tokenP2pkh @'Bch)))
        `shouldBe` Right p2pkh
      (tokenP2pkh @'Bch) `shouldNotBe` p2pkh
    it "pays a token-aware P2PKH address with the plain P2PKH script" $
      (encodeHex <$> addressToScriptBS (tokenP2pkh @'Bch))
        `shouldBe` Just "76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac"
    it "pays a token-aware P2SH address with the plain P2SH script" $
      (encodeHex <$> addressToScriptBS (tokenP2sh @'Bch))
        `shouldBe` Just "a91476a04053bda0a88bda5177b86a15c3b29f55987387"
    it "pays a token-aware P2SH32 address with the plain P2SH32 script" $
      (encodeHex <$> addressToScriptBS (tokenP2sh32 @'Bch))
        `shouldBe` Just "aa201863143c14c5166804bd19203356da136c985678cd4d27a1b8c632960490326287"
    it "has no script for a CashAddr type with no known script" $ do
      addressToOutput (cash15 @'Bch) `shouldBe` Nothing
      addressToOutput (fromJust (cashAddress 0 hash32Bytes) :: Address 'Bch) `shouldBe` Nothing
      addressToOutput (fromJust (cashAddress 2 hash32Bytes) :: Address 'Bch) `shouldBe` Nothing
    it "addressToOutput gives the matching ScriptOutput" $ do
      addressToOutput p2pkh `shouldBe` Just (PayPKHash hash20)
      addressToOutput (p2wsh @'Btc) `shouldBe` Just (PayWitnessScriptHash hash32)
      addressToOutput (p2tr @'Btc) `shouldBe` Just (PayWitness 1 hash32Bytes)
      addressToOutput (tokenP2sh32 @'Bch) `shouldBe` Just (PayScript32Hash hash32)
    it "addressToScript gives the script AST" $
      ((.ops) <$> addressToScript p2sh)
        `shouldBe` Just [OP_HASH160, OP_PUSHDATA hash20Bytes OPCODE, OP_EQUAL]
  describe "outputAddress, scriptToAddress and scriptToAddressBS" $ do
    prop "reads the standard kinds by their bytes as the parser reads them" $
      -- outputs of every kind, of any network, read on any network
      onEachChain $ \net -> forAll (oneof (chains arbitraryScriptOutput)) $ \out ->
        let bytes = encodeSerial out
         in scriptAddrOn net bytes `shouldBe` parsed net bytes
    prop "reads bytes that are nearly of a standard kind as the parser reads them" $
      -- a standard script with one byte changed, or one too many or too few
      onEachChain $ \net -> forAll ((,) <$> elements standardShapes <*> arbitrary) $ \(hex, (i, w, cut)) -> do
        let good = fromJust (decodeHex hex)
            changed = withByte (i `mod` B.length good) w good
            bytes = case cut `mod` (3 :: Int) of
              0 -> changed
              1 -> changed <> "\x00"
              _ -> B.take (B.length changed - 1) changed
        if isJust net.cashAddrPrefix && B.take 1 bytes == "\xef"
          then -- A token prefix takes at least 34 bytes, and these have at
          -- most 35, which leaves no room for a script that has an address.
            scriptAddrOn net bytes `shouldSatisfy` isLeft
          else scriptAddrOn net bytes `shouldBe` parsed net bytes
    it "recovers the address of every standard locking script on a network that has its kind" $
      forM_ scriptTable $ \(Row net a hex) ->
        assertEqual (T.unpack hex) (Right a) (scriptAddrOn net (fromJust (decodeHex hex)))
    it "scriptToAddress works on the script AST" $
      ( scriptASTAddrOn btc
          =<< runGetS deserialize (fromJust (decodeHex ("76a91476a04053bda0a88bda5177b8" <> "6a15c3b29f55987388ac")))
      )
        `shouldBe` Right p2pkh
    it "has no address for a pay-to-public-key script" $
      scriptAddrOn btc (fromJust (decodeHex p2pkScript))
        `shouldBe` Left "Could not decode address"
    it "has no address for a bare multisig script" $
      scriptAddrOn btc (fromJust (decodeHex multisigScript))
        `shouldBe` Left "Could not decode address"
    it "has no address for a data carrier script" $
      scriptAddrOn btc (fromJust (decodeHex "6a04deadbeef"))
        `shouldBe` Left "Could not decode address"
    it "fails on a script that is not standard" $
      scriptAddrOn btc (fromJust (decodeHex "51")) `shouldSatisfy` isLeft
    it "has no address for a standard script with one byte of its template changed" $
      -- Each byte of the four templates in turn, but the hash: an opcode
      -- becomes OP_NOP (61), and the length of the push one less (13 for
      -- 14, 1f for 20), so that the script still parses. Bitcoin Core's
      -- Solver gives such a script no kind, and so no address.
      forM_ (zip standardShapes templateBytes) $ \(hex, changes) ->
        forM_ changes $ \(i, w) ->
          assertEqual (T.unpack hex <> ", byte " <> show i) Nothing $
            eitherToMaybe (scriptAddrOn btc (withByte i w (fromJust (decodeHex hex))))
    it "has no address for a standard script with a byte more at its end, or without its last byte" $
      forM_ standardShapes $ \hex -> do
        let bytes = fromJust (decodeHex hex)
        -- 61 is OP_NOP
        assertEqual (T.unpack hex <> " and 61") Nothing $
          eitherToMaybe (scriptAddrOn btc (bytes <> "\x61"))
        assertEqual (T.unpack hex <> " less a byte") Nothing $
          eitherToMaybe (scriptAddrOn btc (B.take (B.length bytes - 1) bytes))
    it "outputAddress has no address for a pay-to-public-key output" $
      outputAddrOn btc (PayPK compressedKey) `shouldBe` Nothing
    it "a script of the 256-bit script hash shape has no address on Bitcoin" $ do
      -- Output 0 of mainnet transaction a4bfa8ab…bc31b, in block 211997.
      -- Bitcoin Core reports it as non-standard, with no address.
      let puzzle = fromJust (decodeHex "aa206fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d619000000000087")
      scriptAddrOn btc puzzle `shouldBe` Left "Could not decode address"
      -- On Bitcoin Cash the same bytes are pay-to-script-hash with a 32-byte hash
      (toText bch =<< eitherToMaybe (scriptAddrOn bch puzzle))
        `shouldBe` Just "bitcoincash:pdh79rq2kmcmxukp563ydtnr7a8ex85rvhs45zyudrtpjqqqqqqqqgss5hn0j"
    it "a witness program has no address on Bitcoin Cash"
      $
      -- version 0 with 20 bytes, version 0 with 32 bytes, and Taproot
      forM_
        [ "001476a04053bda0a88bda5177b86a15c3b29f559873",
          "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
          "51201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
        ]
      $ \script ->
        assertEqual (T.unpack script) (Left "Could not decode address") $
          scriptAddrOn bch (fromJust (decodeHex script))
    it "outputAddress gives an output kind an address only where the network has that kind" $ do
      outputAddrOn btc (PayScript32Hash hash32) `shouldBe` Nothing
      outputAddrOn bch (PayScript32Hash hash32) `shouldBe` Just p2sh32
      outputAddrOn bch (PayWitnessPKHash hash20) `shouldBe` Nothing
      outputAddrOn bch (PayWitnessScriptHash hash32) `shouldBe` Nothing
      outputAddrOn bch (PayWitness 1 hash32Bytes) `shouldBe` Nothing
      outputAddrOn btc (PayWitnessPKHash hash20) `shouldBe` Just p2wpkh
      outputAddrOn btc (PayWitness 1 hash32Bytes) `shouldBe` Just p2tr
    it "the address of the mainnet 256-bit hash lock script is not written as JSON, because it has none" $
      -- This is the value an indexer encodes for that output
      let script = fromJust (decodeHex "aa206fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d619000000000087")
       in (toJSON <$> eitherToMaybe (scriptAddrOn btc script))
            `shouldBe` Nothing
  describe "Outputs that hold CashTokens" $ do
    it "have the plain address of their locking script on Bitcoin Cash" $
      forM_ tokenOutputs $ \(field, plain, _) ->
        (toText bch =<< eitherToMaybe (scriptAddrOn bch (fromJust (decodeHex field))))
          `shouldBe` Just plain
    it "have the token-aware address of the independent vectors" $
      forM_ tokenOutputs $ \(field, plain, aware) -> do
        let a = fromJust (eitherToMaybe (scriptAddrOn bch (fromJust (decodeHex field))))
        (toText bch =<< tokenAwareAddress a) `shouldBe` Just aware
        (plainAddress <$> fromText bch aware) `shouldBe` Just a
        fromText bch plain `shouldBe` Just a
    it "have the same address through scriptToAddress when the field parses as a script" $ do
      -- Most fields do not parse: a byte of the prefix reads as a push longer
      -- than the rest. This one does: OP_1 for each byte of the category,
      -- then the flags of an NFT with a commitment, which read as OP_16, and
      -- a push of the one byte of the commitment.
      let bytes =
            fromJust . decodeHex $
              "ef"
                <> T.replicate 32 "51"
                <> "600151\
                   \76a9146e0810ceea13412b73feb41566a3d2d0ce54e10188ac"
      script <- either fail return (decodeSerial bytes)
      (toText bch =<< eitherToMaybe (scriptASTAddrOn bch script))
        `shouldBe` Just "bitcoincash:qphqsyxwagf5z2mnl66p2e4r6tgvu48pqyhmvay0uy"
      scriptASTAddrOn btc script `shouldSatisfy` isLeft
    it "have no address on Bitcoin, where 0xef is no prefix" $
      forM_ tokenOutputs $ \(field, _, _) ->
        scriptAddrOn btc (fromJust (decodeHex field)) `shouldSatisfy` isLeft
    it "have no address with a prefix that is not valid" $ do
      -- the prefix byte and the category, no token flag set, then a P2PKH script
      let field = T.take 66 tokenField4 <> "00" <> T.drop 78 tokenField4
      T.drop 66 field `shouldBe` "0076a9146e0810ceea13412b73feb41566a3d2d0ce54e10188ac"
      scriptAddrOn bch (fromJust (decodeHex field))
        `shouldSatisfy` either ("must encode at least one token" `isInfixOf`) (const False)
    prop "have the address of the script after any valid prefix" $
      forAll ((,) <$> arbitraryTokenData <*> arbitraryScriptOutput bch) $
        \(t, out) -> do
          let bytes = encodeSerial out
              field = fromJust (encodeTokenPrefix t) <> bytes
          scriptAddrOn bch field `shouldBe` scriptAddrOn bch bytes
    it "token-aware forms exist for P2PKH, P2SH and P2SH32 only" $ do
      (addressVersion <$> tokenAwareAddress @'Bch p2pkh) `shouldBe` Just 2
      (addressVersion <$> tokenAwareAddress @'Bch p2sh) `shouldBe` Just 3
      (addressVersion <$> tokenAwareAddress @'Bch (p2sh32 @'Bch)) `shouldBe` Just 3
      (tokenAwareAddress =<< tokenAwareAddress (p2sh32 @'Bch))
        `shouldBe` tokenAwareAddress (p2sh32 @'Bch)
    prop "plainAddress undoes tokenAwareAddress" $
      forAll (arbitraryAddress @'Bch) $ \a ->
        (plainAddress <$> tokenAwareAddress a) `shouldSatisfy` maybe True (== plainAddress a)
  describe "inputAddress" $ do
    it "gives the P2PKH address of the key in a public key hash input" $
      (toText btc =<< inputAddress (RegularInput (SpendPKHash TxSignatureEmpty compressedKey)))
        `shouldBe` Just "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    it "gives the P2SH address of the redeem script in a script hash input" $
      (toText btc =<< inputAddress (ScriptHashInput (SpendMulSig [TxSignatureEmpty]) multisig))
        `shouldBe` Just "38fEX6RbBBMmpu3nbbuULku1xyrrzqqqnE"
    it "gives the hash of the redeem script bytes of a decoded P2SH input" $ do
      -- OP_0, an empty signature, and the push of the 37-byte redeem script
      -- 51 21 <key of private key 1> 51 ae. Its HASH160 is
      -- 83eebb7d79aa1d388e3b0ac65b98ac580c4da01a (Python, hashlib).
      let script = fromJust (decodeHex "00002551210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179851ae")
      (toText btc =<< inputAddress =<< eitherToMaybe (decodeInput btc =<< runGetS deserialize script))
        `shouldBe` Just "3DicS6C8JZm59RsrgXr56iVHzYdQngiehV"
    it "gives no address for a P2SH input whose redeem script pushes its key with OP_PUSHDATA1" $ do
      -- The redeem script 51 4c 21 <key> 51 ae hashes to
      -- 6b5837f2dea4723d69dc0911013387692b970cfa, the address
      -- 3BUbubs2pJzko1Xg5KBVDpoRa7V3kRAsVP. Written back in the form of this
      -- library it would hash to 3DicS6C8…, an address that held no coin.
      let script = fromJust (decodeHex "000026514c210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179851ae")
      (inputAddress =<< eitherToMaybe (decodeInput btc =<< runGetS deserialize script))
        `shouldBe` Nothing
    it "has no address for a redeem script that is too long to be pushed" $
      inputAddress (ScriptHashInput (SpendMulSig [TxSignatureEmpty]) (multisigOf 16))
        `shouldBe` Nothing
    it "gives the P2SH address of the wrapped program in a nested witness input" $
      -- The P2SH-P2WPKH example of BIP 143: redeem script 0014 79091972…,
      -- script hash 4733f37cf4db86fbc2efed2500b4f4e49f312023.
      (toText btc =<< inputAddress (NestedWitnessInput (PayWitnessPKHash "79091972186c449eb1ded22b78e40d009bdf0089")))
        `shouldBe` Just "38BW8nqpHSWpkf5sXrQd2xYwvnPJwP59ic"
    it "has no address for a pay-to-public-key input" $
      inputAddress (RegularInput (SpendPK TxSignatureEmpty)) `shouldBe` Nothing
    it "has no address for a bare multisig input" $
      inputAddress (RegularInput (SpendMulSig [TxSignatureEmpty])) `shouldBe` Nothing
  describe "Binary serialization" $ do
    it "writes a P2PKH address as a type byte and the hash" $
      encodeHex (runPutS (serialize (p2pkh @'Btc)))
        `shouldBe` "0076a04053bda0a88bda5177b86a15c3b29f559873"
    it "writes a Taproot address as a type byte, the version and the sized program" $
      encodeHex (runPutS (serialize (p2tr @'Btc)))
        `shouldBe` "0401" <> "0000000000000020" <> "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
    it "writes a token-aware address as a type byte, the CashAddr type and the sized hash" $
      encodeHex (runPutS (serialize (tokenP2pkh @'Bch)))
        `shouldBe` "0602" <> "0000000000000014" <> "76a04053bda0a88bda5177b86a15c3b29f559873"
    it "rejects an unknown type byte" $
      deserializeAddress @'Btc "0776a04053bda0a88bda5177b86a15c3b29f559873" `shouldSatisfy` isLeft
    it "rejects a witness version above 16" $
      deserializeAddress @'Btc ("0411" <> "0000000000000002" <> "0102") `shouldSatisfy` isLeft
    it "rejects a witness program longer than 40 bytes" $
      deserializeAddress @'Btc ("0401" <> "0000000000000029" <> T.replicate 41 "01") `shouldSatisfy` isLeft
    it "rejects a declared length above the longest payload before reading the payload" $ do
      -- 41 for a witness program, whose longest is 40
      deserializeAddress @'Btc ("0401" <> "0000000000000029" <> T.replicate 41 "01")
        `shouldBe` Left "Failed reading: Address payload too long\nEmpty call stack\n"
      -- 65 for a CashAddr hash, whose longest is 64
      deserializeAddress @'Bch ("0600" <> "0000000000000041" <> T.replicate 65 "01")
        `shouldBe` Left "Failed reading: Address payload too long\nEmpty call stack\n"
    it "rejects a sized payload whose length does not fit in memory" $
      deserializeAddress @'Btc ("0401" <> "ffffffffffffffff" <> "0102") `shouldSatisfy` isLeft
    it "reads a version 0 witness program as the P2WPKH constructor" $
      deserializeAddress @'Btc ("0400" <> "0000000000000014" <> "76a04053bda0a88bda5177b86a15c3b29f559873")
        `shouldBe` Right (WitnessPubKeyAddress hash20)
    it "reads a CashAddr of type 0 with 20 bytes as the P2PKH constructor" $
      deserializeAddress @'Bch ("0600" <> "0000000000000014" <> "76a04053bda0a88bda5177b86a15c3b29f559873")
        `shouldBe` Right (PubKeyAddress hash20)
    it "rejects a CashAddr with a hash size the standard does not allow" $
      deserializeAddress @'Bch ("0602" <> "0000000000000015" <> T.replicate 21 "01") `shouldSatisfy` isLeft
  describe "JSON" $ do
    it "encodes an address as its text form" $ do
      toJSON (p2pkh :: Address 'Btc) `shouldBe` String "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu"
      encode (p2pkh :: Address 'Btc) `shouldBe` "\"1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu\""
      encode (tokenP2pkh :: Address 'Bch) `shouldBe` "\"bitcoincash:zpm2qsznhks23z7629mms6s4cwef74vcwvrqekrq9w\""
    it "decodes the text form" $
      parseMaybe parseJSON (String "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu") `shouldBe` Just (p2pkh :: Address 'Btc)
    it "rejects text that is not an address" $ do
      (parseMaybe parseJSON (String "hello") :: Maybe (Address 'Btc)) `shouldBe` Nothing
      (parseMaybe parseJSON Null :: Maybe (Address 'Btc)) `shouldBe` Nothing
    -- Every address has a text form on its own network, so none writes
    -- null: an address of the wrong chain is a type error.
    prop "decodes what it encodes" $
      onEachChain $ \(_ :: Network n) -> forAll (arbitraryAddress @n) $ \a ->
        parseMaybe parseJSON (toJSON a) `shouldBe` Just a
  describe "Read" $ do
    it "reads what Show writes for the generic kinds" $ do
      read (show (p2tr :: Address 'Btc)) `shouldBe` (p2tr :: Address 'Btc)
      read (show (tokenP2pkh :: Address 'Bch)) `shouldBe` (tokenP2pkh :: Address 'Bch)
    it "does not read a witness version above 16" $
      (readMaybe "OtherWitnessAddress {version = 99, bytes = \"ab\"}" :: Maybe (Address 'Btc))
        `shouldBe` Nothing
    it "does not read a witness program shorter than two bytes" $
      (readMaybe "OtherWitnessAddress {version = 1, bytes = \"\"}" :: Maybe (Address 'Btc))
        `shouldBe` Nothing
    it "does not read a CashAddr type above 15" $
      (readMaybe "OtherCashAddress {version = 200, bytes = \"abcdefghijklmnopqrst\"}" :: Maybe (Address 'Bch))
        `shouldBe` Nothing
    it "does not read a CashAddr hash of a length the standard does not allow" $
      (readMaybe "OtherCashAddress {version = 2, bytes = \"abc\"}" :: Maybe (Address 'Bch))
        `shouldBe` Nothing
    it "does not read a generic kind that has a dedicated constructor" $ do
      -- version 0 with 20 bytes is a WitnessPubKeyAddress
      (readMaybe "OtherWitnessAddress {version = 0, bytes = \"abcdefghijklmnopqrst\"}" :: Maybe (Address 'Btc))
        `shouldBe` Nothing
      -- CashAddr type 0 with 20 bytes is a PubKeyAddress
      (readMaybe "OtherCashAddress {version = 0, bytes = \"abcdefghijklmnopqrst\"}" :: Maybe (Address 'Bch))
        `shouldBe` Nothing

{- Fixtures -}

-- | HASH160 behind the CashAddr translation vectors.
hash20 :: Hash160
hash20 = "76a04053bda0a88bda5177b86a15c3b29f559873"

hash20Bytes :: ByteString
hash20Bytes = fromJust $ decodeHex "76a04053bda0a88bda5177b86a15c3b29f559873"

-- | SHA256 behind the BIP-173 P2WSH vector.
hash32 :: Hash256
hash32 = "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"

hash32Bytes :: ByteString
hash32Bytes = fromJust $ decodeHex "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"

p2pkh, p2sh :: Address n
p2wpkh, p2wsh, p2tr, witness16 :: (ChainOf n ~ 'Bitcoin) => Address n
p2sh32 :: (ChainOf n ~ 'BitcoinCash) => Address n
p2pkh = pubKeyAddress hash20
p2sh = scriptAddress hash20

p2wpkh = witnessPubKeyAddress hash20

p2wsh = witnessScriptAddress hash32

p2sh32 = script32Address hash32

p2tr = fromJust $ witnessAddress 1 hash32Bytes

witness16 = fromJust $ witnessAddress 16 (B.pack [1 .. 40])

tokenP2pkh, tokenP2sh, tokenP2sh32, cash15 :: (ChainOf n ~ 'BitcoinCash) => Address n
tokenP2pkh = fromJust $ cashAddress 2 hash20Bytes
tokenP2sh = fromJust $ cashAddress 3 hash20Bytes
tokenP2sh32 = fromJust $ cashAddress 3 hash32Bytes
cash15 = fromJust $ cashAddress 15 (B.pack [1 .. 24])

predicates :: [Address n -> Bool]
predicates =
  [ isPubKeyAddress,
    isScriptAddress,
    isWitnessPubKeyAddress,
    isWitnessScriptAddress,
    isWitnessAddress,
    isScript32Address,
    isCashAddress
  ]

-- | Each address with the index of the only predicate that holds for it.
predicateTable :: [(String, AnyAddress, Int)]
predicateTable =
  [ ("P2PKH", AnyAddress (p2pkh :: Address 'Btc), 0),
    ("P2SH", AnyAddress (p2sh :: Address 'Btc), 1),
    ("P2WPKH", AnyAddress (p2wpkh :: Address 'Btc), 2),
    ("P2WSH", AnyAddress (p2wsh :: Address 'Btc), 3),
    ("P2TR", AnyAddress (p2tr :: Address 'Btc), 4),
    ("P2SH32", AnyAddress (p2sh32 :: Address 'Bch), 5),
    ("token-aware P2PKH", AnyAddress (tokenP2pkh :: Address 'Bch), 6)
  ]

-- | Text form of every address kind on the main networks.
textTable :: [Row]
textTable =
  [ Row btc p2pkh "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu",
    Row btc p2sh "3CWFddi6m4ndiGyKqzYvsFYagqDLPVMTzC",
    Row btc p2wpkh "bc1qw6syq5aa5z5ghkj3w7ux59wrk204txrn9k4rmm",
    Row btc p2wsh "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
    Row btc p2tr "bc1prp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qj0fj5d",
    Row btc witness16 "bc1sqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg7dt0md",
    Row btcTest p2pkh "mrLC19Je2BuWQDkWSTriGYPyQJXKkkBmCx",
    Row btcTest p2sh "2N44ThNe8NXHyv4bsX8AoVCXquBRW94Ls7W",
    Row btcTest p2wpkh "tb1qw6syq5aa5z5ghkj3w7ux59wrk204txrn0swsqg",
    Row btcTest p2wsh "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
    Row btcTest p2tr "tb1prp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q98lawz",
    Row bch p2pkh "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
    Row bch p2sh "bitcoincash:ppm2qsznhks23z7629mms6s4cwef74vcwvn0h829pq",
    Row bch p2sh32 "bitcoincash:pvvxx9puznz3v6qyh5vjqv6kmgfkexzk0rx56faphrrr99syjqexyrusee847",
    Row bch tokenP2pkh "bitcoincash:zpm2qsznhks23z7629mms6s4cwef74vcwvrqekrq9w",
    Row bch tokenP2sh "bitcoincash:rpm2qsznhks23z7629mms6s4cwef74vcwv59yeyr7n",
    Row bch tokenP2sh32 "bitcoincash:rvvxx9puznz3v6qyh5vjqv6kmgfkexzk0rx56faphrrr99syjqexy30vcqxv4",
    Row bch cash15 "bitcoincash:0yqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9cc7akt68km",
    Row bchTest3 p2pkh "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap",
    Row bchTest3 p2sh "bchtest:ppm2qsznhks23z7629mms6s4cwef74vcwvhanqgjxu"
  ]

-- | Valid addresses of one network that another network must reject.
otherNetworkTable :: [NetText]
otherNetworkTable =
  [ NetText btc "mrLC19Je2BuWQDkWSTriGYPyQJXKkkBmCx",
    NetText btc "tb1qw6syq5aa5z5ghkj3w7ux59wrk204txrn0swsqg",
    NetText btc "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
    NetText btc "qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
    NetText btcTest "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu",
    NetText btcTest "bc1qw6syq5aa5z5ghkj3w7ux59wrk204txrn9k4rmm",
    NetText btcRegTest "tb1qw6syq5aa5z5ghkj3w7ux59wrk204txrn0swsqg",
    NetText bch "bc1qw6syq5aa5z5ghkj3w7ux59wrk204txrn9k4rmm",
    NetText bch "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap",
    NetText bch "qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap",
    NetText bchTest3 "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"
  ]

-- | Locking script of every address kind that has one, with a network that
-- has that kind of output.
scriptTable :: [Row]
scriptTable =
  [ Row btc p2pkh "76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac",
    Row bch p2pkh "76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac",
    Row btc p2sh "a91476a04053bda0a88bda5177b86a15c3b29f55987387",
    Row bch p2sh "a91476a04053bda0a88bda5177b86a15c3b29f55987387",
    Row bch p2sh32 "aa201863143c14c5166804bd19203356da136c985678cd4d27a1b8c632960490326287",
    Row btc p2wpkh "001476a04053bda0a88bda5177b86a15c3b29f559873",
    Row btc p2wsh "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    Row btc p2tr "51201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    Row btc witness16 ("6028" <> "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728")
  ]

-- | The longest CashAddr: type 0 with the 64-byte hash 00 01 … 3f. Encoded
-- with a Python transcription of the Bitcoin Cash Node encoder.
longestCashAddr :: Text
longestCashAddr = "bitcoincash:quqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7gppyg3jgffxyu5zj23t9skjutesxyerxdp4xcmnswf68v7r603lr3frdfp5"

-- | A 1-of-n multisig of the compressed public key of private key 1.
multisigOf :: Int -> ScriptOutput
multisigOf n = PayMulSig (replicate n compressedKey) 1

-- | Public key of private key 1, in both forms.
compressedKey, uncompressedKey :: PublicKey
compressedKey =
  derivePublicKey . fromJust $
    fromWif btc "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
uncompressedKey =
  derivePublicKey . fromJust $
    fromWif btc "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"

-- | Public key of private key 2.
secondKey :: PublicKey
secondKey =
  either error id . decodeSerial . fromJust $
    decodeHex "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"

-- | 1-of-2 multisig of the keys of private keys 1 and 2.
multisig :: ScriptOutput
multisig = PayMulSig [compressedKey, secondKey] 1

multisigScript :: Text
multisigScript =
  "5121"
    <> "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    <> "21"
    <> "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    <> "52ae"

-- | Pay to the public key of private key 1.
p2pkScript :: Text
p2pkScript = "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac"

deserializeAddress :: (KnownNetwork n) => Text -> Either String (Address n)
deserializeAddress = runGetS deserialize . fromJust . decodeHex

{- Vectors -}

testVector :: (ByteString, Text, Text) -> Assertion
testVector (bs, e, chk) = do
  assertEqual "encodeBase58" e b58
  assertEqual "encodeBase58Check" chk b58Chk
  assertEqual "decodeBase58" (Just bs) (decodeBase58 b58)
  assertEqual "decodeBase58Check" (Just bs) (decodeBase58Check b58Chk)
  where
    b58 = encodeBase58 bs
    b58Chk = encodeBase58Check bs

vectors :: [(ByteString, Text, Text)]
vectors =
  [ (B.empty, "", "3QJmnh"),
    (B.pack [0], "1", "1Wh4bh"),
    (B.pack [0, 0, 0, 0], "1111", "11114bdQda"),
    (B.pack [0, 0, 1, 0, 0], "11LUw", "113CUwsFVuo"),
    (B.pack [255], "5Q", "VrZDWwe"),
    ( B.pack [0, 0, 0, 0] `B.append` B.pack [1 .. 255],
      "1111cWB5HCBdLjAuqGGReWE3R3CguuwSjw6RHn39s2yuDRTS5N\
      \sBgNiFpWgAnEx6VQi8csexkgYw3mdYrMHr8x9i7aEwP8kZ7vcc\
      \XWqKDvGv3u1GxFKPuAkn8JCPPGDMf3vMMnbzm6Nh9zh1gcNsMv\
      \H3ZNLmP5fSG6DGbbi2tuwMWPthr4boWwCxf7ewSgNQeacyozhK\
      \DDQQ1qL5fQFUW52QKUZDZ5fw3KXNQJMcNTcaB723LchjeKun7M\
      \uGW5qyCBZYzA1KjofN1gYBV3NqyhQJ3Ns746GNuf9N2pQPmHz4\
      \xpnSrrfCvy6TVVz5d4PdrjeshsWQwpZsZGzvbdAdN8MKV5QsBDY",
      "111151KWPPBRzdWPr1ASeu172gVgLf1YfUp6VJyk6K9t4cLqYt\
      \FHcMa2iX8S3NJEprUcW7W5LvaPRpz7UG7puBj5STE3nKhCGt5e\
      \ckYq7mMn5nT7oTTic2BAX6zDdqrmGCnkszQkzkz8e5QLGDjf7K\
      \eQgtEDm4UER6DMSdBjFQVa6cHrrJn9myVyyhUrsVnfUk2WmNFZ\
      \vkWv3Tnvzo2cJ1xW62XDfUgYz1pd97eUGGPuXvDFfLsBVd1dfd\
      \UhPwxW7pMPgdWHTmg5uqKGFF6vE4xXpAqZTbTxRZjCDdTn68c2\
      \wrcxApm8hq3JX65Hix7VtcD13FF8b7BzBtwjXq1ze6NMjKgUcq\
      \pJTN9vt"
    )
  ]

-- Test vectors from:
-- https://github.com/bitcoin/bitcoin/blob/master/src/test/data/base58_encode_decode.json

testBase58Vector :: (Text, Text) -> Assertion
testBase58Vector (a, b) = do
  assertEqual "encodeBase58 match" b (encodeBase58 bsA)
  assertEqual "decodeBase58 match" a (encodeHex bsB)
  assertEqual "bytestring match" bsA bsB
  where
    bsA = fromJust $ decodeHex a
    bsB = fromJust $ decodeBase58 b

base58Vectors :: [(Text, Text)]
base58Vectors =
  [ ("", ""),
    ("61", "2g"),
    ("626262", "a3gV"),
    ("636363", "aPEr"),
    ( "73696d706c792061206c6f6e6720737472696e67",
      "2cFupjhnEsSn59qHXstmK2ffpLv2"
    ),
    ( "00eb15231dfceb60925886b67d065299925915aeb172c06647",
      "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"
    ),
    ("516b6fcd0f", "ABnLTmg"),
    ("bf4f89001e670274dd", "3SEo3LWLoPntC"),
    ("572e4794", "3EFU7m"),
    ("ecac89cad93923c02321", "EJDM8drfXA6uyA"),
    ("10c8511e", "Rt5zm"),
    ("00000000000000000000", "1111111111"),
    -- 40 zero bytes, then 39 and a one
    ( "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "1111111111111111111111111111111111111111"
    ),
    ( "00000000000000000000000000000000000000000000000000000000000000000000000000000001",
      "1111111111111111111111111111111111111112"
    ),
    -- 86 zero bytes, then 12 more
    ( "0000000000000000000000000000000000000000000000000\
      \0000000000000000000000000000000000000000000000000\
      \0000000000000000000000000000000000000000000000000\
      \0000000000000000000000000ec39d04c37e71e5d591881f6",
      "111111111111111111111111111111111111111111111111111111111111111111111111111111111111115TYzLYH1udmLdzCLM"
    ),
    ("271f359e", "zzzzy"),
    ("271f359f", "zzzzz"),
    ("271f35a0", "211111"),
    ("271f35a1", "211112"),
    ( "000111d38e5fc9071ffcd20b4a763cc9ae4f252bb4e48fd66a835e252a\
      \da93ff480d6dd43dc62a641155a5",
      "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    ),
    ( "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c\
      \1d1e1f202122232425262728292a2b2c2d2e2f30313233343536373839\
      \3a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50515253545556\
      \5758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70717273\
      \7475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f90\
      \9192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacad\
      \aeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9ca\
      \cbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7\
      \e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
      "1cWB5HCBdLjAuqGGReWE3R3CguuwSjw6RHn39s2yuDRTS5NsBgNiFpWgAn\
      \Ex6VQi8csexkgYw3mdYrMHr8x9i7aEwP8kZ7vccXWqKDvGv3u1GxFKPuAk\
      \n8JCPPGDMf3vMMnbzm6Nh9zh1gcNsMvH3ZNLmP5fSG6DGbbi2tuwMWPthr\
      \4boWwCxf7ewSgNQeacyozhKDDQQ1qL5fQFUW52QKUZDZ5fw3KXNQJMcNTc\
      \aB723LchjeKun7MuGW5qyCBZYzA1KjofN1gYBV3NqyhQJ3Ns746GNuf9N2\
      \pQPmHz4xpnSrrfCvy6TVVz5d4PdrjeshsWQwpZsZGzvbdAdN8MKV5QsBDY"
    )
  ]

-- Test vectors from:
-- https://github.com/bitcoin/bitcoin/blob/master/src/test/base58_tests.cpp

testBase58InvalidVector :: (Text, Maybe Text) -> Assertion
testBase58InvalidVector (a, resM) =
  assertEqual "decodeBase58 invalid match" resM (encodeHex <$> decodeBase58 a)

base58InvalidVectors :: [(Text, Maybe Text)]
base58InvalidVectors =
  [ ("invalid", Nothing),
    ("\0invalid", Nothing),
    ("good", Just "768320"),
    ("bad0IOl", Nothing),
    ("goodbad0IOl", Nothing),
    ("good\0bad0IOl", Nothing)
  ]

testBase58ChkInvalidVector :: (Text, Maybe Text) -> Assertion
testBase58ChkInvalidVector (a, resM) =
  assertEqual
    "decodeBase58Check invalid match"
    resM
    (encodeHex <$> decodeBase58Check a)

base58ChkInvalidVectors :: [(Text, Maybe Text)]
base58ChkInvalidVectors =
  [ ("3vQB7B6MrGQZaxCuFg4oh", Just "68656c6c6f20776f726c64"),
    ("3vQB7B6MrGQZaxCuFg4oi", Nothing),
    ("3vQB7B6MrGQZaxCuFg4oh0IOl", Nothing),
    ("3vQB7B6MrGQZaxCuFg4oh\00IOl", Nothing)
  ]

testCompatWitnessVector :: (Network 'BtcTest, Text, Text) -> Assertion
testCompatWitnessVector (net, seckey, addr) = do
  let seckeyM = fromWif net seckey
  assertBool "decode seckey" (isJust seckeyM)
  let pubkeyM = toCompressed (derivePublicKey (fromJust seckeyM))
  assertBool "the key is compressed" (isJust pubkeyM)
  let addrM = toText net . pubKeyCompatWitnessAddr =<< pubkeyM
  assertBool "address can be encoded" (isJust addrM)
  assertEqual "witness address matches" addr (fromJust addrM)

compatWitnessVectors :: [(Network 'BtcTest, Text, Text)]
compatWitnessVectors =
  [ ( btcTest,
      "cNUnpYpMsJXYCERYBciJnsWBpcYEFjdcbq6dxj4SskGhs7uHuJ7Q",
      "2N6PDTueBHvXzW61B4oe5SW1D3v2Z3Vpbvw"
    )
  ]

-- | Base58 by the plain conversion: the bytes as one 'Integer', divided by 58
-- until nothing is left, and a 1 for each leading zero byte.
slowBase58 :: ByteString -> Text
slowBase58 bs = T.replicate (B.length zeros) "1" <> T.pack (map (T.index alphabet) (digits number []))
  where
    (zeros, rest) = B.span (== 0) bs
    number = B.foldl' (\n w -> n * 256 + toInteger w) 0 rest :: Integer
    digits 0 acc = acc
    digits n acc = digits (n `div` 58) (fromInteger (n `mod` 58) : acc)
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

-- | The address of a script as the parser reads it, which 'scriptToAddressBS'
-- must give for every script too, though it reads the standard kinds by
-- their bytes.
parsed :: (KnownNetwork n) => Network n -> ByteString -> Either String (Address n)
parsed net bytes = maybeToEither "Could not decode address" . outputAddrOn net =<< decodeSerial bytes

-- | Outputs of BCH transaction
-- e3abdbdc093c08cab3d6c23c320ca61f23c6e2cf4d8b3058398dcf0e78f5a809, in block
-- 978089, that hold tokens of category 7fe0cd51…b2f3062c: the script field,
-- the plain address and the token-aware address. The token-aware addresses
-- were computed by an independent script.
tokenOutputs :: [(Text, Text, Text)]
tokenOutputs =
  [ ( "ef2c06f3b2565d0818a8e41f58beff5918d5dbdc64b11ee8ad474e499751cde07f10fe554a0700\
      \aa20656cdb1806fdb2c60baefe95a759637ec62fb7a778e65c2a75f4a6b13be88e5087",
      "bitcoincash:pdjkekccqm7m93st4mlftf6evdlvvtah5auwvhp2wh62dvfmaz89qln3srgfn",
      "bitcoincash:rdjkekccqm7m93st4mlftf6evdlvvtah5auwvhp2wh62dvfmaz89qdqd36fsc"
    ),
    ( "ef2c06f3b2565d0818a8e41f58beff5918d5dbdc64b11ee8ad474e499751cde07f10fe4e7a0600\
      \aa203ad77e7a68a924669f8f195263c9c17e4e449d01dc222f4d3e551d3f83fc519a87",
      "bitcoincash:pvadwln6dz5jge5l3uv4yc7fc9lyu3yaq8wzyt6d8e2360url3ge52h6cellw",
      "bitcoincash:rvadwln6dz5jge5l3uv4yc7fc9lyu3yaq8wzyt6d8e2360url3ge5cyxeq7x9"
    ),
    ( "ef2c06f3b2565d0818a8e41f58beff5918d5dbdc64b11ee8ad474e499751cde07f10fec3800100\
      \aa204e913324a857399b8da9253c835759b930b40e8e047b0bf82ab64c415c9efd2287",
      "bitcoincash:pd8fzvey4ptnnxud4yjneq6htxunpdqw3cz8kzlc92mycs2unm7jyrlqp9eks",
      "bitcoincash:rd8fzvey4ptnnxud4yjneq6htxunpdqw3cz8kzlc92mycs2unm7jy3vuquc0m"
    ),
    ( tokenField4,
      "bitcoincash:qphqsyxwagf5z2mnl66p2e4r6tgvu48pqyhmvay0uy",
      "bitcoincash:zphqsyxwagf5z2mnl66p2e4r6tgvu48pqys3lr2frh"
    )
  ]

-- | Output 4 of that transaction: 110,830 fungible tokens on a P2PKH script.
tokenField4 :: Text
tokenField4 =
  "ef2c06f3b2565d0818a8e41f58beff5918d5dbdc64b11ee8ad474e499751cde07f10feeeb00100\
  \76a9146e0810ceea13412b73feb41566a3d2d0ce54e10188ac"

-- | The four kinds of script that 'scriptToAddressBS' reads by their bytes.
standardShapes :: [Text]
standardShapes =
  [ "76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac",
    "a91476a04053bda0a88bda5177b86a15c3b29f55987387",
    "001476a04053bda0a88bda5177b86a15c3b29f559873",
    "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
  ]

-- | For each script of 'standardShapes', each byte of its template that is
-- not the hash, with a value that the template does not have there.
templateBytes :: [[(Int, Word8)]]
templateBytes =
  [ -- OP_DUP OP_HASH160, a push of 20 bytes, OP_EQUALVERIFY OP_CHECKSIG
    [(0, 0x61), (1, 0x61), (2, 0x13), (23, 0x61), (24, 0x61)],
    -- OP_HASH160, a push of 20 bytes, OP_EQUAL
    [(0, 0x61), (1, 0x13), (22, 0x61)],
    -- OP_0 and a push of 20 bytes
    [(0, 0x61), (1, 0x13)],
    -- OP_0 and a push of 32 bytes
    [(0, 0x61), (1, 0x1f)]
  ]

-- | The bytes with the byte at an index replaced.
withByte :: Int -> Word8 -> ByteString -> ByteString
withByte i w bytes = B.take i bytes <> B.singleton w <> B.drop (i + 1) bytes
