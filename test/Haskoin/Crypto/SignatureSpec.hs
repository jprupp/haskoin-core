{-# LANGUAGE DataKinds #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

module Haskoin.Crypto.SignatureSpec (spec) where

import Control.Monad
import Data.Aeson qualified as A
import Data.Aeson.Types qualified as A (parseEither)
import Data.Bits (testBit)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Default (def)
import Data.Either (isLeft)
import Data.List (isInfixOf)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe
import Data.Serialize as S
import Data.String.Conversions (cs)
import Data.Text (Text)
import Haskoin.Address
import Haskoin.Crypto hiding (sig)
import Haskoin.Network.Constants
import Haskoin.Network.Data (Net (..))
import Haskoin.Script
import Haskoin.Transaction
import Haskoin.Util
import Haskoin.Util.Arbitrary
import Test.HUnit
import Test.Hspec
import Test.Hspec.QuickCheck
import Test.QuickCheck

spec :: Spec
spec = do
  cashSchnorrSpec
  describe "Signature property checks" $ do
    prop "verifies signature" $
      forAll arbitrarySignature $ \(m, key', sig) ->
        verifyHashSig m sig (derivePubKey key')
    prop "s component less than half order" $
      forAll arbitrarySignature $
        isCanonicalHalfOrder . lst3
    prop "encoded signature is canonical" $
      forAll arbitrarySignature $
        testIsCanonical . lst3
    prop "decodeStrictSig . exportSig identity" $
      forAll arbitrarySignature $
        (\s -> decodeStrictSig (exportSig s) == Just s) . lst3
    prop "importSig . exportSig identity" $
      forAll arbitrarySignature $
        (\s -> importSig (exportSig s) == Just s) . lst3
    testIdentity
      def
        { jsonTests = [JsonBox (lst3 <$> arbitrarySignature)],
          serialTests = [SerialBox (lst3 <$> arbitrarySignature)]
        }
  describe "Signature vectors" $ do
    it "passes RFC6979 test vectors" $
      checkDistSig $ \file1 file2 -> do
        vectors <- readTestFile file1 :: IO [(Text, Text, Text)]
        vectorsDER <- readTestFile file2 :: IO [(Text, Text, Text)]
        mapM_ (testRFC6979Vector . toVector) vectors
        mapM_ (testRFC6979DERVector . toVector) vectorsDER
  describe "BIP143 signature vectors" $ do
    it "agrees with BIP143 p2wpkh example" $
      testBip143p2wpkh
    it "agrees with BIP143 p2sh-p2wpkh example" $
      testBip143p2shp2wpkh
    it "builds a p2wsh multisig transaction" $
      testP2WSHMulsig
    it "agrees with BIP143 p2sh-p2wsh multisig example" $
      testBip143p2shp2wpkhMulsig
  describe "Strict signature decoding" $ do
    it "accepts the smallest signature, r = 1 and s = 1" $
      -- DER: 30 06 | 02 01 01 | 02 01 01
      fmap exportSig (decodeStrictSig (hex "3006020101020101"))
        `shouldBe` Just (hex "3006020101020101")
    it "refuses a signature whose r is zero" $
      decodeStrictSig (hex "3006020100020101") `shouldBe` Nothing
    it "refuses a signature whose s is zero" $
      decodeStrictSig (hex "3006020101020100") `shouldBe` Nothing
    -- BIP 66 is about the encoding only. Low S is a relay rule of Bitcoin
    -- Core (SCRIPT_VERIFY_LOW_S), not a consensus rule.
    it "accepts a signature whose s is n - 1, above half the curve order" $ do
      -- DER: 30 26 | 02 01 01 | 02 21 00 <n - 1>, 3 + 2 + 33 = 38 = 0x26 bytes
      let der = hex "3026020101022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"
      fmap exportSig (decodeStrictSig der) `shouldBe` Just der
      fmap isCanonicalHalfOrder (decodeStrictSig der) `shouldBe` Just False
    prop "accepts the high-S form of any signature" $
      forAll arbitrarySignature $ \(_, _, s) ->
        decodeStrictSig (exportSig (highSVariant s)) == Just (highSVariant s)
    it "accepts an r that needs a leading zero byte" $
      -- r = 0x80 is written 00 80, since 80 alone would be negative
      fmap exportSig (decodeStrictSig (hex "300702020080020101"))
        `shouldBe` Just (hex "300702020080020101")
    it "refuses a negative r or s" $ do
      decodeStrictSig (hex "3006020181020101") `shouldBe` Nothing
      decodeStrictSig (hex "3006020101020181") `shouldBe` Nothing
    it "refuses an r or s with a leading zero byte that is not needed" $ do
      decodeStrictSig (hex "300702020001020101") `shouldBe` Nothing
      decodeStrictSig (hex "300702010102020001") `shouldBe` Nothing
    it "refuses an r or s of no bytes" $ do
      decodeStrictSig (hex "30050200020101") `shouldBe` Nothing
      decodeStrictSig (hex "30050201010200") `shouldBe` Nothing
    it "refuses an r or s that is not tagged as an integer" $ do
      decodeStrictSig (hex "3006030101020101") `shouldBe` Nothing
      decodeStrictSig (hex "3006020101030101") `shouldBe` Nothing
    it "refuses a sequence whose length is not that of its content" $ do
      decodeStrictSig (hex "3005020101020101") `shouldBe` Nothing
      decodeStrictSig (hex "3007020101020101") `shouldBe` Nothing
    it "refuses a byte after the sequence" $
      decodeStrictSig (hex "300602010102010100") `shouldBe` Nothing
    it "refuses a length written in the long form" $
      decodeStrictSig (hex "308106020101020101") `shouldBe` Nothing
    it "refuses no bytes at all" $
      decodeStrictSig "" `shouldBe` Nothing
    it "refuses an r at the curve order, which BIP 66 allows but which can never verify" $
      -- DER: 30 26 | 02 21 00 <n> | 02 01 01
      decodeStrictSig (hex "3026022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141020101")
        `shouldBe` Nothing
  -- Bitcoin Cash Node reads a signature of 64 bytes as a Schnorr signature,
  -- also when the bytes are an ECDSA signature in DER.
  describe "The length that Bitcoin Cash reads as a Schnorr signature" $ do
    -- an r or an s of this many bytes: 0x01 and then zero bytes
    let number n = BS.pack [0x02, n, 0x01] <> BS.replicate (fromIntegral n - 1) 0x00
        -- DER: 30, the length of what follows, then r and s
        der r s = BS.pack [0x30, 4 + r + s] <> number r <> number s
    it "is the length of an ECDSA signature whose r and s take 29 bytes each" $
      -- 2 + (2 + 29) + (2 + 29) = 64
      fmap isCashSchnorrLength (decodeStrictSig (der 29 29)) `shouldBe` Just True
    it "is not the length of a signature one byte shorter or longer" $ do
      -- 2 + (2 + 29) + (2 + 28) = 63
      fmap isCashSchnorrLength (decodeStrictSig (der 29 28)) `shouldBe` Just False
      -- 2 + (2 + 29) + (2 + 30) = 65
      fmap isCashSchnorrLength (decodeStrictSig (der 29 30)) `shouldBe` Just False
    it "is not the length of an ordinary signature, of 70 bytes" $
      -- 2 + (2 + 32) + (2 + 32) = 70
      fmap isCashSchnorrLength (decodeStrictSig (der 32 32)) `shouldBe` Just False
  describe "Binary signature decoding" $ do
    it "decodes the smallest signature" $
      fmap exportSig (decodeSerial (hex "3006020101020101"))
        `shouldBe` Right (hex "3006020101020101")
    it "refuses an identifier byte other than 0x30" $
      (decodeSerial (hex "3106020101020101") :: Either String Sig) `shouldSatisfy` isLeft
    it "refuses the indefinite length form" $
      (decodeSerial (hex "3000020101020101") :: Either String Sig) `shouldSatisfy` isLeft
    it "refuses a length of more than one byte" $
      (decodeSerial (hex "308106020101020101") :: Either String Sig) `shouldSatisfy` isLeft
    it "refuses a signature cut short" $
      (decodeSerial (hex "3006020101") :: Either String Sig) `shouldSatisfy` isLeft
    it "refuses bytes after the signature" $
      (decodeSerial (hex "300602010102010100ffff") :: Either String Sig)
        `shouldSatisfy` either ("bytes left over" `isInfixOf`) (const False)
    it "decodes a signature whose s is n - 1" $
      fmap exportSig (decodeSerial (hex "3026020101022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"))
        `shouldBe` Right (hex "3026020101022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140")
  describe "Signature JSON" $ do
    prop "reads a high-S signature, like the binary form" $
      forAll arbitrarySignature $ \(_, _, s) ->
        (A.decode (A.encode (encodeHex (exportSig (highSVariant s)))) :: Maybe Sig)
          == Just (highSVariant s)
    it "refuses a signature whose r is zero, like the binary form" $
      (A.decode "\"3006020100020101\"" :: Maybe Sig) `shouldBe` Nothing
    it "refuses a signature that is not hex" $
      (A.decode "\"zz\"" :: Maybe Sig) `shouldBe` Nothing
    it "does not copy the text it refuses into its error message" $
      (A.parseEither A.parseJSON (A.String "zz-attacker-text") :: Either String Sig)
        `shouldBe` Left "Error in $: Could not decode signature"
  describe "High-S signatures" $ do
    prop "are not in canonical half order" $
      forAll arbitrarySignature $ \(_, _, s) ->
        not (isCanonicalHalfOrder (highSVariant s))
    prop "still verify after normalisation, as in Bitcoin Core" $
      forAll arbitrarySignature $ \(m, key', s) ->
        verifyHashSig m (highSVariant s) (derivePubKey key')
    prop "a signature does not verify for another message" $
      forAll arbitrarySignature $ \(m, key', s) ->
        forAll arbitraryHash256 $ \other ->
          other /= m ==> not (verifyHashSig other s (derivePubKey key'))
  describe "Bitcoin Core deterministic signature vectors" $
    it "signs 'Very deterministic message' as Bitcoin Core does" $
      case getImpl of
        Just ImplCore -> do
          let h = doubleSHA256 ("Very deterministic message" :: ByteString)
          encodeHex (exportSig (signHash coreKey1 h))
            `shouldBe` "304402205dbbddda71772d95ce91cd2d14b592cfbc1dd0aabd6a394b6c2d377bbe59d31d\
                       \022014ddda21494a4e221f0824f0b8b924c43fa43c0ad57dccdaa11f81a6bd4582f6"
          encodeHex (exportSig (signHash coreKey2 h))
            `shouldBe` "3044022052d8a32079c11e79db95af63bb9600c5b04f21a9ca33dc129c2bfa8ac9dc1cd5\
                       \022061d8ae5e0f6c1a16bde3719c64c2fd70e404b6428ab9a69566962e8771b5944d"
        -- the vector is for the nonce function of Bitcoin Core
        Just ImplCash -> return ()
        Nothing -> assertFailure "Invalid secp256k1 library"

hex :: Text -> ByteString
hex = fromJust . decodeHex

-- | The keys strSecret1 and strSecret2 of key_tests.cpp in Bitcoin Core.
coreKey1, coreKey2 :: SecKey
coreKey1 = (fromJust (fromWif btc "5HxWvvfubhXpYYpS3tJkw6fq9jE9j18THftkZjHHfmFiWtmAbrj")).key
coreKey2 = (fromJust (fromWif btc "5KC4ejrDjv152FGwP386VD1i2NYc5KkfSMyv1nGy1VGDxGHqVY3")).key

-- | The same signature with s replaced by n - s. It verifies as well, but it
-- is not in the low-S form that BIP62 requires.
highSVariant :: Sig -> Sig
highSVariant s =
  fromJust $ importCompactSig $ fromJust $ compactSig (r <> highS)
  where
    (r, lowS) = BS.splitAt 32 (exportCompactSig s).get
    n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
    highS = padTo32 (integerToBS (fromInteger (n - bsToInteger lowS)))
    padTo32 bs = BS.replicate (32 - BS.length bs) 0 <> bs

-- github.com/bitcoin/bitcoin/blob/master/src/script.cpp
-- from function IsCanonicalSignature
testIsCanonical :: Sig -> Bool
testIsCanonical sig =
  not $
    -- Non-canonical signature: too short
    (len < 8)
      ||
      -- Non-canonical signature: too long
      (len > 72)
      ||
      -- Non-canonical signature: wrong type
      (BS.index s 0 /= 0x30)
      ||
      -- Non-canonical signature: wrong length marker
      (BS.index s 1 /= len - 2)
      ||
      -- Non-canonical signature: S length misplaced
      (5 + rlen >= len)
      ||
      -- Non-canonical signature: R+S length mismatch
      (rlen + slen + 6 /= len)
      ||
      -- Non-canonical signature: R value type mismatch
      (BS.index s 2 /= 0x02)
      ||
      -- Non-canonical signature: R length is zero
      (rlen == 0)
      ||
      -- Non-canonical signature: R value negative
      testBit (BS.index s 4) 7
      ||
      -- Non-canonical signature: R value excessively padded
      ( rlen > 1
          && BS.index s 4 == 0
          && not (testBit (BS.index s 5) 7)
      )
      ||
      -- Non-canonical signature: S value type mismatch
      (BS.index s (fromIntegral rlen + 4) /= 0x02)
      ||
      -- Non-canonical signature: S length is zero
      (slen == 0)
      ||
      -- Non-canonical signature: S value negative
      testBit (BS.index s (fromIntegral rlen + 6)) 7
      ||
      -- Non-canonical signature: S value excessively padded
      ( slen > 1
          && BS.index s (fromIntegral rlen + 6) == 0
          && not (testBit (BS.index s (fromIntegral rlen + 7)) 7)
      )
  where
    s = exportSig sig
    len = fromIntegral $ BS.length s
    rlen = BS.index s 3
    slen = BS.index s (fromIntegral rlen + 5)

-- RFC6979 note: Different libraries of libsecp256k1 use different constants
-- to produce a nonce. Thus, their deterministric signatures will be different.
-- We still want to test against fixed signatures so we need a way to switch
-- between implementations. We check the output of signMsg 1 0

data ValidImpl
  = ImplCore
  | ImplCash

implSig :: Text
implSig =
  encodeHex $
    exportSig $
      signMsg
        "0000000000000000000000000000000000000000000000000000000000000001"
        "0000000000000000000000000000000000000000000000000000000000000000"

-- We have test vectors for these cases
validImplMap :: Map Text ValidImpl
validImplMap =
  Map.fromList
    [ ( "3045022100a0b37f8fba683cc68f6574cd43b39f0343a50008bf6ccea9d13231\
        \d9e7e2e1e4022011edc8d307254296264aebfc3dc76cd8b668373a072fd64665\
        \b50000e9fcce52",
        ImplCore
      ),
      ( "304402200581361d23e645be9e3efe63a9a2ac2e8dd0c70ba3ac8554c9befe06\
        \0ad0b36202207d8172f1e259395834793d81b17e986f1e6131e4734969d2f4ae\
        \3a9c8bc42965",
        ImplCash
      )
    ]

getImpl :: Maybe ValidImpl
getImpl = implSig `Map.lookup` validImplMap

rfc6979files :: ValidImpl -> (FilePath, FilePath)
rfc6979files ImplCore = ("rfc6979core.json", "rfc6979DERcore.json")
rfc6979files ImplCash = ("rfc6979cash.json", "rfc6979DERcash.json")

checkDistSig :: (FilePath -> FilePath -> Assertion) -> Assertion
checkDistSig go =
  case rfc6979files <$> getImpl of
    Just (file1, file2) -> go file1 file2
    _ -> assertFailure "invalid RFC6979 signature"

{- Trezor RFC 6979 Test Vectors -}
-- github.com/trezor/python-ecdsa/blob/master/ecdsa/test_pyecdsa.py

toVector :: (Text, Text, Text) -> (SecKey, ByteString, Text)
toVector (prv, m, res) = (fromJust $ (secKey <=< decodeHex) prv, cs m, res)

testRFC6979Vector :: (SecKey, ByteString, Text) -> Assertion
testRFC6979Vector (prv, m, res) = do
  assertEqual "RFC 6979 Vector" res (encodeHex (exportCompactSig s).get)
  assertBool "Signature is valid" $ verifyHashSig h s (derivePubKey prv)
  assertBool "Signature is canonical" $ testIsCanonical s
  assertBool "Signature is normalized" $ isCanonicalHalfOrder s
  where
    h = sha256 m
    s = signHash prv h

-- Test vectors from:
-- https://crypto.stackexchange.com/questions/20838/request-for-data-to-test-deterministic-ecdsa-signature-algorithm-for-secp256k1

testRFC6979DERVector :: (SecKey, ByteString, Text) -> Assertion
testRFC6979DERVector (prv, m, res) = do
  assertEqual "RFC 6979 DER Vector" res (encodeHex $ exportSig s)
  assertBool "DER Signature is valid" $ verifyHashSig h s (derivePubKey prv)
  assertBool "DER Signature is canonical" $ testIsCanonical s
  assertBool "DER Signature is normalized" $ isCanonicalHalfOrder s
  where
    h = sha256 m
    s = signHash prv h

-- Reproduce the P2WPKH example from BIP 143
testBip143p2wpkh :: Assertion
testBip143p2wpkh =
  case getImpl of
    Just ImplCore ->
      assertEqual "BIP143 Core p2wpkh" (Right signedTxCore) generatedSignedTx
    Just ImplCash ->
      assertEqual "BIP143 Cash p2wpkh" (Right signedTxCash) generatedSignedTx
    Nothing -> assertFailure "Invalid secp256k1 library"
  where
    signedTxCore =
      "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433\
      \541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742f\
      \a9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1\
      \c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89\
      \d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffff\
      \ffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac\
      \7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0\
      \167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32\
      \a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f33\
      \58f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e\
      \7acafcdb3566bb0ad253f62fc70f07aeee635711000000"
    signedTxCash =
      "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433\
      \541db4e4ad969f000000004847304402200fbc9dad97500334e47c2dca50096a\
      \2117c01952c2870102e320823d21c36229022007cb36c2b141d11c08ef81d948\
      \f148332fc09fe8f6d226aaaf8ba6ae0d8a66ba01eeffffffef51e1b804cc89d1\
      \82d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffff\
      \ff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a\
      \6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f016\
      \7faa815988ac0002473044022011cb891cee521eb1fc7aef681655a881288553\
      \fc024cff9cee5007bae5e6b8c602200b89d60ee2f98aa9a645dad59cd680b4b6\
      \25f343efcd3e7fb70852100ef601890121025476c2e83188368da1ff3e292e7a\
      \cafcdb3566bb0ad253f62fc70f07aeee635711000000"
    unsignedTx :: Tx 'Btc
    unsignedTx =
      "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541d\
      \b4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b\
      \1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb20600000000\
      \1976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d0000\
      \00001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
    generatedSignedTx = do
      key0 <-
        parsed $
          secHexKey
            "bbc27228ddcb9209d7fd6f36b02f7dfa6252af40bb2f1cbc7a557da8027ff866"
      key1 <-
        parsed $
          secHexKey
            "619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9"
      (op0, op1) <- case (.outpoint) <$> unsignedTx.inputs of
        [a, b] -> Right (a, b)
        _ -> Left "the transaction does not have two inputs"
      h <- parsed (addressHash160 (pubKeyWitnessAddr @'Btc (CompressedKey (derivePubKey key1))))
      let sigIn0 = SigInput (PayPK (toPubKey key0)) (Satoshi 625000000) Nothing op0 sigHashAll Nothing
          sigIn1 = SigInput (PayWitnessPKHash h) (Satoshi 600000000) Nothing op1 sigHashAll Nothing
      signTx unsignedTx [sigIn0, sigIn1] [key0, key1]

-- Reproduce the P2SH-P2WPKH example from BIP 143
testBip143p2shp2wpkh :: Assertion
testBip143p2shp2wpkh =
  case getImpl of
    Just ImplCore ->
      assertEqual "BIP143 Core p2sh-p2wpkh" (Right signedTxCore) generatedSignedTx
    Just ImplCash ->
      assertEqual "BIP143 Cash p2sh-p2wpkh" (Right signedTxCash) generatedSignedTx
    Nothing -> assertFailure "Invalid secp256k1 library"
  where
    signedTxCore =
      "01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092\
      \ac4d3ceb1a5477010000001716001479091972186c449eb1ded22b78e40d009b\
      \df0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bb\
      \c043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fe\
      \a7ad0402e8bd8ad6d77c88ac02473044022047ac8e878352d3ebbde1c94ce3a1\
      \0d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d\
      \877c1f64677e3622ad4010726870540656fe9dcb012103ad1d8e89212f0b92c7\
      \4d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000"
    signedTxCash =
      "01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092\
      \ac4d3ceb1a5477010000001716001479091972186c449eb1ded22b78e40d009b\
      \df0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bb\
      \c043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fe\
      \a7ad0402e8bd8ad6d77c88ac024730440220091c78fd1e21535f6ddc45515e4c\
      \afca15cdf344765d72c1529fb82d3ada2d1802204a980d5e37d0b04f5e1185a0\
      \f97295c383764e9a4b08d8bd1161b33c6719139a012103ad1d8e89212f0b92c7\
      \4d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000"
    unsignedTx :: Tx 'Btc
    unsignedTx =
      "0100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d\
      \3ceb1a54770100000000feffffff02b8b4eb0b000000001976a914a457b684d7\
      \f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b\
      \1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac92040000"
    generatedSignedTx = do
      key0 <-
        parsed $
          secHexKey
            "eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf"
      op0 <- firstOutpoint unsignedTx
      h <- parsed (addressHash160 (pubKeyWitnessAddr @'Btc (CompressedKey (derivePubKey key0))))
      let sigIn0 = SigInput (PayWitnessPKHash h) (Satoshi 1000000000) Nothing op0 sigHashAll Nothing
      signNestedWitnessTx unsignedTx [sigIn0] [key0]

-- P2WSH multisig example (tested against bitcoin-core 0.19.0.1)
testP2WSHMulsig :: Assertion
testP2WSHMulsig =
  case getImpl of
    Just ImplCore ->
      assertEqual "Core p2wsh multisig" (Right signedTxCore) generatedSignedTx
    Just ImplCash ->
      assertEqual "Cash p2wsh multisig" (Right signedTxCash) generatedSignedTx
    Nothing -> assertFailure "Invalid secp256k1 library"
  where
    signedTxCore =
      "01000000000101d2e34df5d7ee565208eddd231548916b9b0e99f4f5071f8961\
      \34a448c5fb07bf0100000000ffffffff01f0b9f505000000001976a9143d5a35\
      \2cab583b12fbcb26d1269b4a2c951a33ad88ac0400483045022100fad4fedd2b\
      \b4c439c64637eb8e9150d9020a7212808b8dc0578d5ff5b4ad65fe0220714640\
      \f261b37eb3106310bf853f4b706e51436fb6b64c2ab00768814eb55b98014730\
      \44022100baff4e4ceea4022b9725a2e6f6d77997a554f858165b91ac8c16c983\
      \3008bee9021f5f70ebc3f8580dc0a5e96451e3697bdf1f1f5883944f0f33ab0c\
      \fb272354040169522102ba46d3bb8db74c77c6cf082db57fc0548058fcdea811\
      \549e186526e3d10caf6721038ac8aef2dd9cea5e7d66e2f6e23f177a6c21f69e\
      \a311fa0c85d81badb6b37ceb2103d96d2bfbbc040faaf93491d69e2bfe9695e2\
      \d8e007a7f26db96c2ee42db15dc953ae00000000"
    signedTxCash =
      "01000000000101d2e34df5d7ee565208eddd231548916b9b0e99f4f5071f8961\
      \34a448c5fb07bf0100000000ffffffff01f0b9f505000000001976a9143d5a35\
      \2cab583b12fbcb26d1269b4a2c951a33ad88ac0400483045022100b79bf3714a\
      \50f8f0e2f946034361ba4f6567b796d55910d89e98720d2e99f98c0220134879\
      \518002df23e80a058475fa8b10bc4182bedfecd5f85e446a00f211ea53014830\
      \45022100ce3c77480d664430a7544c1a962d1ae31151109a528a37e5bccc92ba\
      \2e460ad10220317bc9a71d0c3471058d16d4c3b1ea99616208db6b9b9040fb81\
      \0a7fa27f72b40169522102ba46d3bb8db74c77c6cf082db57fc0548058fcdea8\
      \11549e186526e3d10caf6721038ac8aef2dd9cea5e7d66e2f6e23f177a6c21f6\
      \9ea311fa0c85d81badb6b37ceb2103d96d2bfbbc040faaf93491d69e2bfe9695\
      \e2d8e007a7f26db96c2ee42db15dc953ae00000000"
    unsignedTx :: Tx 'Btc
    unsignedTx =
      "0100000001d2e34df5d7ee565208eddd231548916b9b0e99f4f5071f896134a4\
      \48c5fb07bf0100000000ffffffff01f0b9f505000000001976a9143d5a352cab\
      \583b12fbcb26d1269b4a2c951a33ad88ac00000000"
    generatedSignedTx = do
      op0 <- firstOutpoint unsignedTx
      keys <-
        parsed $
          traverse
            secHexKey
            [ "3030303030303030303030303030303030303030303030303030303030303031",
              "3030303030303030303030303030303030303030303030303030303030303032",
              "3030303030303030303030303030303030303030303030303030303030303033"
            ]
      let rdm = PayMulSig (toPubKey <$> keys) 2
      out <- toP2WSH =<< encodeOutput rdm
      let sigIn = SigInput out (Satoshi 100000000) Nothing op0 sigHashAll (Just rdm)
      signTx unsignedTx [sigIn] (take 2 keys)

-- Reproduce the P2SH-P2WSH multisig example from BIP 143
testBip143p2shp2wpkhMulsig :: Assertion
testBip143p2shp2wpkhMulsig =
  case getImpl of
    Just ImplCore ->
      assertEqual
        "BIP143 Core p2sh-p2wsh multisig"
        (Right signedTxCore)
        generatedSignedTx
    Just ImplCash ->
      assertEqual
        "BIP143 Cash p2sh-p2wsh multisig"
        (Right signedTxCash)
        generatedSignedTx
    Nothing -> assertFailure "Invalid secp256k1 library"
  where
    signedTxCore =
      "0100000000010136641869ca081e70f394c6948e8af409e18b619df2ed74aa10\
      \6c1ca29787b96e0100000023220020a16b5755f7f6f96dbd65f5f0d6ab9418b8\
      \9af4b1f14a1bb8a09062c35f0dcb54ffffffff0200e9a435000000001976a914\
      \389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976\
      \a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac080047304402206a\
      \c44d672dac41f9b00e28f4df20c52eeb087207e8d758d76d92c6fab3b73e2b02\
      \20367750dbbe19290069cba53d096f44530e4f98acaa594810388cf7409a1870\
      \ce01473044022068c7946a43232757cbdf9176f009a928e1cd9a1a8c212f15c1\
      \e11ac9f2925d9002205b75f937ff2f9f3c1246e547e54f62e027f64eefa26955\
      \78cc6432cdabce271502473044022059ebf56d98010a932cf8ecfec54c48e613\
      \9ed6adb0728c09cbe1e4fa0915302e022007cd986c8fa870ff5d2b3a89139c9f\
      \e7e499259875357e20fcbb15571c76795403483045022100fbefd94bd0a488d5\
      \0b79102b5dad4ab6ced30c4069f1eaa69a4b5a763414067e02203156c6a5c9cf\
      \88f91265f5a942e96213afae16d83321c8b31bb342142a14d163814830450221\
      \00a5263ea0553ba89221984bd7f0b13613db16e7a70c549a86de0cc0444141a4\
      \07022005c360ef0ae5a5d4f9f2f87a56c1546cc8268cab08c73501d6b3be2e1e\
      \1a8a08824730440220525406a1482936d5a21888260dc165497a90a15669636d\
      \8edca6b9fe490d309c022032af0c646a34a44d1f4576bf6a4a74b67940f8faa8\
      \4c7df9abe12a01a11e2b4783cf56210307b8ae49ac90a048e9b53357a2354b33\
      \34e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c\
      \3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b97\
      \81957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a\
      \21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba0\
      \4d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b330\
      \2ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae00000000"
    signedTxCash =
      "0100000000010136641869ca081e70f394c6948e8af409e18b619df2ed74aa10\
      \6c1ca29787b96e0100000023220020a16b5755f7f6f96dbd65f5f0d6ab9418b8\
      \9af4b1f14a1bb8a09062c35f0dcb54ffffffff0200e9a435000000001976a914\
      \389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976\
      \a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac0800483045022100\
      \b70b684ef0d17b51adf71c0dae932beca5d447dd5eec03394328436bdba836e7\
      \0220208ebfd7408d21e41da11d8287655528385429d3fe300bee241f10944339\
      \5b580147304402204b5f9bc06c8f0a252b9842ea44785853beb1638002cec5f2\
      \489d73e5f6f5109302204f3b132b32638835d4b1a651e7d18dc93c10192db553\
      \999932af6a8e3d8a153202483045022100e0ed8d3a245a138c751d74e1359aee\
      \6a52476ddf33a3a9a5f0c2ad30147319650220581318187061ad0f48fc4f5c85\
      \1822e554d59977005b8de4b78bf2ce2fe8399703483045022100a0a40abc581e\
      \4b725775a3aa93bf0f0fd9a02ad3aa0f93483214784a47ba5387022069151c30\
      \f85a7e20c8671107c5af884ee4c5a82bd06398327fa68a993f7cc64b81473044\
      \022016d828460f6fab3cf89ae4b87c8f02c11c798cf739967f3b7406e7367c29\
      \ae8b022079e82b822eb6c37a66efabc3f0b40a2b98c52f848d36463f6623cbdc\
      \fe675812824730440220225a14ba7434858dbb5e6e0a0969ddf3b5455edaabf9\
      \9f5773d1f59e7816b918022047ed1ab87840a74f7e9489f3af051e5fd26b790f\
      \b308c79f4b0ed73c0422795d83cf56210307b8ae49ac90a048e9b53357a2354b\
      \3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac\
      \5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b\
      \9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a\
      \9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94b\
      \a04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3\
      \302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae00000000"
    unsignedTx :: Tx 'Btc
    unsignedTx =
      "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1c\
      \a29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd\
      \9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a3\
      \3f950689af511e6e84c138dbbd3c3ee41588ac00000000"
    rawKeys =
      [ "730fff80e1413068a05b57d6a58261f07551163369787f349438ea38ca80fac6",
        "11fa3d25a17cbc22b29c44a484ba552b5a53149d106d3d853e22fdd05a2d8bb3",
        "77bf4141a87d55bdd7f3cd0bdccf6e9e642935fec45f2f30047be7b799120661",
        "14af36970f5025ea3e8b5542c0f8ebe7763e674838d08808896b63c3351ffe49",
        "fe9a95c19eef81dde2b95c1284ef39be497d128e2aa46916fb02d552485e0323",
        "428a7aee9f0c2af0cd19af3cf1c78149951ea528726989b2e83e4778d2c3f890"
      ]
    generatedSignedTx = do
      op0 <- firstOutpoint unsignedTx
      keys <- parsed (traverse secHexKey rawKeys)
      let rdm = PayMulSig (toPubKey <$> keys) 6
      out <- toP2WSH =<< encodeOutput rdm
      let sigIn sh = SigInput out (Satoshi 987654321) Nothing op0 sh (Just rdm)
          sigHashesA = [sigHashAll, sigHashNone, sigHashSingle]
          sigHashesB = setAnyoneCanPay <$> sigHashesA
          sigIns = sigIn <$> (sigHashesA <> sigHashesB)
          addSig tx (sigIn', key') = signNestedWitnessTx tx [sigIn'] [key']
      foldM addSig unsignedTx $ zip sigIns keys

-- | A part of a test vector that does not parse is a failure of the test.
parsed :: Maybe a -> Either String a
parsed = maybe (Left "a part of the test vector does not parse") Right

-- | The output that the first input of a transaction spends.
firstOutpoint :: Tx n -> Either String OutPoint
firstOutpoint tx = case tx.inputs of
  input : _ -> Right input.outpoint
  [] -> Left "the transaction has no input"

secHexKey :: Text -> Maybe SecKey
secHexKey = decodeHex >=> secKey

toPubKey :: SecKey -> PublicKey
toPubKey = derivePublicKey . wrapSecKey True

-- | The test vectors of the Schnorr module of Bitcoin Cash Node
-- (@src\/secp256k1\/src\/modules\/schnorr\/tests_impl.h@, version 29.0.0):
-- a name, the public key, the digest, the signature, and whether it
-- verifies.
cashSchnorrVectors :: [(String, Text, Text, Text, Bool)]
cashSchnorrVectors =
  [ ( "1",
      "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
      "0000000000000000000000000000000000000000000000000000000000000000",
      "787a848e71043d280c50470e8e1532b2dd5d20ee912a45dbdd2bd1dfbf187ef6\
      \7031a98831859dc34dffeedda86831842ccd0079e1f92af177f7f22cc1dced05",
      True
    ),
    ( "2",
      "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
      "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d\
      \1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
      True
    ),
    ( "3",
      "03fac2114c2fbb091527eb7c64ecb11f8021cb45e8e7809d3c0938e4b8c0e5f84b",
      "5e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
      "00da9b08172a9b6f0466a2defd817f2d7ab437e0d253cb5395a963866b3574be\
      \00880371d01766935b92d2ab4cd5c8a2a5837ec57fed7660773a05f0de142380",
      True
    ),
    ( "4",
      "03defdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34",
      "4df3c3f68fcc83b27e9d42c90431a72499f17875c81a599b566c9889b9696703",
      "00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63\
      \02a8dc32e64e86a333f20ef56eac9ba30b7246d6d25e22adb8c6be1aeb08d49d",
      True
    ),
    ( "4b",
      "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
      "0000000000000000000000000000000000000000000000000000000000000000",
      "52818579aca59767e3291d91b76b637bef062083284992f2d95f564ca6cb4e35\
      \30b1da849c8e8304adc0cfe870660334b3cfc18e825ef1db34cfae3dfc5d8187",
      True
    ),
    ( "6: R.y is not a quadratic residue",
      "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
      "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d\
      \fa16aee06609280a19b67a24e1977e4697712b5fd2943914ecd5f730901b4ab7",
      False
    ),
    ( "7: negated message hash",
      "03fac2114c2fbb091527eb7c64ecb11f8021cb45e8e7809d3c0938e4b8c0e5f84b",
      "5e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
      "00da9b08172a9b6f0466a2defd817f2d7ab437e0d253cb5395a963866b3574be\
      \d092f9d860f1776a1f7412ad8a1eb50daccc222bc8c0e26b2056df2f273efdec",
      False
    ),
    ( "8: negated s",
      "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
      "0000000000000000000000000000000000000000000000000000000000000000",
      "787a848e71043d280c50470e8e1532b2dd5d20ee912a45dbdd2bd1dfbf187ef6\
      \8fce5677ce7a623cb20011225797ce7a8de1dc6ccd4f754a47da6c600e59543c",
      False
    ),
    ( "9: negated P",
      "03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
      "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d\
      \1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
      False
    ),
    ( "10: s * G = e * P, R at infinity",
      "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
      "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d\
      \8c3428869a663ed1e954705b020cbb3e7bb6ac31965b9ea4c73e227b17c5af5a",
      False
    ),
    ( "11: r not on the curve",
      "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
      "4a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d\
      \1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
      False
    ),
    ( "12: r = p",
      "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
      "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc2f\
      \1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
      False
    ),
    ( "13: s = n",
      "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
      "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d\
      \fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
      False
    )
  ]

cashSchnorrSpec :: Spec
cashSchnorrSpec =
  describe "Schnorr signatures of Bitcoin Cash" $ do
    forM_ cashSchnorrVectors $ \(name, pk, digest, sig, valid) ->
      it ("vector " <> name) $ do
        let bytes = fromJust . decodeHex
            pub = fromJust (importPubKey (bytes pk))
            h = either error id (S.decode (bytes digest)) :: Hash256
        verifyCashSchnorr pub (bytes sig) h `shouldBe` valid
    -- A Schnorr signature of Bitcoin Cash is 64 bytes: r, then s
    -- (IsSchnorrSig of Bitcoin Cash Node). The signature below is one of the
    -- key 1 on the zero digest. It was made outside the library by the rules
    -- of the specification, with a nonce picked so that s starts with a zero
    -- byte.
    it "verifies a signature whose s starts with a zero byte" $
      verifyCashSchnorr
        pubKeyOf1
        ( hex
            "101eb5d3b5e5aaffe39bbafdf13b5ffa33db68ae1fb09b0b1cae25e616c43eee\
            \00caf859c513de12aea9efb36880e37b1f243f6f0c76c1c506d4ffa45633ba2a"
        )
        zeroDigest
        `shouldBe` True
    it "refuses a signature of 63 bytes, even when its numbers are those of a valid signature" $ do
      -- r, then the s of the signature above without its zero byte
      verifyCashSchnorr
        pubKeyOf1
        ( hex
            "101eb5d3b5e5aaffe39bbafdf13b5ffa33db68ae1fb09b0b1cae25e616c43eee\
            \caf859c513de12aea9efb36880e37b1f243f6f0c76c1c506d4ffa45633ba2a"
        )
        zeroDigest
        `shouldBe` False
      -- vector 1 without its last byte
      verifyCashSchnorr
        pubKeyOf1
        ( hex
            "787a848e71043d280c50470e8e1532b2dd5d20ee912a45dbdd2bd1dfbf187ef6\
            \7031a98831859dc34dffeedda86831842ccd0079e1f92af177f7f22cc1dced"
        )
        zeroDigest
        `shouldBe` False
    it "refuses a signature of 65 bytes, even when its numbers are those of a valid signature" $ do
      -- vector 1 with a zero byte between r and s
      verifyCashSchnorr
        pubKeyOf1
        ( hex
            "787a848e71043d280c50470e8e1532b2dd5d20ee912a45dbdd2bd1dfbf187ef6\
            \00\
            \7031a98831859dc34dffeedda86831842ccd0079e1f92af177f7f22cc1dced05"
        )
        zeroDigest
        `shouldBe` False
      -- vector 1 with a zero byte at the end
      verifyCashSchnorr
        pubKeyOf1
        ( hex
            "787a848e71043d280c50470e8e1532b2dd5d20ee912a45dbdd2bd1dfbf187ef6\
            \7031a98831859dc34dffeedda86831842ccd0079e1f92af177f7f22cc1dced05\
            \00"
        )
        zeroDigest
        `shouldBe` False
  where
    -- the public key and the digest of vector 1
    pubKeyOf1 = fromJust (importPubKey (hex "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
    zeroDigest = "0000000000000000000000000000000000000000000000000000000000000000" :: Hash256
