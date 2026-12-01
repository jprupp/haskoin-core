{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The ciphers of BIP 324 against the vectors of Bitcoin Core 32.1
-- (@src\/test\/crypto_tests.cpp@: @chacha20_testvector@, @chacha20_midblock@,
-- @poly1305_testvector@, @chacha20poly1305_testvectors@ and
-- @hkdf_hmac_sha256_l32_tests@), which include those of RFC 8439, RFC 5869
-- and poly1305-donna. The vectors are in
-- @data\/core_chacha20poly1305_vectors.json@, extracted from the C++ source
-- with their arguments in the order of the C++ functions.
module Haskoin.Crypto.ChaCha20Poly1305Spec (spec) where

import Control.Monad (forM_)
import Crypto.Error (CryptoFailable (..))
import Crypto.MAC.Poly1305 qualified as Poly1305
import Data.Aeson (Value, withArray)
import Data.Aeson.Types (Parser, parseEither, parseJSON)
import Data.Bits (xor)
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Foldable (toList)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromJust, isJust, isNothing)
import Data.Text (Text)
import Data.Word (Word32)
import Haskoin.Crypto.ChaCha20Poly1305
import Haskoin.Util (decodeHex)
import Haskoin.Util.Helpers (readTestFile)
import Test.HUnit (assertFailure)
import Test.Hspec
import Test.QuickCheck

-- | The calls of the test functions of the node, by name, each as its list
-- of arguments.
type Calls = Map Text [[Value]]

hex :: Text -> ByteString
hex = fromJust . decodeHex

key :: Text -> ChaChaKey
key = fromJust . chaChaKey . hex

-- | Read the arguments of one call with a parser.
args :: ([Value] -> Parser a) -> [Value] -> a
args p vs = either error id (parseEither p vs)

nonceOf :: Value -> Parser Nonce96
nonceOf = withArray "nonce" $ \a -> case toList a of
  [x, y] -> Nonce96 <$> parseJSON x <*> parseJSON y
  _ -> fail "nonce of two numbers"

spec :: Spec
spec = describe "ChaCha20Poly1305" $ do
  calls <- runIO (readTestFile "core_chacha20poly1305_vectors.json" :: IO Calls)
  let calls' name = Map.findWithDefault [] name calls
  chaCha20Spec (calls' "TestChaCha20")
  fsChaCha20Spec (calls' "TestFSChaCha20")
  poly1305Spec (calls' "TestPoly1305")
  aeadSpec (calls' "TestChaCha20Poly1305")
  fsAeadSpec (calls' "TestFSChaCha20Poly1305")
  hkdfSpec (calls' "TestHKDF_SHA256_32")
  propertySpec

-- | @TestChaCha20(message, key, nonce, seek, out)@: encryption when there is
-- a message, the keystream when there is none, then the same in three
-- pieces of every split.
data ChaChaVector = ChaChaVector ByteString ChaChaKey Nonce96 Word32 ByteString

chaChaVector :: [Value] -> Parser ChaChaVector
chaChaVector vs = case vs of
  [m, k, n, s, o] ->
    ChaChaVector
      <$> (hex <$> parseJSON m)
      <*> (key <$> parseJSON k)
      <*> nonceOf n
      <*> parseJSON s
      <*> (hex <$> parseJSON o)
  _ -> fail "five arguments"

chaCha20Spec :: [[Value]] -> Spec
chaCha20Spec vectors = describe "ChaCha20 (chacha20_testvector)" $ do
  it "has the 21 vectors of the node" $ length vectors `shouldBe` 21
  it "encrypts or gives the keystream of every vector" $
    forM_ (map (args chaChaVector) vectors) $ \(ChaChaVector m k n s o) -> do
      let st = chaCha20 k n s
      if B.null m
        then fst (chaCha20Keystream (B.length o) st) `shouldBe` o
        else do
          fst (chaCha20Crypt m st) `shouldBe` o
          B.pack (B.zipWith xor m (fst (chaCha20Keystream (B.length m) st))) `shouldBe` o
  it "gives the same bytes in three pieces of any lengths" $
    forM_ (map (args chaChaVector) vectors) $ \(ChaChaVector m k n s o) ->
      forM_ [(a, b) | a <- splits (B.length o), b <- splits (B.length o - a)] $ \(a, b) -> do
        let st0 = chaCha20 k n s
            piece st len off
              | B.null m = chaCha20Keystream len st
              | otherwise = chaCha20Crypt (B.take len (B.drop off m)) st
            (p1, st1) = piece st0 a 0
            (p2, st2) = piece st1 b a
            (p3, _) = piece st2 (B.length o - a - b) (a + b)
        B.concat [p1, p2, p3] `shouldBe` o
  it "gives one block in pieces of 5, 7 and 52 bytes (chacha20_midblock)" $ do
    let k = key "0000000000000000000000000000000000000000000000000000000000000000"
        st = chaCha20 k (Nonce96 0 0) 0
        (block, _) = chaCha20Keystream 64 st
        (b1, st1) = chaCha20Keystream 5 st
        (b2, st2) = chaCha20Keystream 7 st1
        (b3, _) = chaCha20Keystream 52 st2
    B.concat [b1, b2, b3] `shouldBe` block
  where
    -- a few split points: the ends, the block boundaries and their
    -- neighbours, for the lengths of the vectors
    splits n = filter (\x -> x >= 0 && x <= n) [0, 1, 5, 31, 63, 64, 65, 100, n `div` 2, n - 1, n]

-- @TestFSChaCha20(plaintext, key, rekey_interval, ciphertext_after_rotation)@
fsChaCha20Spec :: [[Value]] -> Spec
fsChaCha20Spec vectors = describe "FSChaCha20 (chacha20_testvector)" $ do
  it "has the 3 vectors of the node" $ length vectors `shouldBe` 3
  it "matches ChaCha20 until the rekey, and the vector after it" $
    forM_ vectors $ \v -> do
      let (plain, k, interval, rotated) = args fsVector v
          go :: Word32 -> FSChaCha20 -> ChaCha20 -> IO (FSChaCha20, ChaCha20)
          go i fs c
            | i == interval = return (fs, c)
            | otherwise = do
                let (o1, fs') = fsChaCha20Crypt plain fs
                    (o2, c') = chaCha20Crypt plain c
                o1 `shouldBe` o2
                go (i + 1) fs' c'
      (fs1, c1) <- go 0 (fsChaCha20 k interval) (chaCha20 k (Nonce96 0 0) 0)
      let (o1, _) = fsChaCha20Crypt plain fs1
          (o2, c2) = chaCha20Crypt plain c1
          (newKey, _) = chaCha20Keystream 32 c1
          (o3, _) = chaCha20Crypt plain (chaCha20 (fromJust (chaChaKey newKey)) (Nonce96 0 1) 0)
      o1 `shouldNotBe` o2
      o1 `shouldBe` o3
      o1 `shouldBe` rotated
      B.length (fst (chaCha20Keystream 1 c2)) `shouldBe` 1
  where
    fsVector vs = case vs of
      [p, k, i, a] ->
        (,,,) <$> (hex <$> parseJSON p) <*> (key <$> parseJSON k) <*> parseJSON i <*> (hex <$> parseJSON a)
      _ -> fail "four arguments"

-- @TestPoly1305(message, key, tag)@, through crypton's Poly1305, whole and in
-- pieces
poly1305Spec :: [[Value]] -> Spec
poly1305Spec vectors = describe "Poly1305 of crypton (poly1305_testvector)" $ do
  it "has the 15 vectors of the node" $ length vectors `shouldBe` 15
  it "gives the tag of every vector, whole and in two pieces" $
    forM_ vectors $ \v -> do
      let (m, k, tag) = args polyVector v
      BA.convert (Poly1305.auth k m) `shouldBe` tag
      forM_ [0, 1, B.length m `div` 3, B.length m] $ \cut -> do
        let st0 = Poly1305.initialize k
        case st0 of
          CryptoPassed st ->
            BA.convert (Poly1305.finalize (Poly1305.updates st [B.take cut m, B.drop cut m])) `shouldBe` tag
          CryptoFailed e -> assertFailure (show e)
  it "gives the tag of the tags of 256 messages" $ do
    let tags = [BA.convert (Poly1305.auth (B.replicate 32 i) (B.replicate (fromIntegral i) i)) | i <- [0 .. 255]]
        totalKey = hex "01020304050607fffefdfcfbfaf9ffffffffffffffffffffffffffff00000000"
    BA.convert (Poly1305.auth totalKey (B.concat tags)) `shouldBe` hex "64afe2e8d6ad7bbdd287f97c44623d39"
  where
    polyVector vs = case vs of
      [m, k, t] -> (,,) <$> (hex <$> parseJSON m) <*> (hex <$> parseJSON k) <*> (hex <$> parseJSON t)
      _ -> fail "three arguments"

-- @TestChaCha20Poly1305(plain, aad, key, nonce, cipher)@
aeadSpec :: [[Value]] -> Spec
aeadSpec vectors = describe "ChaCha20-Poly1305 (chacha20poly1305_testvectors)" $ do
  it "has the 4 vectors of the node" $ length vectors `shouldBe` 4
  it "seals, opens and gives the keystream of every vector" $
    forM_ vectors $ \v -> do
      let (plain, aad, k, n, cipher) = args aeadVector v
      aeadEncrypt k n aad plain `shouldBe` cipher
      aeadDecrypt k n aad cipher `shouldBe` Just plain
      B.pack (B.zipWith xor plain (aeadKeystream k n (B.length plain)))
        `shouldBe` B.take (B.length plain) cipher
  it "refuses every vector with one bit changed" $
    forM_ vectors $ \v -> do
      let (_, aad, k, n, cipher) = args aeadVector v
      forM_ [0 .. B.length cipher - 1] $ \i ->
        aeadDecrypt k n aad (flipBit i 0 cipher) `shouldSatisfy` isNothing
  where
    aeadVector vs = case vs of
      [p, a, k, n, c] ->
        (,,,,)
          <$> (hex <$> parseJSON p)
          <*> (hex <$> parseJSON a)
          <*> (key <$> parseJSON k)
          <*> nonceOf n
          <*> (hex <$> parseJSON c)
      _ -> fail "five arguments"

-- @TestFSChaCha20Poly1305(plain, aad, key, msg_idx, cipher)@, rekeying
-- every 224 packets
fsAeadSpec :: [[Value]] -> Spec
fsAeadSpec vectors = describe "FSChaCha20Poly1305 (chacha20poly1305_testvectors)" $ do
  it "has the 2 vectors of the node" $ length vectors `shouldBe` 2
  it "seals and opens the packet of each vector after so many empty ones" $
    forM_ vectors $ \v -> do
      let (plain, aad, k, idx, cipher) = args fsVector v
          skipEnc = iterate (snd . fsChaCha20Poly1305Encrypt B.empty B.empty) (fsChaCha20Poly1305 k 224)
          dummy = B.replicate 16 0
          skipDec = iterate (snd . fsChaCha20Poly1305Decrypt B.empty dummy) (fsChaCha20Poly1305 k 224)
          enc = skipEnc !! idx
          dec = skipDec !! idx
      fst (fsChaCha20Poly1305Encrypt aad plain enc) `shouldBe` cipher
      fst (fsChaCha20Poly1305Decrypt aad cipher dec) `shouldBe` Just plain
  where
    fsVector vs = case vs of
      [p, a, k, i, c] ->
        (,,,,)
          <$> (hex <$> parseJSON p)
          <*> (hex <$> parseJSON a)
          <*> (key <$> parseJSON k)
          <*> parseJSON i
          <*> (hex <$> parseJSON c)
      _ -> fail "five arguments"

-- @TestHKDF_SHA256_32(ikm, salt, info, okm)@
hkdfSpec :: [[Value]] -> Spec
hkdfSpec vectors = describe "HKDF-SHA256-L32 (hkdf_hmac_sha256_l32_tests)" $ do
  it "has the 3 vectors of the node" $ length vectors `shouldBe` 3
  it "gives the 32 bytes of every vector" $
    forM_ vectors $ \v -> do
      let (ikm, salt, info, okm) = args hkdfVector v
      hkdfSha256L32 ikm salt info `shouldBe` okm
  where
    hkdfVector vs = case vs of
      [a, b, c, d] ->
        (,,,) <$> (hex <$> parseJSON a) <*> (hex <$> parseJSON b) <*> (hex <$> parseJSON c) <*> (hex <$> parseJSON d)
      _ -> fail "four arguments"

propertySpec :: Spec
propertySpec = describe "properties" $ do
  it "opens what it seals, and refuses a change of any byte or of the associated data" $
    property $ \(K k) (N n) plain aad i -> do
      let sealed = aeadEncrypt k n (B.pack aad) (B.pack plain)
          j = i `mod` B.length sealed
      aeadDecrypt k n (B.pack aad) sealed `shouldBe` Just (B.pack plain)
      aeadDecrypt k n (B.pack aad) (flipBit j 0 sealed) `shouldSatisfy` isNothing
      aeadDecrypt k n (B.pack (0 : aad)) sealed `shouldSatisfy` isNothing
  it "refuses input shorter than a tag" $
    property $ \(K k) (N n) -> forM_ [0 .. 15] $ \l ->
      aeadDecrypt k n B.empty (B.replicate l 0) `shouldSatisfy` isNothing
  it "refuses a key of another length than 32 bytes" $
    forM_ [0, 16, 31, 33, 64] $ \l -> chaChaKey (B.replicate l 0) `shouldSatisfy` isNothing
  it "writes a nonce as 4 then 8 bytes, little-endian" $
    nonce96Bytes (Nonce96 0x04030201 0x0c0b0a0908070605) `shouldBe` B.pack [1 .. 12]
  it "decrypts with FSChaCha20 what it encrypted, across rekeys" $
    property $ \(K k) (Positive interval) msgs -> do
      let crypt fs ms = case ms of
            [] -> []
            m : rest -> let (o, fs') = fsChaCha20Crypt (B.pack m) fs in o : crypt fs' rest
          enc = crypt (fsChaCha20 k interval) msgs
          dec = crypt (fsChaCha20 k interval) (map B.unpack enc)
      dec `shouldBe` map B.pack msgs
  it "opens with FSChaCha20Poly1305 what it sealed, across rekeys at 224 packets" $ do
    let k = fromJust (chaChaKey (B.replicate 32 7))
        packets = [B.pack [fromIntegral i] | i <- [0 .. 700 :: Int]]
        seal fs ps = case ps of
          [] -> []
          p : rest -> let (o, fs') = fsChaCha20Poly1305Encrypt B.empty p fs in o : seal fs' rest
        open fs cs = case cs of
          [] -> []
          c : rest -> let (o, fs') = fsChaCha20Poly1305Decrypt B.empty c fs in o : open fs' rest
        sealed = seal (fsChaCha20Poly1305 k 224) packets
    open (fsChaCha20Poly1305 k 224) sealed `shouldBe` map Just packets
    -- a packet sealed after a rekey does not open with the first key
    aeadDecrypt k (Nonce96 0 1) B.empty (sealed !! 224) `shouldSatisfy` isNothing
    aeadDecrypt k (Nonce96 0 0) B.empty (sealed !! 0) `shouldSatisfy` isJust
  it "counts a packet that fails to open" $ do
    let k = fromJust (chaChaKey (B.replicate 32 9))
        fs0 = fsChaCha20Poly1305 k 224
        (c0, fs1) = fsChaCha20Poly1305Encrypt B.empty "a" fs0
        (c1, _) = fsChaCha20Poly1305Encrypt B.empty "b" fs1
        (bad, dec1) = fsChaCha20Poly1305Decrypt B.empty (flipBit 0 0 c0) fs0
    bad `shouldBe` Nothing
    fst (fsChaCha20Poly1305Decrypt B.empty c1 dec1) `shouldBe` Just "b"

-- | Flip a bit of a byte.
flipBit :: Int -> Int -> ByteString -> ByteString
flipBit i b bs = case B.splitAt i bs of
  (pre, post) -> case B.uncons post of
    Just (x, rest) -> pre <> B.cons (x `xor` (2 ^ b)) rest
    Nothing -> bs

-- | An arbitrary key.
newtype K = K ChaChaKey
  deriving (Show)

instance Arbitrary K where
  arbitrary = K . fromJust . chaChaKey . B.pack <$> vectorOf 32 arbitrary

-- | An arbitrary nonce.
newtype N = N Nonce96
  deriving (Show)

instance Arbitrary N where
  arbitrary = N <$> (Nonce96 <$> arbitrary <*> arbitrary)
