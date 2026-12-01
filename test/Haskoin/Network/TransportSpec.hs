{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The encrypted transport of BIP 324 ("Haskoin.Network.Transport") and its
-- packet cipher, against:
--
-- * every row of @packet_encoding_test_vectors.csv@ of BIP 324, with the
--   checks of @bip324_tests.cpp@ of Bitcoin Core 32.1 and its twelve kinds of
--   damage, from @data\/bip324_packet_encoding_test_vectors.csv@, a copy of
--   the file at commit 8455d73ddfd763c1057e176d4919b0b061c786f6 of
--   github.com\/bitcoin\/bips;
-- * the scenarios of @v2transport_test@ of @net_tests.cpp@, with a tester
--   that plays the other side with a bare cipher, as the node's does;
-- * properties: two machines with garbage, decoys, any fragmentation,
--   rekeying, and damage to any byte; every limit and every error.
module Haskoin.Network.TransportSpec (spec) where

import Control.Monad (forM_, unless, when)
import Control.Monad.State.Strict (StateT, evalStateT, get, gets, lift, modify', put)
import Crypto.Hash (SHA256 (..), hashWith)
import Crypto.Secp256k1 (SecKey, secKey)
import Crypto.Secp256k1.EllSwift (EllSwift (..), ellSwift, ellSwiftCreate)
import Data.Bits (shiftL, xor)
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Bytes.Put (runPutS)
import Data.Maybe (fromJust, isJust, isNothing, mapMaybe)
import Data.Text.Encoding (decodeUtf8)
import Data.Word (Word32, Word8)
import Haskoin.Crypto.ChaCha20Poly1305 (Nonce96 (..), chaCha20, chaCha20Keystream, chaChaKey, hkdfSha256L32)
import Haskoin.Network
import Haskoin.Network.Protocol.Types (FrameError (..), seconds)
import Haskoin.Network.Transport
import Haskoin.Network.Transport.Cipher
import Haskoin.Util (decodeHex)
import Test.Hspec
import Test.QuickCheck

spec :: Spec
spec = describe "BIP 324 transport" $ do
  packetVectorSpec
  messageTypeSpec
  coreScenarioSpec
  pairSpec
  limitSpec

-- * Helpers

-- | The length and the SHA-256 of bytes: what a test compares, so that a
-- failure does not print megabytes.
digest :: ByteString -> (Int, ByteString)
digest bs = (B.length bs, BA.convert (hashWith SHA256 bs))

-- | A secret key from a seed: the SHA-256 of the seed, a valid key for every
-- seed of these tests.
keyOf :: ByteString -> SecKey
keyOf seed = fromJust (secKey (snd (digest seed)))

-- | The encoded public key of a secret key, with randomness from a seed.
ellOf :: SecKey -> ByteString -> EllSwift
ellOf k seed = fromJust (ellSwiftCreate k (Just (snd (digest ("ell" <> seed)))))

config :: Network -> Role -> ByteString -> ByteString -> [ByteString] -> Config
config network role seed garbage decoys =
  Config
    { network,
      role,
      secretKey = k,
      publicKey = ellOf k seed,
      garbage,
      decoys,
      openedAt = 0
    }
  where
    k = keyOf seed

open :: Config -> (Transport, ByteString)
open c = either (error . show) id (newTransport c)

sendM :: Message -> Transport -> (Transport, Output)
sendM m t = either (error . show) id (sendMessage m t)

-- | The name and the payload of a message received.
named :: Received -> Maybe (ByteString, ByteString)
named = \case
  Packet c p -> Just (commandToString c, p)
  _ -> Nothing

-- | Random bytes, fast: a ChaCha20 keystream under a random key.
randBytes :: Int -> Gen ByteString
randBytes n = do
  seed <- B.pack <$> vectorOf 32 arbitrary
  return (fst (chaCha20Keystream n (chaCha20 (fromJust (chaChaKey seed)) (Nonce96 0 0) 0)))

genKey :: Gen SecKey
genKey = (B.pack <$> vectorOf 32 arbitrary) `suchThatMap` secKey

-- | Flip one bit of a byte.
flipBit :: Int -> Int -> ByteString -> ByteString
flipBit i b bs = case B.splitAt i bs of
  (pre, post) -> case B.uncons post of
    Just (x, rest) -> pre <> B.cons (x `xor` (1 `shiftL` b)) rest
    Nothing -> bs

-- | The first 24 bytes of a @version@ message of the first transport, with
-- the magic given (@SendV1Version@ of the tests of the node).
v1VersionHeader :: Word32 -> Word32 -> ByteString
v1VersionHeader magic len =
  B.concat [be32 magic, "version", B.replicate 5 0, le32 len, B.replicate 4 0]
  where
    be32 w = B.pack [fromIntegral (w `div` (256 ^ i)) | i <- [3, 2, 1, 0 :: Int]]
    le32 w = B.pack [fromIntegral (w `div` (256 ^ i)) | i <- [0, 1, 2, 3 :: Int]]

-- * The vectors of BIP 324

-- | The rows of the CSV file, each as its fields by name.
readRows :: IO [[(ByteString, ByteString)]]
readRows = do
  file <- B.readFile "data/bip324_packet_encoding_test_vectors.csv"
  let ls = filter (not . B.null) (C.lines (C.filter (/= '\r') file))
  case ls of
    [] -> fail "empty file"
    hdr : rows -> return [zip (C.split ',' hdr) (C.split ',' r) | r <- rows]

packetVectorSpec :: Spec
packetVectorSpec = describe "packet_encoding_test_vectors.csv (bip324_tests.cpp)" $ do
  rows <- runIO readRows
  it "has the 7 rows of the BIP" $ length rows `shouldBe` 7
  forM_ (zip [1 :: Int ..] rows) $ \(n, row) ->
    it ("row " <> show n <> ": keys, session, packet, and every kind of damage refused") $ packetRow n row

packetRow :: Int -> [(ByteString, ByteString)] -> Expectation
packetRow n row = do
  let field name = fromJust (lookup name row)
      hexF name = fromJust (decodeHex (decodeUtf8 (field name)))
      priv = fromJust (secKey (hexF "in_priv_ours"))
      ours = fromJust (ellSwift (hexF "in_ellswift_ours"))
      theirs = fromJust (ellSwift (hexF "in_ellswift_theirs"))
      initiating = field "in_initiating" == "1"
      idx = read (C.unpack (field "in_idx")) :: Int
      multiply = read (C.unpack (field "in_multiply")) :: Int
      contents = B.concat (replicate multiply (hexF "in_contents"))
      aad = hexF "in_aad"
      ignore = field "in_ignore" == "1"
      c0 = initializeCipher btc priv ours theirs initiating False
      salt = "bitcoin_v2_shared_secret" <> B.pack [0xf9, 0xbe, 0xb4, 0xd9]
      secret = hexF "mid_shared_secret"
  -- the derivation of the keys, from the shared secret of the BIP
  forM_ [("initiator_L", "mid_initiator_l"), ("initiator_P", "mid_initiator_p")] $ \(info, name) ->
    hkdfSha256L32 secret salt info `shouldBe` hexF name
  forM_ [("responder_L", "mid_responder_l"), ("responder_P", "mid_responder_p")] $ \(info, name) ->
    hkdfSha256L32 secret salt info `shouldBe` hexF name
  c0.sessionId `shouldBe` hexF "out_session_id"
  c0.sendTerminator `shouldBe` hexF "mid_send_garbage_terminator"
  c0.recvTerminator `shouldBe` hexF "mid_recv_garbage_terminator"
  -- in_idx empty decoys to reach the packet, then the packet
  let encryptN :: Int -> Bip324Cipher -> [ByteString] -> ([ByteString], Bip324Cipher)
      encryptN 0 c acc = (reverse acc, c)
      encryptN k c acc = let (d, c') = encryptPacket B.empty B.empty True c in encryptN (k - 1) c' (d : acc)
      (dummies, c1) = encryptN idx c0 []
      firstDummy = case dummies of
        d : _ -> d
        [] -> B.empty
      (cipherText, _) = encryptPacket contents aad ignore c1
      expected = hexF "out_ciphertext"
      endsWith = hexF "out_ciphertext_endswith"
  if B.null expected
    then B.drop (B.length cipherText - B.length endsWith) cipherText `shouldBe` endsWith
    else cipherText `shouldBe` expected
  B.length cipherText `shouldBe` B.length contents + expansion
  -- error 0: none; 1: wrong side; 2 to 9: a bit of the ciphertext; 10: a
  -- bit of the associated data; 11: a zero byte after it; 12: the wrong
  -- packet number. The node picks one place at random for each; these
  -- tests try several, chosen to reach the length, the header, the
  -- contents and the tag.
  let size = B.length cipherText
      places = filter (< size) [0, 1, 2, 3, 4, size `div` 2, size - 17, size - 1]
      cases =
        [(0 :: Int, Nothing, Nothing, 0), (1, Nothing, Nothing, 0)]
          ++ [(e, Just p, Nothing, 0) | e <- [2 .. 9], p <- places]
          ++ [(10, Nothing, Just p, 0) | not (B.null aad), p <- [0, B.length aad - 1]]
          ++ [(11, Nothing, Nothing, 0)]
          ++ [(12, Nothing, Nothing, k) | idx /= 0, k <- [0, n `mod` 16, 15]]
  forM_ cases $ \(err, place, aadPlace, k) -> do
    let dec0 = initializeCipher btc priv ours theirs ((err == 1) /= initiating) True
        decIdx = if err == 12 then idx `xor` (1 `shiftL` k) else idx
        skip c i
          | i >= decIdx = c
          | otherwise =
              let d = if i < idx then dummies !! i else firstDummy
                  (_, c') = decryptLength (B.take lengthLength d) c
                  (_, c'') = decryptPacket (B.drop lengthLength d) B.empty c'
               in c'' `seq` skip c'' (i + 1)
        dec1 = skip dec0 0
        damaged = case place of
          Just p -> flipBit p (err - 2) cipherText
          Nothing -> cipherText
        (len, dec2) = decryptLength (B.take lengthLength damaged) dec1
        want = fromIntegral len + expansion
        resized = B.take want damaged <> B.replicate (want - B.length damaged) 0
        aad' = case (err, aadPlace) of
          (10, Just p) -> flipBit p (p `mod` 8) aad
          (11, _) -> aad <> B.singleton 0
          _ -> aad
        (opened, _) = decryptPacket (B.drop lengthLength resized) aad' dec2
    (dec0.sessionId == c0.sessionId) `shouldBe` (err /= 1)
    (dec0.sendTerminator == c0.sendTerminator) `shouldBe` (err /= 1)
    (err, place, isJust opened) `shouldBe` (err, place, err == 0)
    forM_ opened $ \(ign, plain) -> do
      ign `shouldBe` ignore
      digest plain `shouldBe` digest contents

-- * Message types

messageTypeSpec :: Spec
messageTypeSpec = describe "message types (V2_MESSAGE_IDS, GetMessageType)" $ do
  it "has the 38 types of Bitcoin Core 32.1" $ do
    length v2MessageIds `shouldBe` 38
    lookup 1 v2MessageIds `shouldBe` Just "addr"
    lookup 28 v2MessageIds `shouldBe` Just "addrv2"
    lookup 37 v2MessageIds `shouldBe` Just "feature"
    mapMaybe (`lookup` v2MessageIds) [29 .. 36] `shouldBe` replicate 8 ""
  it "sends a command of the table as its one byte" $
    forM_ [(i, name) | (i, name) <- v2MessageIds, i >= 1, not (B.null name)] $ \(i, name) ->
      encodeContents (stringToCommand name) "xy" `shouldBe` Right (B.pack [i, 120, 121])
  it "sends the empty command as 29, the first of its numbers (V2MessageMap)" $
    encodeContents (MCOther "") "" `shouldBe` Right (B.singleton 29)
  it "sends other commands as a zero and twelve bytes" $ do
    encodeContents MCVersion "p" `shouldBe` Right (B.concat [B.singleton 0, "version", B.replicate 5 0, "p"])
    encodeContents (MCOther "abcdefghijkl") "" `shouldBe` Right (B.cons 0 "abcdefghijkl")
  it "refuses to send a command it cannot write" $ do
    encodeContents (MCOther "abcdefghijklm") "" `shouldBe` Left (UnsendableCommand "abcdefghijklm")
    encodeContents (MCOther "t\DEL") "" `shouldBe` Left (UnsendableCommand "t\DEL")
    encodeContents (MCOther "t\US") "" `shouldBe` Left (UnsendableCommand "t\US")
  it "reads every one-byte type, and refuses 38 to 255" $ do
    forM_ v2MessageIds $ \(i, name) -> unless (i == 0) $
      decodeContents (B.pack [i, 7]) `shouldBe` Just (stringToCommand name, B.singleton 7)
    forM_ [38 .. 255] $ \i -> decodeContents (B.singleton i) `shouldBe` Nothing
  it "reads a long type, and refuses one that is short, not ASCII or not padded" $ do
    let long name = B.cons 0 (name <> B.replicate (12 - B.length name) 0)
    decodeContents (long "tx" <> "p") `shouldBe` Just (MCTx, "p")
    decodeContents (long "t~") `shouldBe` Just (MCOther "t~", "")
    decodeContents (long "t\DEL") `shouldBe` Nothing
    decodeContents (long " ") `shouldBe` Just (MCOther " ", "")
    decodeContents (long "\US") `shouldBe` Nothing
    decodeContents (B.cons 0 ("blocktxn" <> B.replicate 3 0 <> "a")) `shouldBe` Nothing
    decodeContents (B.cons 0 (B.replicate 11 0)) `shouldBe` Nothing
    decodeContents B.empty `shouldBe` Nothing
    decodeContents (B.cons 0 (B.replicate 12 0)) `shouldBe` Just (MCOther "", "")
  it "reads what it writes" $
    property $ \(Positive n) payload -> do
      let name = B.take (n `mod` 13) "abcdefghijkl"
          p = B.pack payload
      let encoded = either (const Nothing) Just (encodeContents (MCOther name) p)
      fmap (\(c, q) -> (commandToString c, q)) (decodeContents =<< encoded)
        `shouldBe` Just (name, p)
  it "gives a protocol machine a message or a frame error" $ do
    decodePacket btcRegTest MCPing (B.replicate 8 1) `shouldBe` Right (MPing (Ping 0x0101010101010101))
    decodePacket btcRegTest MCPing "abc" `shouldBe` Left (BadPayload "ping" "abc")
    transportFrameError (WrongNetwork 1) `shouldBe` Just (WrongMagic 1)
    transportFrameError (PacketTooLarge 5) `shouldBe` Just (Oversized "" 5)
    transportFrameError MissingTerminator `shouldBe` Nothing
    transportFrameError (DecryptionFailure 1) `shouldBe` Nothing
    transportFrameError HandshakeTimeout `shouldBe` Nothing

-- * The scenarios of net_tests.cpp

-- | @V2TransportTester@: the transport under test, and a bare cipher that
-- plays the other side.
data Tester = Tester
  { transport :: !Transport,
    net :: !Network,
    testInitiator :: !Bool,
    otherKey :: !SecKey,
    otherEll :: !EllSwift,
    cipher :: !(Maybe Bip324Cipher),
    sentGarbage :: !ByteString,
    recvGarbage :: !ByteString,
    toSend :: !ByteString,
    received :: !ByteString,
    msgToSend :: ![Message],
    sentAad :: !Bool
  }

type TM = StateT Tester Gen

newTester :: Network -> Bool -> Gen Tester
newTester net initiator = do
  k <- genKey
  ok <- genKey
  aux <- randBytes 32
  aux' <- randBytes 32
  garbage <- randBytes =<< choose (0, maxGarbageLength)
  let c =
        Config
          { network = net,
            role = if initiator then Initiator else Responder,
            secretKey = k,
            publicKey = fromJust (ellSwiftCreate k (Just aux)),
            garbage,
            decoys = [],
            openedAt = 0
          }
      (t, initial) = open c
  return
    Tester
      { transport = t,
        net,
        testInitiator = initiator,
        otherKey = ok,
        otherEll = fromJust (ellSwiftCreate ok (Just aux')),
        cipher = Nothing,
        sentGarbage = B.empty,
        recvGarbage = B.empty,
        toSend = B.empty,
        received = initial,
        msgToSend = [],
        sentAad = False
      }

-- | @Interact@: the messages queued for the transport to send, then the
-- bytes queued for it, in pieces of random sizes. 'Nothing' when the
-- transport fails; otherwise each message received, 'Nothing' for one with
-- an invalid type.
interact' :: TM (Maybe [Maybe (ByteString, ByteString)])
interact' = do
  s <- get
  let sendAll t acc [] = (t, acc)
      sendAll t acc (m : ms) = let (t', o) = sendM m t in sendAll t' (acc <> o.send) ms
      (t1, bytes) = sendAll s.transport B.empty s.msgToSend
  put s {transport = t1, received = s.received <> bytes, msgToSend = []}
  go []
  where
    go :: [Maybe (ByteString, ByteString)] -> TM (Maybe [Maybe (ByteString, ByteString)])
    go acc = do
      s <- get
      if B.null s.toSend
        then return (Just (reverse acc))
        else do
          n <- lift (choose (1, B.length s.toSend))
          let (chunk, rest) = B.splitAt n s.toSend
              (t', o) = receiveBytes chunk s.transport
              msgs = mapMaybe toMsg o.received
          put s {transport = t', toSend = rest, received = s.received <> o.send}
          case o.failure of
            Just _ -> return Nothing
            Nothing -> go (reverse msgs <> acc)
    toMsg = \case
      Packet c p -> Just (Just (commandToString c, p))
      BadMessageType _ -> Just Nothing
      V1Bytes _ -> Nothing

sendBytes :: ByteString -> TM ()
sendBytes bs = modify' $ \s -> s {toSend = s.toSend <> bs}

sendKey :: TM ()
sendKey = gets (.otherEll) >>= sendBytes . (.get)

sendGarbage :: ByteString -> TM ()
sendGarbage g = modify' (\s -> s {sentGarbage = g}) >> sendBytes g

sendRandomGarbage :: TM ()
sendRandomGarbage = lift (choose (0, maxGarbageLength) >>= randBytes) >>= sendGarbage

receiveKey :: TM ()
receiveKey = do
  s <- get
  when (B.length s.received < 64) $ error "no key received"
  let theirs = fromJust (ellSwift (B.take 64 s.received))
      c = initializeCipher s.net s.otherKey s.otherEll theirs (not s.testInitiator) False
  put s {cipher = Just c, received = B.drop 64 s.received}

withCipher :: (Bip324Cipher -> (a, Bip324Cipher)) -> TM a
withCipher f = do
  s <- get
  let (a, c') = f (fromJust s.cipher)
  put s {cipher = Just c'}
  return a

sendPacket :: ByteString -> ByteString -> Bool -> TM ()
sendPacket contents aad ignore = withCipher (encryptPacket contents aad ignore) >>= sendBytes

sendGarbageTerm :: TM ()
sendGarbageTerm = gets (fromJust . (.cipher)) >>= sendBytes . (.sendTerminator)

sendVersion :: ByteString -> Bool -> TM ()
sendVersion contents ignore = do
  s <- get
  let aad = if s.sentAad then B.empty else s.sentGarbage
  sendPacket contents aad ignore
  modify' $ \s' -> s' {sentAad = True}

-- | @ReceivePacket@: decoys are skipped; the associated data goes with the
-- first packet, decoy or not.
receivePacket :: ByteString -> TM ByteString
receivePacket aad0 = loop aad0
  where
    loop :: ByteString -> TM ByteString
    loop aad = do
      s <- get
      let (len, c1) = decryptLength (B.take lengthLength s.received) (fromJust s.cipher)
          size = fromIntegral len + expansion
      when (B.length s.received < size) $ error "packet not received whole"
      let (opened, c2) = decryptPacket (B.take (size - lengthLength) (B.drop lengthLength s.received)) aad c1
      put s {cipher = Just c2, received = B.drop size s.received}
      case opened of
        Nothing -> error "packet does not open"
        Just (True, _) -> loop B.empty
        Just (False, contents) -> return contents

receiveGarbage :: TM ()
receiveGarbage = do
  s <- get
  let term = (fromJust s.cipher).recvTerminator
      (garbage, rest) = B.breakSubstring term s.received
  when (B.null rest) $ error "no terminator received"
  put s {recvGarbage = garbage, received = B.drop garbageTerminatorLength rest}

receiveVersion :: TM ()
receiveVersion = do
  g <- gets (.recvGarbage)
  contents <- receivePacket g
  unless (B.null contents) $ error "version packet with contents"

sendShort :: Word8 -> ByteString -> TM ()
sendShort i payload = sendPacket (B.cons i payload) B.empty False

sendLong :: ByteString -> ByteString -> TM ()
sendLong name payload =
  sendPacket (B.concat [B.singleton 0, name, B.replicate (12 - B.length name) 0, payload]) B.empty False

sessionMatches :: TM Bool
sessionMatches = do
  s <- get
  return (transportInfo s.transport == Encrypted (fromJust s.cipher).sessionId)

damage :: TM ()
damage = do
  s <- get
  i <- lift (choose (0, B.length s.toSend - 1))
  b <- lift (choose (0, 7))
  put s {toSend = flipBit i b s.toSend}

addMessage :: ByteString -> ByteString -> TM ()
addMessage name payload = modify' $ \s -> s {msgToSend = s.msgToSend <> [MOther name payload]}

-- | A scenario as a property, run so many times.
scenario :: Int -> Bool -> TM Property -> Property
scenario times initiator body =
  withMaxSuccess times $ property $ do
    t <- newTester btcRegTest initiator
    evalStateT body t

expectJust :: Maybe a -> TM a
expectJust = maybe (error "the transport failed") return

coreScenarioSpec :: Spec
coreScenarioSpec = describe "v2transport_test (net_tests.cpp)" $ do
  it "a mostly normal scenario, initiator (10 runs)" $
    scenario 10 True $ do
      r0 <- interact' >>= expectJust
      sendKey
      sendRandomGarbage
      receiveKey
      sendGarbageTerm
      sendVersion B.empty False
      r1 <- interact' >>= expectJust
      receiveGarbage
      receiveVersion
      same <- sessionMatches
      d1 <- lift (choose (0, 99999) >>= randBytes)
      d2 <- lift (choose (0, 999) >>= randBytes)
      sendShort 4 d1
      sendShort 0 B.empty
      sendLong "tx" d2
      sendLong "t\DEL" d2
      sendLong "t~" d2
      r2 <- interact' >>= expectJust
      sendLong "bad" d1
      damage
      let afterDamage :: Int -> TM Bool
          afterDamage k
            | k > 1000 = return False
            | otherwise =
                interact' >>= \case
                  Nothing -> return True
                  Just ms
                    | not (null ms) -> return False
                    | otherwise -> do
                        d3 <- lift (choose (0, 9999) >>= randBytes)
                        sendShort 12 d3
                        afterDamage (k + 1)
      failed <- afterDamage 0
      return $
        conjoin
          [ r0 === [],
            r1 === [],
            same === True,
            map (fmap (fmap digest)) r2
              === map
                (fmap (fmap digest))
                [Just ("cmpctblock", d1), Nothing, Just ("tx", d2), Nothing, Just ("t~", d2)],
            failed === True
          ]
  it "a normal scenario, responder, and a packet too large (10 runs)" $
    scenario 10 False $ do
      sendKey
      sendRandomGarbage
      r0 <- interact' >>= expectJust
      receiveKey
      sendGarbageTerm
      sendVersion B.empty False
      r1 <- interact' >>= expectJust
      receiveGarbage
      receiveVersion
      same <- sessionMatches
      d1 <- lift (choose (0, 99999) >>= randBytes)
      d2 <- lift (choose (0, 999) >>= randBytes)
      sendShort 14 d1
      sendShort 19 d2
      r2 <- interact' >>= expectJust
      d3 <- lift (randBytes 4005000)
      sendShort 11 d3
      r3 <- interact'
      return $
        conjoin
          [ r0 === [],
            r1 === [],
            same === True,
            map (fmap (fmap digest)) r2 === map (fmap (fmap digest)) [Just ("inv", d1), Just ("pong", d2)],
            isNothing r3 === True
          ]
  it "valid but unusual scenarios: decoys, version contents, both roles (50 runs)" $
    withMaxSuccess 50 $ property $ do
      initiator <- arbitrary
      t <- newTester btcRegTest initiator
      flip evalStateT t $ do
        garbLen <- lift (elements [0, maxGarbageLength])
        numIgnoreVersion <- lift (choose (0, 9 :: Int))
        verData <- lift (oneof [return B.empty, choose (0, 999) >>= randBytes])
        sendNow <- if initiator then lift arbitrary else return True
        numDecoys1 <- lift (choose (0, 999 :: Int))
        numDecoys2 <- lift (choose (0, 999 :: Int))
        g <- lift (randBytes garbLen)
        when sendNow (sendKey >> sendGarbage g)
        r0 <- interact' >>= expectJust
        unless sendNow (sendKey >> sendGarbage g)
        receiveKey
        sendGarbageTerm
        forM_ [1 .. numIgnoreVersion] $ \_ -> do
          d <- lift (oneof [return B.empty, choose (0, 999) >>= randBytes])
          sendVersion d True
        sendVersion verData False
        r1 <- interact' >>= expectJust
        receiveGarbage
        receiveVersion
        same <- sessionMatches
        forM_ [1 .. numDecoys1] $ \_ -> lift (choose (0, 999) >>= randBytes) >>= \d -> sendPacket d B.empty True
        d1 <- lift (choose (0, 3999999) >>= randBytes)
        sendShort 28 d1
        forM_ [1 .. numDecoys2] $ \_ -> lift (choose (0, 999) >>= randBytes) >>= \d -> sendPacket d B.empty True
        d2 <- lift (choose (0, 999) >>= randBytes)
        sendShort 13 d2
        sendPacket (B.cons 0 ("blocktxn" <> B.replicate 3 0 <> "a")) B.empty False
        sendLong "foobar" B.empty
        addMessage "barfoo" B.empty
        r2 <- interact' >>= expectJust
        barfoo <- receivePacket B.empty
        return $
          conjoin
            [ r0 === [],
              r1 === [],
              same === True,
              map (fmap (fmap digest)) r2
                === map
                  (fmap (fmap digest))
                  [Just ("addrv2", d1), Just ("headers", d2), Nothing, Just ("foobar", B.empty)],
              barfoo === B.cons 0 ("barfoo" <> B.replicate 6 0)
            ]
  it "too long garbage, initiator" $
    scenario 1 True $ do
      _ <- interact' >>= expectJust
      sendKey
      lift (randBytes (maxGarbageLength + 1)) >>= sendGarbage
      receiveKey
      sendGarbageTerm
      r <- interact'
      return (isNothing r === True)
  it "too long garbage, responder" $
    scenario 1 False $ do
      sendKey
      lift (randBytes (maxGarbageLength + 1)) >>= sendGarbage
      r0 <- interact'
      receiveKey
      sendGarbageTerm
      r <- interact'
      return (conjoin [r0 === Just [], isNothing r === True])
  it "garbage with the first 15 bytes of the terminator, and messages of 4,000,000 bytes" $
    scenario 1 True $ do
      _ <- interact' >>= expectJust
      sendKey
      receiveKey
      lenBefore <- lift (choose (0, maxGarbageLength - 16))
      lenAfter <- lift (choose (0, maxGarbageLength - 16 - lenBefore))
      g0 <- lift (randBytes (lenBefore + 16 + lenAfter))
      term <- gets ((.sendTerminator) . fromJust . (.cipher))
      bit <- lift (choose (0, 7))
      let g1 = B.take lenBefore g0 <> term <> B.drop (lenBefore + 16) g0
          g = flipBit (lenBefore + 15) bit g1
      sendGarbage g
      sendGarbageTerm
      sendVersion B.empty False
      r0 <- interact' >>= expectJust
      receiveGarbage
      receiveVersion
      same <- sessionMatches
      d1 <- lift (randBytes 4000000)
      d2 <- lift (randBytes 4000000)
      unknown <- lift (choose (38, 255))
      sendShort unknown B.empty
      sendShort 2 d1
      addMessage "blocktxn" d2
      r1 <- interact' >>= expectJust
      blocktxn <- receivePacket B.empty
      return $
        conjoin
          [ r0 === [],
            same === True,
            map (fmap (fmap digest)) r1 === map (fmap (fmap digest)) [Nothing, Just ("block", d1)],
            digest blocktxn === digest (B.cons 3 d2)
          ]
  it "a version header of the first transport of its network: falls back" $
    scenario 1 False $ do
      len <- lift (choose (126, 136))
      sendBytes (v1VersionHeader btcRegTest.magic len)
      r <- interact'
      info <- gets (transportInfo . (.transport))
      return (conjoin [r === Just [], info === FallenBackToV1])
  it "a version header of the first transport of another network: fails" $
    scenario 1 False $ do
      len <- lift (choose (126, 136))
      sendBytes (v1VersionHeader btc.magic len)
      r <- interact'
      return (isNothing r === True)

-- * Two machines

-- | Two machines and the bytes on their way to each.
data Pair = Pair
  { a :: !Transport,
    b :: !Transport,
    toA :: !ByteString,
    toB :: !ByteString,
    gotA :: ![Received],
    gotB :: ![Received],
    errA :: !(Maybe TransportError),
    errB :: !(Maybe TransportError),
    -- | every byte that A gave, in order
    sentByA :: !ByteString
  }

newPair :: Config -> Config -> Pair
newPair ca cb =
  Pair
    { a = ta,
      b = tb,
      toA = ib,
      toB = ia,
      gotA = [],
      gotB = [],
      errA = Nothing,
      errB = Nothing,
      sentByA = ia
    }
  where
    (ta, ia) = open ca
    (tb, ib) = open cb

-- | Deliver every byte on the way, in pieces of random sizes, each way in
-- a random order, until nothing is left. A side that failed takes no more.
deliver :: Gen Int -> Pair -> Gen Pair
deliver pieceSize p
  | (B.null p.toA || isJust p.errA) && (B.null p.toB || isJust p.errB) = return p
  | otherwise = do
      toSideA <-
        if B.null p.toB || isJust p.errB
          then return True
          else if B.null p.toA || isJust p.errA then return False else arbitrary
      n <- pieceSize
      if toSideA
        then do
          let (chunk, rest) = B.splitAt (max 1 n) p.toA
              (t, o) = receiveBytes chunk p.a
          deliver pieceSize p {a = t, toA = rest, gotA = p.gotA <> o.received, errA = o.failure,
            toB = p.toB <> o.send, sentByA = p.sentByA <> o.send}
        else do
          let (chunk, rest) = B.splitAt (max 1 n) p.toB
              (t, o) = receiveBytes chunk p.b
          deliver pieceSize p {b = t, toB = rest, gotB = p.gotB <> o.received, errB = o.failure, toA = p.toA <> o.send}

-- | A sends a message, or a decoy.
fromA, fromB :: Either ByteString Message -> Pair -> Pair
fromA x p = case either sendDecoy sendMessage x p.a of
  Right (t, o) -> p {a = t, toB = p.toB <> o.send, sentByA = p.sentByA <> o.send}
  Left e -> error (show e)
fromB x p = case either sendDecoy sendMessage x p.b of
  Right (t, o) -> p {b = t, toA = p.toA <> o.send}
  Left e -> error (show e)

-- | Messages of names with and without a short type, some empty.
genMessage :: Gen Message
genMessage = do
  name <- elements ["ping", "inv", "feature", "", "tx", "foobar", "version", "abcdefghijkl", "addrv2"]
  len <- frequency [(3, choose (0, 64)), (1, choose (65, 5000))]
  MOther name <$> randBytes len

nameOf :: Message -> (ByteString, (Int, ByteString))
nameOf (MOther n p) = (n, digest p)
nameOf m = (commandToString (msgType m), (0, B.empty))

receivedNames :: [Received] -> [(ByteString, (Int, ByteString))]
receivedNames = mapMaybe (fmap (fmap digest) . named)

genGarbage :: Gen ByteString
genGarbage = oneof [return B.empty, choose (1, 100) >>= randBytes, randBytes maxGarbageLength]

genPieces :: Gen (Gen Int)
genPieces = elements [return 1, choose (1, 16), choose (1, 5000), return 100000]

pairSpec :: Spec
pairSpec = describe "two machines" $ do
  it "agree and pass every message, with any garbage, decoys and fragmentation" $
    withMaxSuccess 60 $ property $ do
      ga <- genGarbage
      gb <- genGarbage
      decoysA <- listOf (choose (0, 300) >>= randBytes)
      decoysB <- listOf (choose (0, 300) >>= randBytes)
      early <- listOf (oneof [Right <$> genMessage, Left <$> (choose (0, 50) >>= randBytes)])
      late <- listOf (oneof [Right <$> genMessage, Left <$> (choose (0, 50) >>= randBytes)])
      beforeB <- listOf genMessage
      afterB <- listOf genMessage
      pieces <- genPieces
      let p0 =
            newPair
              (config btcRegTest Initiator "a" ga decoysA)
              (config btcRegTest Responder "b" gb decoysB)
          p1 = foldl (flip fromB) (foldl (flip fromA) p0 early) (map Right beforeB)
      p2 <- deliver pieces p1
      let p3 = foldl (flip fromB) (foldl (flip fromA) p2 late) (map Right afterB)
      p4 <- deliver pieces p3
      let sentA = [nameOf m | Right m <- early <> late]
          sentB = map nameOf (beforeB <> afterB)
          infoA = transportInfo p4.a
      return $
        conjoin
          [ p4.errA === Nothing,
            p4.errB === Nothing,
            receivedNames p4.gotB === sentA,
            receivedNames p4.gotA === sentB,
            infoA === transportInfo p4.b,
            isEncrypted infoA === True
          ]
  it "pass every message across the rekeys at 223, 224, 225 packets and beyond" $
    forM_ [1, 222, 223, 224, 225, 446, 447, 448, 449, 1023, 1024, 1025, 2048] $ \n -> do
      let msgs = [MOther "ping" (B.pack [fromIntegral i, fromIntegral (i `div` 256)]) | i <- [1 .. n :: Int]]
          p0 = newPair (config btcRegTest Initiator "a" "" []) (config btcRegTest Responder "b" "" [])
      p1 <- generate (deliver (return 100000) (foldl (flip fromA) p0 (map Right msgs)))
      let p2 = foldl (flip fromB) p1 (map Right msgs)
      p3 <- generate (deliver (return 7) p2)
      (n, p3.errA, p3.errB) `shouldBe` (n, Nothing, Nothing)
      receivedNames p3.gotB `shouldBe` map nameOf msgs
      receivedNames p3.gotA `shouldBe` map nameOf msgs
  it "never deliver a message from a stream with one bit changed, wherever" $
    withMaxSuccess 200 $ property $ do
      ga <- choose (0, 40) >>= randBytes
      msgs <- listOf1 (MOther "ping" <$> (choose (0, 40) >>= randBytes))
      let ca = config btcRegTest Initiator "a" ga []
          cb = config btcRegTest Responder "b" "" []
          p0 = foldl (flip fromA) (newPair ca cb) (map Right msgs)
      p1 <- deliver (return 100000) p0
      let stream = p1.sentByA
      i <- choose (0, B.length stream - 1)
      bit <- choose (0, 7)
      let (b0, _) = open cb
          (_, o) = receiveBytes (flipBit i bit stream) b0
          got = receivedNames o.received
          -- where the packets start: key, garbage, terminator, version
          start0 = 64 + B.length ga + 16 + 20
          sizes = [B.length p + 1 + expansion | MOther _ p <- msgs]
          starts = scanl (+) start0 sizes
          sent = map nameOf msgs
          inPacket = [j | (j, s, z) <- zip3 [0 :: Int ..] starts sizes, i >= s + lengthLength, i < s + z]
          expected = case inPacket of
            j : _ ->
              conjoin
                [ o.failure === Just (DecryptionFailure (fromIntegral (B.length (msgBody (msgs !! j))) + 1)),
                  got === take j sent
                ]
            [] -> property True
      return $
        conjoin
          [ got === take (length got) sent,
            counterexample "a damaged stream delivered everything" (length got < length sent || isJust o.failure),
            expected
          ]
  it "refuse the first packet when the garbage is changed" $
    property $ \(Positive n) -> do
      let ga = B.replicate (n `mod` 4095 + 1) 7
          ca = config btcRegTest Initiator "a" ga []
          cb = config btcRegTest Responder "b" "" []
          (_, ia) = open ca
          (b0, ob) = receiveBytes ia (fst (open cb))
          (ta, oa) = receiveBytes ob.send (fst (open ca))
          stream = ia <> oa.send
          damaged = flipBit (64 + n `mod` B.length ga) 0 stream
          (_, o) = receiveBytes damaged (fst (open cb))
      ta `seq` b0 `seq` (o.failure `shouldBe` Just (DecryptionFailure 0))
  it "fall back to the first transport when the responder reads a version message of it" $ do
    let ver = runPutS (putMessage btcRegTest (MVersion (sampleVersion 0)))
        (t0, initial) = open (config btcRegTest Responder "r" "garbage" [])
        (t1, o1) = sendM MVerAck t0
        feed (t, acc) byte = let (t', o) = receiveBytes (B.singleton byte) t in (t', acc <> [o])
        (t2, outs) = foldl feed (t1, []) (B.unpack ver)
        v1 = B.concat [x | o <- outs, V1Bytes x <- o.received]
        flushed = B.concat (map (.send) outs)
        (t3, o3) = sendM MSendHeaders t2
        (t4, o4) = either (error . show) id (sendDecoy "x" t3)
    initial `shouldBe` B.empty
    o1.send `shouldBe` B.empty
    v1 `shouldBe` ver
    flushed `shouldBe` runPutS (putMessage btcRegTest MVerAck)
    o3.send `shouldBe` runPutS (putMessage btcRegTest MSendHeaders)
    o4.send `shouldBe` B.empty
    transportInfo t4 `shouldBe` FallenBackToV1
    shouldReconnectV1 t4 `shouldBe` False
  it "take the encrypted transport when the 16th byte differs from a version header" $ do
    let hdr = v1VersionHeader btcRegTest.magic 100
        (t0, _) = open (config btcRegTest Responder "r" "" [])
        (t1, o1) = receiveBytes (B.take 15 hdr) t0
        (t2, o2) = receiveBytes (B.singleton 1) t1
    o1.send `shouldBe` B.empty
    transportInfo t1 `shouldBe` Detecting
    B.length o2.send `shouldBe` 64
    o2.failure `shouldBe` Nothing
    transportInfo t2 `shouldBe` Detecting
  where
    msgBody (MOther _ p) = p
    msgBody _ = B.empty
    isEncrypted = \case
      Encrypted _ -> True
      _ -> False

sampleVersion :: Word32 -> Version
sampleVersion _ =
  Version
    { version = 70016,
      services = 0,
      timestamp = 0,
      addrRecv = NetworkAddress 0 (inet6HostAddress 0 (0, 0, 0, 0)),
      addrSend = NetworkAddress 0 (inet6HostAddress 0 (0, 0, 0, 0)),
      nonce = 1,
      userAgent = VarString "/test/",
      startHeight = 0,
      relay = True
    }

-- * Limits and errors

-- | A responder of regtest, and a bare cipher that plays its initiator
-- after the responder's key: the bytes that the initiator sent first.
responderWithPeer :: ByteString -> (Transport, Bip324Cipher, ByteString)
responderWithPeer garbage =
  (t1, c, o.send)
  where
    k = keyOf "peer"
    ell = ellOf k "peer"
    (t0, _) = open (config btcRegTest Responder "r" "" [])
    (t1, o) = receiveBytes (ell.get <> garbage) t0
    theirs = fromJust (ellSwift (B.take 64 o.send))
    c = initializeCipher btcRegTest k ell theirs True False

limitSpec :: Spec
limitSpec = describe "limits and errors" $ do
  it "refuses to open with more than 4095 bytes of garbage" $ do
    isRightOpen (B.replicate 4095 0) `shouldBe` True
    fmap (const ()) (newTransport (config btc Initiator "x" (B.replicate 4096 0) []))
      `shouldBe` Left (GarbageTooLong 4096)
  it "finds a terminator after 4095 bytes of garbage, and none after 4096" $ do
    let g = B.replicate 4095 1
        (t, c, _) = responderWithPeer g
        (v, _) = encryptPacket B.empty g False c
        (t', o) = receiveBytes (c.sendTerminator <> v) t
    o.failure `shouldBe` Nothing
    isEncryptedT t' `shouldBe` True
    let g2 = B.replicate 4096 1
        (u, c2, _) = responderWithPeer g2
        (_, o2) = receiveBytes c2.sendTerminator u
    o2.failure `shouldBe` Just MissingTerminator
  it "fails without a terminator at 4111 bytes, not before" $ do
    let (t, _, _) = responderWithPeer B.empty
        (t1, o1) = receiveBytes (B.replicate 4110 2) t
        (_, o2) = receiveBytes (B.singleton 2) t1
    o1.failure `shouldBe` Nothing
    o2.failure `shouldBe` Just MissingTerminator
  it "takes contents of 4,000,013 bytes and refuses 4,000,014" $ do
    let (t, c, _) = responderWithPeer B.empty
        (v, c1) = encryptPacket B.empty B.empty False c
        (t1, o1) = receiveBytes (c.sendTerminator <> v) t
        payload = B.replicate 4000000 3
        (p, c2) = encryptPacket (B.cons 0 ("abcdefghijkl" <> payload)) B.empty False c1
        (t2, o2) = receiveBytes p t1
        (q, _) = encryptPacket (B.cons 0 ("abcdefghijkl" <> payload <> "x")) B.empty False c2
        (_, o3) = receiveBytes (B.take 3 q) t2
    o1.failure `shouldBe` Nothing
    o2.failure `shouldBe` Nothing
    map (fmap (fmap digest) . named) o2.received `shouldBe` [Just ("abcdefghijkl", digest payload)]
    o3.failure `shouldBe` Just (PacketTooLarge 4000014)
    maxContentsLength `shouldBe` 4000013
  it "refuses a packet that does not authenticate" $ do
    let (t, c, _) = responderWithPeer B.empty
        (v, _) = encryptPacket "abc" B.empty False c
        (_, o) = receiveBytes (c.sendTerminator <> flipBit (B.length v - 1) 0 v) t
    o.failure `shouldBe` Just (DecryptionFailure 3)
  it "refuses a peer of another network once 16 bytes are in, with every split of 17 bytes" $ do
    -- The magic of the main network differs from that of regtest in its
    -- first byte, so the responder takes the encrypted transport at once,
    -- and checks the twelve bytes after the magic each time the key grows
    -- (@ProcessReceivedKeyBytes@): byte by byte, it fails at the 16th.
    let hdr = B.take 17 (v1VersionHeader btc.magic 100)
        (t0, _) = open (config btcRegTest Responder "r" "" [])
        -- the number of bytes fed when the failure came, and the failure
        failAt chunks = go t0 0 chunks
          where
            go _ _ [] = Nothing
            go t n (c : cs) =
              let (t', o) = receiveBytes c t
                  n' = n + B.length c
               in maybe (go t' n' cs) (\e -> Just (n', e)) o.failure
        bytewise = [B.singleton x | x <- B.unpack hdr]
    failAt bytewise `shouldBe` Just (16, WrongNetwork 0xf9beb4d9)
    forM_ [1 .. 16] $ \k ->
      (k, failAt [B.take k hdr, B.drop k hdr]) `shouldBe` (k, Just (17, WrongNetwork 0xf9beb4d9))
    forM_ [1 .. 15] $ \k ->
      (k, failAt (B.take k hdr : [B.singleton x | x <- B.unpack (B.drop k hdr)]))
        `shouldBe` (k, Just (16, WrongNetwork 0xf9beb4d9))
  it "falls back once the 16 bytes of its network's prefix are in, with every split" $ do
    let hdr = v1VersionHeader btcRegTest.magic 100
        (t0, _) = open (config btcRegTest Responder "r" "" [])
        info k = transportInfo (fst (receiveBytes (B.drop k (B.take 16 hdr)) (fst (receiveBytes (B.take k hdr) t0))))
        partial k = transportInfo (fst (receiveBytes (B.take k hdr) t0))
    forM_ [0 .. 16] $ \k -> (k, info k) `shouldBe` (k, FallenBackToV1)
    forM_ [0 .. 15] $ \k -> (k, partial k) `shouldBe` (k, Detecting)
  it "refuses a peer of another network, after the bytes that follow the prefix" $ do
    let hdr = v1VersionHeader btc.magic 100
        (t0, _) = open (config btcRegTest Responder "r" "" [])
        (t1, o1) = receiveBytes (B.take 16 hdr) t0
        (_, o2) = receiveBytes (B.drop 16 hdr) t1
        (_, o3) = receiveBytes hdr t0
    o1.failure `shouldBe` Nothing
    B.length o1.send `shouldBe` 64
    o2.failure `shouldBe` Just (WrongNetwork 0xf9beb4d9)
    o3.failure `shouldBe` Just (WrongNetwork 0xf9beb4d9)
  it "times out while detecting, after the time to connect and not at it" $ do
    let (t0, _) = open (config btcRegTest Initiator "i" "" [])
    (snd (tick defaultPeerConnectTimeout (seconds 60) t0)).failure `shouldBe` Nothing
    (snd (tick defaultPeerConnectTimeout (seconds 60 + 1) t0)).failure `shouldBe` Just HandshakeTimeout
    let p0 = newPair (config btcRegTest Initiator "a" "" []) (config btcRegTest Responder "b" "" [])
    p1 <- generate (deliver (return 1000) p0)
    (snd (tick defaultPeerConnectTimeout (seconds 3600) p1.a)).failure `shouldBe` Nothing
  it "stays closed after an error" $ do
    let (t0, _) = open (config btcRegTest Initiator "i" "" [])
        (t1, _) = tick defaultPeerConnectTimeout (seconds 61) t0
    (snd (receiveBytes "x" t1)).failure `shouldBe` Just HandshakeTimeout
    fmap ((.failure) . snd) (sendMessage MVerAck t1) `shouldBe` Right (Just HandshakeTimeout)
    fmap ((.failure) . snd) (sendDecoy "" t1) `shouldBe` Right (Just HandshakeTimeout)
  it "refuses to send what does not fit, and keeps the connection" $ do
    let (t0, _) = open (config btcRegTest Initiator "i" "" [])
    fmap (const ()) (sendMessage (MOther "abcdefghijklm" "") t0) `shouldBe` Left (UnsendableCommand "abcdefghijklm")
    fmap (const ()) (sendDecoy (B.replicate 0x1000000 0) t0) `shouldBe` Left (UnsendableSize 0x1000000)
    fmap B.length (encodeContents (MCOther "ping") (B.replicate 0xfffffe 0)) `shouldBe` Right 0xffffff
    fmap B.length (encodeContents (MCOther "ping") (B.replicate 0xffffff 0)) `shouldBe` Left (UnsendableSize 0x1000000)
  it "asks to reconnect with the first transport only before anything came" $ do
    let (i0, initial) = open (config btcRegTest Initiator "i" "" [])
        (r0, _) = open (config btcRegTest Responder "r" "" [])
        (i1, _) = receiveBytes (B.singleton 0) i0
    B.length initial `shouldBe` 64
    shouldReconnectV1 i0 `shouldBe` True
    shouldReconnectV1 i1 `shouldBe` False
    shouldReconnectV1 r0 `shouldBe` False
    ourPublicKey i0 `shouldBe` fromJust (ellSwift initial)
  where
    isRightOpen g = either (const False) (const True) (newTransport (config btc Initiator "x" g []))
    isEncryptedT t = case transportInfo t of
      Encrypted _ -> True
      _ -> False
