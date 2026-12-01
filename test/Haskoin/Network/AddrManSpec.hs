{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The unit tests of the address managers of the nodes, run whole:
-- @src/test/addrman_tests.cpp@ of Bitcoin Core 32.1 (with its deterministic
-- key, its consistency checks at a ratio of 100 and the random draws they
-- make) and of Bitcoin Cash Node 29.2.0, the deterministic generators of
-- both nodes, and the asmap vectors of @netbase_tests.cpp@.
module Haskoin.Network.AddrManSpec (spec) where

import Control.Monad (forM, forM_, replicateM_, when)
import Crypto.Hash (Digest, SHA256, hash)
import Data.ByteArray qualified as BA
import Control.Monad.State.Strict (StateT, evalStateT, get, lift, modify, put, state)
import Data.Bits (shiftR)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Base16 qualified as B16
import Data.Int (Int64)
import Data.List (nub)
import Data.Maybe (fromJust, isJust, isNothing, listToMaybe)
import Data.Set qualified as Set
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Data.Word (Word16, Word8)
import Haskoin.Network.AddrMan
import Haskoin.Network.AddrMan.Address
import Haskoin.Network.AddrMan.Asmap
import Haskoin.Network.AddrMan.Internal (create, delete, lookupId)
import Haskoin.Network.AddrMan.NetGroup
import Haskoin.Network.AddrMan.PeersDat
import Haskoin.Network.AddrMan.Random
import Haskoin.Network.AddrMan.Serial
import Haskoin.Network.Constants (bch, bchRegTest, btc, btcRegTest)
import Haskoin.Network.Data (ChainFamily (..))
import Test.Hspec

-- Helpers ---------------------------------------------------------------------

type AM = StateT AddrMan IO

hex :: T.Text -> ByteString
hex t = either (error . show) id (B16.decodeBase16Untyped (encodeUtf8 t))

-- | @test/data/asmap.raw@ of both nodes, the same 59 bytes: 250.0.0.0/8 is
-- AS1000, and 101.N.0.0/16 is ASN for N from 1 to 8.
asmapRaw :: ByteString
asmapRaw =
  hex $
    mconcat
      [ "fb03ec0fb03fc0fe00fb03ec0fb03fc0fe00fb03ec0fb0fffffeffedb0ffd4",
        "86e628290000400000400040990100800180040000050006001cf039"
      ]

testAsmap :: Asmap
testAsmap = fromJust (mkAsmap asmapRaw)

-- | The time of the tests: the clock of the node.
now0 :: Int64
now0 = 1700000000

ipF :: ChainFamily -> String -> NetAddr
ipF fam s = maybe (error ("no address: " <> s)) id (lookupHost fam s)

svcF :: ChainFamily -> String -> Word16 -> Service
svcF fam s = Service (ipF fam s)

caddr :: Service -> Address
caddr s = Address {service = s, time = timeInit, services = 0}

caddrT :: Service -> Int64 -> Address
caddrT s t = Address {service = s, time = t, services = 0}

strSel :: Maybe (Address, Int64) -> String
strSel = maybe "[::]:0" (\(a, _) -> toStringAddrPort a.service)

addM :: Int64 -> [Address] -> NetAddr -> Int64 -> AM Bool
addM t as src pen = state (add t as src pen)

goodM :: Int64 -> Service -> AM Bool
goodM t s = state (good t s)

attemptM :: Int64 -> Service -> Bool -> AM ()
attemptM t s c = modify (attempt t s c)

selectM :: Int64 -> Bool -> [Net] -> AM (Maybe (Address, Int64))
selectM t newOnly nets = state (select t newOnly (Set.fromList nets))

sizeM :: Maybe Net -> Maybe Bool -> AM Int
sizeM n i = state (size n i)

totalM :: AM Int
totalM = sizeM Nothing Nothing

findM :: Service -> AM (Maybe AddressPosition)
findM s = state (findAddressEntry s)

getAddrM :: Int64 -> Int -> Int -> Maybe Net -> Bool -> AM [Address]
getAddrM t ma mp n f = state (getAddr t ma mp n f)

stcM :: AM String
stcM = strSel <$> state selectTriedCollision

resolveM :: Int64 -> AM ()
resolveM t = modify (resolveCollisions t)

is :: (Show a, Eq a) => a -> a -> AM ()
is a b = lift (a `shouldBe` b)

ok :: Bool -> AM ()
ok b = lift (b `shouldBe` True)

-- | The consistency check found nothing wrong at any point.
consistent :: AM ()
consistent = get >>= \m -> lift (addrManCheckFailure m `shouldBe` Nothing)

run :: AddrMan -> AM () -> IO ()
run m act = evalStateT (act >> consistent) m

-- | The nKey1 and nKey2 of the bucket tests: the double SHA-256 of the
-- integer 1 or 2 written as four bytes.
testKey :: Int -> ByteString
testKey n = sha256Bytes (sha256Bytes (B.pack [fromIntegral n, 0, 0, 0]))

sha256Bytes :: ByteString -> ByteString
sha256Bytes bs = BA.convert (hash bs :: Digest SHA256)

-- Bitcoin Core ----------------------------------------------------------------

core :: Params
core = (defaultParams Bitcoin) {checkRatio = 100}

coreAm :: AddrMan
coreAm = newDeterministic core

ip :: String -> NetAddr
ip = ipF Bitcoin

svc :: String -> Word16 -> Service
svc = svcF Bitcoin

spec :: Spec
spec = do
  randomSpec
  asmapSpec
  describe "Bitcoin Core 32.1 addrman_tests.cpp" coreSpec
  describe "Bitcoin Cash Node 29.2.0 addrman_tests.cpp" bchnSpec
  filesSpec
  rulesSpec

randomSpec :: Spec
randomSpec = describe "FastRandomContext(true)" $ do
  it "draws the values of fastrandom_tests_deterministic (Bitcoin Core)" $ do
    -- rand_uniform_delay(1s, d) is 1s + randrange(d), or 1s - randrange(-d)
    let g0 = zeroGen Bitcoin
        (a, g1) = randRange 9 g0
        (b, g2) = randRange 9 g1
        (c, g3) = randRange 9223372036854775807 g2
        (d, g4) = randRange 9223372036854775807 g3
        (e, _) = randRange 32400 g4
    (1 + fromIntegral a :: Integer) `shouldBe` 7
    (1 - fromIntegral b :: Integer) `shouldBe` -6
    (1 + fromIntegral c :: Integer) `shouldBe` 4652286523065884857
    (1 - fromIntegral d :: Integer) `shouldBe` -8813961240025683129
    (1 + fromIntegral e :: Integer) `shouldBe` 26443
  it "reads the same key stream in both nodes" $ do
    fst (rand64 (zeroGen Bitcoin)) `shouldBe` fst (rand64 (zeroGen BitcoinCash))
    fst (rand256 (zeroGen Bitcoin)) `shouldBe` fst (rand256 (zeroGen BitcoinCash))
  it "drops the rest of a block in Bitcoin Cash Node, not in Bitcoin Core" $ do
    -- after 40 bytes, 24 are left in the block: Bitcoin Core reads them,
    -- Bitcoin Cash Node starts the next block
    let skip g = snd (rand64 (snd (rand256 g)))
        (core32, _) = rand256 (skip (zeroGen Bitcoin))
        (bchn32, _) = rand256 (skip (zeroGen BitcoinCash))
        next (acc, g) _ = let (w, g') = rand64 g in (acc <> [w], g')
        (all64, _) = foldl next ([], zeroGen Bitcoin) [1 .. 16 :: Int]
    core32 `shouldNotBe` bchn32
    B.take 8 bchn32 `shouldBe` B.pack [fromIntegral (w `shiftR` (8 * i)) | let w = all64 !! 8, i <- [0 .. 7]]
  it "keeps spare bits in two different ways" $ do
    let next (acc, g) _ = let (w, g') = randBits 3 g in (acc <> [w], g')
        draws fam = fst (foldl next ([], zeroGen fam) [1 .. 30 :: Int])
    draws Bitcoin `shouldBe` draws Bitcoin
    take 21 (draws Bitcoin) `shouldBe` take 21 (draws BitcoinCash)
  it "refuses a seed that is not 32 bytes" $ do
    isNothing (genFromSeed Bitcoin (B.replicate 31 0)) `shouldBe` True
    isJust (genFromSeed Bitcoin (B.replicate 32 7)) `shouldBe` True

asmapSpec :: Spec
asmapSpec = describe "asmap" $ do
  it "maps the addresses of asmap_test_vectors (netbase_tests.cpp)" $ do
    let raw =
          hex $
            mconcat
              [ "fd38d50f7d5d665357f64bba6bfc190d6078a7e68e5d3ac032edf47f8b5755f87881bfd3633d9aa7c1fa279b3",
                "6fe26c63bbc9de44e0f04e5a382d8e1cddbe1c26653bc939d4327f287e8b4d1f8aff33176787cb0ff7cb28e3f",
                "daef0f8f47357f801c9f7ff7a99f7f9c9f99de7f3156ae00f23eb27a303bc486aa3ccc31ec19394c2f8a53ddd",
                "ea3cc56257f3b7e9b1f488be9c1137db823759aa4e071eef2e984aaf97b52d5f88d0f373dd190fe45e06efef1",
                "df7278be680a73a74c76db4dd910f1d30752c57fe2bc9f079f1a1e1b036c2a69219f11c5e11980a3fa51f4f82",
                "d36373de73b1863a8c27e36ae0e4f705be3d76ecff038a75bc0f92ba7e7f6f4080f1c47c34d095367ecf4406c",
                "1e3bbc17ba4d6f79ea3f031b876799ac268b1e0ea9babf0f9a8e5f6c55e363c6363df46afc696d7afceaf49b6",
                "e62df9e9dc27e70664cafe5c53df66dd0b8237678ada90e73f05ec60e6f6e96c3cbb1ea2f9dece115d5bdba10",
                "33e53662a7d72a29477b5beb35710591d3e23e5f0379baea62ffdee535bcdf879cbf69b88d7ea37c8015381cf",
                "63dc33d28f757a4a5e15d6a08"
              ]
        m = mkAsmap raw
        vectors =
          [ ("0:1559:183:3728:224c:65a5:62e6:e991", 961340),
            ("d0:d493:faa0:8609:e927:8b75:293c:f5a4", 961340),
            ("2a0:26f:8b2c:2ee7:c7d1:3b24:4705:3f7f", 693761),
            ("a77:7cd4:4be5:a449:89f2:3212:78c6:ee38", 0),
            ("1336:1ad6:2f26:4fe3:d809:7321:6e0d:4615", 672176),
            ("1d56:abd0:a52f:a8d5:d5a7:a610:581d:d792", 499880),
            ("378e:7290:54e5:bd36:4760:971c:e9b9:570d", 0),
            ("406c:820b:272a:c045:b74e:fc0a:9ef2:cecc", 248495),
            ("46c2:ae07:9d08:2d56:d473:2bc7:57e3:20ac", 248495),
            ("50d2:3db6:52fa:2e7:12ec:5bc4:1bd1:49f9", 124471),
            ("53e1:1812:ffa:dccf:f9f2:64be:75fa:795", 539993),
            ("544d:eeba:3990:35d1:ad66:f9a3:576d:8617", 374443),
            ("6a53:40dc:8f1d:3ffa:efeb:3aa3:df88:b94b", 435070),
            ("87aa:d1c9:9edb:91e7:aab1:9eb9:baa0:de18", 244121),
            ("9f00:48fa:88e3:4b67:a6f3:e6d2:5cc1:5be2", 862116),
            ("c49f:9cc6:86ad:ba08:4580:315e:dbd1:8a62", 969411),
            ("dff5:8021:61d:b17d:406d:7888:fdac:4a20", 969411),
            ("e888:6791:2960:d723:bcfd:47e1:2d8c:599f", 824019),
            ("ffff:d499:8c4b:4941:bc81:d5b9:b51e:85a8", 824019)
          ]
    isJust m `shouldBe` True
    forM_ vectors $ \(a, asn) -> do
      getMappedAS Bitcoin m (ip a) `shouldBe` asn
      getMappedAS BitcoinCash m (ipF BitcoinCash a) `shouldBe` asn
  it "maps the test asmap.raw as its comment says" $ do
    let m = Just testAsmap
    getMappedAS Bitcoin m (ip "250.1.2.3") `shouldBe` 1000
    forM_ [1 .. 8 :: Int] $ \n ->
      getMappedAS Bitcoin m (ip ("101." <> show n <> ".7.7")) `shouldBe` fromIntegral n
    getMappedAS Bitcoin m (ip "8.8.8.8") `shouldBe` 0
    getGroup Bitcoin m (ip "250.1.2.3") `shouldBe` B.pack [2, 0xe8, 3, 0, 0]
    getGroup Bitcoin m (ip "8.8.8.8") `shouldBe` B.pack [1, 8, 8]
  it "refuses a map that fails the sanity check" $ do
    isNothing (mkAsmap B.empty) `shouldBe` True
    isNothing (mkAsmap (B.take 30 asmapRaw)) `shouldBe` True
    isNothing (mkAsmap (asmapRaw <> B.singleton 0)) `shouldBe` True
  it "has a version for each node" $ do
    asmapVersion Bitcoin Nothing `shouldBe` B.replicate 32 0
    asmapVersion Bitcoin (Just testAsmap) `shouldBe` sha256Bytes asmapRaw
    asmapVersion BitcoinCash (Just testAsmap) `shouldNotBe` asmapVersion Bitcoin (Just testAsmap)

coreSpec :: Spec
coreSpec = do
  it "addrman_simple" $ do
    let source = ip "252.2.2.2"
    run coreAm $ do
      totalM >>= is 0
      selectM now0 False [] >>= is "[::]:0" . strSel
      let addr1 = svc "250.1.1.1" 8333
      addM now0 [caddr addr1] source 0 >>= ok
      totalM >>= is 1
      selectM now0 False [] >>= is "250.1.1.1:8333" . strSel
      addM now0 [caddr (svc "250.1.1.1" 8333)] source 0 >>= is False
      totalM >>= is 1
      addM now0 [caddr (svc "250.1.1.2" 8333)] source 0 >>= ok
      totalM >>= ok . (>= 1)
      put coreAm
      addM now0 [caddr (svc "250.1.1.3" 8333), caddr (svc "250.1.1.4" 8333)] source 0 >>= ok
      totalM >>= ok . (>= 1)

  it "addrman_terrible_many_failures" $ do
    let source = ip "250.1.2.1"
        addr = caddrT (svc "250.250.2.1" 8333) now0
        later = now0 + minFail + 24 * 3600
        helper = caddrT (svc "251.252.2.3" 8333) later
    run coreAm $ do
      addM now0 [addr] source 0 >>= ok
      goodM now0 addr.service >>= ok
      addM later [helper] source 0 >>= ok
      goodM later helper.service >>= ok
      replicateM_ (fromIntegral maxFailures) (attemptM (later - 61) addr.service True)
      filtered <- getAddrM later 0 0 Nothing True
      map (\a -> toStringAddrPort a.service) filtered `is` ["251.252.2.3:8333"]
      unfiltered <- getAddrM later 0 0 Nothing False
      length unfiltered `is` 2

  it "addrman_penalty_self_announcement" $ do
    let base = now0 - 10000
        caddr1 = caddrT (svc "250.1.1.1" 8333) base
        source1 = ip "250.1.1.1"
        penalty = 3600
    run coreAm $ do
      addM now0 [caddr1] source1 penalty >>= ok
      findM caddr1.service >>= ok . isJust
      as <- getAddrM now0 0 0 Nothing True
      length as `is` 1
      map (.time) as `is` [base]
      let caddr2 = caddrT (svc "250.1.1.2" 8333) base
      addM now0 [caddr2] (ip "250.1.1.3") penalty >>= ok
      as' <- getAddrM now0 0 0 Nothing True
      length as' `is` 2
      map (.time) (take 1 as') `is` [base - penalty]

  it "addrman_ports" $ do
    let source = ip "252.2.2.2"
    run coreAm $ do
      totalM >>= is 0
      let addr1 = svc "250.1.1.1" 8333
          addr1Port = svc "250.1.1.1" 8334
      addM now0 [caddr addr1] source 0 >>= ok
      totalM >>= is 1
      addM now0 [caddr addr1Port] source 0 >>= ok
      totalM >>= is 2
      r <- strSel <$> selectM now0 False []
      ok (r == "250.1.1.1:8333" || r == "250.1.1.1:8334")
      _ <- goodM now0 addr1Port
      totalM >>= is 2
      selectM now0 True [] >>= is "250.1.1.1:8333" . strSel

  it "addrman_select" $ do
    let source = ip "252.2.2.2"
    run coreAm $ do
      selectM now0 False [] >>= ok . isNothing
      selectM now0 True [] >>= ok . isNothing
      let addr1 = svc "250.1.1.1" 8333
      addM now0 [caddr addr1] source 0 >>= ok
      totalM >>= is 1
      selectM now0 True [] >>= is (Just addr1) . selected
      selectM now0 False [] >>= is (Just addr1) . selected
      goodM now0 addr1 >>= ok
      totalM >>= is 1
      selectM now0 True [] >>= ok . isNothing
      selectM now0 False [] >>= is (Just addr1) . selected
      totalM >>= is 1
      let addr2 = svc "250.3.1.1" 8333
      addM now0 [caddr addr2] addr2.addr 0 >>= ok
      selectM now0 True [] >>= is (Just addr2) . selected
      let addr3 = svc "250.3.2.2" 9999
          addr4 = svc "250.3.3.3" 9999
      addM now0 [caddr addr3] addr2.addr 0 >>= ok
      addM now0 [caddr addr4] (ip "250.4.1.1") 0 >>= ok
      let addr5 = svc "250.4.4.4" 8333
          addr6 = svc "250.4.5.5" 7777
          addr7 = svc "250.4.6.6" 8333
      addM now0 [caddr addr5] addr3.addr 0 >>= ok
      goodM now0 addr5 >>= ok
      addM now0 [caddr addr6] addr3.addr 0 >>= ok
      goodM now0 addr6 >>= ok
      addM now0 [caddr addr7] (ip "250.1.1.3") 0 >>= ok
      goodM now0 addr7 >>= ok
      totalM >>= is 7
      ports <- forM [1 .. 20 :: Int] $ \_ -> maybe 0 (\(a, _) -> a.service.port) <$> selectM now0 False []
      Set.size (Set.fromList ports) `is` 3

  it "addrman_select_by_network" $ do
    let source = ip "252.2.2.2"
        i2p1 = special Bitcoin "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p"
        i2p2 = special Bitcoin "c4gfnttsuwqomiygupdqqqyy5y5emnk5c73hrfvatri67prd7vyq.b32.i2p"
    run coreAm $ do
      selectM now0 True [NetIPv4] >>= ok . isNothing
      selectM now0 False [NetIPv4] >>= ok . isNothing
      let addr1 = svc "250.1.1.1" 8333
      addM now0 [caddr addr1] source 0 >>= ok
      selectM now0 True [NetIPv4] >>= is (Just addr1) . selected
      selectM now0 False [NetIPv4] >>= is (Just addr1) . selected
      forM_ [NetIPv6, NetOnion, NetI2P, NetCJDNS] $ \n -> selectM now0 False [n] >>= ok . isNothing
      selectM now0 True [NetCJDNS] >>= ok . isNothing
      selectM now0 False [] >>= is (Just addr1) . selected
      addM now0 [caddr i2p1] source 0 >>= ok
      selectM now0 True [NetI2P] >>= is (Just i2p1) . selected
      selectM now0 False [NetI2P] >>= is (Just i2p1) . selected
      selectM now0 False [NetIPv4] >>= is (Just addr1) . selected
      selectM now0 False [NetIPv4, NetI2P] >>= ok . isJust
      forM_ [NetIPv6, NetOnion, NetCJDNS] $ \n -> selectM now0 False [n] >>= ok . isNothing
      selectM now0 False [NetIPv6, NetOnion, NetCJDNS] >>= ok . isNothing
      goodM now0 i2p1 >>= ok
      selectM now0 True [NetI2P] >>= ok . isNothing
      selectM now0 False [NetI2P] >>= is (Just i2p1) . selected
      addM now0 [caddr i2p2] source 0 >>= ok
      selectM now0 True [NetI2P] >>= is (Just i2p2) . selected
      let loop :: Int -> Bool -> Bool -> AM (Bool, Bool)
          loop counter newSel triedSel
            | counter <= 0 || (newSel && triedSel) = return (newSel, triedSel)
            | otherwise = do
                s <- selected <$> selectM now0 False [NetI2P]
                ok (s == Just i2p1 || s == Just i2p2)
                if s == Just i2p1
                  then loop (counter - 1) newSel True
                  else loop (counter - 1) True triedSel
      (n, t) <- loop 255 False False
      ok n
      ok t

  it "addrman_select_special" $ do
    -- a manager with a random key, as the test uses a non-deterministic one
    let am = newAddrMan core (seeded Bitcoin 0x5a)
        source = ip "252.2.2.2"
        i2p1 = special Bitcoin "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p"
        addr1 = svc "250.1.1.3" 8333
    run am $ do
      addM now0 [caddr i2p1] source 0 >>= ok
      goodM now0 i2p1 >>= ok
      addM now0 [caddr addr1] source 0 >>= ok
      selectM now0 False [NetIPv4] >>= is (Just addr1) . selected

  it "addrman_new_collisions" $ do
    let source = ip "252.2.2.2"
    run coreAm $ do
      totalM >>= is 0
      forM_ [1 .. 22 :: Int] $ \n -> do
        addM now0 [caddr (svc ("250.1.1." <> show n) 0)] source 0 >>= ok
        totalM >>= is n
      addM now0 [caddr (svc "250.1.1.23" 0)] source 0 >>= ok
      totalM >>= is 22
      addM now0 [caddr (svc "250.1.1.24" 0)] source 0 >>= ok
      totalM >>= is 23

  it "addrman_new_multiplicity" $ do
    let a0 = caddrT (svc "253.3.3.3" 8333) now0
        src i = ip (show (i `mod` 256) <> "." <> show (i `shiftR` 8 :: Int) <> ".1.1")
    run coreAm $ do
      forM_ [1 .. 19] $ \i -> addM now0 [a0] (src i) 0
      findM a0.service >>= is (Just 1) . fmap (.multiplicity)
      totalM >>= is 1
      forM_ [1 .. 399] $ \i -> addM now0 [a0 {time = now0 + fromIntegral i}] (src i) 0
      findM a0.service >>= is (Just 8) . fmap (.multiplicity)
      totalM >>= is 1

  it "addrman_tried_collisions" $ do
    let source = ip "252.2.2.2"
    run coreAm $ do
      totalM >>= is 0
      forM_ [1 .. 35 :: Int] $ \n -> do
        let a = svc ("250.1.1." <> show n) 0
        addM now0 [caddr a] source 0 >>= ok
        goodM now0 a >>= ok
      let a36 = svc "250.1.1.36" 0
      addM now0 [caddr a36] source 0 >>= ok
      goodM now0 a36 >>= is False
      let a37 = svc "250.1.1.37" 0
      addM now0 [caddr a37] source 0 >>= ok
      goodM now0 a37 >>= ok

  it "addrman_getaddr" $ do
    run coreAm $ do
      totalM >>= is 0
      getAddrM now0 0 0 Nothing True >>= is 0 . length
      let mk s p = caddrT (svc s p) now0
          addr1 = mk "250.250.2.1" 8333
          addr2 = mk "250.251.2.2" 9999
          addr3 = mk "251.252.2.3" 8333
          addr4 = mk "252.253.3.4" 8333
          addr5 = mk "252.254.4.5" 8333
          source1 = ip "250.1.2.1"
          source2 = ip "250.2.3.3"
      addM now0 [addr1, addr3, addr5] source1 0 >>= ok
      addM now0 [addr2, addr4] source2 0 >>= ok
      getAddrM now0 0 0 Nothing True >>= is 5 . length
      getAddrM now0 2500 23 Nothing True >>= is 1 . length
      goodM now0 addr1.service >>= ok
      goodM now0 addr2.service >>= ok
      getAddrM now0 0 0 Nothing True >>= is 5 . length
      getAddrM now0 2500 23 Nothing True >>= is 1 . length
      forM_ [1 .. 8 * 256 - 1 :: Int] $ \i -> do
        let s = show (i `mod` 256) <> "." <> show (i `shiftR` 8) <> ".1.23"
            a = caddrT (svc s 0) now0
        _ <- addM now0 [a] (ip s) 0
        when (i `mod` 8 == 0) $ () <$ goodM now0 a.service
      v <- getAddrM now0 2500 23 Nothing True
      n <- totalM
      length v `is` (n * 23 `div` 100)
      length v `is` 461
      n `is` 2006

  it "getaddr_unfiltered" $ do
    let source = ip "250.1.2.1"
        addr1 = caddrT (svc "250.250.2.1" 8333) now0
        addr2 = caddr (svc "250.251.2.2" 9999)
        addr3 = caddrT (svc "250.251.2.3" 9998) now0
        addr4 = caddrT (svc "250.252.2.4" 9997) (now0 + 11 * 60)
    run coreAm $ do
      addM now0 [addr1, addr2] source 0 >>= ok
      _ <- goodM now0 addr3.service
      addM now0 [addr3] source 0 >>= ok
      replicateM_ 3 (attemptM (now0 - 61) addr3.service True)
      addM now0 [addr4] source 0 >>= ok
      getAddrM now0 0 0 Nothing True >>= is 1 . length
      getAddrM now0 0 0 Nothing False >>= is 4 . length

  it "caddrinfo_get_tried_bucket_legacy" $ bucketTriedSpec Bitcoin Nothing 40 160
  it "caddrinfo_get_new_bucket_legacy" $ bucketNewLegacySpec Bitcoin
  it "caddrinfo_get_tried_bucket" $ bucketTriedSpec Bitcoin (Just testAsmap) 236 0
  it "caddrinfo_get_new_bucket" $ bucketNewAsmapSpec Bitcoin

  it "addrman_serialization" $ do
    let withMap = core {asmap = Just testAsmap}
        addr = caddr (svc "250.1.1.1" 0)
        addr2 = caddr (svc "250.2.1.1" 0)
        roundTrip from p = either (error . show) id (decodeAddrMan p (zeroGen Bitcoin) (encodeAddrMan from))
        pos :: AddrMan -> Address -> AddressPosition
        pos m a = maybe (error "not found") id (fst (findAddressEntry a.service m))
        (_, asmap1) = add now0 [addr] nullNetAddr 0 (newDeterministic withMap)
        dup = roundTrip asmap1 withMap
        pos1 = pos asmap1 addr
        pos2 = pos dup addr
    pos1.multiplicity `shouldNotBe` 0
    pos2.multiplicity `shouldNotBe` 0
    pos1 `shouldBe` pos2
    let noasmap = roundTrip asmap1 core
        pos3 = pos noasmap addr
    pos3.multiplicity `shouldNotBe` 0
    pos1.bucket `shouldNotBe` pos3.bucket
    pos1.position `shouldNotBe` pos3.position
    let (_, noasmap2) = add now0 [addr] nullNetAddr 0 coreAm
        asmap2 = roundTrip noasmap2 withMap
        pos4 = pos asmap2 addr
    pos4.multiplicity `shouldNotBe` 0
    pos4.bucket `shouldNotBe` pos3.bucket
    pos4 `shouldBe` pos2
    let (_, noasmap3) = add now0 [addr, addr2] nullNetAddr 0 coreAm
        pos5 = pos noasmap3 addr
        pos6 = pos noasmap3 addr2
    pos5.bucket `shouldNotBe` pos6.bucket
    let asmap3 = roundTrip noasmap3 withMap
        pos7 = pos asmap3 addr
        pos8 = pos asmap3 addr2
    pos7.bucket `shouldBe` pos8.bucket
    pos7.position `shouldNotBe` pos8.position

  it "remove_invalid" $ do
    let new1 = caddr (svc "5.5.5.5" 0)
        new2 = caddr (svc "6.6.6.6" 0)
        tried1 = caddr (svc "7.7.7.7" 0)
        tried2 = caddr (svc "8.8.8.8" 0)
        m1 = snd (add now0 [new1, tried1, new2, tried2] nullNetAddr 0 coreAm)
        m2 = snd (good now0 tried2.service (snd (good now0 tried1.service m1)))
        bytes = encodeAddrMan m2
        bytes' =
          replaceOnce (B.pack [8, 8, 8, 8]) (B.pack [255, 255, 255, 255]) $
            replaceOnce (B.pack [6, 6, 6, 6]) (B.pack [0, 0, 0, 0]) bytes
    fst (size Nothing Nothing m2) `shouldBe` 4
    case decodeAddrMan core (zeroGen Bitcoin) bytes' of
      Left e -> expectationFailure (show e)
      Right m -> fst (size Nothing Nothing m) `shouldBe` 2

  it "addrman_selecttriedcollision" $ do
    let source = ip "252.2.2.2"
    run coreAm $ do
      totalM >>= is 0
      stcM >>= is "[::]:0"
      forM_ [1 .. 22 :: Int] $ \i -> do
        let a = svc ("250.1.1." <> show i) 0
        addM now0 [caddr a] source 0 >>= ok
        goodM now0 a >>= ok
        stcM >>= is "[::]:0"
      forM_ [1 .. 22 :: Int] $ \i -> do
        let a = svc ("250.1.1." <> show i) 0
        goodM now0 a >>= is False
        stcM >>= is "[::]:0"

  it "addrman_noevict" $ do
    let source = ip "252.2.2.2"
    run coreAm $ do
      forM_ [1 .. 35 :: Int] $ \i -> do
        let a = svc ("250.1.1." <> show i) 0
        addM now0 [caddr a] source 0 >>= ok
        goodM now0 a >>= ok
      let a36 = svc "250.1.1.36" 0
      addM now0 [caddr a36] source 0 >>= ok
      goodM now0 a36 >>= is False
      stcM >>= is "250.1.1.19:0"
      resolveM now0
      stcM >>= is "[::]:0"
      forM_ [37 .. 58 :: Int] $ \i -> do
        let a = svc ("250.1.1." <> show i) 0
        addM now0 [caddr a] source 0 >>= ok
        goodM now0 a >>= ok
      let a59 = svc "250.1.1.59" 0
      addM now0 [caddr a59] source 0 >>= ok
      goodM now0 a59 >>= is False
      stcM >>= is "250.1.1.10:0"
      addM now0 [caddr a36] source 0 >>= is False
      goodM now0 a36 >>= is False
      stcM >>= ok . (/= "[::]:0")
      resolveM now0
      stcM >>= is "[::]:0"

  it "addrman_evictionworks" $ do
    let source = ip "252.2.2.2"
    run coreAm $ do
      totalM >>= is 0
      stcM >>= is "[::]:0"
      forM_ [1 .. 35 :: Int] $ \i -> do
        let a = svc ("250.1.1." <> show i) 0
        addM now0 [caddr a] source 0 >>= ok
        goodM now0 a >>= ok
      let a36 = svc "250.1.1.36" 0
      addM now0 [caddr a36] source 0 >>= ok
      goodM now0 a36 >>= is False
      sel <- state selectTriedCollision
      strSel sel `is` "250.1.1.19:0"
      let info = maybe nullService (\(a, _) -> a.service) sel
      goodM 1 info >>= is False
      attemptM (now0 - 61) info False
      resolveM now0
      stcM >>= is "[::]:0"
      findM a36 >>= is (Just True) . fmap (.tried)
      goodM now0 a36 >>= is False
      stcM >>= is "[::]:0"
      let a19 = svc "250.1.1.19" 0
      goodM now0 a19 >>= is False
      stcM >>= is "250.1.1.36:0"
      resolveM (now0 + 4 * 3600)
      stcM >>= is "[::]:0"
      findM a19 >>= is (Just True) . fmap (.tried)
      findM a36 >>= is (Just False) . fmap (.tried)

  it "load_addrman" $ do
    let addr1 = svc "250.7.1.1" 8333
        addr2 = svc "250.7.2.2" 9999
        addr3 = svc "250.7.3.3" 9999
        source = svc "252.5.1.1" 8333
    lookupHost Bitcoin "250.7.3.3\0example.com" `shouldBe` Nothing
    let (r, m) = add now0 (map caddr [addr1, addr2, addr3]) source.addr 0 coreAm
        magic = B.pack [0xfa, 0xbf, 0xb5, 0xda]
        stream = magic <> encodeAddrMan m
        other = newAddrMan core (seeded Bitcoin 3)
    r `shouldBe` True
    fst (size Nothing Nothing m) `shouldBe` 3
    fst (size Nothing Nothing other) `shouldBe` 0
    -- `ssPeers1 >> pchMsgTmp >> addrman1`, and ReadFromStream, which also
    -- checks the magic and reads no hash
    B.take 4 stream `shouldBe` magic
    case decodeAddrMan core (addrManGen other) (B.drop 4 stream) of
      Left e -> expectationFailure (show e)
      Right m1 -> fst (size Nothing Nothing m1) `shouldBe` 3

  it "load_addrman_corrupted" $ do
    let info =
          toStrict $
            putAddressDisk Bitcoin V1 (caddr (svc "252.1.1.1" 7777))
              <> putNetAddr V1 (ip "252.2.2.2")
              <> putInt64le 0
              <> putInt32le 0
        corrupt =
          toStrict $
            putWord8 1
              <> putWord8 32
              <> putBytes (B.cons 1 (B.replicate 31 0))
              <> putInt32le 10
              <> putInt32le 10
              <> putInt32le (1024 + 2 ^ (30 :: Int))
              <> putBytes info
        magic = B.pack [0xfa, 0xbf, 0xb5, 0xda]
    leftOf (decodeAddrMan core (zeroGen Bitcoin) corrupt) `shouldBe` Just EndOfData
    leftOf (decodePeersDat magic core (zeroGen Bitcoin) (magic <> corrupt)) `shouldBe` Just EndOfData
    serialErrorMessage EndOfData `shouldBe` "end of data"

  it "addrman_update_address" $ do
    let source = ip "252.2.2.2"
        start = now0 - 10000
        addr = caddrT (svc "250.1.1.1" 8333) start
        diffPort = caddrT (svc "250.1.1.1" 8334) start
        nodeNetworkLimited = 1024
        nodeP2pV2 = 2048
        nodeNetwork = 1
        addrV2 = (caddrT (svc "250.1.1.1" 8333) start) {services = nodeP2pV2}
        one :: (Address -> b) -> AM b
        one f = do
          as <- getAddrM now0 0 0 Nothing True
          length as `is` 1
          return (f (maybe (error "no address") id (listToMaybe as)))
    run coreAm $ do
      addM now0 [addr] source 0 >>= ok
      totalM >>= is 1
      modify (connected now0 diffPort.service)
      modify (setServices diffPort.service nodeNetworkLimited)
      one (.time) >>= is start
      one (.services) >>= is 0
      modify (connected now0 addr.service)
      modify (setServices addr.service nodeNetworkLimited)
      one (.time) >>= ok . (>= start + 10000)
      one (.services) >>= is nodeNetworkLimited
      addM now0 [addrV2] source 0 >>= is False
      one (.services) >>= is (nodeP2pV2 + nodeNetworkLimited)
      modify (setServices addr.service nodeNetwork)
      one (.services) >>= is nodeNetwork
      goodM now0 addr.service >>= ok
      one (.services) >>= is nodeNetwork
      addM now0 [addrV2] source 0 >>= is False
      one (.services) >>= is (nodeNetwork + nodeP2pV2)

  it "addrman_size" $ do
    let source = ip "252.2.2.2"
        i2p1 = special Bitcoin "UDHDrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.I2P"
    run coreAm $ do
      sizeM Nothing Nothing >>= is 0
      sizeM (Just NetIPv4) Nothing >>= is 0
      sizeM Nothing (Just True) >>= is 0
      sizeM (Just NetIPv4) (Just False) >>= is 0
      let addr1 = caddr (svc "250.1.1.1" 8333)
      addM now0 [addr1] source 0 >>= ok
      goodM now0 addr1.service >>= ok
      addM now0 [caddr (svc "250.1.1.2" 8333)] source 0 >>= ok
      sizeM Nothing Nothing >>= is 2
      sizeM (Just NetIPv4) Nothing >>= is 2
      sizeM Nothing (Just True) >>= is 1
      sizeM Nothing (Just False) >>= is 1
      sizeM (Just NetIPv4) (Just True) >>= is 1
      sizeM (Just NetIPv4) (Just False) >>= is 1
      addM now0 [caddr i2p1] source 0 >>= ok
      sizeM Nothing Nothing >>= is 3
      sizeM (Just NetIPv4) Nothing >>= is 2
      sizeM (Just NetI2P) Nothing >>= is 1
      sizeM (Just NetI2P) (Just True) >>= is 1
      sizeM Nothing (Just True) >>= is 2
      sizeM Nothing (Just False) >>= is 1

selected :: Maybe (Address, Int64) -> Maybe Service
selected = fmap (\(a, _) -> a.service)

special :: ChainFamily -> String -> Service
special fam s = Service (maybe (error ("no address: " <> s)) id (setSpecial fam s)) 0

seeded :: ChainFamily -> Word8 -> Gen
seeded fam w = maybe (error "seed") id (genFromSeed fam (B.replicate 32 w))

leftOf :: Either e a -> Maybe e
leftOf = either Just (const Nothing)

replaceOnce :: ByteString -> ByteString -> ByteString -> ByteString
replaceOnce pat new bs =
  let (a, b) = B.breakSubstring pat bs
   in if B.null b then error "pattern not found" else a <> new <> B.drop (B.length pat) b

-- | The bucket tests of both nodes, which differ only in the family.
bucketTriedSpec :: ChainFamily -> Maybe Asmap -> Int -> Int -> IO ()
bucketTriedSpec fam m expected spread = do
  let p = (defaultParams fam) {asmap = m}
      a s = svcF fam s
      info1 = a "250.1.1.1" 8333
      info2 = a "250.1.1.1" 9999
      key1 = testKey 1
      key2 = testKey 2
  triedBucket p key1 info1 `shouldBe` expected
  triedBucket p key1 info1 `shouldNotBe` triedBucket p key2 info1
  serviceKey info1 `shouldNotBe` serviceKey info2
  triedBucket p key1 info1 `shouldNotBe` triedBucket p key1 info2
  case m of
    Nothing -> do
      let same = nub [triedBucket p key1 (a ("250.1.1." <> show i) 0) | i <- [0 .. 254 :: Int]]
          diff = nub [triedBucket p key1 (a ("250." <> show j <> ".1.1") 0) | j <- [0 .. 254 :: Int]]
      length same `shouldBe` 8
      length diff `shouldBe` spread
    Just _ -> do
      let diff101 = nub [triedBucket p key1 (a ("101." <> show j <> ".1.1") 0) | j <- [0 .. 254 :: Int]]
          diff250 = nub [triedBucket p key1 (a ("250." <> show j <> ".1.1") 0) | j <- [0 .. 254 :: Int]]
      length diff101 `shouldSatisfy` (> 8)
      length diff250 `shouldBe` 8

bucketNewLegacySpec :: ChainFamily -> IO ()
bucketNewLegacySpec fam = do
  let p = defaultParams fam
      a s = ipF fam s
      key1 = testKey 1
      key2 = testKey 2
      src1 = a "250.1.2.1"
  newBucket p key1 (a "250.1.2.1") src1 `shouldBe` 786
  newBucket p key1 (a "250.1.2.1") src1 `shouldNotBe` newBucket p key2 (a "250.1.2.1") src1
  serviceKey (svcF fam "250.1.2.1" 8333) `shouldNotBe` serviceKey (svcF fam "250.1.2.1" 9999)
  let same = nub [newBucket p key1 (a ("250.1.1." <> show i)) (a ("250.1.1." <> show i)) | i <- [0 .. 254 :: Int]]
      oneSource =
        nub
          [ newBucket p key1 (a (show (250 + j `div` 255) <> "." <> show (j `mod` 256) <> ".1.1")) (a "251.4.1.1")
          | j <- [0 .. 4 * 255 - 1 :: Int]
          ]
      manySources = nub [newBucket p key1 (a "250.1.1.1") (a ("250." <> show q <> ".1.1")) | q <- [0 .. 254 :: Int]]
  length same `shouldBe` 1
  length oneSource `shouldSatisfy` (<= 64)
  length manySources `shouldSatisfy` (> 64)

bucketNewAsmapSpec :: ChainFamily -> IO ()
bucketNewAsmapSpec fam = do
  let p = (defaultParams fam) {asmap = Just testAsmap}
      a s = ipF fam s
      key1 = testKey 1
      key2 = testKey 2
      src1 = a "250.1.2.1"
  newBucket p key1 (a "250.1.2.1") src1 `shouldBe` 795
  newBucket p key1 (a "250.1.2.1") src1 `shouldNotBe` newBucket p key2 (a "250.1.2.1") src1
  let same = nub [newBucket p key1 (a ("250.1.1." <> show i)) (a ("250.1.1." <> show i)) | i <- [0 .. 254 :: Int]]
      oneSource =
        nub
          [ newBucket p key1 (a (show (250 + j `div` 255) <> "." <> show (j `mod` 256) <> ".1.1")) (a "251.4.1.1")
          | j <- [0 .. 4 * 255 - 1 :: Int]
          ]
      sources101 = nub [newBucket p key1 (a "250.1.1.1") (a ("101." <> show q <> ".1.1")) | q <- [0 .. 254 :: Int]]
      sources250 = nub [newBucket p key1 (a "250.1.1.1") (a ("250." <> show q <> ".1.1")) | q <- [0 .. 254 :: Int]]
  length same `shouldBe` 1
  length oneSource `shouldSatisfy` (<= 64)
  length sources101 `shouldSatisfy` (> 1)
  length sources250 `shouldBe` 1

bchn :: Params
bchn = defaultParams BitcoinCash

bchnAm :: AddrMan
bchnAm = newDeterministic bchn

ipB :: String -> NetAddr
ipB = ipF BitcoinCash

svcB :: String -> Word16 -> Service
svcB = svcF BitcoinCash

-- | The first place of an address in the new table, scanning the buckets
-- in order (@GetBucketAndEntry@ of the test), or (-1, -1).
bucketAndEntry :: Service -> AddrMan -> (Int, Int)
bucketAndEntry s m =
  case [(p.bucket, p.position) | (i, p) <- fst (getEntries False m), i.address.service == s] of
    (x : _) -> x
    [] -> (-1, -1)

bchnSpec :: Spec
bchnSpec = do
  it "addrman_simple" $ do
    let source = ipB "252.2.2.2"
    run bchnAm $ do
      totalM >>= is 0
      selectM now0 False [] >>= is "[::]:0" . strSel
      let addr1 = svcB "250.1.1.1" 8333
      addM now0 [caddr addr1] source 0 >>= ok
      totalM >>= is 1
      selectM now0 False [] >>= is "250.1.1.1:8333" . strSel
      addM now0 [caddr (svcB "250.1.1.1" 8333)] source 0 >>= is False
      totalM >>= is 1
      addM now0 [caddr (svcB "250.1.1.2" 8333)] source 0 >>= ok
      totalM >>= ok . (>= 1)
      -- Clear
      put bchnAm
      totalM >>= is 0
      selectM now0 False [] >>= is "[::]:0" . strSel
      addM now0 [caddr (svcB "250.1.1.3" 8333), caddr (svcB "250.1.1.4" 8333)] source 0 >>= ok
      totalM >>= ok . (>= 1)

  it "addrman_ports" $ do
    let source = ipB "252.2.2.2"
    run bchnAm $ do
      totalM >>= is 0
      let addr1 = svcB "250.1.1.1" 8333
          addr1Port = svcB "250.1.1.1" 8334
      addM now0 [caddr addr1] source 0 >>= ok
      totalM >>= is 1
      addM now0 [caddr addr1Port] source 0 >>= is False
      totalM >>= is 1
      selectM now0 False [] >>= is "250.1.1.1:8333" . strSel
      _ <- goodM now0 addr1Port
      totalM >>= is 1
      selectM now0 True [] >>= is "250.1.1.1:8333" . strSel

  it "addrman_select" $ do
    let source = ipB "252.2.2.2"
    run bchnAm $ do
      let addr1 = svcB "250.1.1.1" 8333
      addM now0 [caddr addr1] source 0 >>= ok
      totalM >>= is 1
      selectM now0 True [] >>= is "250.1.1.1:8333" . strSel
      _ <- goodM now0 addr1
      totalM >>= is 1
      selectM now0 True [] >>= is "[::]:0" . strSel
      selectM now0 False [] >>= is "250.1.1.1:8333" . strSel
      totalM >>= is 1
      let addr2 = svcB "250.3.1.1" 8333
          addr3 = svcB "250.3.2.2" 9999
          addr4 = svcB "250.3.3.3" 9999
          s3 = ipB "250.3.1.1"
      addM now0 [caddr addr2] s3 0 >>= ok
      addM now0 [caddr addr3] s3 0 >>= ok
      addM now0 [caddr addr4] (ipB "250.4.1.1") 0 >>= ok
      let addr5 = svcB "250.4.4.4" 8333
          addr6 = svcB "250.4.5.5" 7777
          addr7 = svcB "250.4.6.6" 8333
      addM now0 [caddr addr5] s3 0 >>= ok
      _ <- goodM now0 addr5
      addM now0 [caddr addr6] s3 0 >>= ok
      _ <- goodM now0 addr6
      addM now0 [caddr addr7] (ipB "250.1.1.3") 0 >>= ok
      _ <- goodM now0 addr7
      totalM >>= is 7
      ports <- forM [1 .. 20 :: Int] $ \_ -> maybe 0 (\(a, _) -> a.service.port) <$> selectM now0 False []
      Set.size (Set.fromList ports) `is` 3

  it "addrman_new_collisions" $ do
    let source = ipB "252.2.2.2"
    run bchnAm $ do
      totalM >>= is 0
      forM_ [1 .. 17 :: Int] $ \n -> do
        addM now0 [caddr (svcB ("250.1.1." <> show n) 0)] source 0 >>= ok
        totalM >>= is n
      addM now0 [caddr (svcB "250.1.1.18" 0)] source 0 >>= ok
      totalM >>= is 17
      addM now0 [caddr (svcB "250.1.1.19" 0)] source 0 >>= ok
      totalM >>= is 18

  it "addrman_tried_collisions" $ do
    let source = ipB "252.2.2.2"
    run bchnAm $ do
      totalM >>= is 0
      forM_ [1 .. 79 :: Int] $ \n -> do
        let a = svcB ("250.1.1." <> show n) 0
        addM now0 [caddr a] source 0 >>= ok
        _ <- goodM now0 a
        totalM >>= is n
      addM now0 [caddr (svcB "250.1.1.80" 0)] source 0 >>= ok
      totalM >>= is 79
      addM now0 [caddr (svcB "250.1.1.81" 0)] source 0 >>= ok
      totalM >>= is 80

  it "addrman_find" $ do
    let addr1 = svcB "250.1.2.1" 8333
        addr2 = svcB "250.1.2.1" 9999
        addr3 = svcB "251.255.2.1" 8333
        source1 = ipB "250.1.2.1"
        source2 = ipB "250.1.2.2"
        str = fmap (\i -> toStringAddrPort i.address.service)
    run bchnAm $ do
      totalM >>= is 0
      addM now0 [caddr addr1] source1 0 >>= ok
      addM now0 [caddr addr2] source2 0 >>= is False
      addM now0 [caddr addr3] source1 0 >>= ok
      m <- get
      str (findInfo addr1 m) `is` Just "250.1.2.1:8333"
      str (findInfo addr2 m) `is` str (findInfo addr1 m)
      str (findInfo addr3 m) `is` Just "251.255.2.1:8333"

  it "addrman_create" $ do
    let addr1 = caddr (svcB "250.1.2.1" 8333)
        (i, m) = create addr1 (ipB "250.1.2.1") bchnAm
        str = fmap (\x -> toStringAddrPort x.address.service)
    str (lookupId i m) `shouldBe` Just "250.1.2.1:8333"
    str (findInfo addr1.service m) `shouldBe` Just "250.1.2.1:8333"

  it "addrman_delete" $ do
    let addr1 = caddr (svcB "250.1.2.1" 8333)
        (i, m) = create addr1 (ipB "250.1.2.1") bchnAm
        m' = delete i m
    fst (size Nothing Nothing m) `shouldBe` 1
    fst (size Nothing Nothing m') `shouldBe` 0
    isNothing (findInfo addr1.service m') `shouldBe` True

  it "addrman_getaddr" $ do
    run bchnAm $ do
      totalM >>= is 0
      getAddrM now0 0 0 Nothing True >>= is 0 . length
      let mk s p = caddrT (svcB s p) now0
          addr1 = mk "250.250.2.1" 8333
          addr2 = mk "250.251.2.2" 9999
          addr3 = mk "251.252.2.3" 8333
          addr4 = mk "252.253.3.4" 8333
          addr5 = mk "252.254.4.5" 8333
          source1 = ipB "250.1.2.1"
          source2 = ipB "250.2.3.3"
      addM now0 [addr1] source1 0 >>= ok
      addM now0 [addr2] source2 0 >>= ok
      addM now0 [addr3] source1 0 >>= ok
      addM now0 [addr4] source2 0 >>= ok
      addM now0 [addr5] source1 0 >>= ok
      getAddrM now0 0 0 Nothing True >>= is 5 . length
      getAddrM now0 2500 23 Nothing True >>= is 1 . length
      _ <- goodM now0 addr1.service
      _ <- goodM now0 addr2.service
      getAddrM now0 0 0 Nothing True >>= is 5 . length
      getAddrM now0 2500 23 Nothing True >>= is 1 . length
      forM_ [1 .. 8 * 256 - 1 :: Int] $ \i -> do
        let s = show (i `mod` 256) <> "." <> show (i `shiftR` 8) <> ".1.23"
            a = caddrT (svcB s 0) now0
        _ <- addM now0 [a] (ipB s) 0
        when (i `mod` 8 == 0) $ () <$ goodM now0 a.service
      v <- getAddrM now0 2500 23 Nothing True
      n <- totalM
      length v `is` (n * 23 `div` 100)
      length v `is` 461
      n `is` 2006

  it "caddrinfo_get_tried_bucket_legacy" $ bucketTriedSpec BitcoinCash Nothing 40 160
  it "caddrinfo_get_new_bucket_legacy" $ bucketNewLegacySpec BitcoinCash
  it "caddrinfo_get_tried_bucket" $ bucketTriedSpec BitcoinCash (Just testAsmap) 236 0
  it "caddrinfo_get_new_bucket" $ bucketNewAsmapSpec BitcoinCash

  it "addrman_serialization" $ do
    let withMap = bchn {asmap = Just testAsmap}
        addr = caddr (svcB "250.1.1.1" 0)
        addr2 = caddr (svcB "250.2.1.1" 0)
        -- `stream >> m` reads into a manager that already exists: its
        -- generator goes on
        into to from = either (error . show) id (decodeAddrMan (addrManParams to) (addrManGen to) (encodeAddrMan from))
        asmap1 = snd (add now0 [addr] nullNetAddr 0 (newDeterministic withMap))
        dup = into (newDeterministic withMap) asmap1
        be1 = bucketAndEntry addr.service asmap1
        beDup = bucketAndEntry addr.service dup
    snd be1 `shouldNotBe` -1
    snd beDup `shouldNotBe` -1
    be1 `shouldBe` beDup
    let noasmap = into bchnAm asmap1
        beNo = bucketAndEntry addr.service noasmap
    snd beNo `shouldNotBe` -1
    fst be1 `shouldNotBe` fst beNo
    snd be1 `shouldNotBe` snd beNo
    let noasmap2 = snd (add now0 [addr] nullNetAddr 0 bchnAm)
        asmap2 = into (newDeterministic withMap) noasmap2
        beDeser = bucketAndEntry addr.service asmap2
    snd beDeser `shouldNotBe` -1
    fst beDeser `shouldNotBe` fst beNo
    beDeser `shouldBe` beDup
    let noasmap3 = snd (add now0 [addr, addr2] nullNetAddr 0 bchnAm)
        b1 = bucketAndEntry addr.service noasmap3
        b2 = bucketAndEntry addr2.service noasmap3
    fst b1 `shouldNotBe` fst b2
    snd b1 `shouldNotBe` snd b2
    let asmap3 = into (newDeterministic withMap) noasmap3
        d1 = bucketAndEntry addr.service asmap3
        d2 = bucketAndEntry addr2.service asmap3
    fst d1 `shouldBe` fst d2
    snd d1 `shouldNotBe` snd d2

  it "addrman_selecttriedcollision" $ do
    let source = ipB "252.2.2.2"
    run bchnAm $ do
      totalM >>= is 0
      stcM >>= is "[::]:0"
      forM_ [1 .. 22 :: Int] $ \i -> do
        let a = svcB ("250.1.1." <> show i) 0
        addM now0 [caddr a] source 0 >>= ok
        _ <- goodM now0 a
        totalM >>= is i
        stcM >>= is "[::]:0"
      forM_ [1 .. 22 :: Int] $ \i -> do
        _ <- goodM now0 (svcB ("250.1.1." <> show i) 0)
        totalM >>= is 22
        stcM >>= is "[::]:0"

  it "addrman_noevict" $ do
    let source = ipB "252.2.2.2"
    run bchnAm $ do
      forM_ [1 .. 22 :: Int] $ \i -> do
        let a = svcB ("250.1.1." <> show i) 0
        addM now0 [caddr a] source 0 >>= ok
        _ <- goodM now0 a
        totalM >>= is i
        stcM >>= is "[::]:0"
      let a23 = svcB "250.1.1.23" 0
      addM now0 [caddr a23] source 0 >>= ok
      _ <- goodM now0 a23
      totalM >>= is 23
      stcM >>= is "250.1.1.19:0"
      resolveM now0
      stcM >>= is "[::]:0"
      forM_ [24 .. 32 :: Int] $ \i -> do
        let a = svcB ("250.1.1." <> show i) 0
        addM now0 [caddr a] source 0 >>= ok
        _ <- goodM now0 a
        totalM >>= is i
        stcM >>= is "[::]:0"
      let a33 = svcB "250.1.1.33" 0
      addM now0 [caddr a33] source 0 >>= ok
      _ <- goodM now0 a33
      totalM >>= is 33
      stcM >>= is "250.1.1.27:0"
      addM now0 [caddr a23] source 0 >>= is False
      _ <- goodM now0 a23
      totalM >>= is 33
      stcM >>= ok . (/= "[::]:0")
      resolveM now0
      stcM >>= is "[::]:0"

  it "addrman_evictionworks" $ do
    let source = ipB "252.2.2.2"
    run bchnAm $ do
      totalM >>= is 0
      stcM >>= is "[::]:0"
      forM_ [1 .. 22 :: Int] $ \i -> do
        let a = svcB ("250.1.1." <> show i) 0
        addM now0 [caddr a] source 0 >>= ok
        _ <- goodM now0 a
        totalM >>= is i
        stcM >>= is "[::]:0"
      let a23 = svcB "250.1.1.23" 0
      addM now0 [caddr a23] source 0 >>= ok
      _ <- goodM now0 a23
      totalM >>= is 23
      sel <- state selectTriedCollision
      strSel sel `is` "250.1.1.19:0"
      -- SimConnFail
      let info = maybe nullService (\(a, _) -> a.service) sel
      _ <- goodM 1 info
      attemptM (now0 - 61) info False
      resolveM now0
      stcM >>= is "[::]:0"
      addM now0 [caddr a23] source 0 >>= is False
      _ <- goodM now0 a23
      stcM >>= is "[::]:0"
      let a19 = svcB "250.1.1.19" 0
      addM now0 [caddr a19] source 0 >>= is False
      _ <- goodM now0 a19
      stcM >>= is "250.1.1.23:0"
      resolveM now0
      stcM >>= is "[::]:0"

-- | A peers.dat made by hand: format, second byte, key, counts, entries,
-- bucket lists and asmap version.
handMade :: Int -> Int -> Int -> Int -> [ByteString] -> [(Int, [Int])] -> ByteString
handMade format second nNew nTried entries buckets =
  toStrict $
    putWord8 (fromIntegral format)
      <> putWord8 (fromIntegral second)
      <> putBytes (deterministicKey Bitcoin)
      <> putInt32le (fromIntegral nNew)
      <> putInt32le (fromIntegral nTried)
      <> putInt32le (1024 + 2 ^ (30 :: Int))
      <> foldMap putBytes entries
      <> foldMap
        (\b -> maybe (putInt32le 0) list (lookup b buckets))
        [0 .. 1023]
      <> putBytes (B.replicate 32 0)
  where
    list ixs = putInt32le (fromIntegral (length ixs)) <> foldMap (putInt32le . fromIntegral) ixs

filesSpec :: Spec
filesSpec = describe "peers.dat and anchors.dat" $ do
  let entry =
        toStrict $
          putAddressDisk Bitcoin V2 (caddrT (svc "250.1.1.1" 8333) now0)
            <> putNetAddr V2 (ip "252.2.2.2")
            <> putInt64le 0
            <> putInt32le 0
      magic = B.pack [0xfa, 0xbf, 0xb5, 0xda]
      dec = decodeAddrMan core (zeroGen Bitcoin)
      decB = decodeAddrMan bchn (zeroGen BitcoinCash)
  it "reads a file made by hand" $
    fmap (fst . size Nothing Nothing) (dec (handMade 4 36 1 0 [entry] [(5, [0])])) `shouldBe` Right 1
  it "refuses each corruption with the error of the node" $ do
    leftOf (dec (handMade 4 31 1 0 [entry] [])) `shouldBe` Just (CompatTooLow 31)
    leftOf (dec (handMade 7 37 1 0 [entry] [])) `shouldBe` Just (UnsupportedFormat 7 5)
    leftOf (decB (handMade 4 32 1 0 [entry] [])) `shouldBe` Just (UnsupportedFormat 4 4)
    leftOf (decB (handMade 3 33 1 0 [entry] [])) `shouldBe` Just (BadKeySize 33)
    leftOf (dec (handMade 4 36 (-1) 0 [] [])) `shouldBe` Just (BadNewCount (-1))
    leftOf (dec (handMade 4 36 65537 0 [] [])) `shouldBe` Just (BadNewCount 65537)
    leftOf (dec (handMade 4 36 0 16385 [] [])) `shouldBe` Just (BadTriedCount 16385)
    leftOf (dec (handMade 4 36 0 (-1) [] [])) `shouldBe` Just (BadTriedCount (-1))
    -- the same address twice: the index keeps one, the check finds the other
    leftOf (dec (handMade 4 36 2 0 [entry, entry] [(0, [0, 1])])) `shouldBe` Just (ConsistencyFailed (-5))
    isVersionError (UnsupportedFormat 7 5) `shouldBe` True
    isVersionError (CompatTooLow 31) `shouldBe` False
    serialErrorMessage (UnsupportedFormat 5 5)
      `shouldBe` "Unsupported format of addrman database: 5. It is compatible with formats >=5, \
                 \but the maximum supported by this version of Bitcoin Core is 4."
    serialErrorMessage (CompatTooLow 31)
      `shouldBe` "Corrupted addrman database: The compat value (31) is lower than the expected minimum value 32."
    serialErrorMessage (ConsistencyFailed (-5)) `shouldBe` "Corrupt data. Consistency check failed with code -5"
    serialErrorMessage (BadNewCount 65537)
      `shouldBe` "Corrupt AddrMan serialization: nNew=65537, should be in [0, 65536]"
  it "reads the older formats" $ do
    -- format 0 does not XOR the bucket count, format 1 has no asmap version,
    -- and below format 3 the addresses are of sixteen bytes
    let v1entry =
          toStrict $
            putAddressDisk Bitcoin V1 (caddrT (svc "250.1.1.1" 8333) now0)
              <> putNetAddr V1 (ip "252.2.2.2")
              <> putInt64le 0
              <> putInt32le 0
        format1Full = handMade 1 32 1 0 [v1entry] [(5, [0])]
        format1 = B.take (B.length format1Full - 32) format1Full
    fmap (fst . size Nothing Nothing) (dec format1) `shouldBe` Right 1
    fmap (fst . size Nothing Nothing) (decB format1) `shouldBe` Right 1
    -- an entry of BIP 155 in a file of format 2 is refused by Bitcoin Core
    leftOf (dec (handMade 2 32 1 0 [entry] [(5, [0])])) `shouldBe` Just (UnsupportedDiskVersion (220000 + 0x20000000))
  it "checks the magic and the hash" $ do
    let m = snd (add now0 [caddrT (svc "250.1.1.1" 8333) now0] (ip "252.2.2.2") 0 coreAm)
        file = encodePeersDat magic m
        flipLast bs = B.take (B.length bs - 1) bs <> B.singleton (B.last bs + 1)
    fmap (fst . size Nothing Nothing) (decodePeersDat magic core (zeroGen Bitcoin) file) `shouldBe` Right 1
    leftOf (decodePeersDat (B.pack [1, 2, 3, 4]) core (zeroGen Bitcoin) file) `shouldBe` Just (BadMagic magic)
    leftOf (decodePeersDat magic core (zeroGen Bitcoin) (flipLast file)) `shouldBe` Just ChecksumMismatch
    leftOf (decodePeersDat magic core (zeroGen Bitcoin) (B.take 3 file)) `shouldBe` Just EndOfData
    leftOf (decodePeersDat magic core (zeroGen Bitcoin) (B.take (B.length file - 1) file)) `shouldBe` Just EndOfData
    serialErrorMessage ChecksumMismatch `shouldBe` "Checksum mismatch, data corrupted"
    serialErrorMessage (BadMagic magic) `shouldBe` "Invalid network magic number"
  it "writes and reads anchors.dat" $ do
    let onion = special Bitcoin "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"
        as = [caddrT (svc "250.1.1.1" 8333) now0, caddrT onion {port = 8333} now0]
        file = encodeAnchors magic as
    decodeAnchors magic file `shouldBe` Right as
    leftOf (decodeAnchors magic (B.take (B.length file - 1) file <> B.singleton 0)) `shouldBe` Just ChecksumMismatch
    maxBlockRelayOnlyAnchors `shouldBe` 2
  it "knows the magic of each network" $ do
    peersDatMagic btcRegTest `shouldBe` magic
    peersDatMagic bchRegTest `shouldBe` magic
    peersDatMagic btc `shouldBe` B.pack [0xf9, 0xbe, 0xb4, 0xd9]
    peersDatMagic bch `shouldBe` B.pack [0xf9, 0xbe, 0xb4, 0xd9]

-- | Each limit of the rules, at, below and above it, in both nodes.
rulesSpec :: Spec
rulesSpec = describe "the limits of the rules" $ do
  it "good: Bitcoin Cash Node draws the bucket it starts its search from" $ do
    let a = caddrT (svcB "250.1.1.1" 8333) now0
        m = snd (add now0 [a] (ipB "252.2.2.2") 0 bchnAm)
        g0 = addrManGen m
        g1 = addrManGen (snd (good now0 a.service m))
    show g1 `shouldBe` show (snd (randRange 1024 g0))
    fst (rand64 g1) `shouldBe` fst (rand64 (snd (randRange 1024 g0)))
  it "select: the chance grows by a fifth after each refusal (Bitcoin Core)" $ do
    -- one address, tried just now and eight times: its chance is a hundredth
    -- of 0.66^8, so select refuses it many times; the loop of the node, run
    -- here by hand on the same generator, must end in the same place
    let a = caddrT (svc "250.1.1.1" 8333) now0
        m1 = snd (add now0 [a] (ip "252.2.2.2") 0 (newDeterministic (defaultParams Bitcoin)))
        -- a failure counts once after each success of any address
        failOnce m k =
          let t = now0 - 100 + 10 * k
           in attempt (t + 1) a.service True (snd (good t (svc "250.9.9.9" 1) m))
        m2 = foldl' failOnce m1 [1 .. 8]
        p = maybe (error "not found") id (fst (findAddressEntry a.service m2))
        chance = 0.01 * 0.66 ** 8 :: Double
        model factor gm =
          let (b, g1) = randRange 1024 gm
              (_, g2) = randRange 64 g1
           in if fromIntegral b /= p.bucket
                then model factor g2
                else
                  let (r, g3) = randBits 30 g2
                   in if fromIntegral r < factor * chance * 1073741824 then g3 else model (factor * 1.2) g3
        g = addrManGen (snd (select now0 True Set.empty m2))
    fmap (.attempts) (findInfo a.service m2) `shouldBe` Just 8
    fst (rand64 g) `shouldBe` fst (rand64 (model 1 (addrManGen m2)))
  let base = AddrInfo
        { address = caddrT (svc "250.1.1.1" 8333) now0,
          source = ip "252.2.2.2",
          lastTry = 0,
          lastCountAttempt = 0,
          lastSuccess = 0,
          attempts = 0,
          refCount = 1,
          inTried = False,
          randomPos = 0
        }
      withTime t = base {address = base.address {time = t}}
  it "isTerrible: a try in the last minute protects an address" $ do
    let old = (withTime (now0 - horizon - 1))
    isTerrible Bitcoin now0 old {lastTry = now0 - 60} `shouldBe` False
    isTerrible Bitcoin now0 old {lastTry = now0 - 61} `shouldBe` True
    isTerrible BitcoinCash now0 old {lastTry = now0 - 60} `shouldBe` False
    isTerrible BitcoinCash now0 old {lastTry = now0 - 61} `shouldBe` True
    -- a last try of zero protects nothing in Bitcoin Cash Node, and in
    -- Bitcoin Core only within a minute of 1970
    isTerrible BitcoinCash 30 (withTime 0) `shouldBe` True
    isTerrible Bitcoin 30 (withTime 0) `shouldBe` False
  it "isTerrible: ten minutes in the future" $ do
    forM_ [Bitcoin, BitcoinCash] $ \fam -> do
      isTerrible fam now0 (withTime (now0 + 600)) `shouldBe` False
      isTerrible fam now0 (withTime (now0 + 601)) `shouldBe` True
  it "isTerrible: thirty days old" $ do
    forM_ [Bitcoin, BitcoinCash] $ \fam -> do
      isTerrible fam now0 (withTime (now0 - horizon)) `shouldBe` False
      isTerrible fam now0 (withTime (now0 - horizon - 1)) `shouldBe` True
    isTerrible BitcoinCash now0 (withTime 0) `shouldBe` True
  it "isTerrible: three tries and never a success" $ do
    forM_ [Bitcoin, BitcoinCash] $ \fam -> do
      isTerrible fam now0 base {attempts = 2} `shouldBe` False
      isTerrible fam now0 base {attempts = 3} `shouldBe` True
      isTerrible fam now0 base {attempts = 3, lastSuccess = now0 - 100} `shouldBe` False
  it "isTerrible: ten failures and no success for a week" $ do
    forM_ [Bitcoin, BitcoinCash] $ \fam -> do
      let failing = base {lastSuccess = now0 - minFail - 1}
      isTerrible fam now0 failing {attempts = 9} `shouldBe` False
      isTerrible fam now0 failing {attempts = 10} `shouldBe` True
      isTerrible fam now0 failing {attempts = 10, lastSuccess = now0 - minFail} `shouldBe` False
  it "getChance: a hundredth after a recent try, two thirds less for each failure, up to eight" $ do
    forM_ [Bitcoin, BitcoinCash] $ \fam -> do
      getChance fam now0 base {lastTry = now0 - 600} `shouldBe` 1
      getChance fam now0 base {lastTry = now0 - 599} `shouldBe` 0.01
      getChance fam now0 base {attempts = 8} `shouldBe` 0.66 ** 8
      getChance fam now0 base {attempts = 9} `shouldBe` 0.66 ** 8
    -- a try in the future counts as now in Bitcoin Cash Node only
    getChance Bitcoin now0 base {lastTry = now0 + 10000} `shouldBe` 0.01
    getChance BitcoinCash now0 base {lastTry = now0 + 10000} `shouldBe` 0.01
    getChance Bitcoin now0 base {lastTry = now0 - 1000} `shouldBe` 1
  it "connected: brings the time forward after twenty minutes" $ do
    forM_ [Bitcoin, BitcoinCash] $ \fam -> do
      let a = caddrT (svcF fam "250.1.1.1" 8333) now0
          m = snd (add now0 [a] (ipF fam "252.2.2.2") 0 (newDeterministic (defaultParams fam)))
          timeAfter t = fmap (\i -> i.address.time) (findInfo a.service (connected t a.service m))
      timeAfter (now0 + 1200) `shouldBe` Just now0
      timeAfter (now0 + 1201) `shouldBe` Just (now0 + 1201)
  it "attempt: counts a failure once for each success since the last" $ do
    forM_ [Bitcoin, BitcoinCash] $ \fam -> do
      let a = caddrT (svcF fam "250.1.1.1" 8333) now0
          m0 = snd (add now0 [a] (ipF fam "252.2.2.2") 0 (newDeterministic (defaultParams fam)))
          att t m = attempt t a.service True m
          count m = fmap (.attempts) (findInfo a.service m)
          -- lastGood starts at 1: the first failure counts, the next ones
          -- not until a success elsewhere
          m1 = att 10 (att 5 m0)
      count m1 `shouldBe` Just 1
      let other = caddrT (svcF fam "251.1.1.1" 8333) now0
          m2 = snd (add now0 [other] (ipF fam "252.2.2.2") 0 m1)
          m3 = att 30 (snd (good 20 other.service m2))
      count m3 `shouldBe` Just 2
      count (attempt 40 a.service False m3) `shouldBe` Just 2
  it "add: the penalty, the update of the time, the services" $ do
    forM_ [Bitcoin, BitcoinCash] $ \fam -> do
      let a = caddrT (svcF fam "250.1.1.1" 8333) (now0 - 7200)
          src = ipF fam "252.2.2.2"
          m1 = snd (add now0 [a] src 600 (newDeterministic (defaultParams fam)))
          timeOf m = fmap (\i -> i.address.time) (findInfo a.service m)
      timeOf m1 `shouldBe` Just (now0 - 7800)
      -- online (seen in the last day): updated when more than an hour and
      -- the penalty newer
      timeOf (snd (add now0 [a {time = now0 - 3600}] src 600 m1)) `shouldBe` Just (now0 - 7800)
      timeOf (snd (add now0 [a {time = now0 - 3599}] src 600 m1)) `shouldBe` Just (now0 - 4199)
      let withServices = snd (add now0 [a {services = 4}] src 0 m1)
      fmap (\i -> i.address.services) (findInfo a.service withServices) `shouldBe` Just 4
  it "add: refuses unroutable addresses" $ do
    forM_ [Bitcoin, BitcoinCash] $ \fam ->
      forM_ ["10.0.0.1", "127.0.0.1", "192.168.1.1", "0.0.0.0"] $ \s ->
        fst (add now0 [caddrT (svcF fam s 8333) now0] (ipF fam "252.2.2.2") 0 (newDeterministic (defaultParams fam)))
          `shouldBe` False
  it "good: keeps at most ten collisions" $ do
    let source = ip "252.2.2.2"
        addrs = [svc ("250.1." <> show (i `div` 250) <> "." <> show (i `mod` 250 + 1)) 8333 | i <- [0 .. 3999 :: Int]]
        step acc a = snd (good now0 a (snd (add now0 [caddr a] source 0 acc)))
        m = foldl' step (newDeterministic (defaultParams Bitcoin)) addrs
    collisionCount m `shouldBe` setTriedCollisionSize
  it "getAddr: Bitcoin Core caps the percentage at 100, Bitcoin Cash Node does not" $ do
    let one fam acc i =
          snd (add now0 [caddrT (svcF fam ("250." <> show i <> ".1.1") 8333) now0] (ipF fam "252.2.2.2") 0 acc)
        mk fam = foldl' (one fam) (newDeterministic (defaultParams fam)) [1 .. 10 :: Int]
        n fam pct = length (fst (getAddr now0 0 pct Nothing True (mk fam)))
    n Bitcoin 100 `shouldBe` 10
    n Bitcoin 150 `shouldBe` 10
    n BitcoinCash 150 `shouldBe` 10
    n Bitcoin 50 `shouldBe` 5
    n Bitcoin 9 `shouldBe` 0
    length (fst (getAddr now0 3 0 Nothing True (mk Bitcoin))) `shouldBe` 3
    length (fst (getAddr now0 0 0 (Just NetIPv6) True (mk Bitcoin))) `shouldBe` 0
