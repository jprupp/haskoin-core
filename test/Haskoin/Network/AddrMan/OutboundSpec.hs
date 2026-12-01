{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Scenario tests of the choice of outbound connections
-- (@ThreadOpenConnections@ of both nodes), the @getaddr@ cache and the
-- plan of the DNS seeds. The nodes have no unit test of this loop (Bitcoin
-- Core tests it in functional tests, with sockets); each rule here is
-- checked on both sides of its limit.
module Haskoin.Network.AddrMan.OutboundSpec (spec) where

import Data.ByteString qualified as B
import Data.Int (Int64)
import Data.Maybe (fromJust, isJust)
import Data.Set qualified as Set
import Data.Word (Word16, Word64)
import Haskoin.Network.AddrMan
import Haskoin.Network.AddrMan.Address
import Haskoin.Network.AddrMan.Outbound
import Haskoin.Network.AddrMan.Random
import Haskoin.Network.Data (ChainFamily (..))
import Test.Hspec

now0 :: Int64
now0 = 1700000000

micros :: Int64 -> Int64
micros = (* 1000000)

ipF :: ChainFamily -> String -> NetAddr
ipF fam = fromJust . lookupHost fam

full :: Word64
full = nodeNetwork + nodeWitness

addr :: ChainFamily -> String -> Word16 -> Address
addr fam s p = Address (Service (ipF fam s) p) (now0 - 100) full

-- | A manager with addresses from many groups, each announced by itself.
filled :: ChainFamily -> [Address] -> AddrMan
filled fam as = foldl' (\m a -> snd (add now0 [a] a.service.addr 0 m)) (newDeterministic (defaultParams fam)) as

manyAddrs :: ChainFamily -> Word16 -> [Address]
manyAddrs fam p =
  [addr fam (show (1 + i) <> "." <> show (j * 7) <> ".3.4") p | i <- [0 .. 19 :: Int], j <- [0 .. 4 :: Int]]

peer :: ChainFamily -> ConnectionType -> String -> Peer
peer fam ct s = Peer (Service (ipF fam s) 8333) ct True False

cfgCore :: OutboundConfig
cfgCore = (defaultOutboundConfig Bitcoin 8333) {dnsSeed = True}

cfgBchn :: OutboundConfig
cfgBchn = defaultOutboundConfig BitcoinCash 8333

stateAt :: ChainFamily -> Int64 -> OutboundState
stateAt fam t = newOutboundState (micros t) [] (fromJust (genFromSeed fam (B.replicate 32 9)))

decide :: OutboundConfig -> Int64 -> [Peer] -> OutboundState -> AddrMan -> (Decision, OutboundState, AddrMan)
decide cfg t = nextConnection cfg (micros t)

typeOf :: Decision -> Maybe ConnectionType
typeOf d = case d of
  Open {connectionType = ct} -> Just ct
  Wait -> Nothing

addressOf :: Decision -> Maybe Address
addressOf d = case d of
  Open {address = a} -> Just a
  Wait -> Nothing

fullPeers :: ChainFamily -> Int -> [Peer]
fullPeers fam n = [peer fam OutboundFullRelay ("100." <> show i <> ".0.1") | i <- [1 .. n]]

spec :: Spec
spec = describe "ThreadOpenConnections" $ do
  describe "Bitcoin Core 32.1" coreSpec
  describe "Bitcoin Cash Node 29.2.0" bchnSpec
  cacheSpec
  seedSpec

coreSpec :: Spec
coreSpec = do
  let m = filled Bitcoin (manyAddrs Bitcoin 8333)
      st = stateAt Bitcoin now0
  it "waits when the manager is empty" $ do
    let (d, _, _) = decide cfgCore now0 [] st (newDeterministic (defaultParams Bitcoin))
    d `shouldBe` Wait
  it "opens full-relay slots first, then block-relay-only ones" $ do
    let (d1, _, _) = decide cfgCore now0 (fullPeers Bitcoin 7) st m
        (d2, _, _) = decide cfgCore now0 (fullPeers Bitcoin 8) st m
        twoBlock = fullPeers Bitcoin 8 <> [peer Bitcoin BlockRelay "200.1.0.1"]
        (d3, _, _) = decide cfgCore now0 twoBlock st m
        (d4, _, _) = decide cfgCore now0 (twoBlock <> [peer Bitcoin BlockRelay "201.1.0.1"]) st m
    typeOf d1 `shouldBe` Just OutboundFullRelay
    typeOf d2 `shouldBe` Just BlockRelay
    typeOf d3 `shouldBe` Just BlockRelay
    d4 `shouldBe` Wait
  let allSlots = fullPeers Bitcoin 8 <> [peer Bitcoin BlockRelay "200.1.0.1", peer Bitcoin BlockRelay "201.1.0.1"]
  it "opens a feeler to a new address once its timer passes" $ do
    let (d, st', _) = decide cfgCore (now0 + 3600) allSlots st m
    typeOf d `shouldBe` Just Feeler
    case d of
      Open {delay} -> delay `shouldSatisfy` (\x -> x >= 0 && x < feelerSleepWindow)
      Wait -> expectationFailure "no feeler"
    st'.nextFeeler `shouldSatisfy` (> micros (now0 + 3600))
  it "opens one more full-relay peer when the tip is stale" $ do
    let (d, _, _) = decide cfgCore now0 allSlots st {tryNewOutboundPeer = True} m
    typeOf d `shouldBe` Just OutboundFullRelay
  it "opens an extra block-relay-only peer once they are on" $ do
    let (d, _, _) = decide cfgCore (now0 + 3600) allSlots st {startExtraBlockRelayPeers = True} m
    typeOf d `shouldBe` Just BlockRelay
  it "tries an anchor first, the last of the file" $ do
    let anchors = [addr Bitcoin "9.9.9.9" 8333, addr Bitcoin "8.8.8.8" 8333]
        st' = st {anchors}
        (d, st'', _) = decide cfgCore now0 [] st' m
    d `shouldSatisfy` \x -> case x of
      Open {address = a, connectionType = BlockRelay, isAnchor = True} -> a == addr Bitcoin "8.8.8.8" 8333
      _ -> False
    st''.anchors `shouldBe` take 1 anchors
  it "skips an anchor in the group of a peer, and one without the services" $ do
    let anchors =
          [ addr Bitcoin "9.9.9.9" 8333,
            (addr Bitcoin "7.7.7.7" 8333) {services = nodeNetwork},
            addr Bitcoin "8.8.8.8" 8333
          ]
        (d, st', _) = decide cfgCore now0 [peer Bitcoin Manual "8.8.1.1"] st {anchors} m
    fmap (\a -> a.service) (addressOf d) `shouldBe` Just (Service (ipF Bitcoin "9.9.9.9") 8333)
    st'.anchors `shouldBe` []
  it "connects to one address of each group only" $ do
    let one = filled Bitcoin [addr Bitcoin "1.2.3.4" 8333]
        (d1, _, _) = decide cfgCore now0 [] st one
        (d2, _, _) = decide cfgCore now0 [peer Bitcoin OutboundFullRelay "1.2.9.9"] st one
        (d3, _, _) = decide cfgCore now0 [peer Bitcoin Inbound "1.2.9.9", peer Bitcoin Feeler "1.2.8.8"] st one
    isJust (addressOf d1) `shouldBe` True
    d2 `shouldBe` Wait
    isJust (addressOf d3) `shouldBe` True
  it "does not group the peers of Tor, I2P and CJDNS" $ do
    let onionPeer = Peer (Service (fromJust (torV3 (B.replicate 32 1))) 8333) OutboundFullRelay True False
        (groups, privacy) = outboundGroups cfgCore Nothing [onionPeer, peer Bitcoin BlockRelay "1.2.3.4"]
    Set.size groups `shouldBe` 1
    privacy `shouldBe` 1
  it "counts failures only with peers of two groups" $ do
    let (d1, _, _) = decide cfgCore now0 [peer Bitcoin OutboundFullRelay "150.1.1.1"] st m
        twoGroups = [peer Bitcoin OutboundFullRelay "150.1.1.1", peer Bitcoin Manual "151.1.1.1"]
        (d2, _, _) = decide cfgCore now0 twoGroups st m
    countOf d1 `shouldBe` Just False
    countOf d2 `shouldBe` Just True
  it "takes a bad port only after 50 tries" $ do
    let bad = filled Bitcoin [addr Bitcoin "1.2.3.4" 22]
        (d, _, _) = decide cfgCore now0 [] st bad
    fmap (\a -> a.service.port) (addressOf d) `shouldBe` Just 22
    isBadPort 22 `shouldBe` True
  it "skips an address without the services, or of an unreachable network" $ do
    let weak = filled Bitcoin [(addr Bitcoin "1.2.3.4" 8333) {services = nodeNetwork}]
        (d1, _, _) = decide cfgCore now0 [] st weak
        (d2, _, _) = decide cfgCore {reachable = Set.fromList [NetIPv6]} now0 [] st m
        limited = filled Bitcoin [(addr Bitcoin "1.2.3.4" 8333) {services = nodeNetworkLimited + nodeWitness}]
        (d3, _, _) = decide cfgCore {nearTip = True} now0 [] st limited
    d1 `shouldBe` Wait
    d2 `shouldBe` Wait
    isOpen d3 `shouldBe` True
  it "skips the addresses of -addnode" $ do
    let one = filled Bitcoin [addr Bitcoin "1.2.3.4" 8333]
        (d, _, _) = decide cfgCore {addedNodes = Set.singleton (Service (ipF Bitcoin "1.2.3.4") 8333)} now0 [] st one
    d `shouldBe` Wait
  it "opens a network-specific connection to a network without peers" $ do
    let onion = Address (Service (fromJust (torV3 (B.replicate 32 5))) 8333) (now0 - 100) full
        both = snd (add now0 [onion] onion.service.addr 0 m)
        st' = st {nextFeeler = micros (now0 + 100000)}
        (d, _, _) = decide cfgCore (now0 + 3600) (fullPeers Bitcoin 8 <> drop 8 allSlots) st' both
    d `shouldSatisfy` \x -> case x of
      Open {preferredNet = Just NetOnion, connectionType = OutboundFullRelay, address = a} ->
        a.service == onion.service
      _ -> False
  it "adds the fixed seeds after a minute, or at once without other sources" $ do
    let seeds = [Service (ipF Bitcoin "5.6.7.8") 8333]
        cfg = cfgCore {seeds}
        emptyM = newDeterministic (defaultParams Bitcoin)
        (_, st1, m1) = decide cfg (now0 + 30) [] st emptyM
        (d2, st2, m2) = decide cfg (now0 + 61) [] st emptyM
        (_, _, m3) = decide cfg {dnsSeed = False} (now0 + 1) [] st emptyM
    fst (size Nothing Nothing m1) `shouldBe` 0
    st1.addFixedSeeds `shouldBe` True
    fst (size Nothing Nothing m2) `shouldBe` 1
    st2.addFixedSeeds `shouldBe` False
    fmap (\a -> a.service) (addressOf d2) `shouldBe` Just (Service (ipF Bitcoin "5.6.7.8") 8333)
    fst (size Nothing Nothing m3) `shouldBe` 1
  it "draws its delays as rand_exp_duration does" $ do
    let (d, _) = randExpDuration feelerInterval (zeroGen Bitcoin)
        (w, _) = rand64 (zeroGen Bitcoin)
        unscaled = negate (log (1 + fromIntegral (w `div` 2048) * negate (2 ** (-53)))) :: Double
        expected = truncate (unscaled * fromIntegral feelerInterval + 0.5)
    d `shouldBe` expected

bchnSpec :: Spec
bchnSpec = do
  let m = filled BitcoinCash (manyAddrs BitcoinCash 8333)
      st = stateAt BitcoinCash now0
  it "has no block-relay-only slots" $ do
    let (d1, _, _) = decide cfgBchn now0 (fullPeers BitcoinCash 7) st m
        (d2, _, _) = decide cfgBchn now0 (fullPeers BitcoinCash 8) st m
    typeOf d1 `shouldBe` Just OutboundFullRelay
    d2 `shouldBe` Wait
  it "opens a feeler once its timer passes" $ do
    let (d, _, _) = decide cfgBchn (now0 + 3600) (fullPeers BitcoinCash 8) st m
    typeOf d `shouldBe` Just Feeler
    case d of
      Open {delay} -> (delay `mod` 1000, delay < 1000000) `shouldBe` (0, True)
      Wait -> expectationFailure "no feeler"
  it "prefers the port of the network for 50 tries" $ do
    let other = filled BitcoinCash [addr BitcoinCash "1.2.3.4" 9999]
        (d, _, _) = decide cfgBchn now0 [] st other
    fmap (\a -> a.service.port) (addressOf d) `shouldBe` Just 9999
  it "groups feelers and addrfetch peers, not manual ones" $ do
    let (g, _) = outboundGroups cfgBchn Nothing [peer BitcoinCash Feeler "1.2.3.4", peer BitcoinCash Manual "5.6.7.8"]
    Set.size g `shouldBe` 1
  it "adds the fixed seeds when the manager is still empty after a minute" $ do
    let cfg = cfgBchn {seeds = [Service (ipF BitcoinCash "5.6.7.8") 8333]}
        emptyM = newDeterministic (defaultParams BitcoinCash)
        (_, _, m1) = decide cfg (now0 + 60) [] st emptyM
        (_, _, m2) = decide cfg (now0 + 61) [] st emptyM
    fst (size Nothing Nothing m1) `shouldBe` 0
    fst (size Nothing Nothing m2) `shouldBe` 1
  it "wants a full node, or a limited one once in sync" $ do
    hasAllDesirableServiceFlags BitcoinCash False nodeNetwork `shouldBe` True
    hasAllDesirableServiceFlags BitcoinCash False nodeNetworkLimited `shouldBe` False
    hasAllDesirableServiceFlags BitcoinCash True nodeNetworkLimited `shouldBe` True
    hasAllDesirableServiceFlags Bitcoin False nodeNetwork `shouldBe` False
    hasAllDesirableServiceFlags Bitcoin False full `shouldBe` True

cacheSpec :: Spec
cacheSpec = describe "the getaddr cache" $ do
  let as = manyAddrs Bitcoin 8333
      m = filled Bitcoin as
      g = zeroGen Bitcoin
      t = micros now0
  it "gives the same answer until it expires, 21 to 27 hours later" $ do
    let (a1, c1, g1, m1) = getAddresses t 7 maxAddrToSend maxPctAddrToSend (const False) emptyAddrResponseCache g m
        (a2, _, _, _) = getAddresses (t + micros 3600) 7 maxAddrToSend maxPctAddrToSend (const False) c1 g1 m1
        (a3, _, _, _) = getAddresses (t + micros (28 * 3600)) 7 maxAddrToSend maxPctAddrToSend (const False) c1 g1 m1
        (a4, _, _, _) = getAddresses t 8 maxAddrToSend maxPctAddrToSend (const False) c1 g1 m1
    length a1 `shouldBe` (fst (size Nothing Nothing m) * 23 `div` 100)
    a2 `shouldBe` a1
    a3 `shouldNotBe` a1
    a4 `shouldNotBe` a1
  it "leaves out the banned addresses" $ do
    let (all1, _, _, _) = getAddresses t 7 0 0 (const False) emptyAddrResponseCache g m
        first = take 1 all1
        banned :: Address -> Bool
        banned a = a `elem` first
        (a1, _, _, _) = getAddresses t 7 0 0 banned emptyAddrResponseCache g m
    length all1 `shouldBe` fst (size Nothing Nothing m)
    length a1 `shouldBe` length all1 - 1
  it "cuts a kept answer to the limit in Bitcoin Cash Node" $ do
    let mb = filled BitcoinCash (manyAddrs BitcoinCash 8333)
        (a1, c1, g1, m1) = getAddresses t 7 0 0 (const False) emptyAddrResponseCache (zeroGen BitcoinCash) mb
        (a2, _, _, _) = getAddresses t 7 10 0 (const False) c1 g1 m1
    length a1 `shouldBe` fst (size Nothing Nothing mb)
    length a2 `shouldBe` 10

seedSpec :: Spec
seedSpec = describe "the DNS seeds" $ do
  it "asks three seeds at a time after 11 seconds or 5 minutes (Bitcoin Core)" $ do
    dnsSeedPlan Bitcoin False 0 `shouldBe` DnsSeedPlan (Just 3) True 11 2
    dnsSeedPlan Bitcoin False 999 `shouldBe` DnsSeedPlan (Just 3) False 11 2
    dnsSeedPlan Bitcoin False 1000 `shouldBe` DnsSeedPlan (Just 3) False 300 2
    dnsSeedPlan Bitcoin True 1000 `shouldBe` DnsSeedPlan (Just 3) True 300 2
  it "waits 11 seconds and asks all (Bitcoin Cash Node)" $
    dnsSeedPlan BitcoinCash False 5 `shouldBe` DnsSeedPlan Nothing False 11 2
  it "gives seed addresses an age of three to seven days" $ do
    let ips = [ipF Bitcoin ("1.2.3." <> show i) | i <- [1 .. 40 :: Int]]
        (as, _) = dnsSeedAddresses Bitcoin now0 8333 ips (zeroGen Bitcoin)
    length as `shouldBe` 32
    all (\a -> a.time <= now0 - 3 * 86400 && a.time > now0 - 7 * 86400) as `shouldBe` True
    dnsSeedSource Bitcoin "seed.bitcoin.sipa.be"
      `shouldBe` internalAddr (B.pack (map (fromIntegral . fromEnum) "x9.seed.bitcoin.sipa.be"))

isOpen :: Decision -> Bool
isOpen Wait = False
isOpen _ = True

countOf :: Decision -> Maybe Bool
countOf d = case d of
  Open {countFailure} -> Just countFailure
  Wait -> Nothing
