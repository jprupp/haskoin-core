{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Properties of the address manager, after the fuzz harness of Bitcoin
-- Core 32.1 (@src/test/fuzz/addrman.cpp@): random runs of every operation
-- on both nodes' managers, checked against an abstract model of what the
-- manager may hold; the consistency check after every step (one entry in
-- each place, indexes and counts that agree with the tables); and the
-- round trip of @peers.dat@ (@addrman_serdeser@).
module Haskoin.Network.AddrMan.PropertySpec (spec) where

import Data.ByteString qualified as B
import Data.Int (Int64)
import Data.IntMap.Strict qualified as IntMap
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromJust)
import Data.Set qualified as Set
import Data.Word (Word16, Word64, Word8)
import Haskoin.Network.AddrMan
import Haskoin.Network.AddrMan.Address
import Haskoin.Network.AddrMan.Internal (AddrMan (..))
import Haskoin.Network.AddrMan.PeersDat
import Haskoin.Network.AddrMan.Random (genFromSeed, zeroGen)
import Haskoin.Network.Data (ChainFamily (..))
import Test.Hspec
import Test.Hspec.QuickCheck (modifyMaxSuccess, prop)
import Test.QuickCheck

now0 :: Int64
now0 = 1700000000

-- | One operation of the manager, with its arguments.
data Op
  = OpAdd [Address] NetAddr Int64
  | OpGood Service Int64
  | OpAttempt Service Bool Int64
  | OpConnected Service Int64
  | OpSetServices Service Word64
  | OpSelect Bool [Net]
  | OpSelectTriedCollision
  | OpResolve Int64
  | OpGetAddr Int Int Bool
  deriving (Show)

genNetAddr :: ChainFamily -> Gen NetAddr
genNetAddr fam =
  frequency
    [ (12, (\c d -> ipv4 250 1 c d) <$> choose (0, 3) <*> choose (0, 40)),
      (4, (\b c -> ipv4 b c 7 7) <$> elements [1, 2, 3, 101, 250] <*> choose (0, 20)),
      (2, (\w -> NetAddr NetIPv6 (B.pack ([0x2a, 0x00, 0, w] <> replicate 12 1))) <$> choose (0, 9)),
      (1, (\w -> NetAddr NetOnion (B.replicate 31 7 <> B.singleton w)) <$> arbitrary),
      (1, (\w -> NetAddr NetI2P (B.replicate 31 8 <> B.singleton w)) <$> arbitrary),
      (1, (\w -> NetAddr NetCJDNS (B.pack ([0xfc, w] <> replicate 14 3))) <$> arbitrary),
      (1, elements [ipv4 10 0 0 1, ipv4 127 0 0 1, nullNetAddr, fromJust (internalAddr (B.singleton 1))]),
      (if fam == BitcoinCash then 1 else 0, (\w -> NetAddr NetOnion (B.replicate 9 9 <> B.singleton w)) <$> arbitrary)
    ]

genPort :: Gen Word16
genPort = elements [8333, 8334, 0]

genService :: ChainFamily -> Gen Service
genService fam = Service <$> genNetAddr fam <*> genPort

genTime :: Gen Int64
genTime = (now0 +) <$> frequency [(6, choose (-3600, 3600)), (2, choose (-40 * 86400, 0)), (1, choose (0, 7200))]

genAddress :: ChainFamily -> Gen Address
genAddress fam =
  Address <$> genService fam <*> frequency [(5, genTime), (1, pure timeInit)] <*> elements [0, 1, 9, 1024]

genOp :: ChainFamily -> Gen Op
genOp fam =
  frequency
    [ (10, OpAdd <$> resize 4 (listOf1 (genAddress fam)) <*> genNetAddr fam <*> elements [0, 0, 3600, 7200]),
      (5, OpGood <$> genService fam <*> genTime),
      (3, OpAttempt <$> genService fam <*> arbitrary <*> genTime),
      (2, OpConnected <$> genService fam <*> genTime),
      (1, OpSetServices <$> genService fam <*> elements [0, 1, 1033]),
      (2, OpSelect <$> arbitrary <*> sublistOf [NetIPv4, NetIPv6, NetOnion, NetI2P, NetCJDNS]),
      (2, pure OpSelectTriedCollision),
      (2, OpResolve <$> genTime),
      (1, OpGetAddr <$> elements [0, 10, 1000] <*> elements [0, 23, 100] <*> arbitrary)
    ]

-- | What the manager may hold, by key ('Service' for Bitcoin Core, the
-- address with port 0 for Bitcoin Cash Node): whether an address of that
-- key was ever offered while routable, and whether a 'good' came for it.
data Model = Model
  { offered :: !(Map Service ()),
    goodSeen :: !(Map Service ())
  }

keyOf :: ChainFamily -> Service -> Service
keyOf Bitcoin s = s
keyOf BitcoinCash s = s {port = 0}

step :: ChainFamily -> (Model, AddrMan) -> Op -> (Model, AddrMan)
step fam (model, m) op = case op of
  OpAdd as src pen ->
    let routable = [a | a <- as, isRoutable fam a.service.addr]
        model' = model {offered = foldl' (\o a -> Map.insert (keyOf fam a.service) () o) model.offered routable}
     in (model', snd (add now0 as src pen m))
  OpGood s t -> (model {goodSeen = Map.insert (keyOf fam s) () model.goodSeen}, snd (good t s m))
  OpAttempt s c t -> (model, attempt t s c m)
  OpConnected s t -> (model, connected t s m)
  OpSetServices s v -> (model, setServices s v m)
  OpSelect n nets -> (model, snd (select now0 n (Set.fromList nets) m))
  OpSelectTriedCollision -> (model, snd (selectTriedCollision m))
  OpResolve t -> (model, resolveCollisions t m)
  OpGetAddr a p f -> (model, snd (getAddr now0 a p Nothing f m))

-- | Every entry of the manager is an address offered while routable; every
-- entry of the tried table had a 'good'; the counts agree with the tables;
-- no two entries share a place; and the consistency check passes.
invariants :: ChainFamily -> Model -> AddrMan -> Property
invariants fam model m =
  let entries = IntMap.elems m.infos
      tried = [i | i <- entries, i.inTried]
   in conjoin
        [ counterexample "consistency" (checkAddrMan m === 0),
          counterexample "check failure" (addrManCheckFailure m === Nothing),
          counterexample "not offered" $
            all (\i -> Map.member (keyOf fam i.address.service) model.offered) entries,
          counterexample "tried without good" $
            all (\i -> Map.member (keyOf fam i.address.service) model.goodSeen) tried,
          counterexample "routable" $ all (\i -> isRoutable fam i.address.service.addr) entries,
          counterexample "tried count" (length tried === m.triedCount),
          counterexample "new count" (length entries - length tried === m.newCount),
          counterexample "places" $
            IntMap.size m.newTable === sum [i.refCount | i <- entries]
              .&&. IntMap.size m.triedTable === length tried,
          counterexample "refcounts" $ all (\i -> i.refCount <= newBucketsPerAddress) entries
        ]

runOps :: ChainFamily -> AddrMan -> [Op] -> Property
runOps fam m0 ops =
  let go (acc, st) op =
        let st'@(model', m') = step fam st op
         in (acc .&&. invariants fam model' m', st')
      (result, _) = foldl' go (property True, (Model Map.empty Map.empty, m0)) ops
   in result

-- | What a round trip of @peers.dat@ must keep: the key, every entry with
-- what the file holds of it, and the place of each address in the tables.
summary :: AddrMan -> (B.ByteString, [(Service, Address, NetAddr, Int64, Int, Bool)], Map Int Service, Map Int Service)
summary m =
  let svcOf i = maybe nullService (\x -> x.address.service) (IntMap.lookup i m.infos)
   in ( m.key,
        [ (i.address.service, i.address, i.source, i.lastSuccess, i.refCount, i.inTried)
        | i <- Map.elems (Map.fromList [(i.address.service, i) | i <- IntMap.elems m.infos])
        ],
        Map.fromList [(s, svcOf i) | (s, i) <- IntMap.toList m.newTable],
        Map.fromList [(s, svcOf i) | (s, i) <- IntMap.toList m.triedTable]
      )

params :: ChainFamily -> Params
params fam = (defaultParams fam) {checkRatio = if fam == Bitcoin then 5 else 0}

spec :: Spec
spec = describe "Bitcoin Core 32.1 fuzz/addrman.cpp" $ modifyMaxSuccess (const 60) $ do
  mapM_ familySpec [Bitcoin, BitcoinCash]

familySpec :: ChainFamily -> Spec
familySpec fam = describe (show fam) $ do
  prop "keeps its invariants and its model through any operations" $
    forAll (resize 120 (listOf (genOp fam))) $ \ops ->
      forAll (vectorOf 32 (arbitrary :: Gen Word8)) $ \seed ->
        runOps fam (newAddrMan (params fam) (fromJust (genFromSeed fam (B.pack seed)))) ops
  prop "keeps its entries and their places through peers.dat (addrman_serdeser)" $
    forAll (resize 150 (listOf (genOp fam))) $ \ops ->
      let (_, m) = foldl' (step fam) (Model Map.empty Map.empty, newDeterministic (params fam)) ops
          magic = B.pack [0xfa, 0xbf, 0xb5, 0xda]
          file = encodePeersDat magic m
       in case decodePeersDat magic (params fam) (zeroGen fam) file of
            Left e -> counterexample (show e) False
            Right m' ->
              let (k, es, newT, triedT) = summary m
                  (k', es', newT', triedT') = summary m'
                  noRef = map (\(a, b, c, d, _, f) -> (a, b, c, d, f))
               in case fam of
                    Bitcoin ->
                      counterexample "key" (k' == k)
                        .&&. counterexample "entries" (es' == es)
                        .&&. counterexample "new table" (newT' == newT)
                        .&&. counterexample "tried table" (triedT' == triedT)
                        .&&. counterexample "written again" (encodeAddrMan m' == encodeAddrMan (sortedIds m))
                    -- Bitcoin Cash Node keeps one bucket of each new entry
                    -- (the last that the file lists), so an entry in several
                    -- new buckets comes back in one
                    BitcoinCash ->
                      counterexample "key" (k' == k)
                        .&&. counterexample "entries" (noRef es' == noRef es)
                        .&&. counterexample "new table" (Map.isSubmapOf newT' newT)
                        .&&. counterexample "one place each" (all (\(_, _, _, _, r, t) -> t || r == 1) es')
                        .&&. counterexample "tried table" (triedT' == triedT)
  prop "refuses a peers.dat with any byte changed" $
    forAll (resize 40 (listOf (genOp fam))) $ \ops ->
      let (_, m) = foldl' (step fam) (Model Map.empty Map.empty, newDeterministic (params fam)) ops
          magic = B.pack [0xfa, 0xbf, 0xb5, 0xda]
          file = encodePeersDat magic m
       in forAll (choose (0, B.length file - 1)) $ \i ->
            let flipped = B.take i file <> B.singleton (B.index file i + 1) <> B.drop (i + 1) file
             in either (const True) (const False) (decodePeersDat magic (params fam) (zeroGen fam) flipped)

-- | The manager with its entries numbered as a file read would number them:
-- the new entries first, then the tried ones, each in the order made.
sortedIds :: AddrMan -> AddrMan
sortedIds m =
  let newIds = [n | (n, i) <- IntMap.toAscList m.infos, i.refCount > 0]
      triedIds = [n | (n, i) <- IntMap.toAscList m.infos, i.inTried]
      renum = IntMap.fromList (zip (newIds <> triedIds) [0 ..])
      r n = IntMap.findWithDefault n n renum
   in m
        { infos = IntMap.fromList [(r n, i) | (n, i) <- IntMap.toList m.infos],
          newTable = IntMap.map r m.newTable,
          triedTable = IntMap.map r m.triedTable
        }
