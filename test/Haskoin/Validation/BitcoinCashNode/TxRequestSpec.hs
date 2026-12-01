{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The download state of Bitcoin Cash Node 29.2.0: the request tracker
-- ("Haskoin.Validation.BitcoinCashNode.Mempool.TxRequest") against
-- @src\/test\/txrequest_tests.cpp@, the orphanage
-- ("...Mempool.Orphanage") against @src\/test\/orphanage_tests.cpp@, and the
-- relay state machine ("...Mempool.Relay").
--
-- The test of the tracker is the node's, whole: seven kinds of scenarios
-- in every configuration, 448 of them run interleaved in time against one
-- tracker, five times, with the tracker's sanity checks after each call.
-- The node draws its random times, peers and transaction ids from its test
-- generator; here they come from SplitMix64 with a fixed seed. The
-- expectations do not depend on the values drawn.
--
-- The tests of the orphanage are the node's four. The node draws the
-- transactions of @DoS_mapOrphans@ and the positions of random eviction from
-- its generator; the counts it checks do not depend on them.
module Haskoin.Validation.BitcoinCashNode.TxRequestSpec (spec) where

import Data.Bits (shiftR, xor, (.&.))
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (putWord64le, runPutS)
import Data.Bytes.Serial (deserialize)
import Data.Int (Int64)
import Data.List (sortOn)
import Data.Map.Strict qualified as Map
import Data.Set qualified as Set
import Data.Word (Word64)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..), TxOut (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.Orphanage
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage (NodeId)
import Haskoin.Validation.BitcoinCashNode.Mempool.TxRequest
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec (p2pkhOf)
import Haskoin.Validation.BitcoinCashNode.Transaction (txId, txSize)
import Test.Hspec

spec :: Spec
spec = do
  describe "txrequest_tests.cpp" $
    it "runs every scenario interleaved, five times (TxRequestTest)" $
      mapM_ (\i -> testInterleaved (fromIntegral i * 7919 + 1)) [0 .. 4 :: Int]
  describe "orphanage_tests.cpp" orphanageTests

-- | SplitMix64.
newtype Gen = Gen Word64

next64 :: Gen -> (Word64, Gen)
next64 (Gen s) = (z3, Gen s')
  where
    s' = s + 0x9e3779b97f4a7c15
    z1 = (s' `xor` (s' `shiftR` 30)) * 0xbf58476d1ce4e5b9
    z2 = (z1 `xor` (z1 `shiftR` 27)) * 0x94d049bb133111eb
    z3 = z2 `xor` (z2 `shiftR` 31)

randBits :: Int -> Gen -> (Word64, Gen)
randBits n g = let (x, g') = next64 g in (x `shiftR` (64 - n), g')

randRange :: Word64 -> Gen -> (Word64, Gen)
randRange n g = let (x, g') = next64 g in (x `mod` n, g')

randBool :: Gen -> (Bool, Gen)
randBool g = let (x, g') = randBits 1 g in (x == 1, g')

rand256 :: Gen -> (TxHash, Gen)
rand256 g0 = (either error id (runGetS deserialize bytes), g4)
  where
    (a, g1) = next64 g0
    (b, g2) = next64 g1
    (c, g3) = next64 g2
    (d, g4) = next64 g3
    bytes = runPutS (mapM_ putWord64le [a, b, c, d])

-- | @RandomTime8s@: 1 to 2^23 microseconds.
randomTime8s :: Gen -> (Micros, Gen)
randomTime8s g = let (x, g') = randBits 23 g in (1 + fromIntegral x, g')

-- | The shared state of the scenarios (@Runner@).
data Runner = Runner
  { tracker :: !TxRequestTracker,
    expired :: !(Map.Map (NodeId, TxHash) Int),
    failures :: ![String]
  }

type Action = (Micros, Runner -> Runner)

-- | One sequence of tests (@Scenario@), with the generator and the ids
-- used so far.
data Scn = Scn
  { now :: !Micros,
    name :: !String,
    actions :: ![Action],
    gen :: !Gen,
    peers :: !(Set.Set NodeId),
    txids :: !(Set.Set TxHash),
    prio :: !TxRequestTracker
  }

minTime, maxTime :: Micros
minTime = minBound
maxTime = maxBound

schedule :: (Runner -> Runner) -> Scn -> Scn
schedule f s = s {actions = (s.now, f) : s.actions}

sane :: String -> Runner -> Runner
sane label r = case sanityCheck r.tracker of
  Left e -> r {failures = (label <> ": " <> e) : r.failures}
  Right () -> r

onTracker :: String -> (TxRequestTracker -> TxRequestTracker) -> Scn -> Scn
onTracker label f s = schedule (\r -> sane (s.name <> " " <> label) r {tracker = f r.tracker}) s

advance :: Micros -> Scn -> Scn
advance d s = s {now = s.now + d}

draw :: (Gen -> (a, Gen)) -> Scn -> (a, Scn)
draw f s = let (x, g) = f s.gen in (x, s {gen = g})

-- | @Check@: the requestable transactions of a peer at this time (plus an
-- offset), and its counts.
check :: NodeId -> [TxHash] -> Int -> Int -> Int -> String -> Micros -> Scn -> Scn
check peer expected candidates inflight completed label offset s = schedule act s
  where
    t = s.now + offset
    comment = s.name <> " " <> label
    act r =
      let (ret, exp', tr) = getRequestable peer t r.tracker
          r1 = r {tracker = tr, expired = foldl (\m k -> Map.insertWith (+) k 1 m) r.expired exp'}
          errs =
            [comment <> ": " <> e | Left e <- [sanityCheck tr, postRequestableCheck t tr]]
              <> [comment <> ": total" | count peer tr /= candidates + inflight + completed]
              <> [comment <> ": inflight" | countInFlight peer tr /= inflight]
              <> [comment <> ": candidates" | countCandidates peer tr /= candidates]
              <> [comment <> ": requestables" | ret /= expected]
       in r1 {failures = errs <> r1.failures}

check0 :: NodeId -> [TxHash] -> Int -> Int -> Int -> String -> Scn -> Scn
check0 p e c i d l = check p e c i d l 0

-- | @CheckExpired@.
checkExpired :: NodeId -> TxHash -> Scn -> Scn
checkExpired peer h s = schedule act s
  where
    act r = case Map.lookup (peer, h) r.expired of
      Just n
        | n > 0 ->
            r
              { expired =
                  if n == 1
                    then Map.delete (peer, h) r.expired
                    else
                      Map.insert
                        (peer, h)
                        (n - 1)
                        r.expired
              }
      _ -> r {failures = (s.name <> ": missing expiration") : r.failures}

-- | @NewTxId@: a new transaction id whose priorities follow the orders
-- given, for preferred announcements.
newTxId :: [[NodeId]] -> Scn -> (TxHash, Scn)
newTxId orders s0 = go s0
  where
    go s =
      let (h, s') = draw rand256 s
          ok =
            all
              ( \order ->
                  and
                    [ computePriority s.prio h a True > computePriority s.prio h b True
                    | (a, b) <- zip order (drop 1 order)
                    ]
              )
              orders
       in if ok && not (Set.member h s'.txids) then (h, s' {txids = Set.insert h s'.txids}) else go s'

-- | @NewPeer@: a new peer.
newPeer :: Scn -> (NodeId, Scn)
newPeer s =
  let (x, s') = draw (randBits 63) s
      p = fromIntegral x
   in if Set.member p s'.peers then newPeer s' else (p, s' {peers = Set.insert p s'.peers})

-- | Draw a delay of up to eight seconds and advance by it, half of the
-- time (@if (InsecureRandBool()) scenario.AdvanceTime(RandomTime8s())@).
maybeAdvance :: Scn -> Scn
maybeAdvance s =
  let (b, s1) = draw randBool s
   in if b then let (d, s2) = draw randomTime8s s1 in advance d s2 else s1

buildSingle :: Int -> Scn -> Scn
buildSingle config s0 = finish s5
  where
    (peer, s1) = newPeer s0
    (txid, s2) = newTxId [] s1
    immediate = config .&. 1 /= 0
    preferred = config .&. 2 /= 0
    (delay, s3) = if immediate then (0, s2) else draw randomTime8s s2
    s4 =
      onTracker
        "inv"
        ( receivedInv
            peer
            txid
            preferred
            (if immediate then minTime else s3.now + delay)
        )
        s3 {name = "Single(config=" <> show config <> ")"}
    s5
      | immediate = check0 peer [txid] 1 0 0 "s1" s4
      | otherwise =
          check0 peer [txid] 1 0 0 "s4"
            . advance 1
            . check0 peer [] 1 0 0 "s3"
            . advance
              (delay - 1)
            $ check0 peer [] 1 0 0 "s2" s4
    finish s
      | config `shiftR` 3 /= 0 =
          let (d, sa) = draw randomTime8s s
              sb = advance d sa
              (expiry, sc) = draw randomTime8s sb
              sd =
                check0
                  peer
                  []
                  0
                  1
                  0
                  "s6"
                  ( onTracker
                      "req"
                      (requestedTx peer txid (sc.now + expiry))
                      (check0 peer [txid] 1 0 0 "s5" sc)
                  )
           in if config `shiftR` 3 == 1
                then
                  checkExpired
                    peer
                    txid
                    ( check0
                        peer
                        []
                        0
                        0
                        0
                        "s8"
                        ( advance
                            1
                            ( check0
                                peer
                                []
                                0
                                1
                                0
                                "s7"
                                (advance (expiry - 1) sd)
                            )
                        )
                    )
                else
                  let (r, se) = draw (randRange (fromIntegral expiry)) sd
                      sf = check0 peer [] 0 1 0 "s9" (advance (fromIntegral r) se)
                   in if config `shiftR` 3 == 3
                        then check0 peer [] 0 0 0 "s10" (onTracker "resp" (receivedResponse peer txid) sf)
                        else final sf
      | otherwise = final s
    final s =
      check0 peer [] 0 0 0 "s11" $
        if config .&. 4 /= 0
          then onTracker "disc" (disconnectedPeer peer) s
          else
            onTracker
              "forget"
              (forgetTxId txid)
              s

buildPriority :: Int -> Scn -> Scn
buildPriority config s0 = sEnd
  where
    (peer1, s1) = newPeer s0 {name = "Priority(config=" <> show config <> ")"}
    (peer2, s2) = newPeer s1
    prio1 = config .&. 1 /= 0
    (txid, s3) = newTxId (if prio1 then [[peer1, peer2]] else [[peer2, peer1]]) s2
    pref1 = config .&. 2 /= 0
    pref2 = config .&. 4 /= 0
    s4 = check0 peer1 [txid] 1 0 0 "p1" (onTracker "inv1" (receivedInv peer1 txid pref1 minTime) s3)
    s5 =
      let (b, sa) = draw randBool s4
       in if b then let (d, sb) = draw randomTime8s sa in check0 peer1 [txid] 1 0 0 "p2" (advance d sb) else sa
    s6 = onTracker "inv2" (receivedInv peer2 txid pref2 minTime) s5
    stage2 = (pref2 && not pref1) || (pref1 == pref2 && not prio1)
    (priopeer, otherpeer) = if stage2 then (peer2, peer1) else (peer1, peer2)
    s7 = check0 priopeer [txid] 1 0 0 "p4" (check0 otherpeer [] 1 0 0 "p3" s6)
    s8 = check0 priopeer [txid] 1 0 0 "p6" (check0 otherpeer [] 1 0 0 "p5" (maybeAdvance s7))
    s9
      | config .&. 8 /= 0 =
          maybeAdvance
            ( check0
                otherpeer
                []
                1
                0
                0
                "p8"
                ( check0
                    priopeer
                    []
                    0
                    1
                    0
                    "p7"
                    ( onTracker
                        "req"
                        (requestedTx priopeer txid maxTime)
                        s8
                    )
                )
            )
      | otherwise = s8
    s10 =
      if config .&. 16 /= 0
        then onTracker "disc" (disconnectedPeer priopeer) s9
        else
          onTracker
            "resp"
            (receivedResponse priopeer txid)
            s9
    s11 =
      check0
        otherpeer
        [txid]
        1
        0
        0
        "p9"
        ( check0
            priopeer
            []
            0
            0
            (if config .&. 16 /= 0 then 0 else 1)
            "p8"
            (maybeAdvance s10)
        )
    s12 = maybeAdvance (onTracker "disc2" (disconnectedPeer otherpeer) (maybeAdvance s11))
    sEnd = check0 peer2 [] 0 0 0 "p11" (check0 peer1 [] 0 0 0 "p10" s12)

buildBigPriority :: Int -> Scn -> Scn
buildBigPriority peers s0 = sEnd
  where
    named = s0 {name = "BigPriority(peers=" <> show peers <> ")"}
    (numPref, s1) = let (x, s) = draw (randRange (fromIntegral peers + 1)) named in (fromIntegral x :: Int, s)
    (prefPeers, s2) = drawMany numPref newPeer s1
    (nprefPeers, s3) = drawMany (peers - numPref) newPeer s2
    preferred = Map.fromList ([(p, True) | p <- prefPeers] <> [(p, False) | p <- nprefPeers])
    requestOrder = prefPeers <> nprefPeers
    (announceOrder, s4) = shuffle requestOrder s3
    (txid, s5) = newTxId [prefPeers, nprefPeers] s4
    (reqtimes, s6) =
      foldl
        ( \(m, s) p ->
            let (d, s') = draw randomTime8s s
             in let t = maybe s.now id (lastTime m) + d
                 in (Map.insert p t m {- ordered later -}, s')
        )
        (Map.empty, s5)
        (reverse requestOrder)
    lastTime m = if Map.null m then Nothing else Just (maximum (Map.elems m))
    s7 = foldl (\s p -> onTracker "inv" (receivedInv p txid (preferred Map.! p) (reqtimes Map.! p)) s) s6 announceOrder
    s8 = foldl (\s p -> check0 p [] 1 0 0 "b1" s) s7 announceOrder
    s9 =
      foldl
        ( \s p ->
            let t = reqtimes Map.! p
                sa = check0 p [] 1 0 0 "b2" (advance (t - s.now - 1) s)
             in check0 p [txid] 1 0 0 "b3" (advance 1 sa)
        )
        s8
        (reverse requestOrder)
    s10 = goOut requestOrder s9
    goOut [] s = s
    goOut order s =
      let sa = maybeAdvance s
          (pos, sb) = draw (randRange (fromIntegral (length order))) sa
          peer = order !! fromIntegral pos
          rest = take (fromIntegral pos) order <> drop (fromIntegral pos + 1) order
          (b, sc) = draw randBool sb
          sd =
            if b
              then check0 peer [] 0 0 0 "b4" (onTracker "disc" (disconnectedPeer peer) sc)
              else
                check0
                  peer
                  []
                  0
                  0
                  (if null rest then 0 else 1)
                  "b5"
                  ( onTracker
                      "resp"
                      (receivedResponse peer txid)
                      sc
                  )
          se = case rest of
            first : _ -> check0 first [txid] 1 0 0 "b6" sd
            [] -> sd
       in goOut rest se
    sEnd = foldl (\s p -> check0 p [] 0 0 0 "b7" s) s10 announceOrder

drawMany :: Int -> (Scn -> (a, Scn)) -> Scn -> ([a], Scn)
drawMany n f s0 = go n [] s0
  where
    go 0 acc s = (reverse acc, s)
    go k acc s = let (x, s') = f s in go (k - 1) (x : acc) s'

shuffle :: [a] -> Scn -> ([a], Scn)
shuffle xs s0 = go (length xs - 1) (Map.fromList (zip [0 ..] xs)) s0
  where
    go i m s
      | i <= 0 = (Map.elems m, s)
      | otherwise =
          let (j, s') = draw (randRange (fromIntegral i + 1)) s
              j' = fromIntegral j :: Int
              m' = Map.insert i (m Map.! j') (Map.insert j' (m Map.! i) m)
           in go (i - 1) m' s'

buildRequestOrder :: Int -> Scn -> Scn
buildRequestOrder config s0 = sEnd
  where
    (peer, s1) = newPeer s0 {name = "RequestOrder(config=" <> show config <> ")"}
    (txid1, s2) = newTxId [] s1
    (txid2, s3) = newTxId [] s2
    (d2, s4) = draw randomTime8s s3
    (d1, s5) = draw randomTime8s s4
    reqtime2 = s5.now + d2
    reqtime1 = reqtime2 + d1
    s6 =
      onTracker
        "inv2"
        (receivedInv peer txid2 (config .&. 2 /= 0) reqtime2)
        ( onTracker
            "inv1"
            (receivedInv peer txid1 (config .&. 1 /= 0) reqtime1)
            s5
        )
    s7 = check0 peer [] 2 0 0 "o1" (advance (reqtime2 - 1 - s6.now) s6)
    s8 = check0 peer [txid2] 2 0 0 "o2" (advance 1 s7)
    s9 = check0 peer [txid2] 2 0 0 "o3" (advance (reqtime1 - 1 - s8.now) s8)
    s10 = check0 peer [txid1, txid2] 2 0 0 "o4" (advance 1 s9)
    sEnd = check0 peer [] 0 0 0 "o5" (onTracker "disc" (disconnectedPeer peer) s10)

buildWtxid :: Int -> Scn -> Scn
buildWtxid config s0 = sEnd
  where
    (peerT, s1) = newPeer s0 {name = "Wtxid(config=" <> show config <> ")"}
    (peerW, s2) = newPeer s1
    (txid, s3) = newTxId [] s2
    (reqtimeT, s4) = drawReq s3
    (reqtimeW, s5) = drawReq s4
    drawReq s =
      let (b, sa) = draw randBool s
       in if b
            then (minTime, sa)
            else
              let (d, sb) = draw randomTime8s sa
               in (sb.now + d, sb)
    prefT = config .&. 2 /= 0
    s6
      | config .&. 1 /= 0 =
          onTracker
            "invW"
            (receivedInv peerW txid (not prefT) reqtimeW)
            ( maybeAdvance
                ( onTracker
                    "invT"
                    (receivedInv peerT txid prefT reqtimeT)
                    s5
                )
            )
      | otherwise =
          onTracker
            "invT"
            (receivedInv peerT txid prefT reqtimeT)
            ( maybeAdvance
                ( onTracker
                    "invW"
                    (receivedInv peerW txid (not prefT) reqtimeW)
                    s5
                )
            )
    maxReq = max reqtimeT reqtimeW
    s7 = if maxReq > s6.now then advance (maxReq - s6.now) s6 else s6
    s8 =
      if prefT
        then check0 peerW [] 1 0 0 "w2" (check0 peerT [txid] 1 0 0 "w1" s7)
        else check0 peerW [txid] 1 0 0 "w4" (check0 peerT [] 1 0 0 "w3" s7)
    (expiry, s9) = draw randomTime8s s8
    s10 =
      if prefT
        then
          check0
            peerW
            []
            1
            0
            0
            "w6"
            ( check0
                peerT
                []
                0
                1
                0
                "w5"
                ( onTracker
                    "req"
                    ( requestedTx
                        peerT
                        txid
                        (s9.now + expiry)
                    )
                    s9
                )
            )
        else
          check0
            peerW
            []
            0
            1
            0
            "w8"
            ( check0
                peerT
                []
                1
                0
                0
                "w7"
                ( onTracker
                    "req"
                    ( requestedTx
                        peerW
                        txid
                        (s9.now + expiry)
                    )
                    s9
                )
            )
    s11 = advance expiry s10
    s12 =
      if prefT
        then checkExpired peerT txid (check0 peerW [txid] 1 0 0 "w10" (check0 peerT [] 0 0 1 "w9" s11))
        else checkExpired peerW txid (check0 peerW [] 0 0 1 "w12" (check0 peerT [txid] 1 0 0 "w11" s11))
    sEnd =
      check0
        peerW
        []
        0
        0
        0
        "w14"
        ( check0
            peerT
            []
            0
            0
            0
            "w13"
            ( onTracker
                "forget"
                (forgetTxId txid)
                (maybeAdvance s12)
            )
        )

buildTimeBackwards :: Scn -> Scn
buildTimeBackwards s0 = sEnd
  where
    (peer1, s1) = newPeer s0 {name = "TimeBackwards"}
    (peer2, s2) = newPeer s1
    (txid, s3) = newTxId [[peer1, peer2]] s2
    (d, s4) = draw randomTime8s s3
    reqtime = s4.now + d
    s5 = check0 peer2 [] 1 0 0 "r1" (onTracker "inv2" (receivedInv peer2 txid True reqtime) s4)
    s6 = check0 peer2 [txid] 1 0 0 "r2" (advance (reqtime - s5.now) s5)
    s7 = check0 peer2 [txid] 1 0 0 "r4" (check peer2 [] 1 0 0 "r3" (-1) s6)
    s8 =
      check0
        peer1
        []
        1
        0
        0
        "r6"
        ( check0
            peer2
            [txid]
            1
            0
            0
            "r5"
            ( onTracker
                "inv1"
                (receivedInv peer1 txid True maxTime)
                (maybeAdvance s7)
            )
        )
    s9 = maybeAdvance s8
    (e, s10) = draw randomTime8s s9
    expiry = s10.now + e
    s11 = check0 peer2 [] 1 0 0 "r8" (check0 peer1 [] 0 1 0 "r7" (onTracker "req" (requestedTx peer1 txid expiry) s10))
    s12 =
      checkExpired
        peer1
        txid
        ( check0
            peer2
            [txid]
            1
            0
            0
            "r10"
            ( check0
                peer1
                []
                0
                0
                1
                "r9"
                ( advance
                    (expiry - s11.now)
                    s11
                )
            )
        )
    s13 = check peer2 [txid] 1 0 0 "r12" (-1) (check peer1 [] 0 0 1 "r11" (-1) s12)
    sEnd =
      check0
        peer2
        []
        0
        0
        0
        "r14"
        ( check0
            peer1
            []
            0
            0
            0
            "r13"
            ( onTracker
                "disc"
                (disconnectedPeer peer2)
                (maybeAdvance s13)
            )
        )

buildWeirdRequests :: Scn -> Scn
buildWeirdRequests s0 = sEnd
  where
    (peer1, s1) = newPeer s0 {name = "WeirdRequests"}
    (peer2, s2) = newPeer s1
    (txid1, s3) = newTxId [[peer1, peer2]] s2
    (txid2, s4) = newTxId [[peer2, peer1]] s3
    s5 = check0 peer1 [txid1] 1 0 0 "q1" (onTracker "inv" (receivedInv peer1 txid1 True minTime) s4)
    s6 =
      check0
        peer2
        [txid2]
        1
        0
        0
        "q3"
        ( check0
            peer1
            [txid1]
            1
            0
            0
            "q2"
            ( onTracker
                "inv"
                (receivedInv peer2 txid2 True minTime)
                (maybeAdvance s5)
            )
        )
    s7 =
      check0
        peer2
        [txid2]
        1
        0
        0
        "q5"
        ( check0
            peer1
            [txid1]
            1
            0
            0
            "q4"
            ( onTracker
                "req"
                (requestedTx peer1 txid2 maxTime)
                (maybeAdvance s6)
            )
        )
    s8 = maybeAdvance s7
    (a, s9) = draw randomTime8s s8
    expiryA = s9.now + a
    s10 =
      check0
        peer2
        [txid2]
        1
        0
        0
        "q7"
        ( check0
            peer1
            []
            0
            1
            0
            "q6"
            ( onTracker
                "req"
                (requestedTx peer1 txid1 expiryA)
                s9
            )
        )
    (b, s11) = draw randomTime8s s10
    expiryB = expiryA + b
    s12 =
      check0
        peer2
        [txid2]
        1
        0
        0
        "q9"
        ( check0
            peer1
            []
            0
            1
            0
            "q8"
            ( onTracker
                "req"
                (requestedTx peer1 txid1 expiryB)
                s11
            )
        )
    s13 =
      check0
        peer2
        [txid2]
        2
        0
        0
        "q11"
        ( check0
            peer1
            []
            0
            1
            0
            "q10"
            ( onTracker
                "inv"
                (receivedInv peer2 txid1 True minTime)
                s12
            )
        )
    s14 =
      checkExpired
        peer1
        txid1
        ( check0
            peer2
            [txid2, txid1]
            2
            0
            0
            "q13"
            ( check0
                peer1
                []
                0
                0
                1
                "q12"
                ( advance
                    (expiryA - s13.now)
                    s13
                )
            )
        )
    s15 =
      check0
        peer2
        [txid2, txid1]
        2
        0
        0
        "q15"
        ( check0
            peer1
            []
            0
            0
            1
            "q14"
            ( onTracker
                "req"
                (requestedTx peer1 txid1 maxTime)
                (maybeAdvance s14)
            )
        )
    s16 =
      check0
        peer2
        [txid2, txid1]
        2
        0
        0
        "q17"
        ( check0
            peer1
            []
            1
            0
            1
            "q16"
            ( onTracker
                "inv"
                (receivedInv peer1 txid2 True minTime)
                (maybeAdvance s15)
            )
        )
    s17 =
      check0
        peer2
        [txid1]
        2
        0
        0
        "q19"
        ( check0
            peer1
            []
            0
            1
            1
            "q18"
            ( onTracker
                "req"
                (requestedTx peer1 txid2 maxTime)
                (maybeAdvance s16)
            )
        )
    s18 =
      check0
        peer2
        [txid1]
        1
        1
        0
        "q21"
        ( check0
            peer1
            []
            0
            0
            2
            "q20"
            ( onTracker
                "req"
                (requestedTx peer2 txid2 maxTime)
                (maybeAdvance s17)
            )
        )
    sEnd = check0 peer2 [] 0 0 0 "q23" (check0 peer1 [] 0 0 0 "q22" (onTracker "disc" (disconnectedPeer peer2) s18))

-- | @TestInterleavedScenarios@.
testInterleaved :: Word64 -> IO ()
testInterleaved seed = do
  let builders =
        concat
          [ [ buildWtxid n,
              buildRequestOrder (n .&. 3),
              buildSingle (n .&. 31),
              buildPriority (n .&. 31),
              buildBigPriority ((n .&. 7) + 1),
              buildTimeBackwards,
              buildWeirdRequests
            ]
          | n <- [0 .. 63]
          ]
      base = Scn 0 "" [] (Gen seed) Set.empty Set.empty (emptyTracker 0 0)
      (shuffled, s1) = shuffle builders base
      (start, s2) = let (x, s) = draw (randBits 45) s1 in (1 + fromIntegral x :: Micros, s)
      run [] s acc = (acc, s)
      run bs s acc =
        let (d1, sa) = draw randomTime8s s
            (d2, sb) = draw randomTime8s sa
            (d3, sc) = draw randomTime8s sb
            scn = sc {now = start + d1 + d2 + d3, actions = []}
            (mine, rest) = splitAt 10 bs
            done = foldl (\x b -> b x) scn mine
         in run rest done {actions = []} (acc <> reverse done.actions)
      (allActions, _) = run shuffled s2 []
      ordered = map snd (sortOn fst (zip (map fst allActions) [0 :: Int ..]))
      sortedActions = map (snd . (allActions !!)) ordered
      final = foldl (\r f -> f r) (Runner (emptyTracker 0 0) Map.empty []) sortedActions
  final.failures `shouldBe` []
  trackerSize final.tracker `shouldBe` 0
  Map.filter (> 0) final.expired `shouldBe` Map.empty

-- | Pieces of transactions for the orphanage.
mkTx :: [OutPoint] -> [(Word64, B.ByteString)] -> Tx
mkTx ins outs =
  Tx
    { version = 2,
      inputs = [TxIn o (B.singleton 0x51) 0xffffffff | o <- ins],
      outputs = [TxOut v s | (v, s) <- outs],
      witness = [],
      locktime = 0
    }

hashN :: Int -> TxHash
hashN n = fst (rand256 (Gen (fromIntegral n * 1000003 + 17)))

-- | @MakeTransactionSpending@.
spending :: Int -> [OutPoint] -> Tx
spending n ins = mkTx (if null ins then [OutPoint (hashN n) 0] else ins) [(1000000, p2pkhOf n), (3000000, p2pkhOf n)]

drawWith :: Int -> Gen -> (Int, Gen)
drawWith n g = let (x, g') = randRange (fromIntegral (max 1 n)) g in (fromIntegral x, g')

orphanageTests :: Spec
orphanageTests = do
  it "adds, erases by peer, evicts at random and expires (DoS_mapOrphans)" $ do
    let now = 1700000000 :: Int64
        firsts = [mkTx [OutPoint (hashN i) 0] [(1000000, p2pkhOf 0)] | i <- [0 .. 49]]
        o1 = foldl (\o (i, t) -> snd (addTx now t i o)) emptyOrphanage (zip [0 ..] firsts)
        children =
          [ mkTx [OutPoint (txId (firsts !! ((i * 7) `mod` 50))) 0] [(1000000, p2pkhOf 1)]
          | i <-
              [0 .. 49 :: Int]
          ]
        o2 = foldl (\o (i, t) -> snd (addTx now t i o)) o1 (zip [0 ..] children)
        big i = mkTx [OutPoint (txId (firsts !! i)) (fromIntegral j) | j <- [0 .. 2776 :: Int]] [(1000000, p2pkhOf 0)]
        bigs = [addTx now (big i) (fromIntegral i) o2 | i <- [0 .. 9]]
        n0 = orphanCount o2
    map fst bigs `shouldBe` replicate 10 False
    orphanCount (snd (eraseForPeer (-1) o2)) `shouldBe` n0
    let erased = scanl (\o p -> snd (eraseForPeer p o)) o2 [0, 1, 2]
    map orphanCount erased `shouldBe` [n0, n0 - 2, n0 - 4, n0 - 6]
    let o3 = last erased
        n3 = orphanCount o3
        limit m o = let (_, _, o') = limitOrphans drawWith (Gen 1) now m o in o'
        o4 = limit n3 o3
        o5 = limit (n3 - 1) o4
        o6 = limit 40 o5
        o7 = limit 10 o6
        o8 = limit 0 o7
    map orphanCount [o4, o5, o6, o7, o8] `shouldBe` [n3, n3 - 1, 40, 10, 0]
    let timeout = spending 999 []
        o9 = limit 1 (snd (addTx now timeout 0 o8))
        lim t o = let (_, _, o') = limitOrphans drawWith (Gen 1) t 1 o in o'
        o10 = lim (now + orphanTxExpireTime - 1) o9
        o11 = lim (now + orphanTxExpireTime) o10
    map orphanCount [o9, o10, o11] `shouldBe` [1, 1, 0]
  it "keeps transactions of the same inputs apart (conflicting_tx)" $ do
    let parent = spending 1 []
        normal = spending 2 [OutPoint (txId parent) 0]
        mutated = normal {inputs = [TxIn i.outpoint (i.script <> B.singleton 0x51) i.sequence | i <- normal.inputs]}
        (ok1, o1) = addTx 0 normal 0 emptyOrphanage
        (e1, o1') = eraseTx (txId mutated) o1
        (ok2, o2) = addTx 0 mutated 0 o1'
        kids = map txId (childrenFromSamePeer parent 0 o2)
        (e2, o3) = eraseTx (txId mutated) o2
        (e3, o4) = eraseTx (txId normal) o3
    (ok1, e1, haveTx (txId normal) o1', haveTx (txId mutated) o1') `shouldBe` (True, False, True, False)
    (ok2, haveTx (txId normal) o2, haveTx (txId mutated) o2) `shouldBe` (True, True, True)
    Set.fromList kids `shouldBe` Set.fromList [txId normal, txId mutated]
    (e2, haveTx (txId normal) o3, haveTx (txId mutated) o3) `shouldBe` (True, True, False)
    (e3, haveTx (txId normal) o4, haveTx (txId mutated) o4) `shouldBe` (True, False, False)
  it "finds the children of a transaction by peer (get_children)" $ do
    let p1 = spending 11 []
        p2 = spending 12 []
        c1 = spending 13 [OutPoint (txId p1) 0]
        c2 = spending 14 [OutPoint (txId p2) 1]
        c3 = spending 15 [OutPoint (txId p1) 0, OutPoint (txId p1) 1]
        c4 = spending 16 [OutPoint (txId p1) 0, OutPoint (txId p2) 0]
        ids = Set.fromList . map txId
        idsP = Set.fromList . map (txId . fst)
        add o (t, peer) = snd (addTx 0 t peer o)
        oa = foldl add emptyOrphanage [(c1, 1), (c2, 1), (c3, 1), (c4, 1)]
        ob = foldl add emptyOrphanage [(c1, 1), (c2, 1), (c3, 2), (c4, 2)]
    ids (childrenFromSamePeer p1 1 oa) `shouldBe` ids [c1, c4, c3]
    ids (childrenFromSamePeer p2 1 oa) `shouldBe` ids [c2, c4]
    idsP (childrenFromDifferentPeer p1 2 oa) `shouldBe` ids [c1, c4, c3]
    idsP (childrenFromDifferentPeer p2 2 oa) `shouldBe` ids [c2, c4]
    map
      null
      [ childrenFromSamePeer p1 2 oa,
        childrenFromSamePeer p2 2 oa,
        childrenFromSamePeer c4 1 oa,
        childrenFromSamePeer c4 2 oa
      ]
      `shouldBe` replicate 4 True
    map null [map fst (childrenFromDifferentPeer c4 1 oa), map fst (childrenFromDifferentPeer c4 2 oa)]
      `shouldBe` [True, True]
    (ids (childrenFromSamePeer p1 1 ob), idsP (childrenFromDifferentPeer p1 2 ob)) `shouldBe` (ids [c1], ids [c1])
    (ids (childrenFromSamePeer p2 1 ob), idsP (childrenFromDifferentPeer p2 2 ob)) `shouldBe` (ids [c2], ids [c2])
    (ids (childrenFromSamePeer p1 2 ob), idsP (childrenFromDifferentPeer p1 1 ob))
      `shouldBe` ( ids [c3, c4],
                   ids
                     [c3, c4]
                 )
    (ids (childrenFromSamePeer p2 2 ob), idsP (childrenFromDifferentPeer p2 1 ob)) `shouldBe` (ids [c4], ids [c4])
  it "refuses an orphan over 100,000 bytes (too_large_orphan_tx)" $ do
    let sized n = mkTx [OutPoint (hashN 1) 0] [(0, B.pack [0x6a] <> B.replicate (n - 100) 0x61)]
        sizedTo target = case [t | k <- [target - 200 .. target + 200], let t = sized k, txSize t == target] of
          t : _ -> t
          [] -> error "size"
        over = sizedTo 100001
        exact = sizedTo 100000
    txSize over `shouldBe` 100001
    fst (addTx 0 over 0 emptyOrphanage) `shouldBe` False
    fst (addTx 0 exact 0 emptyOrphanage) `shouldBe` True
