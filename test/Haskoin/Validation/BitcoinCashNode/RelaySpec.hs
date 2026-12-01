{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The relay state machine of Bitcoin Cash Node 29.2.0
-- ("Haskoin.Validation.BitcoinCashNode.Mempool.Relay"): what the node does
-- with announcements, transactions, orphans and double-spend proofs from
-- its peers. The node has no unit test of these paths outside of its
-- functional tests, which drive real peers; these tests follow
-- @ProcessMessage@ by hand.
module Haskoin.Validation.BitcoinCashNode.RelaySpec (spec) where

import Data.Bits (xor)
import Data.ByteString qualified as B
import Data.Int (Int64)
import Data.String (fromString)
import Haskoin.Block.Common (BlockHash)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.Accept hiding (Accepted (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof (DoubleSpendProof (..), encodeProof)
import Haskoin.Validation.BitcoinCashNode.Mempool.Orphanage (haveTx, orphanCount)
import Haskoin.Validation.BitcoinCashNode.Mempool.Pool
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage qualified as PS
import Haskoin.Validation.BitcoinCashNode.Mempool.Relay
import Haskoin.Validation.BitcoinCashNode.Mempool.TxRequest (count, countInFlight)
import Haskoin.Validation.BitcoinCashNode.MempoolSpec (acceptEnv)
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec (p2pkhOf, signP2pkh)
import Haskoin.Validation.BitcoinCashNode.Transaction (RejectCode (..), TxError (..), txId)
import Haskoin.Validation.Common (Utxo (..))
import Test.Hspec

t0 :: Int64
t0 = 1000

coin :: Int -> (OutPoint, Utxo)
coin i = (OutPoint (fromString (replicate 63 '0' <> show i)) 0, Utxo (TxOut 5000000000 (p2pkhOf 0)) 1 True)

spend :: Bool -> [(OutPoint, Utxo)] -> [TxOut] -> Tx
spend schnorr ins outs =
  signP2pkh schnorr 0 (map snd ins) $
    Tx {version = 2, inputs = [TxIn o B.empty 0xffffffff | (o, _) <- ins], outputs = outs, witness = [], locktime = 0}

outOf :: Tx -> Int -> (OutPoint, Utxo)
outOf tx n = (OutPoint (txId tx) (fromIntegral n), Utxo (tx.outputs !! n) 401 False)

tipA, tipB :: BlockHash
tipA = fromString (replicate 64 'a')
tipB = fromString (replicate 64 'b')

relayEnv :: BlockHash -> RelayEnv
relayEnv tip =
  RelayEnv
    { acceptEnv = acceptEnv t0 400 [coin i | i <- [1 .. 5]],
      tip,
      nowMicros = fromIntegral t0 * 1000000,
      haveCoin = const False,
      maxOrphanTx = 100,
      resetTweak = 7
    }

peer :: Int64 -> Bool -> PeerInfo
peer n pref = PeerInfo {peer = n, preferred = pref, relay = False, forceRelay = False, noBan = False}

state0 :: RelayState
state0 = emptyRelayState 7 (0, 0) 42

spec :: Spec
spec = describe "net_processing.cpp, transactions and proofs" $ do
  let env = relayEnv tipA
      parent = spend True [coin 1] [TxOut 4999990000 (p2pkhOf 0)]
      child = spend False [outOf parent 0] [TxOut 4999980000 (p2pkhOf 0)]
      pool0 = emptyPool t0 0
  it "asks a preferred peer at once and another two seconds later" $ do
    let h = txId parent
        s1 = receiveTxInv env (peer 1 False) h pool0 state0
        s2 = receiveTxInv env (peer 2 True) h pool0 s1
        (now2, _, s3) = txsToRequest env (peer 2 True) pool0 s2
        (now1, _, _) = txsToRequest env (peer 1 False) pool0 s3
        later = env {nowMicros = env.nowMicros + 2000000}
        (after1, _, s4) = txsToRequest later (peer 1 False) pool0 s3
    (count 1 s2.requests, count 2 s2.requests) `shouldBe` (1, 1)
    now2 `shouldBe` [h]
    now1 `shouldBe` []
    -- peer 2 has the request in flight: peer 1 waits for it to fail
    after1 `shouldBe` []
    countInFlight 2 s4.requests `shouldBe` 1
  it "takes a transaction, relays it and forgets its announcements" $ do
    let s1 = receiveTxInv env (peer 1 True) (txId parent) pool0 state0
        (verdict, pool1, s2, effects) = receiveTx env (peer 1 True) parent pool0 s1
    verdict `shouldBe` TxAccepted
    member (txId parent) pool1 `shouldBe` True
    [h | RelayTx h _ <- effects] `shouldBe` [txId parent]
    count 1 s2.requests `shouldBe` 0
  it "keeps an orphan, asks for its parent, and tries it again for its peer when the parent comes" $ do
    let (v1, pool1, s1, _) = receiveTx env (peer 3 True) child pool0 state0
        (v2, pool2, s2, effects) = receiveTx env (peer 4 True) parent pool1 s1
        -- the orphan is in the work set of peer 3, which sent it: the node
        -- tries it when it next handles a message of peer 3
        (pool3, s3, effects3) = processOrphanTx env 3 pool2 s2
    v1 `shouldBe` TxOrphaned
    haveTx (txId child) s1.orphanage `shouldBe` True
    count 3 s1.requests `shouldBe` 1
    v2 `shouldBe` TxAccepted
    map (\e -> member (txId e) pool2) [parent, child] `shouldBe` [True, False]
    [h | RelayTx h _ <- effects] `shouldBe` [txId parent]
    map (\e -> member (txId e) pool3) [parent, child] `shouldBe` [True, True]
    orphanCount s3.orphanage `shouldBe` 0
    [h | RelayTx h _ <- effects3] `shouldBe` [txId child]
  it "says a transaction is known, and forgets the filter of rejects at a new tip" $ do
    let bad = spend True [coin 2] [TxOut 4999999990 (p2pkhOf 0)]
        (v1, _, s1, effects) = receiveTx env (peer 5 True) bad pool0 state0
        (known1, _) = alreadyHaveTx env (txId bad) pool0 s1
        (known2, _) = alreadyHaveTx (relayEnv tipB) (txId bad) pool0 s1
    case v1 of
      TxRefused r -> case r.reason of
        TxMinRelayFeeNotMet 10 _ -> return ()
        e -> expectationFailure (show e)
      other -> expectationFailure (show other)
    [c | SendReject _ c _ _ <- effects] `shouldBe` [0x42]
    known1 `shouldBe` True
    known2 `shouldBe` False
  it "charges a peer for an invalid transaction" $ do
    let broken =
          (spend True [coin 3] [TxOut 4999990000 (p2pkhOf 0)])
            { inputs =
                [ TxIn
                    (fst (coin 3))
                    ( B.pack
                        [0x01, 0x01]
                    )
                    0xffffffff
                ]
            }
        (v, _, _, effects) = receiveTx env (peer 6 True) broken pool0 state0
    case v of
      TxRefused r -> (r.code, r.dos) `shouldBe` (RejectInvalid, 100)
      other -> expectationFailure (show other)
    [(p, n) | Misbehaving p n _ <- effects] `shouldBe` [(6, 100)]
  it "stores, orphans and refuses double-spend proofs" $ do
    let first = spend True [coin 4] [TxOut 4999990000 (p2pkhOf 0)]
        second = spend False [coin 4] [TxOut 4999980000 (p2pkhOf 0)]
        r1 = acceptToMemoryPool env.acceptEnv (defaultAcceptOptions t0) first pool0
        r2 = acceptToMemoryPool env.acceptEnv (defaultAcceptOptions t0) second r1.pool
        proofs = listDoubleSpendProofs False r2.pool
    length proofs `shouldBe` 1
    let (d, _) = head' proofs
        payload = encodeProof d
        (dup, _, _) = receiveProof env (peer 7 True) payload r2.pool
        (orphan, poolO, _) = receiveProof env (peer 7 True) payload pool0
        (valid, poolV, effV) = receiveProof env (peer 7 True) payload r1.pool
        (bad, poolB, effB) = receiveProof env (peer 8 False) (B.take 40 payload) r1.pool
        -- a byte of the first signature flipped
        flipped = B.take 120 payload <> B.map (`xor` 1) (B.take 1 (B.drop 120 payload)) <> B.drop 121 payload
        (invalid, poolI, effI) = receiveProof env (peer 9 False) flipped r1.pool
    dup `shouldBe` ProofDuplicate
    orphan `shouldBe` ProofOrphan
    PS.numOrphans (proofStorage poolO) `shouldBe` 1
    valid `shouldBe` ProofValid
    [i | AnnounceProof i _ <- effV] `shouldBe` [d.dspId]
    hasDoubleSpendProof d.outPoint poolV `shouldBe` True
    (bad, [n | Misbehaving _ n _ <- effB]) `shouldSatisfy` (\(v, ns) -> isInvalid v && ns == [10])
    PS.storageSize (proofStorage poolB) `shouldBe` 0
    isInvalid invalid `shouldBe` True
    [n | Misbehaving _ n _ <- effI] `shouldBe` [10]
    alreadyHaveProof d.dspId poolI `shouldBe` (PS.isRecentlyRejectedProof d.dspId (proofStorage poolI))
  it "forgets the orphans and announcements of a block and of a peer" $ do
    let (_, _, s1, _) = receiveTx env (peer 3 True) child pool0 state0
        s2 = blockConnected [parent, child] s1
        s3 = peerDisconnected 3 s1
    (orphanCount s2.orphanage, count 3 s2.requests) `shouldBe` (0, 0)
    (orphanCount s3.orphanage, count 3 s3.requests) `shouldBe` (0, 0)
  where
    isInvalid v = case v of
      ProofInvalid _ -> True
      _ -> False
    head' xs = case xs of
      x : _ -> x
      [] -> error "empty"
