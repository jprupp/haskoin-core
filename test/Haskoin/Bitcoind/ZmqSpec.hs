{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

-- | The ZeroMQ subscriber without a node: the frames, commands and
-- greeting of ZMTP 3.0, the messages of the nodes and their counters, the
-- addresses as the nodes write them, and whole connections to a scripted
-- publisher on a Unix socket.
module Haskoin.Bitcoind.ZmqSpec (spec) where

import Control.Concurrent (forkFinally, yield)
import Control.Concurrent.MVar (modifyMVar_, newEmptyMVar, newMVar, putMVar, readMVar, takeMVar)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.IORef (atomicModifyIORef', newIORef)
import Data.Text qualified as T
import Data.Word (Word32)
import GHC.Conc (BlockReason (..), ThreadStatus (..), threadStatus)
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.FakeServer (Publisher (..), withBusyPublisher, withPublisher)
import Haskoin.Bitcoind.Rpc.Answers (NodeKind (..))
import Haskoin.Bitcoind.Zmq
import Haskoin.Bitcoind.Zmq.Wire
import Haskoin.Block.Common (blockHashToHex)
import Haskoin.Network.Data (Net (..))
import Haskoin.Transaction.Common (txHashToHex)
import Haskoin.Util.Helpers (decodeHex)
import System.Timeout (timeout)
import Test.Hspec
import Test.QuickCheck

spec :: Spec
spec = do
  wireSpec
  messagesSpec
  addressSpec
  connectionSpec

-- | A frame of any kind, short or long.
newtype AnyFrame = AnyFrame Frame
  deriving (Show)

instance Arbitrary AnyFrame where
  arbitrary = do
    size <- frequency [(4, chooseInt (0, 255)), (1, chooseInt (256, 70000))]
    fmap AnyFrame (Frame <$> arbitrary <*> arbitrary <*> (B.pack <$> vectorOf size arbitrary))

wireSpec :: Spec
wireSpec = describe "Haskoin.Bitcoind.Zmq.Wire" $ do
  it "reads back a frame that it writes, and the bytes after it" $
    property $
      \(AnyFrame f) rest -> decodeFrame (encodeFrame f <> B.pack rest) == Right (Just (f, B.pack rest))
  it "waits for more bytes when a frame is cut short" $
    property $ \(AnyFrame f) -> forAll (chooseInt (0, B.length (encodeFrame f) - 1)) $ \n ->
      decodeFrame (B.take n (encodeFrame f)) == Right Nothing
  it "writes the size in one byte up to 255, and in eight after" $ do
    B.take 2 (encodeFrame (Frame False True (B.replicate 255 0))) `shouldBe` B.pack [1, 255]
    B.take 9 (encodeFrame (Frame True False (B.replicate 256 0))) `shouldBe` B.pack [6, 0, 0, 0, 0, 0, 0, 1, 0]
  it "refuses reserved flags, and a size past an Int" $ do
    decodeFrame (B.pack [8, 0]) `shouldSatisfy` isLeft'
    decodeFrame (B.pack [2, 0xff, 0, 0, 0, 0, 0, 0, 0]) `shouldSatisfy` isLeft'
  it "reads back a command that it writes" $
    property $ \(Small n) props ->
      let c = Command (B.replicate (n `mod` 200) 0x41) [(B.pack (take 200 k), B.pack v) | (k, v) <- props]
       in decodeCommand (encodeCommand c) == Right c
  it "writes READY as libzmq does" $
    readyCommand `shouldBe` "\EOT\EM\ENQREADY\vSocket-Type\NUL\NUL\NUL\ETXSUB"
  it "takes its own greeting, and refuses others" $ do
    checkGreeting greeting `shouldBe` Right ()
    checkGreeting (B.take 63 greeting) `shouldSatisfy` isLeft'
    checkGreeting (set 10 2 greeting) `shouldSatisfy` isLeft'
    checkGreeting (B.take 12 greeting <> "CURVE" <> B.drop 17 greeting) `shouldSatisfy` isLeft'
    checkGreeting (set 0 0x16 greeting) `shouldSatisfy` isLeft'
  it "reads the counter of a message of a node, least significant byte first" $ do
    nodeMessage ["hashtx", "x", B.pack [1, 2, 0, 0]] `shouldBe` Right (NodeMessage "hashtx" "x" 513)
    nodeMessage ["hashtx", "x"] `shouldSatisfy` isLeft'
    nodeMessage ["hashtx", "x", "abc"] `shouldSatisfy` isLeft'
  where
    set i w b = B.take i b <> B.singleton w <> B.drop (i + 1) b

messagesSpec :: Spec
messagesSpec = describe "Haskoin.Bitcoind.Zmq messages" $ do
  it "says when a message follows the last of its topic, and how many were lost" $
    property $ \p k -> do
      continuity Nothing p `shouldBe` FirstOfTopic
      continuity (Just p) (p + 1) `shouldBe` Follows
      continuity (Just p) (p + 2 + k) `shouldBe` Skipped (k + 1 :: Word32)
  it "counts across the wrap of the counter" $ do
    continuity (Just maxBound) 0 `shouldBe` Follows
    continuity (Just maxBound) 2 `shouldBe` Skipped 2
  it "reads the changes of the topic sequence of Bitcoin Core" $ do
    let hash = B.replicate 31 0 <> "\x01"
        sequence8 = B.pack [5, 1, 0, 0, 0, 0, 0, 0]
        hex = "0000000000000000000000000000000000000000000000000000000000000001"
    fmap shown (decodeSequence (hash <> "C")) `shouldBe` Right ("C", hex, 0)
    fmap shown (decodeSequence (hash <> "D")) `shouldBe` Right ("D", hex, 0)
    fmap shown (decodeSequence (hash <> "A" <> sequence8)) `shouldBe` Right ("A", hex, 261)
    fmap shown (decodeSequence (hash <> "R" <> sequence8)) `shouldBe` Right ("R", hex, 261)
    decodeSequence (hash <> "A") `shouldSatisfy` isLeft'
    decodeSequence (hash <> "X") `shouldSatisfy` isLeft'
  it "reads hashes in the order in which people write them" $ do
    let written' = B.replicate 31 0 <> "\xab"
    decodeNotice @'BtcRegTest "hashblock" written' `shouldSatisfy` \case
      Right (BlockHashNotice h) -> blockHashToHex h == abHex
      _ -> False
    decodeNotice @'BchRegTest "hashds" written' `shouldSatisfy` \case
      Right (DoubleSpendHashNotice h) -> txHashToHex h == abHex
      _ -> False
    decodeNotice @'BtcRegTest "hashtx" "short" `shouldSatisfy` isLeft'
    decodeNotice @'BtcRegTest "other" written' `shouldSatisfy` isLeft'
  it "reads a transaction by the rules of the network" $ do
    -- a transaction with a witness, signed by the wallet of Bitcoin Core 32.1
    -- on regtest: Bitcoin reads it, Bitcoin Cash does not
    witnessTx <-
      maybe (fail "hex") return . decodeHex $
        "020000000001014141abad3e04d237fc46192ea76bfd4b0d6fbddec1f765291ca5544ba2abf944000000\
        \0000fdffffff01de840e24010000001600146c45ba504e2bc0af9a2711c644fa00b76ae1a99a02473044\
        \022054937984b7b116606c2e6654c8771d5e23a8f8c85a8b8e02f3fd40bf2ccad12502207bbda3bc2027\
        \a8fdd915ede9fa3d82acbbefdee23502f547478d08a03423afeb012102bc4fec3347e6a89c9b0c10288f\
        \6cf932cbf05032321efdb161e917f763ba3af400000000"
    decodeNotice @'BtcRegTest "rawtx" witnessTx `shouldSatisfy` \case
      Right (RawTxNotice _) -> True
      _ -> False
    decodeNotice @'BchRegTest "rawtx" witnessTx `shouldSatisfy` isLeft'
  where
    abHex = T.replicate 62 "0" <> "ab"
    shown = \case
      BlockConnected h -> ("C" :: ByteString, blockHashToHex h, 0 :: Word32)
      BlockDisconnected h -> ("D", blockHashToHex h, 0)
      TxAdded h s -> ("A", txHashToHex h, fromIntegral s)
      TxRemoved h s -> ("R", txHashToHex h, fromIntegral s)

addressSpec :: Spec
addressSpec = describe "Haskoin.Bitcoind.Zmq addresses" $ do
  it "reads the addresses as the nodes write them" $ do
    parseZmqAddress "tcp://127.0.0.1:28332" `shouldBe` Right (TcpEndpoint "127.0.0.1" 28332)
    parseZmqAddress "tcp://[::1]:28332" `shouldBe` Right (TcpEndpoint "::1" 28332)
    parseZmqAddress "ipc:///run/zmq.sock" `shouldBe` Right (UnixEndpoint "/run/zmq.sock")
    parseZmqAddress "unix:/run/zmq.sock" `shouldBe` Right (UnixEndpoint "/run/zmq.sock")
  it "refuses what is not an address" $
    mapM_
      ((`shouldSatisfy` isLeft') . parseZmqAddress)
      ["tcp://host", "tcp://:1", "tcp://h:0", "tcp://h:65536", "ipc://", "unix:", "udp://h:1", ""]
  it "writes a Unix socket as each node takes it, and reads it back" $ do
    nodeZmqOption BitcoinCore (UnixEndpoint "/z.sock") `shouldBe` "unix:/z.sock"
    nodeZmqOption BitcoinCashNode (UnixEndpoint "/z.sock") `shouldBe` "ipc:///z.sock"
  it "reads back a TCP address that it writes for either node" $
    property $ \kind (Positive port) ->
      let e = TcpEndpoint "::1" (1 + port `mod` 65535)
       in parseZmqAddress (nodeZmqOption (toEnum (kind `mod` 2)) e) == Right e
  it "reaches an address bound everywhere on the loopback" $ do
    reachableAddress (TcpEndpoint "0.0.0.0" 1) `shouldBe` TcpEndpoint "127.0.0.1" 1
    reachableAddress (TcpEndpoint "*" 1) `shouldBe` TcpEndpoint "127.0.0.1" 1
    reachableAddress (TcpEndpoint "::" 1) `shouldBe` TcpEndpoint "::1" 1

connectionSpec :: Spec
connectionSpec = describe "Haskoin.Bitcoind.Zmq connections" $ do
  it "subscribes, hears the messages with their continuity, and ends when the node closes" $ do
    let hash = B.replicate 32 7
        frames =
          [message "hashtx" hash 4, message "hashblock" hash 9, message "hashtx" hash 5, message "hashtx" hash 8]
    withPublisher (Publisher 2 "PUB" frames) $ \path subscribed -> do
      (events, end) <- collectEvents (zmqConnect @'BtcRegTest (UnixEndpoint path) [HashTx, HashBlock])
      end `shouldBe` ClosedByNode
      subscribed `shouldReturn` ["\SOHhashtx", "\SOHhashblock"]
      take 1 events `shouldBe` [Subscribed]
      [(m.topic, m.counter, m.continuity) | Received m <- events]
        `shouldBe` [ ("hashtx", 4, FirstOfTopic),
                     ("hashblock", 9, FirstOfTopic),
                     ("hashtx", 5, Follows),
                     ("hashtx", 8, Skipped 2)
                   ]
  it "ends with a protocol error for a socket that is not a publisher" $
    withPublisher (Publisher 0 "REP" []) $ \path _ -> do
      (events, end) <- collectEvents (zmqConnect @'BtcRegTest (UnixEndpoint path) [])
      events `shouldBe` []
      end `shouldSatisfy` \case
        ProtocolError _ -> True
        _ -> False
  it "says that it cannot connect, without an exception" $ do
    (events, end) <- collectEvents (zmqConnect @'BtcRegTest (UnixEndpoint "/nonexistent/zmq.sock") [HashTx])
    events `shouldBe` []
    end `shouldSatisfy` \case
      CouldNotConnect _ -> True
      _ -> False
  it "waits for room when the node's listener is busy, and then subscribes" $
    withBusyPublisher (Publisher 1 "PUB" [message "hashtx" (B.replicate 32 3) 6]) $ \path accepting -> do
      done <- newEmptyMVar
      t <- forkFinally (collectEvents (zmqConnect @'BtcRegTest (UnixEndpoint path) [HashTx])) (putMVar done)
      -- it has tried to connect: it waits in the kernel, or it gave up
      let parked = \case
            ThreadBlocked BlockedOnForeignCall -> True
            ThreadFinished -> True
            ThreadDied -> True
            _ -> False
          settle = threadStatus t >>= \s -> if parked s then return () else yield >> settle
      settle
      accepting
      -- a backstop: the subscriber ends once it has read the message
      timeout 60000000 (takeMVar done) >>= \case
        Just (Right (events, end)) -> do
          end `shouldBe` ClosedByNode
          [m.counter | Received m <- events] `shouldBe` [6]
        other -> expectationFailure ("the subscriber did not end: " <> show (fmap (fmap snd) other))
  it "connects again when the caller says so, and reports each end" $
    withPublisher (Publisher 1 "PUB" [message "hashtx" (B.replicate 32 1) 0]) $ \path _ -> do
      ends <- newIORef (0 :: Int)
      let more _ = atomicModifyIORef' ends (\n -> (n + 1, n < 1))
      (events, end) <- collectEvents (zmqFollow @'BtcRegTest (UnixEndpoint path) [HashTx] more)
      end `shouldBe` ClosedByNode
      [kind e | e <- events] `shouldBe` ["subscribed", "received", "ended", "subscribed", "received", "ended"]
  where
    message t b n =
      B.concat
        [ encodeFrame (Frame False True t),
          encodeFrame (Frame False True b),
          encodeFrame (Frame False False (B.pack [n, 0, 0, 0]))
        ]
    kind :: ZmqEvent n -> String
    kind = \case
      Subscribed -> "subscribed"
      Received _ -> "received"
      Ended _ -> "ended"

-- | The events that an action gives, in order, and what it returns.
collectEvents :: ((ZmqEvent n -> IO ()) -> IO a) -> IO ([ZmqEvent n], a)
collectEvents run = do
  v <- newMVar []
  a <- run (\e -> modifyMVar_ v (return . (e :)))
  events <- reverse <$> readMVar v
  return (events, a)

isLeft' :: Either a b -> Bool
isLeft' = either (const True) (const False)
