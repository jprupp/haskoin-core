{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

-- | The encrypted transport of BIP 324 against Bitcoin Core 32.1 in Podman
-- ("BitcoinCore"): the machine of "Haskoin.Network.Transport" on a raw
-- socket, as initiator into the node and as responder to a connection that
-- the node opens, with the fallback of each side to the first transport, and
-- errors that the node and the machine must both see.
module Haskoin.Network.TransportCoreSpec (spec) where

import BitcoinCore
import Control.Concurrent (threadDelay)
import Control.Exception (IOException, bracket, try)
import Control.Monad (unless)
import Crypto.Secp256k1 (secKey)
import Crypto.Secp256k1.EllSwift (ellSwiftCreateIO)
import Data.Aeson (Value (..))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Foldable (toList)
import Data.Bits (shiftR, xor)
import Data.Bytes.Put (runPutS)
import Data.IORef (IORef, modifyIORef', newIORef, readIORef, writeIORef)
import Data.Maybe (fromJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Network
import Haskoin.Network.Protocol.Types (FrameError)
import Haskoin.Network.Transport
import Haskoin.Util (encodeHex)
import Network.Socket (Socket, close)
import Network.Socket.ByteString (recv, sendAll)
import System.Entropy (getEntropy)
import System.Timeout (timeout)
import Test.Hspec
import Test.Podman (Address, connectTo)

net :: Network
net = btcRegTest

-- | A connection: its socket, its transport, what came and was not taken,
-- and whether the node closed it.
data Conn = Conn
  { socket :: !Socket,
    transport :: !(IORef Transport),
    inbox :: !(IORef [Either FrameError Message]),
    v1 :: !(IORef ByteString),
    closed :: !(IORef Bool),
    failure :: !(IORef (Maybe TransportError))
  }

-- | A transport with a fresh key and garbage, on a socket: the bytes it
-- sends at once go out.
openConn :: Role -> Int -> Socket -> IO Conn
openConn role garbageLength s = do
  k <- fromJust . secKey <$> getEntropy 32
  ell <- ellSwiftCreateIO k
  g <- getEntropy garbageLength
  t <- either (fail . show) return (newTransport (Config net role k ell g [] 0))
  sendAll s (snd t)
  Conn s <$> newIORef (fst t) <*> newIORef [] <*> newIORef B.empty <*> newIORef False <*> newIORef Nothing

-- | Send a message, and the bytes it gives.
sendMsg :: Conn -> Message -> IO ()
sendMsg c m = do
  t <- readIORef c.transport
  case sendMessage m t of
    Left e -> fail (show e)
    Right (t', o) -> writeIORef c.transport t' >> sendAll c.socket o.send

-- | Read the socket for at most so many milliseconds, until a test of what
-- came holds: the messages, in order, and the bytes of the first transport.
-- The bytes the transport answers go out as they come.
readUntil :: Conn -> Int -> ([Either FrameError Message] -> ByteString -> Bool) -> IO Bool
readUntil c ms done = do
  r <- timeout (ms * 1000) loop
  return (r == Just True)
  where
    loop = do
      msgs <- readIORef c.inbox
      bytes <- readIORef c.v1
      isClosed <- readIORef c.closed
      if done msgs bytes
        then return True
        else
          if isClosed
            then return False
            else do
              r <- try @IOException (recv c.socket 65536)
              case r of
                Right chunk | not (B.null chunk) -> do
                  t <- readIORef c.transport
                  let (t', o) = receiveBytes chunk t
                  writeIORef c.transport t'
                  unless (B.null o.send) $ () <$ try @IOException (sendAll c.socket o.send)
                  modifyIORef' c.inbox (<> [decodePacket net cmd p | Packet cmd p <- o.received])
                  modifyIORef' c.v1 (<> B.concat [x | V1Bytes x <- o.received])
                  case o.failure of
                    Just e -> writeIORef c.failure (Just e) >> writeIORef c.closed True >> return False
                    Nothing -> loop
                _ -> writeIORef c.closed True >> return False

has :: (Message -> Bool) -> [Either FrameError Message] -> Bool
has p = any (either (const False) p)

isVersion, isVerAck :: Message -> Bool
isVersion = \case
  MVersion _ -> True
  _ -> False
isVerAck = \case
  MVerAck -> True
  _ -> False

isPong :: Word64 -> Message -> Bool
isPong n = \case
  MPong (Pong k) -> k == n
  _ -> False

-- | Our @version@: a full node with witnesses that asks for no relay.
ourVersion :: Message
ourVersion =
  MVersion
    Version
      { version = 70016,
        services = nodeNetwork + nodeWitness + nodeP2PV2,
        timestamp = 1700000000,
        addrRecv = zeroAddr,
        addrSend = zeroAddr,
        nonce = 0x5eed,
        userAgent = VarString "/haskoin-bip324-test:0.1/",
        startHeight = 0,
        relay = False
      }
  where
    zeroAddr = NetworkAddress 0 (inet6HostAddress 0 (0, 0, 0, 0))

-- | The handshake of the protocol and a ping, over a connection whose
-- transport is ready to take messages.
versionVerackPing :: Conn -> Bool -> IO ()
versionVerackPing c weSpeakFirst = do
  if weSpeakFirst
    then sendMsg c ourVersion
    else readUntil c 10000 (\m _ -> has isVersion m) `shouldReturn` True
  readUntil c 10000 (\m _ -> has isVersion m) `shouldReturn` True
  unless weSpeakFirst (sendMsg c ourVersion)
  sendMsg c MVerAck
  readUntil c 10000 (\m _ -> has isVerAck m) `shouldReturn` True
  sendMsg c (MPing (Ping 0xb1b324))
  readUntil c 10000 (\m _ -> has (isPong 0xb1b324) m) `shouldReturn` True

-- | The session id of a connection, as the node prints it.
sessionHex :: Conn -> IO Text
sessionHex c =
  transportInfo <$> readIORef c.transport >>= \case
    Encrypted sid -> return (encodeHex sid)
    other -> fail ("not encrypted: " <> show other)

-- | The peers of the node that match a test of their address and direction.
peersWhere :: Node -> (Text -> Bool -> Bool) -> IO [Value]
peersWhere node p = do
  peers <- rpc node "getpeerinfo" []
  case peers of
    Array xs -> filterM' (toList xs)
    _ -> fail "getpeerinfo gave no list"
  where
    filterM' = fmap concat . mapM keep
    keep v = do
      addr <- textAt "addr" v
      inbound <- at "inbound" v
      return [v | p addr (inbound == Bool True)]

-- | The transport and the session id that the node reports for a peer.
transportOf :: Value -> IO (Text, Text)
transportOf v = (,) <$> textAt "transport_protocol_type" v <*> textAt "session_id" v

-- | Wait until a test of the node holds, for at most so many tenths of a
-- second.
eventually :: Int -> IO Bool -> IO Bool
eventually n check = do
  ok <- check
  if ok || n <= 0 then return ok else threadDelay 100000 >> eventually (n - 1) check

-- | The socket of a listener of 'listenForNode', once the node has connected
-- to it.
meet :: Address -> IO Socket
meet a = go (200 :: Int)
  where
    go n =
      try @IOException (connectTo a) >>= \case
        Right s -> return s
        Left e
          | n > 0 -> threadDelay 50000 >> go (n - 1)
          | otherwise -> fail ("the node did not connect: " <> show e)

spec :: Spec
spec = describe "BIP 324 against Bitcoin Core 32.1" $ do
  aroundPeerNode [] return $ do
    it "completes the handshake as initiator; version, verack and ping; same session id" $ \node ->
      bracket (connectTo (peerAddress node)) close $ \s -> do
        c <- openConn Initiator 1000 s
        versionVerackPing c True
        sid <- sessionHex c
        peers <- peersWhere node (\_ inbound -> inbound)
        map' transportOf peers `shouldReturn` [("v2", sid)]
    it "answers as responder the connection of the node, which speaks v2 first" $ \node -> do
      (meetAt, addr) <- listenForNode node 19000
      _ <- rpc node "addconnection" [String (T.pack addr), String "outbound-full-relay", Bool True]
      bracket (meet meetAt) close $ \s -> do
        c <- openConn Responder 4095 s
        versionVerackPing c False
        sid <- sessionHex c
        peers <- peersWhere node (\a inbound -> not inbound && a == T.pack addr)
        map' transportOf peers `shouldReturn` [("v2", sid)]
      -- the node may have dropped the connection already, when ours closed
      _ <- try @RpcError (rpc node "disconnectnode" [String (T.pack addr)])
      return ()
    it "is answered in v1 by the node when we hang up as a node of the first transport would" $ \node -> do
      (meetAt, addr) <- listenForNode node 19001
      _ <- rpc node "addconnection" [String (T.pack addr), String "outbound-full-relay", Bool True]
      -- the node sends its key: a node of the first transport reads a
      -- header with the wrong magic and closes the connection
      first <- bracket (meet meetAt) close $ \s -> recvAtLeast s 64
      B.length first `shouldSatisfy` (>= 64)
      -- the node connects again, with the first transport
      bracket (meet meetAt) close $ \s -> do
        c <- openConn Responder 0 s
        let isV1Version bytes = B.take 16 bytes == B.take 16 (v1Header ourVersion)
        readUntil c 10000 (\_ b -> isV1Version b) `shouldReturn` True
        (transportInfo <$> readIORef c.transport) `shouldReturn` FallenBackToV1
      logged <- nodeLog node "retrying with v1 transport protocol"
      logged `shouldSatisfy` (not . null)
    it "closes on a v1 header of another network, where the machine says WrongNetwork" $ \node -> do
      let header = v1VersionHeader btc.magic
      closedByNode <- bracket (connectTo (peerAddress node)) close $ \s -> do
        sendAll s header
        recvUntilClosed s
      closedByNode `shouldBe` True
      logged <- eventually 50 (not . null <$> nodeLog node "V1 peer with wrong MessageStart")
      logged `shouldBe` True
      machine <- responderMachine
      (snd (receiveBytes header machine)).failure `shouldBe` Just (WrongNetwork btc.magic)
    it "closes on garbage without a terminator, where the machine says MissingTerminator" $ \node -> do
      key <- getEntropy 64
      let bytes = key <> B.replicate 4200 0x55
      closedByNode <- bracket (connectTo (peerAddress node)) close $ \s -> do
        sendAll s bytes
        recvUntilClosed s
      closedByNode `shouldBe` True
      logged <- eventually 50 (not . null <$> nodeLog node "missing garbage terminator")
      logged `shouldBe` True
      machine <- responderMachine
      (snd (receiveBytes bytes machine)).failure `shouldBe` Just MissingTerminator
    it "closes on a packet that does not authenticate" $ \node -> do
      closedByNode <- bracket (connectTo (peerAddress node)) close $ \s -> do
        c <- openConn Initiator 10 s
        sendMsg c ourVersion
        readUntil c 10000 (\m _ -> has isVersion m) `shouldReturn` True
        -- the next packet of our cipher, with the last byte of its tag
        -- changed
        t <- readIORef c.transport
        case sendMessage (MPing (Ping 1)) t of
          Left e -> fail (show e)
          Right (_, o) -> sendAll s (B.init o.send <> B.singleton (B.last o.send `xor` 1))
        recvUntilClosed s
      closedByNode `shouldBe` True
      logged <- eventually 50 (not . null <$> nodeLog node "packet decryption failure")
      logged `shouldBe` True
  aroundPeerNode ["-v2transport=0"] return $
    it "as initiator to a node of the first transport: closed before a byte, so try v1" $ \node ->
      bracket (connectTo (peerAddress node)) close $ \s -> do
        c <- openConn Initiator 100 s
        ok <- readUntil c 10000 (\_ _ -> False)
        ok `shouldBe` False
        (readIORef c.closed) `shouldReturn` True
        (shouldReconnectV1 <$> readIORef c.transport) `shouldReturn` True
  where
    map' f = mapM f

-- | The bytes of a message of the first transport.
v1Header :: Message -> ByteString
v1Header m = runPutS (putMessage net m)

-- | The header of a @version@ message of the first transport with a magic.
v1VersionHeader :: Word32 -> ByteString
v1VersionHeader magic = B.concat [be32, "version", B.replicate 5 0, B.pack [100, 0, 0, 0], B.replicate 4 0]
  where
    be32 = B.pack [fromIntegral (magic `shiftR` k) | k <- [24, 16, 8, 0]]

-- | A responding machine of regtest.
responderMachine :: IO Transport
responderMachine = do
  k <- fromJust . secKey <$> getEntropy 32
  ell <- ellSwiftCreateIO k
  either (fail . show) (return . fst) (newTransport (Config net Responder k ell "" [] 0))

-- | At least so many bytes, or all until the node closes.
recvAtLeast :: Socket -> Int -> IO ByteString
recvAtLeast s n = go B.empty
  where
    go acc
      | B.length acc >= n = return acc
      | otherwise =
          timeout 10000000 (try @IOException (recv s 65536)) >>= \case
            Just (Right chunk) | not (B.null chunk) -> go (acc <> chunk)
            _ -> return acc

-- | Read until the node closes the connection: 'True' if it did within ten
-- seconds.
recvUntilClosed :: Socket -> IO Bool
recvUntilClosed s = (== Just True) <$> timeout 10000000 go
  where
    go =
      try @IOException (recv s 65536) >>= \case
        Right chunk | not (B.null chunk) -> go
        _ -> return True
