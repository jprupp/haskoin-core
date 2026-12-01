{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

-- | A raw peer-to-peer connection to a node, for the tests that compare the
-- protocol machines of "Haskoin.Network.Protocol" with the nodes they
-- model: the bytes of the original framing (v1 transport) written and read
-- with the message codecs of the library, and nothing else. It keeps no
-- state of the protocol: a test says what to send, and reads what comes
-- back.
--
-- The connection is plain blocking IO on one socket, read with a deadline,
-- without a thread of its own: the tests send, then wait for what the node
-- answers, so nothing has to be read while they are not looking. A frame
-- that the library cannot parse is kept with its command and payload, so a
-- test sees every message the node sent, in order, and not only those the
-- library knows.
--
-- This module is part of the test suite only, not of the library.
module PeerWire
  ( -- * Connections
    Wire,
    wireNetwork,
    wireOf,
    connectWire,
    closeWire,

    -- * Sending
    sendMessage,
    sendBytes,
    frame,
    frameWith,
    encodeMessage,

    -- * Receiving
    Incoming (..),
    receive,
    receiveUntil,
    receiveQuiet,
  )
where

import Control.Exception (IOException, SomeException, try)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (getWord32le, runGetS)
import Data.Bytes.Put (putByteString, putWord32be, putWord32le, runPutS)
import Data.Bytes.Serial (serialize)
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.Word (Word32)
import Haskoin.Crypto.Hash (checkSum32)
import Haskoin.Network.Data (Network (..))
import Haskoin.Network.Message (Message, getMessage, putMessage)
import Network.Socket (Socket, close)
import Network.Socket.ByteString (recv, sendAll)
import System.Timeout (timeout)
import Test.Podman (Address, connectTo)

-- | One connection: its socket, its network, and the bytes read but not
-- yet taken as a frame.
data Wire = Wire
  { socket :: !Socket,
    network :: !Network,
    buffer :: !(IORef ByteString),
    eof :: !(IORef Bool)
  }

-- | The network whose magic and codecs the connection uses.
wireNetwork :: Wire -> Network
wireNetwork w = w.network

-- | A connection over a socket that is already open, such as one that a
-- listener accepted.
wireOf :: Network -> Socket -> IO Wire
wireOf net s = Wire s net <$> newIORef B.empty <*> newIORef False

-- | Open a connection to an address of a node.
connectWire :: Network -> Address -> IO Wire
connectWire net a = connectTo a >>= wireOf net

-- | Close a connection. Closing twice is harmless.
closeWire :: Wire -> IO ()
closeWire w = () <$ try @SomeException (close w.socket)

-- | The bytes of a message of the network, as the library writes them.
encodeMessage :: Network -> Message -> ByteString
encodeMessage net m = runPutS (putMessage net m)

-- | Send a message.
sendMessage :: Wire -> Message -> IO ()
sendMessage w m = sendBytes w (encodeMessage w.network m)

-- | Send bytes as they are: a frame built by hand, or a part of one.
sendBytes :: Wire -> ByteString -> IO ()
sendBytes w bs = () <$ try @SomeException (sendAll w.socket bs)

-- | A frame of a command and a payload, with the magic of the network and
-- a good checksum: for a payload that the library would not write.
frame :: Network -> ByteString -> ByteString -> ByteString
frame net cmd payload =
  frameWith net.magic cmd (fromIntegral (B.length payload)) (checksumOf payload) payload

-- | A frame with every field of its header given: the magic, the command
-- (padded with zeros to twelve bytes), the declared length and the
-- checksum.
frameWith :: Word32 -> ByteString -> Word32 -> Word32 -> ByteString -> ByteString
frameWith magic cmd len chk payload =
  runPutS $ do
    putWord32be magic
    putByteString (B.take 12 (cmd <> B.replicate 12 0))
    putWord32le len
    putWord32le chk
    putByteString payload

-- | The checksum of a payload as the header carries it.
checksumOf :: ByteString -> Word32
checksumOf payload =
  either (const 0) id (runGetS getWord32le (runPutS (serialize (checkSum32 payload))))

-- | What came from the node: a message, a frame the library does not
-- parse (its command and payload), or the end of the connection.
data Incoming
  = Got !Message
  | Unparsed !ByteString !ByteString
  | Closed
  deriving (Eq, Show)

-- | The next thing that comes, waiting at most so many milliseconds.
-- 'Nothing' if nothing came in time. Once the node has closed the
-- connection, every call gives 'Closed'.
receive :: Wire -> Int -> IO (Maybe Incoming)
receive w ms = do
  done <- readIORef w.eof
  if done
    then return (Just Closed)
    else timeout (ms * 1000) loop
  where
    loop = do
      buf <- readIORef w.buffer
      case split buf of
        Just (f, rest) -> do
          writeIORef w.buffer rest
          return f
        Nothing -> do
          r <- try @IOException (recv w.socket 65536)
          case r of
            Right chunk | not (B.null chunk) -> writeIORef w.buffer (buf <> chunk) >> loop
            _ -> writeIORef w.eof True >> return Closed
    split buf
      | B.length buf < 24 = Nothing
      | otherwise =
          let len = either (const 0) fromIntegral (runGetS getWord32le (B.take 4 (B.drop 16 buf)))
              total = 24 + len
           in if B.length buf < total
                then Nothing
                else
                  let (bytes, rest) = B.splitAt total buf
                   in Just (parse bytes, rest)
    parse bytes = case runGetS (getMessage w.network) bytes of
      Right m -> Got m
      Left _ ->
        let cmd = B.takeWhile (/= 0) (B.take 12 (B.drop 4 bytes))
         in Unparsed cmd (B.drop 24 bytes)

-- | Everything that comes until a test of it holds, or until the deadline
-- in milliseconds: what came, and whether the test held. 'Closed' ends the
-- wait.
receiveUntil :: Wire -> Int -> (Incoming -> Bool) -> IO ([Incoming], Bool)
receiveUntil w ms done = go ms []
  where
    go left acc
      | left <= 0 = return (reverse acc, False)
      | otherwise = do
          r <- receive w (min left 100)
          case r of
            Nothing -> go (left - 100) acc
            Just i
              | done i -> return (reverse (i : acc), True)
              | i == Closed -> return (reverse (i : acc), False)
              | otherwise -> go left (i : acc)

-- | Everything that comes until the connection has been quiet for so many
-- milliseconds, or the node closed it.
receiveQuiet :: Wire -> Int -> IO [Incoming]
receiveQuiet w ms = go []
  where
    go acc =
      receive w ms >>= \case
        Nothing -> return (reverse acc)
        Just Closed -> return (reverse (Closed : acc))
        Just i -> go (i : acc)
