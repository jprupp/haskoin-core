{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

-- | Servers for the specs of the clients of a node, which
-- play the node's side from a script: an HTTP server that answers each
-- request with bytes of its choice, and a ZeroMQ publisher that greets,
-- takes the subscriptions and sends messages. They check the clients'
-- side of the conversation without a node, in milliseconds; the specs that
-- run the nodes ("Nodes") check the nodes' side. The HTTP servers listen on
-- a TCP port of the loopback interface (the RPC is TCP only), the publishers
-- on a Unix socket.
module Haskoin.Bitcoind.FakeServer
  ( withSocketFolder,
    withHttpServer,
    withHttpServerHolding,
    closedPort,
    withPublisher,
    withBusyPublisher,
    Publisher (..),
  )
where

import Control.Concurrent (forkIO, killThread)
import Control.Concurrent.MVar (MVar, newEmptyMVar, putMVar, readMVar, tryPutMVar)
import Control.Exception (IOException, bracket, finally, try)
import Control.Monad (forever, replicateM)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Haskoin.Bitcoind.Endpoint (receiveExactly)
import Haskoin.Bitcoind.Zmq.Wire (Command (..), Frame (..), encodeCommand, encodeFrame, greeting)
import Network.Socket
import Network.Socket.ByteString (recv, sendAll)
import System.Directory (createDirectory, getTemporaryDirectory, removeDirectoryRecursive)
import System.FilePath ((</>))
import System.IO.Error (isAlreadyExistsError)

-- | A new folder of the temporary folder, removed after the action. The
-- first free name is taken: 'createDirectory' fails on a name that exists,
-- so test processes that run at once never share a folder.
withSocketFolder :: (FilePath -> IO a) -> IO a
withSocketFolder act = do
  tmp <- getTemporaryDirectory
  bracket (fresh tmp (0 :: Int)) removeDirectoryRecursive act
  where
    fresh tmp n = do
      let dir = tmp </> ("haskoin-bitcoind-" <> show n)
      try (createDirectory dir) >>= \case
        Right () -> return dir
        Left e
          | isAlreadyExistsError e -> fresh tmp (n + 1)
          | otherwise -> ioError e

-- | A listening TCP socket on a port of the loopback interface that the
-- system picks, served by a thread for the action, which gets the port.
servingTcp :: (Socket -> IO ()) -> (Int -> IO a) -> IO a
servingTcp serve act =
  bracket (socket AF_INET Stream defaultProtocol) close $ \listener -> do
    bind listener (SockAddrInet 0 (tupleToHostAddress (127, 0, 0, 1)))
    listen listener 8
    port <- socketPort listener
    t <- forkIO . forever $ do
      (conn, _) <- accept listener
      serve conn `finally` close conn
    act (fromIntegral port) `finally` killThread t

-- | A port of the loopback interface where nothing listens: the system
-- hands it out, and it is closed again.
closedPort :: IO Int
closedPort =
  bracket (socket AF_INET Stream defaultProtocol) close $ \s -> do
    bind s (SockAddrInet 0 (tupleToHostAddress (127, 0, 0, 1)))
    fromIntegral <$> socketPort s

-- | A listening socket at a path, served by a thread for the action.
serving :: FilePath -> (Socket -> IO ()) -> IO a -> IO a
serving path serve act =
  bracket (socket AF_UNIX Stream defaultProtocol) close $ \listener -> do
    bind listener (SockAddrUnix path)
    listen listener 8
    t <- forkIO . forever $ do
      (conn, _) <- accept listener
      serve conn `finally` close conn
    act `finally` killThread t

-- | An HTTP server on a TCP port of the loopback interface: each request,
-- read whole by its @Content-Length@, is given to a function, whose bytes
-- are sent back before the connection is closed. The action gets the port.
withHttpServer :: (ByteString -> IO ByteString) -> (Int -> IO a) -> IO a
withHttpServer answer act =
  servingTcp (\conn -> readRequest conn B.empty >>= answer >>= sendAll conn) act
  where
    readRequest conn got = do
      let (headers, rest) = B.breakSubstring "\r\n\r\n" got
      case (B.null rest, contentLength headers) of
        (False, Just n) | B.length rest - 4 >= n -> return got
        _ ->
          recv conn 65536 >>= \case
            chunk
              | B.null chunk -> return got
              | otherwise -> readRequest conn (got <> chunk)
    contentLength headers =
      case [C.drop 15 l | l <- C.lines (C.filter (/= '\r') headers), "Content-Length:" `B.isPrefixOf` l] of
        [v] -> fst <$> C.readInt (C.dropWhile (== ' ') v)
        _ -> Nothing

-- | An HTTP server on a TCP port of the loopback interface that sends the
-- same answer to every request and then keeps the connection open until the
-- client closes it: a client that waits for the end of the connection to
-- end the answer waits for ever.
withHttpServerHolding :: ByteString -> (Int -> IO a) -> IO a
withHttpServerHolding answer act =
  servingTcp (\conn -> sendAll conn answer >> drain conn) act
  where
    drain conn = recv conn 65536 >>= \chunk -> if B.null chunk then return () else drain conn

-- | What a scripted publisher saw, and what it does.
data Publisher = Publisher
  { -- | how many subscriptions to read before the script runs
    subscriptions :: !Int,
    -- | the socket type that it says in its READY
    socketType :: !ByteString,
    -- | the frames that it sends after the subscriptions, as bytes, before
    -- it closes the connection
    script :: ![ByteString]
  }

-- | A ZeroMQ publisher at a socket of a new folder, which serves each
-- connection with a script, and gives the action the path and an action
-- that waits for the subscriptions of the first connection.
withPublisher :: Publisher -> (FilePath -> IO [ByteString] -> IO a) -> IO a
withPublisher p act = withSocketFolder $ \dir -> do
  let path = dir </> "zmq.sock"
  subs <- newEmptyMVar
  serving path (publish p subs) (act path (readMVar subs))

-- | A ZeroMQ publisher at a socket of a new folder whose listener is busy:
-- its backlog is 1 and its queue is full, and it accepts nothing until the
-- action given to the test is run. The test gets the path and that action.
-- A connection tried before then finds no room: a socket of the package
-- network, non-blocking, fails at once with EAGAIN on Linux, where a
-- blocking one waits in the kernel until the publisher accepts.
withBusyPublisher :: Publisher -> (FilePath -> IO () -> IO a) -> IO a
withBusyPublisher p act = withSocketFolder $ \dir -> do
  let path = dir </> "zmq.sock"
  subs <- newEmptyMVar
  go <- newEmptyMVar
  bracket (socket AF_UNIX Stream defaultProtocol) close $ \listener -> do
    bind listener (SockAddrUnix path)
    listen listener 1
    -- fill the queue with connections that say nothing: the first that
    -- finds no room ends the loop
    fillers <- fill path []
    let accepting = mapM_ close fillers >> putMVar go ()
        -- the fillers, closed, are accepted first and fail at once
        serveOne = do
          (conn, _) <- accept listener
          _ <- try @IOException (publish p subs conn) `finally` close conn
          return ()
    t <- forkIO (readMVar go >> forever serveOne)
    act path accepting `finally` (killThread t >> mapM_ close fillers)
  where
    fill path held = do
      filler <- socket AF_UNIX Stream defaultProtocol
      try @IOException (connect filler (SockAddrUnix path)) >>= \case
        Right () -> fill path (filler : held)
        Left _ -> close filler >> return held

-- | Serve a connection as a publisher: the greeting, the READY, the
-- subscriptions (the first connection's are put in the variable), then the
-- script.
publish :: Publisher -> MVar [ByteString] -> Socket -> IO ()
publish p subs conn = do
  sendAll conn greeting
  _ <- receiveExactly conn 64
  -- the READY of the subscriber: a command frame of a short size
  _ <- readShortFrame conn
  sendAll conn (encodeFrame (Frame True False (encodeCommand (Command "READY" [("Socket-Type", p.socketType)]))))
  got <- replicateM p.subscriptions (readShortFrame conn)
  _ <- tryPutMVar subs got
  mapM_ (sendAll conn) p.script
  where
    readShortFrame c = do
      header <- receiveExactly c 2
      case header of
        Just h ->
          receiveExactly c (fromIntegral (B.index h 1))
            >>= maybe (fail "the client cut a frame short") return
        Nothing -> fail "the client cut a frame short"
