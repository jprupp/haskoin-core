{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}

-- |
-- Module      : Haskoin.Bitcoind.Endpoint
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Where a full node answers: a TCP host and port, or a Unix socket, and the
-- connection to it that the ZeroMQ subscriber ("Haskoin.Bitcoind.Zmq")
-- opens. The JSON-RPC client ("Haskoin.Bitcoind.Rpc") is told where the
-- node is by an endpoint, and connects through warpy, which sets the same
-- keepalive. The RPC client takes TCP endpoints only; a Unix socket is for
-- ZeroMQ.
--
-- = Why both kinds
--
-- A node that runs next to its user, in a container of the same machine, is
-- best reached through a Unix socket: no port is open to the network, and
-- the permissions of the file say who may connect. A node elsewhere is
-- reached over TCP. Neither Bitcoin Core 32.1 nor Bitcoin Cash Node 29.2
-- serves its JSON-RPC on a Unix socket (both refuse @-rpcbind=unix:…@), so
-- the RPC is reached over TCP only. Both publish ZeroMQ on a Unix socket
-- themselves.
--
-- = A connection that dies without closing
--
-- A node on another machine can vanish without closing its connections: a
-- power cut, a cable, a firewall that forgets the connection. Nothing then
-- arrives, and nothing says that nothing will. This module asks the kernel
-- to probe every TCP connection that it opens (@SO_KEEPALIVE@), with the
-- kernel's own timing: on Linux @net.ipv4.tcp_keepalive_time@ (7200 s by
-- default), @tcp_keepalive_intvl@ (75 s) and @tcp_keepalive_probes@ (9), so
-- a dead connection fails some two hours and eleven minutes after it last
-- carried a byte, and an operator who wants it sooner sets those values
-- for the machine. That is what Bitcoin Core does on its side of the
-- ZeroMQ socket (@ZMQ_TCP_KEEPALIVE@ set to 1 in
-- @src\/zmq\/zmqpublishnotifier.cpp@, with the kernel's timing); the
-- clients add no timer of their own. A Unix socket needs no probe: its
-- other end is on the same machine, and the kernel closes it when the
-- process that held it ends.
--
-- = A node that is busy
--
-- A node whose listener on a Unix socket has its queue of waiting
-- connections full (a burst of connections, a node slow to accept) does not
-- refuse a new one: a blocking @connect@ waits in the kernel until the node
-- accepts. The sockets of the package network are non-blocking, and on
-- Linux their @connect@ to such a listener fails at once with EAGAIN, which
-- would end a subscriber's session for a moment's load. So a Unix socket is
-- connected with warpy's 'Warpy.Client.openUnix', which waits as a blocking
-- socket does, and which an asynchronous exception (a 'System.Timeout.timeout',
-- a cancellation) ends. It needs the threaded runtime: without it, or off
-- Linux, a busy listener fails the connection at once.
module Haskoin.Bitcoind.Endpoint
  ( -- * Where a node answers
    Endpoint (..),
    describeEndpoint,

    -- * Connections
    connectEndpoint,
    receiveExactly,
  )
where

import Control.Exception (IOException, bracketOnError, catch, throwIO, try)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Text qualified as T
import Network.Socket
  ( AddrInfo (..),
    Socket,
    SocketOption (KeepAlive),
    SocketType (Stream),
    close,
    connect,
    defaultHints,
    getAddrInfo,
    setSocketOption,
    socket,
  )
import Network.Socket.ByteString (recv)
import Warpy.Client (CannotConnect (..), openUnix)

-- | Where a node answers.
data Endpoint
  = -- | a host, by name or address, and a TCP port. An IPv6 address is
    -- given without brackets.
    TcpEndpoint !String !Int
  | -- | the path of a Unix socket
    UnixEndpoint !FilePath
  deriving (Eq, Ord, Show)

-- | An endpoint as a person reads it in a log: @host:port@, @[v6]:port@ or
-- @unix:PATH@. It holds no credentials, since an endpoint has none.
describeEndpoint :: Endpoint -> String
describeEndpoint = \case
  TcpEndpoint host port
    | ':' `elem` host -> "[" <> host <> "]:" <> show port
    | otherwise -> host <> ":" <> show port
  UnixEndpoint path -> "unix:" <> path

-- | A connection to an endpoint, with the kernel's keepalive probes on a
-- TCP connection (see the head of the module). The first address that a
-- name resolves to that accepts the connection is used. A Unix socket whose
-- listener is busy is waited for, not refused (see the head of the module).
-- It throws an 'IOError' when no connection can be made, with the words of
-- the system; the subscriber turns that into a value of its own type of
-- errors.
connectEndpoint :: Endpoint -> IO Socket
connectEndpoint = \case
  UnixEndpoint path ->
    openUnix path `catch` \(CannotConnect why) -> ioError (userError (T.unpack why))
  TcpEndpoint host port -> do
    found <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just host) (Just (show port))
    tryEach found
  where
    tryEach = \case
      [] -> throwIO (userError "the host has no address")
      [info] -> open info
      info : more -> either (const (tryEach more)) return =<< tryIO (open info)
    open :: AddrInfo -> IO Socket
    open info =
      bracketOnError (socket info.addrFamily info.addrSocketType info.addrProtocol) close $ \sock -> do
        setSocketOption sock KeepAlive 1
        connect sock info.addrAddress
        return sock

-- | An action, or the 'IOException' that it threw.
tryIO :: IO a -> IO (Either IOException a)
tryIO = try

-- | So many bytes of a connection, or 'Nothing' when it ends before them.
receiveExactly :: Socket -> Int -> IO (Maybe ByteString)
receiveExactly sock = go []
  where
    go got n
      | n <= 0 = return (Just (B.concat (reverse got)))
      | otherwise = do
          chunk <- recv sock (min n 65536)
          if B.null chunk
            then return Nothing
            else go (chunk : got) (n - B.length chunk)
