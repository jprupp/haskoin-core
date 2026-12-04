{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Bitcoind.Rpc.Http
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The HTTP that carries the JSON-RPC of a node: one request of HTTP\/1.0 on
-- a connection of its own, and the answer read until the node closes the
-- connection. Pure: the bytes of a request, and the reading of the bytes of
-- an answer. "Haskoin.Bitcoind.Rpc" sends and receives them.
--
-- = Why HTTP\/1.0 written here
--
-- The RPC needs one thing of HTTP: a body sent, a status and a body back.
-- Both nodes answer a request of HTTP\/1.0 that does not ask to keep the
-- connection with the whole body and then close the connection, with no
-- @Content-Length@ and no chunks: the end of the connection is the end of
-- the body. That was seen on both nodes, and is written in Bitcoin Core's
-- @HTTPRequest::WriteReply@ (@src\/httpserver.cpp@), which follows
-- libevent, the server of Bitcoin Cash Node. So the whole of the protocol is
-- a few lines, which need no HTTP library, work the same over TCP and a
-- Unix socket, and leave nothing to configure.
--
-- A connection for each request also avoids a trap of kept connections:
-- Bitcoin Cash Node waits, when it stops, until each kept connection has
-- been idle for its @-rpcservertimeout@ (30 s by default), and a request
-- sent on a connection that the node has just closed fails for no fault of
-- the request. The price is a connection for each request, a fraction of a
-- millisecond on the same machine; many calls share one request in a batch
-- ("Haskoin.Bitcoind.Rpc.Protocol").
--
-- An answer with @Content-Length@ (a proxy may add one) must have that many
-- bytes, and one with @Transfer-Encoding@ is refused, since a server must
-- not send it to HTTP\/1.0. No size is imposed on an answer: a block of
-- Bitcoin Cash can be tens of megabytes, twice that in hexadecimal, and the
-- node is trusted.
module Haskoin.Bitcoind.Rpc.Http
  ( -- * Requests
    httpRequest,

    -- * Answers
    HttpAnswer (..),
    parseHttpAnswer,
  )
where

import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Char (isDigit, isSpace, toLower)
import Data.Text (Text)
import Data.Text qualified as T
import Text.Read (readMaybe)

-- | The bytes of a request of HTTP\/1.0 that posts a body of JSON to the
-- root of a node: given the host to name (any name serves a node, which
-- does not read it), the value of the header @Authorization@, and the
-- body. The connection is closed by the node after its answer.
httpRequest :: ByteString -> ByteString -> ByteString -> ByteString
httpRequest host authorization payload =
  B.concat
    [ "POST / HTTP/1.0\r\n",
      "Host: " <> host <> "\r\n",
      "Authorization: " <> authorization <> "\r\n",
      "Content-Type: application/json\r\n",
      "Content-Length: " <> C.pack (show (B.length payload)) <> "\r\n",
      "\r\n",
      payload
    ]

-- | An answer of HTTP: its status and its body.
data HttpAnswer = HttpAnswer
  { status :: !Int,
    body :: !ByteString
  }
  deriving (Eq, Show)

-- | Read all the bytes that came on a connection as one answer of HTTP, or
-- say why they are not one.
parseHttpAnswer :: ByteString -> Either Text HttpAnswer
parseHttpAnswer bytes = do
  let (head', rest) = B.breakSubstring "\r\n\r\n" bytes
  if B.null rest
    then Left "the answer ends before its headers do"
    else Right ()
  let content = B.drop 4 rest
  (statusLine, headerLines) <- case C.lines (C.filter (/= '\r') head') of
    [] -> Left "the answer is empty"
    l : ls -> Right (l, ls)
  code <- case C.words statusLine of
    version : number : _
      | "HTTP/1." `B.isPrefixOf` version,
        C.all isDigit number,
        Just n <- readMaybe (C.unpack number) ->
          Right n
    _ -> Left ("not a status line of HTTP: " <> shown statusLine)
  let headers = map header headerLines
  case lookup "transfer-encoding" headers of
    Just v -> Left ("the answer has the encoding " <> shown v <> ", which HTTP/1.0 does not allow")
    Nothing -> Right ()
  case lookup "content-length" headers of
    Nothing -> Right ()
    Just v -> case readMaybe (C.unpack v) of
      Just n
        | n == B.length content -> Right ()
        | otherwise ->
            Left
              ( T.unwords
                  [ "the answer says it has",
                    T.pack (show n),
                    "bytes and has",
                    T.pack (show (B.length content))
                  ]
              )
      Nothing -> Left ("a Content-Length that is not a number: " <> shown v)
  Right HttpAnswer {status = code, body = content}
  where
    header line =
      let (name, value) = C.break (== ':') line
       in (C.map toLower (C.strip name), C.dropWhile isSpace (B.drop 1 value))
    shown = T.pack . show . B.take 80
