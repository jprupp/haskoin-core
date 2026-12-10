{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : RpcHttp
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The HTTP that carries the JSON-RPC of a node: one request of HTTP\/1.1
-- that asks the node to close the connection after its answer
-- (@Connection: close@), and the answer read by its @Content-Length@, so
-- that it is complete as soon as its last byte has arrived.
-- The helpers of the nodes in Podman ("BitcoinCore", "BitcoinCashNode")
-- send the request and give 'readAnswer' the bytes of the connection as
-- they come: the raw HTTP of the nodes, under the control of the tests.
-- It was the library's own HTTP until "Haskoin.Bitcoind.Rpc" moved onto
-- warpy, which reads answers the same way (by their length, a connection
-- for each call); what it found of the nodes, below, is why warpy is set
-- so.
--
-- = What the nodes send
--
-- To HTTP\/1.1, both nodes give every answer that has a body a
-- @Content-Length@, and never chunks:
--
-- * Bitcoin Core 32.1 has its own server: @HTTPRequest::WriteReply@
--   (@src\/httpserver.cpp@) adds @Content-Length@ to every answer of
--   HTTP\/1.1 that needs a body ("HTTP\/1.1 connections are kept alive by
--   default and always require Content-Length"), and answers
--   @Connection: close@ with the same. It reads chunks in requests only.
-- * Bitcoin Cash Node 29.2.0 answers with @evhttp_send_reply@ of libevent
--   2.1.12 (@HTTPRequest::WriteReply@ of its @src\/httpserver.cpp@), never
--   with @evhttp_send_reply_start@, the only path of libevent that sends
--   chunks; @evhttp_make_header_response@ (@http.c@ of libevent) adds
--   @Content-Length@ to every answer of HTTP\/1.1 that needs a body.
--
-- The errors take the same path as the results: a 401 and a 403 with an
-- empty body and @Content-Length: 0@, a 404 or a 500 with the error of
-- JSON-RPC in its body, the answer of a node that warms up. An answer
-- with no body (a status of 1xx, 204 or 304) is complete after its
-- headers. An answer with a body and neither @Content-Length@ nor
-- @Transfer-Encoding@, which HTTP allows and neither node sends to
-- HTTP\/1.1, ends with the connection. An answer in chunks, which neither
-- node sends, is refused with an error that says so. A connection that
-- ends before the bytes of the @Content-Length@ have come is an answer cut
-- short, as by a node that died: the node may have run the call.
--
-- = Why not HTTP\/1.0, and why one connection for each call
--
-- To HTTP\/1.0 both nodes send no @Content-Length@, and the end of the
-- connection is then the only end of the answer. Bitcoin Core closes a
-- connection on the next turn of its loop of sockets, which waits up to
-- 50 ms (@SELECT_TIMEOUT@ of its @src\/httpserver.cpp@): every call cost
-- 50.4 to 50.7 ms, some twenty calls a second, where the same call read by
-- its length takes about half a millisecond, relay included (the cost
-- spec of @test\/Haskoin\/Bitcoind\/NodeClients.hs@). Bitcoin Cash Node
-- closed at once.
--
-- A connection kept for many calls would save the connection, but
-- Bitcoin Cash Node, when it stops, waits until every connection has
-- closed (@StopHTTPServer@: "after this and all connections are closed the
-- event loop will quit"), and closes an idle one only after its
-- @-rpcservertimeout@, 30 s by default (@DEFAULT_HTTP_SERVER_TIMEOUT@ of
-- its @src\/httpserver.h@, given to @evhttp_set_timeout@). A request sent on
-- a connection that the node has just closed also fails for no fault of
-- its own. So each call has its own connection, which costs some tenths of
-- a millisecond on the same machine; many calls share one request in a
-- batch ("Haskoin.Bitcoind.Rpc.Protocol").
--
-- No size is imposed on an answer: a block of Bitcoin Cash can be tens of
-- megabytes, twice that in hexadecimal, and the node is trusted.
module RpcHttp
  ( -- * Requests
    httpRequest,

    -- * Answers
    HttpAnswer (..),
    Framing (..),
    HttpHead (..),
    parseHead,
    AnswerFailure (..),
    readAnswer,
    parseHttpAnswer,
  )
where

import Control.Monad.ST (runST)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Char (isDigit, toLower)
import Data.STRef (newSTRef, readSTRef, writeSTRef)
import Data.Text (Text)
import Data.Text qualified as T
import Text.Read (readMaybe)

-- | The bytes of a request of HTTP\/1.1 that posts a body of JSON to the
-- root of a node and asks it to close the connection after its answer:
-- given the host to name (any name serves a node, which does not read it),
-- the value of the header @Authorization@, and the body.
httpRequest :: ByteString -> ByteString -> ByteString -> ByteString
httpRequest host authorization payload =
  B.concat
    [ "POST / HTTP/1.1\r\n",
      "Host: " <> host <> "\r\n",
      "Connection: close\r\n",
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

-- | Where the body of an answer ends.
data Framing
  = -- | after so many bytes (@Content-Length@), as both nodes send to
    -- HTTP\/1.1
    ContentLength !Int
  | -- | there is no body: a status of 1xx, 204 or 304
    NoBody
  | -- | at the end of the connection: neither @Content-Length@ nor
    -- @Transfer-Encoding@, as both nodes send to HTTP\/1.0
    UntilClose
  deriving (Eq, Show)

-- | The status line and the headers of an answer, read.
data HttpHead = HttpHead
  { status :: !Int,
    framing :: !Framing
  }
  deriving (Eq, Show)

-- | Read the head of an answer, the bytes before the empty line that ends
-- it, or say why it cannot be read: a status line that is not one of
-- HTTP\/1, a @Content-Length@ that is not a number or has two values, or a
-- @Transfer-Encoding@, which neither node sends.
parseHead :: ByteString -> Either Text HttpHead
parseHead head' = do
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
      values name = [v | (k, v) <- headers, k == name]
  case values "transfer-encoding" of
    [] -> Right ()
    v : _ -> Left ("the answer has the encoding " <> shown v <> ", which neither node sends")
  framing <- case (noBody code, values "content-length") of
    (True, _) -> Right NoBody
    (False, []) -> Right UntilClose
    (False, v : vs)
      | any (/= v) vs -> Left "the answer has two values of Content-Length"
      | C.all isDigit v, Just n <- readMaybe (C.unpack v) -> Right (ContentLength n)
      | otherwise -> Left ("a Content-Length that is not a number: " <> shown v)
  Right HttpHead {status = code, framing}
  where
    header line =
      let (name, value) = C.break (== ':') line
       in (C.map toLower (C.strip name), C.strip (B.drop 1 value))
    noBody code = code < 200 || code == 204 || code == 304

shown :: ByteString -> Text
shown = T.pack . show . B.take 80

-- | Why no whole answer was read.
data AnswerFailure
  = -- | the connection ended before the answer did, with what was missing:
    -- the node may have run the call
    AnswerCut !Text
  | -- | the bytes are not an answer of HTTP that this module reads
    AnswerBad !Text
  deriving (Eq, Show)

-- | Read an answer from an action that gives the next bytes of the
-- connection, and empty bytes at its end. The answer is complete when the
-- bytes of its @Content-Length@ have come, whatever the node does with the
-- connection after; nothing past them is asked for.
readAnswer :: (Monad m) => m ByteString -> m (Either AnswerFailure HttpAnswer)
readAnswer next = headPart B.empty
  where
    headPart got = case B.breakSubstring "\r\n\r\n" got of
      (h, rest)
        | not (B.null rest) -> case parseHead h of
            Left why -> return (Left (AnswerBad why))
            Right hd -> bodyPart hd (B.drop 4 rest)
        | otherwise ->
            next >>= \chunk ->
              if B.null chunk
                then return (Left (AnswerCut (if B.null got then "no answer" else "the answer ends in its headers")))
                else headPart (got <> chunk)
    bodyPart HttpHead {status, framing} first = case framing of
      NoBody -> return (Right HttpAnswer {status, body = B.empty})
      UntilClose -> do
        rest <- untilEnd [first]
        return (Right HttpAnswer {status, body = rest})
      ContentLength n -> counted status n [first] (B.length first)
    counted status n got have
      | have >= n = return (Right HttpAnswer {status, body = B.take n (B.concat (reverse got))})
      | otherwise =
          next >>= \chunk ->
            if B.null chunk
              then
                return . Left . AnswerCut . T.unwords $
                  ["the answer has", T.pack (show have), "of the", T.pack (show n), "bytes that it announced"]
              else counted status n (chunk : got) (have + B.length chunk)
    untilEnd got =
      next >>= \chunk ->
        if B.null chunk then return (B.concat (reverse got)) else untilEnd (chunk : got)

-- | Read an answer from the pieces in which its bytes came, the connection
-- ending after the last, as 'readAnswer' reads them from a connection: for
-- bytes recorded.
parseHttpAnswer :: [ByteString] -> Either AnswerFailure HttpAnswer
parseHttpAnswer pieces = runST $ do
  left <- newSTRef (filter (not . B.null) pieces)
  let next =
        readSTRef left >>= \case
          [] -> return B.empty
          p : ps -> writeSTRef left ps >> return p
  readAnswer next
