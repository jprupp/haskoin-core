{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Bitcoind.Zmq.Wire
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The bytes of ZMTP 3.0 (<https://rfc.zeromq.org/spec/23/>) that a
-- subscriber exchanges with the publisher of a node, pure: the greeting,
-- the commands, the frames, the subscriptions, and the messages of the
-- node. "Haskoin.Bitcoind.Zmq" sends and reads them on a socket.
--
-- = The conversation
--
-- > subscriber                         node (PUB)
-- > greeting, 64 bytes      ---->
-- >                         <----      greeting, 64 bytes
-- > READY, Socket-Type SUB  ---->
-- >                         <----      READY, Socket-Type PUB
-- > a subscription a topic  ---->
-- >                         <----      messages of the topics, for ever
--
-- The greeting says version 3.0 and the mechanism @NULL@, with no
-- security, which is what both nodes speak; a node never asks for more.
-- A subscription in ZMTP 3.0 is a message whose first byte is 1, followed
-- by a prefix of the topics wanted; a topic is given whole here. Saying
-- 3.0 rather than 3.1 keeps the subscriptions in that form, which every
-- libzmq since 4.0 takes.
--
-- A frame is a byte of flags (1: more frames of the message follow; 2:
-- the size takes eight bytes; 4: a command), the size in one byte or in
-- eight, most significant first, and the body. A message of the node is
-- three frames: its topic, its body, and four bytes that count the
-- messages of that topic, least significant first.
module Haskoin.Bitcoind.Zmq.Wire
  ( -- * Greeting
    greeting,
    checkGreeting,

    -- * Frames
    Frame (..),
    encodeFrame,
    decodeFrame,
    FrameHead (..),
    frameHead,

    -- * Commands
    readyCommand,
    Command (..),
    encodeCommand,
    decodeCommand,

    -- * Messages
    subscription,
    NodeMessage (..),
    nodeMessage,
  )
where

import Data.Bits (shiftL, shiftR, testBit, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeLatin1)
import Data.Word (Word32, Word64, Word8)

-- | The greeting of the subscriber: the signature, version 3.0, the
-- mechanism @NULL@ in twenty bytes, not a server, and thirty-one bytes of
-- padding.
greeting :: ByteString
greeting =
  B.concat
    [ B.pack [0xff, 0, 0, 0, 0, 0, 0, 0, 1, 0x7f],
      B.pack [3, 0],
      "NULL" <> B.replicate 16 0,
      B.singleton 0,
      B.replicate 31 0
    ]

-- | Whether the 64 bytes of a greeting are those of a peer that speaks ZMTP
-- 3 or later with the mechanism @NULL@, or why not.
checkGreeting :: ByteString -> Either Text ()
checkGreeting g
  | B.length g /= 64 = Left "a greeting that is not of 64 bytes"
  | B.index g 0 /= 0xff || B.index g 9 /= 0x7f = Left "the greeting is not one of ZMTP"
  | B.index g 10 < 3 = Left ("ZMTP " <> T.pack (show (B.index g 10)) <> ", older than 3")
  | mechanism /= "NULL" = Left ("the peer asks for the security mechanism " <> decodeLatin1 mechanism)
  | otherwise = Right ()
  where
    mechanism = B.takeWhile (/= 0) (B.take 20 (B.drop 12 g))

-- | A frame: whether it is a command, whether more frames of its message
-- follow, and its body.
data Frame = Frame
  { command :: !Bool,
    more :: !Bool,
    body :: !ByteString
  }
  deriving (Eq, Show)

-- | The bytes of a frame, its size in one byte when it is short.
encodeFrame :: Frame -> ByteString
encodeFrame f
  | n < 256 = B.concat [B.singleton flags, B.singleton (fromIntegral n), f.body]
  | otherwise = B.concat [B.singleton (flags .|. 2), word64 (fromIntegral n), f.body]
  where
    n = B.length f.body
    flags = (if f.command then 4 else 0) .|. (if f.more then 1 else 0)
    word64 :: Word64 -> ByteString
    word64 w = B.pack [fromIntegral (w `shiftR` s) | s <- [56, 48, 40, 32, 24, 16, 8, 0]]

-- | What the flags of a frame say: whether it is a command, whether more
-- frames follow, and how many bytes its size takes, one or eight.
data FrameHead = FrameHead
  { command :: !Bool,
    more :: !Bool,
    sizeBytes :: !Int
  }
  deriving (Eq, Show)

-- | The meaning of the byte of flags of a frame, or why it has none: the
-- bits above the third are reserved and must be zero.
frameHead :: Word8 -> Either Text FrameHead
frameHead flags
  | flags > 7 = Left ("a frame with the reserved flags " <> T.pack (show flags))
  | otherwise =
      Right
        FrameHead
          { command = testBit flags 2,
            more = testBit flags 0,
            sizeBytes = if testBit flags 1 then 8 else 1
          }

-- | The frame at the front of some bytes, and the bytes after it;
-- 'Nothing' when the bytes end before the frame does. A size that does not
-- fit in an 'Int' is refused.
decodeFrame :: ByteString -> Either Text (Maybe (Frame, ByteString))
decodeFrame bytes = case B.uncons bytes of
  Nothing -> Right Nothing
  Just (flags, rest) -> do
    h <- frameHead flags
    if B.length rest < h.sizeBytes
      then Right Nothing
      else do
        let size = bigEndian (B.take h.sizeBytes rest)
            after = B.drop h.sizeBytes rest
        n <-
          if size > fromIntegral (maxBound :: Int)
            then Left ("a frame of " <> T.pack (show size) <> " bytes")
            else Right (fromIntegral size)
        if B.length after < n
          then Right Nothing
          else Right (Just (Frame {command = h.command, more = h.more, body = B.take n after}, B.drop n after))
  where
    bigEndian = B.foldl' (\acc w -> acc `shiftL` 8 .|. fromIntegral w) (0 :: Word64)

-- | A command: its name and its properties, each a name and a value.
data Command = Command
  { name :: !ByteString,
    properties :: ![(ByteString, ByteString)]
  }
  deriving (Eq, Show)

-- | The body of a command frame: the name with its length in one byte,
-- then each property, its name with its length in one byte and its value
-- with its length in four, most significant first. Names longer than 255
-- bytes cannot be written, and none of this module is.
encodeCommand :: Command -> ByteString
encodeCommand c =
  B.concat (B.singleton (fromIntegral (B.length c.name)) : c.name : concatMap property c.properties)
  where
    property (k, v) = [B.singleton (fromIntegral (B.length k)), k, word32 (B.length v), v]
    word32 n = B.pack [fromIntegral (n `shiftR` s) | s <- [24, 16, 8, 0]]

-- | A command read from the body of a command frame, or why it is none.
decodeCommand :: ByteString -> Either Text Command
decodeCommand bytes = case B.uncons bytes of
  Nothing -> Left "an empty command"
  Just (len, rest)
    | B.length rest < fromIntegral len -> Left "a command shorter than its name"
    | otherwise -> Command (B.take (fromIntegral len) rest) <$> props (B.drop (fromIntegral len) rest)
  where
    props b
      | B.null b = Right []
      | otherwise = case B.uncons b of
          Nothing -> Right []
          Just (klen, r) -> do
            let k = B.take (fromIntegral klen) r
                r' = B.drop (fromIntegral klen) r
            if B.length k /= fromIntegral klen || B.length r' < 4
              then Left "a property cut short"
              else do
                let vlen = fromIntegral (bigEndian32 (B.take 4 r'))
                    v = B.take vlen (B.drop 4 r')
                if B.length v /= vlen
                  then Left "a property value cut short"
                  else ((k, v) :) <$> props (B.drop (4 + vlen) r')

-- | Four bytes as a number, most significant first.
bigEndian32 :: ByteString -> Word32
bigEndian32 = B.foldl' (\acc w -> acc `shiftL` 8 .|. fromIntegral w) 0

-- | The command @READY@ of a subscriber, in a frame.
readyCommand :: ByteString
readyCommand =
  encodeFrame
    Frame
      { command = True,
        more = False,
        body = encodeCommand (Command "READY" [("Socket-Type", "SUB")])
      }

-- | The frame that subscribes to a topic.
subscription :: ByteString -> ByteString
subscription topic = encodeFrame Frame {command = False, more = False, body = B.cons 1 topic}

-- | A message of a node: its topic, its body, and how many messages of
-- that topic the node had published before it, modulo 2^32.
data NodeMessage = NodeMessage
  { topic :: !ByteString,
    body :: !ByteString,
    counter :: !Word32
  }
  deriving (Eq, Show)

-- | The message of the frames of one message of the node, or why it is
-- not one: both nodes send three frames, the last of four bytes.
nodeMessage :: [ByteString] -> Either Text NodeMessage
nodeMessage = \case
  [t, b, n]
    | B.length n == 4 ->
        Right NodeMessage {topic = t, body = b, counter = B.foldr (\w acc -> acc `shiftL` 8 .|. fromIntegral w) 0 n}
  parts -> Left ("a message of " <> T.pack (show (length parts)) <> " frames that is not one of a node")
