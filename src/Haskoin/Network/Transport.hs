{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Transport
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The encrypted transport of BIP 324 ("version 2" of the peer-to-peer
-- transport), as @V2Transport@ of Bitcoin Core 32.1 (@src\/net.cpp@), in
-- both roles, as a pure state machine: bytes from the socket, messages to
-- send and the clock go in; bytes for the socket, messages received and
-- errors come out. There is no socket here, and no randomness: the caller
-- gives the keys and the garbage, so that a run can be repeated.
--
-- = What it protects against, and what it does not
--
-- The first transport of Bitcoin sends every message in the clear, with a
-- fixed header: anyone on the path can read which transactions a node
-- relays first (and so guess which are its own), block the protocol by its
-- magic bytes, or change messages without being noticed. BIP 324 encrypts
-- and authenticates every byte after a key exchange, and the bytes on the
-- wire look random from the first one: the public keys are encoded with
-- ElligatorSwift, and each side sends up to 4095 bytes of garbage of its
-- choice after its key, so that not even the lengths of the first packets
-- give it away.
--
-- It is __unauthenticated__ encryption. Neither side knows who the other
-- is: a man in the middle who runs one exchange with each side reads and
-- changes everything, and neither side can tell. What the transport gives
-- is that such an attacker must be active, on every connection, and can be
-- caught: both sides of an honest connection have the same session id, and
-- two people who compare theirs by some other channel see a difference.
-- Bitcoin Core shows it in @getpeerinfo@. Nor does it hide the address of
-- the peer, the timing and the sizes of the messages (decoy packets can pad
-- them, but Bitcoin Core sends none), or what the peer does with what it
-- receives.
--
-- = The connection
--
-- The initiator sends its 64-byte public key and its garbage at once. The
-- responder first waits for 16 bytes: if they are the start of a @version@
-- message of the first transport (the magic of the network, then
-- @version@ and five zero bytes), the peer speaks the first transport, and
-- the connection falls back to it ('FallenBackToV1'). Otherwise the
-- responder sends its own key and garbage. Once a side has the other's key,
-- it sends the garbage terminator, a version packet, and from then on
-- packets. Each side reads the other's garbage up to its terminator, and
-- the first packet after it carries that garbage as associated data, so
-- that changing a byte of the garbage fails that packet. The first packet
-- that is not a decoy is the version packet, whose contents are ignored; the
-- others carry messages.
--
-- A message travels as its type and its payload. The type is one byte for
-- the common messages (the table of BIP 324, 'v2MessageIds'), or a zero
-- byte and the twelve bytes of the command of the first transport.
--
-- = Using it next to the first transport
--
-- 'newTransport' opens a connection with a t'Config'; 'receiveBytes' takes
-- what the socket read, 'sendMessage' a message to send, 'tick' the time.
-- Each gives an t'Output': the bytes to write to the socket, in order, the
-- t'Received' messages, and an error when the connection must close. A
-- caller writes all the bytes of each output before it reads the socket
-- again.
--
-- The shape is that of a node that frames messages of the first transport
-- with 'Haskoin.Network.Message.getMessage' and
-- 'Haskoin.Network.Message.putMessage' around a socket: put this machine
-- between the socket and the framing. Messages received come as a command
-- and a payload ('Packet'), which 'decodePacket' turns into a
-- t'Haskoin.Network.Message.Message' or the
-- t'Haskoin.Network.Protocol.Types.FrameError' that a protocol machine takes.
-- After a fallback to the first transport, the bytes received come out as
-- they are ('V1Bytes'), for the caller's framing of the first transport;
-- messages to send are framed by this machine with
-- 'Haskoin.Network.Message.putMessage'.
--
-- An initiator whose peer closes the connection before sending a byte may
-- be talking to a node that speaks only the first transport, which hangs
-- up when it reads a key where it expects a header. Bitcoin Core then
-- connects again with the first transport: see 'shouldReconnectV1'.
--
-- = Where it differs from the node
--
-- * The node moves one message at a time from the transport to its queue;
--   this machine gives every message that the bytes complete. The order and
--   the bytes are the same.
--
-- * The node counts the bytes it really sent to decide whether a peer of the
--   first transport has had enough to hang up (@m_sent_v1_header_worth@);
--   this machine counts the bytes it gave to the caller, which must send
--   them.
--
-- * Bitcoin Core never sends a decoy, nor anything in its version packet.
--   A t'Config' can list decoys to send before the version packet, and
--   'sendDecoy' sends one later, so that the receiving side can be tested
--   as BIP 324 allows.
--
-- * The node has no timer of its own for the transport: its inactivity
--   check, after @-peertimeout@ (60 seconds), closes a connection whose
--   handshake is not done, and logs "V2 handshake timeout" while the
--   transport is still detecting. 'tick' is that check for the transport
--   alone. A program that runs the protocol machine
--   ("Haskoin.Network.Protocol") gets the whole check from it.
module Haskoin.Network.Transport
  ( -- * Configuration
    Role (..),
    Config (..),
    maxGarbageLength,
    v1PrefixLength,
    maxContentsLength,
    defaultPeerConnectTimeout,

    -- * The machine
    Transport,
    newTransport,
    receiveBytes,
    sendMessage,
    sendDecoy,
    tick,
    Output (..),
    Received (..),
    TransportError (..),

    -- * State
    TransportInfo (..),
    transportInfo,
    shouldReconnectV1,
    ourPublicKey,

    -- * Message types
    v2MessageIds,
    encodeContents,
    decodeContents,

    -- * Toward the protocol machine
    decodePacket,
    transportFrameError,
  )
where

import Control.DeepSeq (NFData)
import Crypto.Secp256k1 (SecKey)
import Crypto.Secp256k1.EllSwift (EllSwift (..), ellSwift)
import Data.Bits (shiftL, shiftR, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Sequence (Seq)
import Data.Sequence qualified as Seq
import Data.Word (Word32, Word8)
import GHC.Generics (Generic)
import Haskoin.Network.Common (MessageCommand, commandToString, stringToCommand)
import Haskoin.Network.Data (Network (..))
import Haskoin.Network.Message (Message, decodePayload, messagePayload, putMessage)
import Haskoin.Network.Protocol.Types (FrameError (..), Micros, seconds)
import Haskoin.Network.Transport.Cipher

-- | Which side of the connection we are.
data Role
  = -- | we opened the connection, and speak first
    Initiator
  | -- | the peer opened it; we wait to learn which transport it speaks
    Responder
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | What a connection needs to open. The randomness is the caller's: Bitcoin
-- Core takes a fresh secret key for every connection, encodes its public key
-- with 32 fresh random bytes ('Crypto.Secp256k1.EllSwift.ellSwiftCreateIO'),
-- and sends a garbage of a uniformly random length from 0 to
-- 'maxGarbageLength', of random bytes (@GenerateRandomGarbage@).
data Config = Config
  { network :: !Network,
    role :: !Role,
    -- | our secret key for this connection; it is dropped once used
    secretKey :: !SecKey,
    -- | our public key, encoded: it must be that of the secret key
    publicKey :: !EllSwift,
    -- | the garbage we send after our key, at most 'maxGarbageLength' bytes
    garbage :: !ByteString,
    -- | contents of decoy packets to send before the version packet; Bitcoin
    -- Core sends none
    decoys :: ![ByteString],
    -- | when the connection opened, for 'tick'
    openedAt :: !Micros
  }
  deriving (Show, Generic)

-- | The most garbage a side may send (@MAX_GARBAGE_LEN@): 4095 bytes.
maxGarbageLength :: Int
maxGarbageLength = 4095

-- | Bytes a responder reads before it decides between the two transports
-- (@V1_PREFIX_LEN@).
v1PrefixLength :: Int
v1PrefixLength = 16

-- | The longest contents of a packet that a receiver accepts
-- (@MAX_CONTENTS_LEN@ of @ProcessReceivedPacketBytes@): a zero byte, twelve
-- bytes of command, and the largest payload, 4,000,000 bytes
-- (@MAX_PROTOCOL_MESSAGE_LENGTH@, below @MAX_SIZE@).
maxContentsLength :: Word32
maxContentsLength = 1 + 12 + min 0x02000000 4000000

-- | @DEFAULT_PEER_CONNECT_TIMEOUT@: 60 seconds, the time a connection has to
-- finish its handshake.
defaultPeerConnectTimeout :: Micros
defaultPeerConnectTimeout = seconds 60

-- | Why a connection must close, or why a message cannot be sent.
data TransportError
  = -- | our garbage is longer than 'maxGarbageLength'
    GarbageTooLong !Int
  | -- | a responder read the bytes of a @version@ header of the first
    -- transport after other magic bytes: a node of another network (\"V2
    -- transport error: V1 peer with wrong MessageStart\"); the magic it sent
    WrongNetwork !Word32
  | -- | no garbage terminator within 'maxGarbageLength' bytes of garbage
    -- (\"V2 transport error: missing garbage terminator\")
    MissingTerminator
  | -- | a packet announced contents longer than 'maxContentsLength' (\"V2
    -- transport error: packet too large\"); the length
    PacketTooLarge !Word32
  | -- | a packet failed authentication (\"V2 transport error: packet
    -- decryption failure\"); the length of its contents
    DecryptionFailure !Word32
  | -- | the transport was still detecting when the time to connect ran out
    -- (\"V2 handshake timeout\")
    HandshakeTimeout
  | -- | a message whose command cannot be sent: longer than twelve bytes, or
    -- with a byte outside printable ASCII. Nothing is sent and the
    -- connection stays open.
    UnsendableCommand !ByteString
  | -- | contents too long for the three bytes of a length: 2^24 bytes or
    -- more. Nothing is sent and the connection stays open.
    UnsendableSize !Int
  deriving (Eq, Show, Read, Generic, NFData)

-- | What came out of the bytes received.
data Received
  = -- | a message: its command and its payload
    Packet !MessageCommand !ByteString
  | -- | a packet whose message type is not valid: an unknown one-byte type,
    -- or a command of twelve bytes that is not ASCII padded with zeros. The
    -- node drops the message and keeps the connection (\"V2 transport error:
    -- invalid message type\"). The contents of the packet.
    BadMessageType !ByteString
  | -- | bytes of the first transport, after a fallback, to frame as such
    V1Bytes !ByteString
  deriving (Eq, Show, Generic, NFData)

-- | What a step gives: bytes to write to the socket, in order, what was
-- received, and the error that closes the connection, if one did. Messages
-- received before an error are given as well.
data Output = Output
  { send :: !ByteString,
    received :: ![Received],
    failure :: !(Maybe TransportError)
  }
  deriving (Eq, Show, Generic, NFData)

-- | What the node reports for a connection (@Transport::Info@).
data TransportInfo
  = -- | the handshake of the encrypted transport is not done (@DETECTING@)
    Detecting
  | -- | the peer speaks the first transport
    FallenBackToV1
  | -- | the encrypted transport, after a version packet that authenticated:
    -- the session id
    Encrypted !ByteString
  deriving (Eq, Show, Generic, NFData)

-- | Where a connection is. The node keeps a receiving state and a sending
-- state (@RecvState@ and @SendState@) that move together until the keys are
-- known; one sum of the two leaves out the pairs that cannot happen, and
-- holds in each case what exists in it: the secret key until it is used,
-- the cipher from then on.
data Phase
  = -- | responder: up to 16 bytes, maybe a header of the first transport;
    -- nothing sent (@KEY_MAYBE_V1@ and @MAYBE_V1@)
    MaybeV1 !SecKey !ByteString
  | -- | our key is sent; the peer's key so far (@KEY@ and @AWAITING_KEY@)
    AwaitKey !SecKey !ByteString
  | -- | the keys are known: the cipher, and what is being received (@READY@)
    Ready !Bip324Cipher !Recv
  | -- | the first transport (@V1@)
    V1
  deriving (Show, Generic, NFData)

-- | What the receiving side holds once the keys are known.
data Recv
  = -- | the peer's garbage so far, without a terminator (@GARB_GARBTERM@)
    Garbage !ByteString
  | -- | packets: whether the version packet came (@APP@ or @VERSION@), the
    -- associated data of the next packet, and the next packet so far
    Packets !Bool !ByteString !Partial
  deriving (Show, Generic, NFData)

-- | A packet being received.
data Partial
  = -- | fewer than 3 bytes of its length
    NoLength !ByteString
  | -- | the length of its contents, the bytes after the length so far and
    -- their pieces, last first
    Body !Word32 !Int ![ByteString]
  deriving (Show, Generic, NFData)

-- | Something to send once the transport can.
data Outgoing
  = OutMessage !Message
  | OutDecoy !ByteString
  deriving (Show, Generic, NFData)

-- | A connection of the encrypted transport, or one that fell back to the
-- first. Opaque: see 'transportInfo' and 'shouldReconnectV1'.
data Transport = Transport
  { network :: !Network,
    role :: !Role,
    publicKey :: !EllSwift,
    -- | the garbage we sent, the associated data of our first packet, until
    -- that packet is made
    garbage :: !ByteString,
    -- | the decoys to send before the version packet, until they are
    decoys :: ![ByteString],
    phase :: !Phase,
    -- | what waits for the keys
    queue :: !(Seq Outgoing),
    -- | bytes given to the caller to send, counted up to 24
    sent :: !Int,
    openedAt :: !Micros,
    closed :: !(Maybe TransportError)
  }
  deriving (Show, Generic, NFData)

-- | Output being built: bytes and messages, last first.
data Acc = Acc ![ByteString] ![Received]

emptyAcc :: Acc
emptyAcc = Acc [] []

out :: ByteString -> Acc -> Acc
out bs (Acc s r)
  | B.null bs = Acc s r
  | otherwise = Acc (bs : s) r

got :: Received -> Acc -> Acc
got x (Acc s r) = Acc s (x : r)

-- | The size of a header of the first transport: a peer of that transport
-- that reads this many bytes of a key hangs up.
v1HeaderSize :: Int
v1HeaderSize = 24

-- | Finish a step: the state, with the count of bytes sent and the error if
-- any, and the output.
finish :: Transport -> Acc -> Maybe TransportError -> (Transport, Output)
finish t (Acc s r) e =
  ( t {sent = min v1HeaderSize (t.sent + B.length bytes), closed = e},
    Output {send = bytes, received = reverse r, failure = e}
  )
  where
    bytes = B.concat (reverse s)

-- | @V2Transport::V2Transport@: open a connection. An initiator sends its key
-- and its garbage at once: they are the bytes given with the transport. A
-- responder sends nothing until it has read enough to tell the transports
-- apart. 'Left' when the garbage is too long.
newTransport :: Config -> Either TransportError (Transport, ByteString)
newTransport c
  | B.length c.garbage > maxGarbageLength = Left (GarbageTooLong (B.length c.garbage))
  | otherwise = Right (t', o.send)
  where
    t =
      Transport
        { network = c.network,
          role = c.role,
          publicKey = c.publicKey,
          garbage = c.garbage,
          decoys = c.decoys,
          phase = case c.role of
            Initiator -> AwaitKey c.secretKey B.empty
            Responder -> MaybeV1 c.secretKey B.empty,
          queue = Seq.empty,
          sent = 0,
          openedAt = c.openedAt,
          closed = Nothing
        }
    acc = case c.role of
      Initiator -> startHandshake t emptyAcc
      Responder -> emptyAcc
    (t', o) = finish t acc Nothing

-- | @StartSendingHandshake@: our key and our garbage.
startHandshake :: Transport -> Acc -> Acc
startHandshake t = out t.garbage . out t.publicKey.get

-- | The first 16 bytes of a @version@ message of the first transport on a
-- network.
v1Prefix :: Network -> ByteString
v1Prefix net = magicBytes net.magic <> versionMatch

-- | The four bytes of a magic, as a header of the first transport starts
-- with them.
magicBytes :: Word32 -> ByteString
magicBytes m = B.pack [fromIntegral (m `shiftR` s) | s <- [24, 16, 8, 0]]

-- | The bytes 4 to 15 of the prefix: @version@ and five zero bytes.
versionMatch :: ByteString
versionMatch = "version" <> B.replicate 5 0

-- | @V2Transport::ReceivedBytes@: take bytes from the socket. As in the node,
-- each state takes only the bytes it can use (@GetMaxBytesToProcess@), and
-- the next state takes the rest.
receiveBytes :: ByteString -> Transport -> (Transport, Output)
receiveBytes bytes t0 = case t0.closed of
  Just e -> finish t0 emptyAcc (Just e)
  Nothing -> go bytes t0 emptyAcc
  where
    go bs t acc
      | B.null bs = finish t acc Nothing
      | otherwise = case t.phase of
          V1 -> finish t (got (V1Bytes bs) acc) Nothing
          MaybeV1 key buf ->
            let (now, rest) = B.splitAt (v1PrefixLength - B.length buf) bs
             in maybeV1 key (buf <> now) rest t acc
          AwaitKey key buf ->
            let (now, rest) = B.splitAt (64 - B.length buf) bs
             in keyBytes key (buf <> now) rest t acc
          Ready c (Garbage buf) ->
            let room = maxGarbageLength + garbageTerminatorLength - B.length buf
                (now, rest) = B.splitAt room bs
             in garbageBytes c buf now rest t acc
          Ready c (Packets version aad partial) -> packetBytes c version aad partial bs t acc

    -- @ProcessReceivedMaybeV1Bytes@: a mismatch with the prefix of the first
    -- transport means the encrypted one; all of it, the first.
    maybeV1 key buf rest t acc
      | not (buf `B.isPrefixOf` v1Prefix t.network) =
          go rest t {phase = AwaitKey key buf} (startHandshake t acc)
      | B.length buf == v1PrefixLength =
          let (t', acc') = flushV1 t {phase = V1} (got (V1Bytes buf) acc)
           in go rest t' acc'
      | otherwise = go rest t {phase = MaybeV1 key buf} acc

    -- @ProcessReceivedKeyBytes@
    keyBytes key buf rest t acc
      | t.role == Responder
          && B.length buf >= v1PrefixLength
          && B.take 12 (B.drop 4 buf) == versionMatch =
          finish t {phase = AwaitKey key buf} acc (Just (WrongNetwork (word32be (B.take 4 buf))))
      | Just theirs <- ellSwift buf =
          let c0 = initializeCipher t.network key t.publicKey theirs (t.role == Initiator) False
              (c1, acc1) = handshakePackets t c0 (out c0.sendTerminator acc)
              t1 = t {garbage = B.empty, decoys = [], phase = Ready c1 (Garbage B.empty)}
              (t2, acc2) = flushV2 t1 acc1
           in go rest t2 acc2
      | otherwise = go rest t {phase = AwaitKey key buf} acc

    -- @ProcessReceivedGarbageBytes@, on all the bytes at once: the first
    -- place where the terminator ends is the first place where it starts.
    -- The garbage so far holds no terminator, or the state would have moved
    -- on, so one that is found ends in the new bytes.
    garbageBytes c buf now rest t acc
      | not (B.null after) =
          let used = B.length before + garbageTerminatorLength - B.length buf
           in go (B.drop used now <> rest) t {phase = Ready c (Packets False before (NoLength B.empty))} acc
      | B.length combined >= maxGarbageLength + garbageTerminatorLength =
          finish t {phase = Ready c (Garbage combined)} acc (Just MissingTerminator)
      | otherwise = go rest t {phase = Ready c (Garbage combined)} acc
      where
        combined = buf <> now
        (before, after) = B.breakSubstring c.recvTerminator combined

    -- @ProcessReceivedPacketBytes@
    packetBytes c version aad partial bs t acc = case partial of
      NoLength buf
        | B.length buf' < lengthLength ->
            go rest t {phase = Ready c (Packets version aad (NoLength buf'))} acc
        | len > maxContentsLength ->
            finish t {phase = Ready c' (Packets version aad (NoLength buf'))} acc (Just (PacketTooLarge len))
        | otherwise -> go rest t {phase = Ready c' (Packets version aad (Body len 0 []))} acc
        where
          (now, rest) = B.splitAt (lengthLength - B.length buf) bs
          buf' = buf <> now
          (len, c') = decryptLength buf' c
      Body len have pieces
        | have' < need ->
            go rest t {phase = Ready c (Packets version aad (Body len have' pieces'))} acc
        | otherwise -> case decryptPacket (B.concat (reverse pieces')) aad c of
            (Nothing, c') ->
              finish t {phase = Ready c' (Packets version aad (NoLength B.empty))} acc (Just (DecryptionFailure len))
            (Just (ignore, contents), c') ->
              let next v = t {phase = Ready c' (Packets v B.empty (NoLength B.empty))}
               in if ignore
                    then go rest (next version) acc
                    else
                      if version
                        then go rest (next True) (got (message contents) acc)
                        else go rest (next True) acc
        where
          need = fromIntegral len + expansion - lengthLength
          (now, rest) = B.splitAt (need - have) bs
          have' = have + B.length now
          pieces' = now : pieces

    message contents = case decodeContents contents of
      Just (cmd, payload) -> Packet cmd payload
      Nothing -> BadMessageType contents

-- | After our terminator: the decoys of the configuration and the version
-- packet, the first of them with our garbage as associated data.
handshakePackets :: Transport -> Bip324Cipher -> Acc -> (Bip324Cipher, Acc)
handshakePackets t c0 acc0 = go c0 acc0 t.garbage (map decoy t.decoys ++ [(B.empty, False)])
  where
    decoy contents = (contents, True)
    go c acc _ [] = (c, acc)
    go c acc aad ((contents, ignore) : rest) =
      let (pkt, c') = encryptPacket contents aad ignore c
       in go c' (out pkt acc) B.empty rest

-- | Send what waited for the keys, as packets.
flushV2 :: Transport -> Acc -> (Transport, Acc)
flushV2 t acc0 = case t.phase of
  Ready c0 r ->
    let (c1, acc1) = foldl step (c0, acc0) t.queue
     in (t {phase = Ready c1 r, queue = Seq.empty}, acc1)
  _ -> (t, acc0)
  where
    step (c, acc) o = case o of
      OutDecoy contents ->
        let (pkt, c') = encryptPacket contents B.empty True c in (c', out pkt acc)
      OutMessage msg -> case encodeMessage t.network msg of
        -- checked when it was queued
        Left _ -> (c, acc)
        Right contents ->
          let (pkt, c') = encryptPacket contents B.empty False c in (c', out pkt acc)

-- | Send what waited, framed for the first transport. Decoys are dropped:
-- the first transport has none.
flushV1 :: Transport -> Acc -> (Transport, Acc)
flushV1 t acc0 = (t {queue = Seq.empty}, foldl step acc0 t.queue)
  where
    step acc o = case o of
      OutDecoy _ -> acc
      OutMessage msg -> out (runPutS (putMessage t.network msg)) acc

-- | @V2Transport::SetMessageToSend@: send a message. Before the keys are
-- known, or before a responder knows which transport the peer speaks, the
-- message waits in the machine and goes out with the step that makes it
-- possible. After a fallback it is framed for the first transport. 'Left',
-- with the machine unchanged, for a message that cannot be sent at all.
sendMessage :: Message -> Transport -> Either TransportError (Transport, Output)
sendMessage msg t = do
  contents <- encodeMessage t.network msg
  Right $ case (t.closed, t.phase) of
    (Just e, _) -> finish t emptyAcc (Just e)
    (_, V1) -> finish t (out (runPutS (putMessage t.network msg)) emptyAcc) Nothing
    (_, Ready c r) ->
      let (pkt, c') = encryptPacket contents B.empty False c
       in finish t {phase = Ready c' r} (out pkt emptyAcc) Nothing
    _ -> finish t {queue = t.queue Seq.|> OutMessage msg} emptyAcc Nothing

-- | Send a decoy packet, which the peer authenticates and ignores. It waits
-- like a message until the keys are known, and is dropped after a fallback
-- to the first transport. 'Left' for contents of 2^24 bytes or more.
sendDecoy :: ByteString -> Transport -> Either TransportError (Transport, Output)
sendDecoy contents t
  | B.length contents > maxSendable = Left (UnsendableSize (B.length contents))
  | otherwise = Right $ case (t.closed, t.phase) of
      (Just e, _) -> finish t emptyAcc (Just e)
      (_, V1) -> finish t emptyAcc Nothing
      (_, Ready c r) ->
        let (pkt, c') = encryptPacket contents B.empty True c
         in finish t {phase = Ready c' r} (out pkt emptyAcc) Nothing
      _ -> finish t {queue = t.queue Seq.|> OutDecoy contents} emptyAcc Nothing

-- | The time has come: the first argument is @-peertimeout@
-- ('defaultPeerConnectTimeout'), the second the time now. A connection
-- older than the timeout whose transport is still 'Detecting' closes with
-- 'HandshakeTimeout'. This is the part of @CConnman::InactivityCheck@ that
-- concerns the transport; the node checks first that bytes went both ways
-- at all, which the protocol machine models.
tick :: Micros -> Micros -> Transport -> (Transport, Output)
tick timeout now t = case t.closed of
  Just e -> finish t emptyAcc (Just e)
  Nothing
    | t.openedAt + timeout < now && transportInfo t == Detecting ->
        finish t emptyAcc (Just HandshakeTimeout)
    | otherwise -> finish t emptyAcc Nothing

-- | @V2Transport::GetInfo@: the encrypted transport and its session id are
-- reported only once the version packet authenticated, which shows that the
-- peer has the same keys.
transportInfo :: Transport -> TransportInfo
transportInfo t = case t.phase of
  V1 -> FallenBackToV1
  Ready c (Packets True _ _) -> Encrypted c.sessionId
  _ -> Detecting

-- | @V2Transport::ShouldReconnectV1@: an initiator that has received nothing
-- at all, but has sent enough for a node of the first transport to hang up
-- (24 bytes, a header). If the connection closes in that state, Bitcoin Core
-- connects again with the first transport.
shouldReconnectV1 :: Transport -> Bool
shouldReconnectV1 t = case t.phase of
  AwaitKey _ buf -> t.role == Initiator && B.null buf && t.sent >= v1HeaderSize
  _ -> False

-- | Our encoded public key, as sent.
ourPublicKey :: Transport -> EllSwift
ourPublicKey t = t.publicKey

-- | The short message types of BIP 324 that Bitcoin Core 32.1 knows
-- (@V2_MESSAGE_IDS@), by number: 0 announces a command of twelve bytes, and
-- 29 to 36 are given to proposals that the node does not implement, which
-- it reads as an empty command.
v2MessageIds :: [(Word8, ByteString)]
v2MessageIds =
  zip [0 ..] $
    [ "",
      "addr",
      "block",
      "blocktxn",
      "cmpctblock",
      "feefilter",
      "filteradd",
      "filterclear",
      "filterload",
      "getblocks",
      "getblocktxn",
      "getdata",
      "getheaders",
      "headers",
      "inv",
      "mempool",
      "merkleblock",
      "notfound",
      "ping",
      "pong",
      "sendcmpct",
      "tx",
      "getcfilters",
      "cfilter",
      "getcfheaders",
      "cfheaders",
      "getcfcheckpt",
      "cfcheckpt",
      "addrv2"
    ]
      ++ replicate 8 ""
      ++ ["feature"]

-- | Commands by short type.
idToCommand :: Map Word8 ByteString
idToCommand = Map.fromList v2MessageIds

-- | Short types by command (@V2MessageMap@): the first number of each name
-- from 1 on, so that the empty command is 29, as in the node.
commandToId :: Map ByteString Word8
commandToId = Map.fromListWith min [(name, i) | (i, name) <- v2MessageIds, i >= 1]

-- | Contents at most this long fit the three bytes of a length.
maxSendable :: Int
maxSendable = 0xffffff

-- | The contents of the packet of a message.
encodeMessage :: Network -> Message -> Either TransportError ByteString
encodeMessage net msg = encodeContents cmd payload
  where
    (cmd, payload) = messagePayload net msg

-- | The contents of a packet from a command and a payload, as
-- @V2Transport::SetMessageToSend@ makes them: the short type when the
-- command has one, or a zero byte and the command padded with zeros to
-- twelve bytes. 'Left' for a command that the first transport cannot carry
-- either, or contents too long for a packet.
encodeContents :: MessageCommand -> ByteString -> Either TransportError ByteString
encodeContents cmd payload = do
  contents <- case Map.lookup name commandToId of
    Just i -> Right (B.cons i payload)
    Nothing
      | B.length name > 12 || not (B.all printable name) -> Left (UnsendableCommand name)
      | otherwise -> Right (B.concat [B.singleton 0, name, B.replicate (12 - B.length name) 0, payload])
  if B.length contents > maxSendable
    then Left (UnsendableSize (B.length contents))
    else Right contents
  where
    name = commandToString cmd

-- | A byte of a command name: printable ASCII.
printable :: Word8 -> Bool
printable b = b >= 0x20 && b <= 0x7e

-- | @V2Transport::GetMessageType@: the command and the payload of the
-- contents of a packet. 'Nothing' for empty contents, an unknown short type,
-- or a long type that is shorter than twelve bytes, has a byte outside
-- printable ASCII before its first zero, or a byte other than zero after it.
decodeContents :: ByteString -> Maybe (MessageCommand, ByteString)
decodeContents contents = case B.uncons contents of
  Nothing -> Nothing
  Just (0, rest)
    | B.length rest < 12 -> Nothing
    | B.all printable name && B.all (== 0) padding -> Just (stringToCommand name, payload)
    | otherwise -> Nothing
    where
      (field, payload) = B.splitAt 12 rest
      (name, padding) = B.break (== 0) field
  Just (i, rest) -> (\name -> (stringToCommand name, rest)) <$> Map.lookup i idToCommand

-- | A message from a 'Packet', for a protocol machine
-- ("Haskoin.Network.Protocol"): the message, or a
-- 'Haskoin.Network.Protocol.Types.BadPayload' with the command and the
-- payload when the payload does not parse.
decodePacket :: Network -> MessageCommand -> ByteString -> Either FrameError Message
decodePacket net cmd payload = case decodePayload net cmd payload of
  Right msg -> Right msg
  Left _ -> Left (BadPayload (commandToString cmd) payload)

-- | The error of a protocol machine for an error of the transport that the
-- machine of Bitcoin Core handles (its @badFrame@): a peer of another
-- network, and a packet too large. The machine closes the connection for
-- both, as the transport does already.
transportFrameError :: TransportError -> Maybe FrameError
transportFrameError e = case e of
  WrongNetwork m -> Just (WrongMagic m)
  PacketTooLarge n -> Just (Oversized B.empty n)
  _ -> Nothing

-- | A big-endian number from four bytes.
word32be :: ByteString -> Word32
word32be = B.foldl' (\a b -> (a `shiftL` 8) .|. fromIntegral b) 0
