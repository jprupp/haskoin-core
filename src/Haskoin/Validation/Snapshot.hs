{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.Snapshot
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Snapshot files of the coin set: read one, check it, and start validation
-- from it instead of replaying the chain; or write one from a stream of
-- coins. See the section "Starting without a replay" of
-- @doc\/validation\/README.md@ for the whole procedure and what each check
-- is worth.
--
-- = Two formats in one container
--
-- On Bitcoin the format is that of @dumptxoutset@ and @loadtxoutset@ of
-- Bitcoin Core 32.1, byte for byte: the metadata of
-- @node\/utxo_snapshot.h@ (@SnapshotMetadata@: five magic bytes, a version
-- of 2, the magic of the network, the hash of the base block, the number
-- of coins), then the coins grouped by transaction as @WriteUTXOSnapshot@
-- of @rpc\/blockchain.cpp@ writes them: the transaction id, the number of
-- its coins as a compact size, and for each its index as a compact size
-- and the coin in the compact form of the database ("Haskoin.Validation.Snapshot.Compress").
-- The reader ports @PopulateAndValidateSnapshot@ of @validation.cpp@
-- check by check, so that a file fails where, and for the reason, the node
-- refuses it.
--
-- Bitcoin Cash Node 29.2.0 has no snapshot of its own (no such RPC, no
-- constants; it has the coin statistics index and the primitives of a
-- future fast sync only). On Bitcoin Cash the format here is the same
-- container with a version of its own ('cashSnapshotVersion', which no
-- release of Bitcoin Core reads), the network magic of the Bitcoin Cash
-- network, the state of the adaptive block size limit after the base block
-- right after the number of coins, and the coins of Bitcoin Cash Node,
-- whose scripts hold their token prefix. It is a format of this library.
--
-- = Streaming
--
-- A snapshot of the main network of Bitcoin holds about 180 million coins
-- in 10 GB, so nothing here holds the coins: the reader is a pure machine
-- fed with chunks of bytes ('newSnapshotReader', 'feedSnapshot',
-- 'finishSnapshot'), which gives back the coins of each chunk and keeps
-- only the bytes of the coin it is in the middle of, the counts and the
-- running hashes. 'readSnapshotC' wraps it in a conduit, 'foldSnapshot'
-- over a lazy list of chunks. The writer ('newSnapshotWriter',
-- 'writeSnapshotCoin', 'writeSnapshotC') keeps the coins of one
-- transaction.
--
-- = What is checked, against what
--
-- * Bitcoin: @hash_serialized_3@ of the coins against the constant of
--   Bitcoin Core for the base block ("Haskoin.Validation.BitcoinCore.Assumeutxo"),
--   as @loadtxoutset@ does: the trust is that of the node's reviewed
--   source. Where the network also pins a commitment of this library at
--   that height ('Haskoin.Validation.pinnedCommitment'), the MuHash of the
--   coins is checked against it as well; where none is pinned the result
--   says so ('NoPinAtHeight'), it is not a failure.
-- * Bitcoin Cash: the EC multiset hash of the coins against the commitment
--   that the network pins at the base height, and the state of the
--   adaptive block size limit in the file against the state the library
--   pins there ('pinnedAblaState'). Neither can be derived from the coins.
--   A caller with a node of its own may check against values it read from
--   that node instead ('verifyCashSnapshotAgainst'): the result then says
--   'TrustCaller', so the two can never be confused.
--
-- The result is a t'SnapshotStart': the t'ChainState' to validate the next
-- block from, with the running hash of the coins.
module Haskoin.Validation.Snapshot
  ( -- * Metadata
    SnapshotMetadata (..),
    snapshotMetadata,
    snapshotMagicBytes,
    coreSnapshotVersion,
    cashSnapshotVersion,
    metadataBytes,

    -- * Errors
    SnapshotFileError (..),

    -- * Reading
    ReadOptions (..),
    defaultReadOptions,
    assumeutxoBase,
    pinnedBase,
    givenBase,
    SnapshotReader,
    newSnapshotReader,
    feedSnapshot,
    finishSnapshot,
    readerMetadata,
    ReadSummary (..),
    readSnapshotC,
    foldSnapshot,

    -- * Verifying
    SnapshotTrust (..),
    PinCheck (..),
    SnapshotStart (..),
    verifyBitcoinSnapshot,
    verifyBitcoinSnapshotWith,
    verifyCashSnapshot,
    verifyCashSnapshotWith,
    CallerCommitment (..),
    verifyCashSnapshotAgainst,
    pinnedAblaState,

    -- * Writing
    SnapshotWriter,
    newSnapshotWriter,
    writeSnapshotCoin,
    finishSnapshotWriter,
    writeSnapshotC,

    -- * Parts
    serializedCoinBytes,
    inNodeOrder,
  )
where

import Conduit (ConduitT, await, yield)
import Crypto.Hash (Context, SHA256, hashFinalize, hashInit, hashUpdate)
import Data.ByteArray (convert)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder (Builder, byteString, toLazyByteString, word64LE, word8)
import Data.ByteString.Builder qualified as BB
import Data.ByteString.Lazy qualified as BL
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.List (find)
import Data.Maybe (fromMaybe)
import Data.Sequence (Seq, (|>))
import Data.Sequence qualified as Seq
import Data.Word (Word16, Word32, Word64, Word8)
import GHC.Conc (par)
import Haskoin.Block.Common (BlockHash (..), BlockHeight)
import Haskoin.Crypto.Hash (Hash256, sha256)
import Haskoin.Network.Common (VarInt (..))
import Haskoin.Network.Constants (allNets)
import Haskoin.Network.Data (ChainFamily (..), Network (..), UtxoCommitment (..))
import Haskoin.Script.CashToken (splitTokenData)
import Haskoin.Transaction.Common (OutPoint (..), TxHash (..), TxOut (..))
import Haskoin.Validation (ChainState, anchorParentHeight, chainStateFromAbla, pinnedCommitment, withUtxoHash)
import Haskoin.Validation.Anchor (anchorAblaState)
import Haskoin.Validation.BitcoinCashNode.Abla (AblaState (..))
import Haskoin.Validation.BitcoinCore.Assumeutxo
  ( AssumeutxoData (..),
    SerializedHash (..),
    assumeutxoData,
    assumeutxoForHash,
  )
import Haskoin.Validation.Common (Utxo (..))
import Haskoin.Validation.Snapshot.Compress
  ( CoinScript (..),
    Parse,
    RawCoin (..),
    Step (..),
    maxScriptSize,
    maxSize,
    parseByte,
    parseBytes,
    parseCoin,
    parseCompactSize,
    parseHash256,
    parseWord16le,
    parseWord32be,
    parseWord64le,
    putCoin,
    rawCoinUtxo,
    runParse,
  )
import Haskoin.Validation.UtxoHash
  ( UtxoHash,
    addCoin,
    emptyUtxoHash,
    hashCoins,
    unionUtxoHash,
    utxoCommitment,
    utxoHashBytes,
    UtxoHashKind (..),
  )

-------------------------------------------------------------------------------
-- Metadata
-------------------------------------------------------------------------------

-- | The metadata at the start of a snapshot file (@SnapshotMetadata@ of
-- @node\/utxo_snapshot.h@), with the state of the adaptive block size
-- limit that the format of Bitcoin Cash adds.
data SnapshotMetadata = SnapshotMetadata
  { -- | 'coreSnapshotVersion' on Bitcoin, 'cashSnapshotVersion' on Bitcoin
    -- Cash
    version :: !Word16,
    -- | the magic of the network, as 'Haskoin.Network.Data.magic' holds it
    networkMagic :: !Word32,
    -- | the block after which the coins are the set
    baseHash :: !BlockHash,
    -- | the number of coins
    coinCount :: !Word64,
    -- | on Bitcoin Cash, the state of the adaptive block size limit after
    -- the base block, if the algorithm had started there; always
    -- 'Nothing' on Bitcoin
    ablaState :: !(Maybe AblaState)
  }
  deriving (Eq, Show)

-- | @SNAPSHOT_MAGIC_BYTES@: @utxo@ and 0xff.
snapshotMagicBytes :: ByteString
snapshotMagicBytes = B.pack [0x75, 0x74, 0x78, 0x6f, 0xff]

-- | The version that Bitcoin Core 32.1 writes and reads
-- (@SnapshotMetadata::VERSION@).
coreSnapshotVersion :: Word16
coreSnapshotVersion = 2

-- | The version of the format of Bitcoin Cash of this library: 0xbc01, far
-- from the small versions of Bitcoin Core, which refuses it
-- ("Version of snapshot ... does not match any of the supported
-- versions"), as it refuses the network magic of Bitcoin Cash.
cashSnapshotVersion :: Word16
cashSnapshotVersion = 0xbc01

-- | The metadata of a snapshot of a network, with the version of its
-- chain. The state of the size limit is dropped on Bitcoin.
snapshotMetadata :: Network -> BlockHash -> Word64 -> Maybe AblaState -> SnapshotMetadata
snapshotMetadata net baseHash coinCount abla =
  SnapshotMetadata
    { version = versionOf net,
      networkMagic = net.magic,
      baseHash,
      coinCount,
      ablaState = case net.chain of
        Bitcoin -> Nothing
        BitcoinCash -> abla
    }

versionOf :: Network -> Word16
versionOf net = case net.chain of
  Bitcoin -> coreSnapshotVersion
  BitcoinCash -> cashSnapshotVersion

-- | The bytes of the metadata (@SnapshotMetadata::Serialize@). Their size
-- depends on the chain only (51 bytes on Bitcoin; 52, or 76 with a state
-- of the size limit, on Bitcoin Cash), so a writer that learns the number
-- of coins only at the end can write these bytes again at the start of
-- its file.
metadataBytes :: SnapshotMetadata -> ByteString
metadataBytes m =
  BL.toStrict . toLazyByteString $
    byteString snapshotMagicBytes
      <> BB.word16LE m.version
      <> BB.word32BE m.networkMagic
      <> byteString (runPutS (serialize m.baseHash))
      <> word64LE m.coinCount
      <> cash
  where
    cash
      | m.version /= cashSnapshotVersion = mempty
      | otherwise = case m.ablaState of
          Nothing -> word8 0
          Just a -> word8 1 <> word64LE a.blockSize <> word64LE a.controlBlockSize <> word64LE a.elasticBufferSize

-------------------------------------------------------------------------------
-- Errors
-------------------------------------------------------------------------------

-- | Why a snapshot file is refused, or cannot be written. The constructors
-- of reading come in the order of the checks of the node, with the
-- message of the node in their comment.
data SnapshotFileError
  = -- | "Invalid UTXO set snapshot magic bytes"
    BadMagicBytes
  | -- | "Version of snapshot %s does not match any of the supported
    -- versions": the version read
    UnsupportedVersion !Word16
  | -- | "The network of the snapshot (%s) does not match the network of
    -- this node": the name of the network of the library whose magic the
    -- file has
    WrongNetwork !String
  | -- | "This snapshot has been created for an unrecognized network": the
    -- magic read
    UnknownNetwork !Word32
  | -- | Bitcoin Cash only: the byte before the state of the size limit is
    -- neither 0 nor 1
    BadAblaFlag !Word8
  | -- | the file ends inside the metadata ("Unable to parse metadata")
    MetadataTruncated
  | -- | "assumeutxo block hash in snapshot metadata not recognized": the
    -- base block is not one that the reader takes (on Bitcoin, one of
    -- @m_assumeutxo_data@; on Bitcoin Cash, a pinned height)
    UnknownBase !BlockHash
  | -- | "Mismatch in coins count in snapshot metadata and actual snapshot
    -- data": a transaction claims more coins than are left
    CoinCountMismatch
  | -- | "Bad snapshot data after deserializing %d coins": a coin above the
    -- base height, or of index 0xffffffff
    BadCoinData !Word64
  | -- | "Bad snapshot data after deserializing %d coins - bad tx out
    -- value": an amount out of the money range
    BadCoinValue !Word64
  | -- | Bitcoin Cash only: a coin whose script after its token prefix is
    -- over 10,000 bytes, which the set of the node cannot hold
    ScriptTooLong !Word64
  | -- | "Bad snapshot format or truncated snapshot after deserializing %d
    -- coins": the coins read, and what was wrong
    BadOrTruncated !Word64 !String
  | -- | "Bad snapshot - coins left over after deserializing %d coins":
    -- bytes after the last coin
    CoinsLeftOver !Word64
  | -- | the file is of the other chain than the network given
    WrongChain
  | -- | the base height that the reader was given is not the one of the
    -- entry of the base block: the height given, and that of the entry
    BaseHeightMismatch !BlockHeight !BlockHeight
  | -- | the coins are not in the order of the database of the node
    -- (ascending by the bytes of the transaction id, then by index), or
    -- one is twice: the first coin out of order. The node does not check
    -- this, but its hash is over the coins in that order, and only a file
    -- in that order hashes, in one pass, to the value of the node.
    NotInNodeOrder !OutPoint
  | -- | "Bad snapshot content hash": the value of the node, and that of
    -- the file
    HashSerializedMismatch !SerializedHash !SerializedHash
  | -- | the network pins a commitment at the base height for another
    -- block: the height, the block pinned and the base block
    PinnedBlockDiffers !BlockHeight !BlockHash !BlockHash
  | -- | the commitment of the coins is not the one pinned (or given): the
    -- height, the commitment pinned and that of the coins
    CommitmentMismatch !BlockHeight !UtxoCommitment !UtxoCommitment
  | -- | Bitcoin Cash only: no commitment is pinned at the base height
    NoPinnedCommitmentAt !BlockHeight
  | -- | Bitcoin Cash only: no state of the size limit is pinned at the
    -- base height
    NoPinnedAblaState !BlockHeight
  | -- | Bitcoin Cash only: the state of the size limit in the file is not
    -- the one pinned (or given): that one, and the one of the file
    AblaStateMismatch !(Maybe AblaState) !(Maybe AblaState)
  | -- | Bitcoin Cash only: the reader did not compute the hash of the
    -- coins, which is the only check there
    UtxoHashNotComputed
  | -- | writing: a coin not after the previous one in the order of the
    -- node, or the same twice
    WriterOutOfOrder !OutPoint
  | -- | writing: a coin that the reader would refuse or read otherwise,
    -- and why
    WriterBadCoin !OutPoint !String
  | -- | writing: the number of coins written is not that of the
    -- metadata: that number, and the coins written
    WriterCountMismatch !Word64 !Word64
  deriving (Eq, Show)

-------------------------------------------------------------------------------
-- Reading
-------------------------------------------------------------------------------

-- | How to read a snapshot.
data ReadOptions = ReadOptions
  { -- | the height of the base block, from the metadata, or why the file
    -- is refused. The node reads no coin of a file whose base it does not
    -- know: 'assumeutxoBase' on Bitcoin, 'pinnedBase' on Bitcoin Cash,
    -- 'givenBase' for a height the caller knows from its own headers (the
    -- verification then still needs a trusted value at that height).
    baseHeight :: SnapshotMetadata -> Either SnapshotFileError BlockHeight,
    -- | compute the running hash of the coin set (MuHash3072 on Bitcoin,
    -- the EC multiset hash on Bitcoin Cash): 10 to 18 µs a coin, the most
    -- costly part of the reading. On Bitcoin it serves the check against
    -- a pinned commitment and is carried in the t'ChainState' to check
    -- later pinned heights; without it neither happens. On Bitcoin Cash it
    -- is the only check, and 'verifyCashSnapshot' refuses a file read
    -- without it.
    utxoHash :: !Bool,
    -- | how many chunks may have their hash computed at once on other
    -- cores (sparks of the runtime, as 'Haskoin.Validation.processBlockParallel'):
    -- 0 hashes each coin as it is read. With @n > 0@ the hash of the coins
    -- of each chunk is sparked, and at most @n@ such hashes wait; a program
    -- built with @-threaded@ and run with @+RTS -N@ then hashes on every
    -- core. The two hashes ignore order and combine, so the result is the
    -- same.
    parallel :: !Int
  }

-- | Read a snapshot of the network as the node of its chain would take
-- it: on Bitcoin a base block of @m_assumeutxo_data@, on Bitcoin Cash a
-- base block that the network pins; the running hash computed; one core.
defaultReadOptions :: Network -> ReadOptions
defaultReadOptions net =
  ReadOptions
    { baseHeight = case net.chain of
        Bitcoin -> assumeutxoBase (assumeutxoData net)
        BitcoinCash -> pinnedBase net,
      utxoHash = True,
      parallel = 0
    }

-- | The base block must be one of these entries (@AssumeutxoForBlockhash@
-- of @ActivateSnapshot@); its height is that of the entry.
assumeutxoBase :: [AssumeutxoData] -> SnapshotMetadata -> Either SnapshotFileError BlockHeight
assumeutxoBase table m =
  maybe (Left (UnknownBase m.baseHash)) (\d -> Right d.height) (assumeutxoForHash table m.baseHash)

-- | The base block must be one at which the network pins a commitment
-- ('Haskoin.Network.Data.utxoCommitments').
pinnedBase :: Network -> SnapshotMetadata -> Either SnapshotFileError BlockHeight
pinnedBase net m = case [h | (h, b, _) <- net.utxoCommitments, b == m.baseHash] of
  h : _ -> Right h
  [] -> Left (UnknownBase m.baseHash)

-- | The base block is at this height, by the caller's own header chain.
-- Reading then refuses coins above it, as the node does; whether the set
-- is the right one is for the verification to say.
givenBase :: BlockHeight -> SnapshotMetadata -> Either SnapshotFileError BlockHeight
givenBase h _ = Right h

-- | Where the reader is.
data Phase
  = -- | before the metadata
    InMetadata
  | -- | before the transaction id of a group
    InGroups
  | -- | in a group: its transaction id, and its coins left to read
    InCoins !TxHash !Word64
  | -- | in a script of Bitcoin Core over 10,000 bytes: the coin read so
    -- far, the coins left in its group, and the bytes left to pass over
    InSkip !OutPoint !Word32 !Word64 !Word64 !Word64
  | -- | after the last coin
    AtEnd

-- | A reader of a snapshot in the middle of its file. Opaque: feed it with
-- 'feedSnapshot', end it with 'finishSnapshot'.
data SnapshotReader = SnapshotReader
  { net :: !Network,
    options :: !ReadOptions,
    phase :: !Phase,
    -- | the bytes of the current item, from its start
    buffer :: !ByteString,
    -- | chunks that came after the buffer, newest first, not yet appended
    pending :: ![ByteString],
    pendingLength :: !Int,
    -- | the bytes from the start of the buffer that the current item needs
    -- at least
    wanted :: !Int,
    metadata :: !(Maybe SnapshotMetadata),
    base :: !BlockHeight,
    -- | coins left to read (@coins_left@)
    left :: !Word64,
    -- | coins read (@coins_processed@)
    processed :: !Word64,
    lastCoin :: !(Maybe OutPoint),
    outOfOrder :: !(Maybe OutPoint),
    serialized :: !(Context SHA256),
    running :: !(Maybe UtxoHash),
    -- | the sparked hashes of chunks, oldest first
    waiting :: !(Seq UtxoHash)
  }

-- | A reader at the start of a snapshot file of this network.
newSnapshotReader :: Network -> ReadOptions -> SnapshotReader
newSnapshotReader net options =
  SnapshotReader
    { net,
      options,
      phase = InMetadata,
      buffer = B.empty,
      pending = [],
      pendingLength = 0,
      wanted = 0,
      metadata = Nothing,
      base = 0,
      left = 0,
      processed = 0,
      lastCoin = Nothing,
      outOfOrder = Nothing,
      serialized = hashInit,
      running = if options.utxoHash then Just (emptyUtxoHash net) else Nothing,
      waiting = Seq.empty
    }

-- | The metadata, once the reader has read it.
readerMetadata :: SnapshotReader -> Maybe SnapshotMetadata
readerMetadata r = r.metadata

-- | Give the reader the next bytes of the file. 'Right' with the reader to
-- feed next and the coins whose last byte was in these bytes, in the order
-- of the file; 'Left' at the first refusal, which ends the reading.
feedSnapshot :: SnapshotReader -> ByteString -> Either SnapshotFileError (SnapshotReader, [(OutPoint, Utxo)])
feedSnapshot r chunk
  | B.null chunk = Right (r, [])
  | otherwise = case r.phase of
      AtEnd -> Left (CoinsLeftOver (maybe 0 (.coinCount) r.metadata))
      InSkip op code amount inGroup n ->
        (\(r', coins) -> (hashChunk r' coins, coins)) <$> skipping r op code amount inGroup n chunk
      _
        | total < r.wanted ->
            Right (r {pending = chunk : r.pending, pendingLength = r.pendingLength + B.length chunk}, [])
        | otherwise -> do
            let buf = B.concat (r.buffer : reverse (chunk : r.pending))
            (r', coins) <- items r {pending = [], pendingLength = 0} buf 0 []
            return (hashChunk r' coins, coins)
  where
    total = B.length r.buffer + r.pendingLength + B.length chunk

-- | Pass over the bytes of a long script, then go on with the coin.
skipping ::
  SnapshotReader ->
  OutPoint ->
  Word32 ->
  Word64 ->
  Word64 ->
  Word64 ->
  ByteString ->
  Either SnapshotFileError (SnapshotReader, [(OutPoint, Utxo)])
skipping r op code amount inGroup n chunk
  | fromIntegral (B.length chunk) < n =
      Right (r {phase = InSkip op code amount inGroup (n - fromIntegral (B.length chunk))}, [])
  | otherwise = do
      let rest = B.drop (fromIntegral n) chunk
      (r1, c) <- finishCoin r op.hash inGroup op.index (rawCoinUtxo code amount (B.singleton 0x6a))
      (r2, cs) <-
        if B.null rest
          then Right (r1, [])
          else case r1.phase of
            AtEnd -> Left (CoinsLeftOver (maybe 0 (.coinCount) r1.metadata))
            _ -> do
              (r', coins) <- items r1 {buffer = B.empty, wanted = 0} rest 0 []
              return (r', coins)
      return (r2, c : cs)

-- | Read the items of a buffer from an offset, collecting the coins
-- (newest first). The recursion moves the offset forward at each item.
items ::
  SnapshotReader ->
  ByteString ->
  Int ->
  [(OutPoint, Utxo)] ->
  Either SnapshotFileError (SnapshotReader, [(OutPoint, Utxo)])
items r buf off acc = case r.phase of
  AtEnd
    | off < B.length buf -> Left (CoinsLeftOver (maybe 0 (.coinCount) r.metadata))
    | otherwise -> done
  InSkip op code amount inGroup n ->
    skipping r {buffer = B.empty, wanted = 0} op code amount inGroup n (B.drop off buf)
      >>= \(r', cs) -> Right (r', reverse acc <> cs)
  InMetadata -> case readMetadata r.net buf off of
    Left e -> Left e
    Right Nothing -> short (B.length buf + 1)
    Right (Just (m, off')) -> do
      h <- r.options.baseHeight m
      let phase = if m.coinCount == 0 then AtEnd else InGroups
          r' = r {metadata = Just m, base = h, left = m.coinCount, phase}
      items r' buf off' acc
  InGroups -> case runParse groupHeader buf off of
    Short n -> short n
    Bad e -> Left (BadOrTruncated r.processed e)
    Done (txid, count) off'
      | count > r.left -> Left CoinCountMismatch
      | count == 0 -> items r buf off' acc
      | otherwise -> items r {phase = InCoins txid count} buf off' acc
  InCoins txid inGroup -> case runParse (coinOf r.net) buf off of
    Short n -> short n
    Bad e -> Left (BadOrTruncated r.processed e)
    Done (n, raw) off' -> case raw.script of
      ScriptSkip k ->
        items r {phase = InSkip (OutPoint txid n) raw.code raw.amount inGroup k} buf off' acc
      ScriptBytes s -> do
        (r', c) <- finishCoin r txid inGroup n (rawCoinUtxo raw.code raw.amount s)
        items r' buf off' (c : acc)
  where
    done = Right (r {buffer = B.empty, wanted = 0}, reverse acc)
    short n = Right (r {buffer = B.drop off buf, wanted = n - off}, reverse acc)

-- | The transaction id and number of coins of a group.
groupHeader :: Parse (TxHash, Word64)
groupHeader = (,) . TxHash <$> parseHash256 <*> parseCompactSize

-- | The index and coin of one coin of a group: the index is a compact size
-- cast to 32 bits (@static_cast<uint32_t>(ReadCompactSize(coins_file))@).
coinOf :: Network -> Parse (Word32, RawCoin)
coinOf net = (,) . fromIntegral <$> parseCompactSize <*> parseCoin (net.chain == BitcoinCash) False

-- | The checks of a coin that the node makes after reading it, then the
-- hashes and the counts.
finishCoin ::
  SnapshotReader ->
  TxHash ->
  Word64 ->
  Word32 ->
  Utxo ->
  Either SnapshotFileError (SnapshotReader, (OutPoint, Utxo))
finishCoin r txid inGroup n u
  | u.height > r.base || n == maxBound = Left (BadCoinData r.processed)
  | u.output.value > maxMoney = Left (BadCoinValue r.processed)
  | r.net.chain == BitcoinCash && B.length (lockingScript u.output.script) > maxScriptSize =
      Left (ScriptTooLong r.processed)
  | otherwise = Right (r', (op, u))
  where
    op = OutPoint txid n
    left' = r.left - 1
    phase'
      | left' == 0 = AtEnd
      | inGroup <= 1 = InGroups
      | otherwise = InCoins txid (inGroup - 1)
    r' =
      r
        { phase = phase',
          left = left',
          processed = r.processed + 1,
          lastCoin = Just op,
          outOfOrder = case (r.outOfOrder, r.lastCoin) of
            (Nothing, Just prev) | not (inNodeOrder prev op) -> Just op
            (o, _) -> o,
          serialized = case r.net.chain of
            Bitcoin -> hashUpdate r.serialized (serializedCoinBytes op u)
            BitcoinCash -> r.serialized,
          running =
            if r.options.parallel > 0
              then r.running
              else addCoin op u <$> r.running
        }

-- | The script after the token prefix of a script of Bitcoin Cash, all of
-- it if it has no valid prefix (@UnwrapScriptPubKey@).
lockingScript :: ByteString -> ByteString
lockingScript s = either (const s) snd (splitTokenData s)

-- | @MAX_MONEY@: 21 million coins, on both chains.
maxMoney :: Word64
maxMoney = 21000000 * 100000000

-- | Whether a coin comes strictly after another in the order of the
-- database of the node: by the bytes of the transaction id as stored
-- (not as printed), then by index. The order of t'TxHash' is that of its
-- bytes as stored.
inNodeOrder :: OutPoint -> OutPoint -> Bool
inNodeOrder a b = (a.hash, a.index) < (b.hash, b.index)

-- | The bytes of a coin that @hash_serialized_3@ hashes (@TxOutSer@ of
-- @kernel\/coinstats.cpp@): the outpoint, the height and coinbase flag in
-- 4 bytes, the output. The same bytes as MuHash3072 hashes.
serializedCoinBytes :: OutPoint -> Utxo -> ByteString
serializedCoinBytes = utxoHashBytes UtxoMuHash

-- | With hashes in parallel: spark the hash of the coins of a chunk, and
-- fold the oldest waiting hashes into the running one.
hashChunk :: SnapshotReader -> [(OutPoint, Utxo)] -> SnapshotReader
hashChunk r coins
  | r.options.parallel <= 0 || null coins = r
  | otherwise = case r.running of
      Nothing -> r
      Just _ ->
        let part = hashCoins r.net coins
         in part `par` settle (r.options.parallel) r {waiting = r.waiting |> part}

-- | Fold waiting hashes into the running one until at most @n@ wait. The
-- recursion shortens the queue at each step.
settle :: Int -> SnapshotReader -> SnapshotReader
settle n r = case Seq.viewl r.waiting of
  part Seq.:< rest
    | Seq.length r.waiting > n ->
        let running' = combine part <$> r.running
         in maybe () (`seq` ()) running' `seq` settle n r {waiting = rest, running = running'}
  _ -> r
  where
    -- both hashes are of the kind of the network: two kinds are a broken
    -- invariant, which must not drop the part from the hash
    combine part acc =
      fromMaybe (error "settle: a part of the hash of another kind than the running hash") $
        unionUtxoHash acc part

-- | Read the metadata at an offset, check by check as
-- @SnapshotMetadata::Unserialize@: 'Right' 'Nothing' if the bytes end
-- before it is whole and nothing was wrong so far.
readMetadata :: Network -> ByteString -> Int -> Either SnapshotFileError (Maybe (SnapshotMetadata, Int))
readMetadata net buf off = case runParse metadataParse buf off of
  Done r off' -> fmap (\m -> (m, off')) <$> r
  Short _ -> Right Nothing
  Bad _ -> Right Nothing
  where
    metadataParse :: Parse (Either SnapshotFileError (Maybe SnapshotMetadata))
    metadataParse = do
      magic <- parseBytes 5
      if magic /= snapshotMagicBytes
        then return (Left BadMagicBytes)
        else do
          version <- parseWord16le
          if version /= versionOf net
            then return (Left (UnsupportedVersion version))
            else do
              networkMagic <- parseWord32be
              if networkMagic /= net.magic
                then return (Left (otherNetwork networkMagic))
                else do
                  baseHash <- BlockHash <$> parseHash256
                  coinCount <- parseWord64le
                  abla <- if version == cashSnapshotVersion then cashAbla else return (Right Nothing)
                  let meta ablaState = Just SnapshotMetadata {version, networkMagic, baseHash, coinCount, ablaState}
                  return (meta <$> abla)
    cashAbla = do
      flag <- parseByte
      case flag of
        0 -> return (Right Nothing)
        1 -> do
          a <- AblaState <$> parseWord64le <*> parseWord64le <*> parseWord64le
          return (Right (Just a))
        _ -> return (Left (BadAblaFlag flag))
    otherNetwork m = maybe (UnknownNetwork m) (\n -> WrongNetwork n.name) (find (\n -> n.magic == m) allNets)

-- | End the reading: the file has no more bytes. 'Right' with what was
-- read, if the file is whole.
finishSnapshot :: SnapshotReader -> Either SnapshotFileError ReadSummary
finishSnapshot r0 = do
  r <- if r0.pendingLength > 0 then resume else Right r0
  case (r.phase, r.metadata) of
    (AtEnd, Just m) | B.null r.buffer -> Right (summary r m)
    (AtEnd, Just m) -> Left (CoinsLeftOver m.coinCount)
    (InMetadata, _) -> case readMetadata r.net r.buffer 0 of
      Left e -> Left e
      _ -> Left MetadataTruncated
    _ -> Left (BadOrTruncated r.processed "end of data")
  where
    -- the bytes that waited for more are all there is: read what they hold
    resume = do
      let buf = B.concat (r0.buffer : reverse r0.pending)
      (r', _) <- items r0 {pending = [], pendingLength = 0} buf 0 []
      return r'
    summary r m =
      let r' = settle 0 r
       in ReadSummary
            { metadata = m,
              baseHeight = r'.base,
              coins = r'.processed,
              hashSerialized = case r'.net.chain of
                Bitcoin -> Just (SerializedHash (sha256d r'.serialized))
                BitcoinCash -> Nothing,
              utxoHash = r'.running,
              outOfOrder = r'.outOfOrder
            }

-- | The double SHA-256 of a hash in progress (@HashWriter::GetHash@).
sha256d :: Context SHA256 -> Hash256
sha256d ctx = sha256 (convert (hashFinalize ctx) :: ByteString)

-- | What a whole file held.
data ReadSummary = ReadSummary
  { metadata :: !SnapshotMetadata,
    -- | the height of the base block, as the options gave it
    baseHeight :: !BlockHeight,
    -- | the coins read, which is the number of the metadata
    coins :: !Word64,
    -- | Bitcoin: @hash_serialized_3@ of the coins in the order of the file
    hashSerialized :: !(Maybe SerializedHash),
    -- | the running hash of the coins, if the options asked for it
    utxoHash :: !(Maybe UtxoHash),
    -- | the first coin out of the order of the node, if any
    outOfOrder :: !(Maybe OutPoint)
  }
  deriving (Show)

-- | The reader as a conduit: bytes of the file in, the coins of each chunk
-- out, and at the end what the file held, or the first refusal (after
-- which nothing more is read).
readSnapshotC ::
  (Monad m) =>
  Network ->
  ReadOptions ->
  ConduitT ByteString [(OutPoint, Utxo)] m (Either SnapshotFileError ReadSummary)
readSnapshotC net options = go (newSnapshotReader net options)
  where
    go r =
      await >>= \case
        Nothing -> return (finishSnapshot r)
        Just chunk -> case feedSnapshot r chunk of
          Left e -> return (Left e)
          Right (r', coins) -> do
            if null coins then return () else yield coins
            go r'

-- | A strict fold over the coins of a file given as a lazy list of chunks
-- (such as 'Data.ByteString.Lazy.toChunks' of a file read lazily). The
-- chunks and the coins are dropped as the fold goes.
foldSnapshot ::
  Network ->
  ReadOptions ->
  (a -> (OutPoint, Utxo) -> a) ->
  a ->
  [ByteString] ->
  Either SnapshotFileError (a, ReadSummary)
foldSnapshot net options f = go (newSnapshotReader net options)
  where
    go r !acc = \case
      [] -> (,) acc <$> finishSnapshot r
      chunk : rest -> case feedSnapshot r chunk of
        Left e -> Left e
        Right (r', coins) -> go r' (foldl' f acc coins) rest

-------------------------------------------------------------------------------
-- Verifying
-------------------------------------------------------------------------------

-- | What a snapshot that passed was checked against.
data SnapshotTrust
  = -- | the constant of Bitcoin Core for the base block
    -- (@m_assumeutxo_data@), as the node checks it
    TrustNodeConstant
  | -- | the commitment, and on Bitcoin Cash the state of the size limit,
    -- that this library pins for the network at the base height
    TrustLibraryPin
  | -- | values that the caller gave ('verifyCashSnapshotAgainst'): the
    -- file is the set they describe, and no more is known
    TrustCaller
  deriving (Eq, Show)

-- | On Bitcoin, what became of the commitment that the network may pin at
-- the base height, besides the constant of the node.
data PinCheck
  = -- | the MuHash of the coins is the commitment pinned
    PinMatched
  | -- | the network pins no commitment at that height: not checked
    NoPinAtHeight
  | -- | a commitment is pinned, but the reader did not compute the hash of
    -- the coins (the option @utxoHash@ off): not checked
    PinNotComputed
  deriving (Eq, Show)

-- | A snapshot that passed, and how to go on from it.
--
-- What the caller still has to do: its header chain (with its proof of
-- work, from 'Haskoin.Block.Headers.connectBlocks') must hold @blockHash@
-- at @height@ on its best chain; it stores the coins it read; and it
-- connects the blocks from @height + 1@ with 'Haskoin.Validation.processBlock'
-- from 'state'. The blocks up to the snapshot are then not validated by it
-- at all, from the anchor to the base block included: the snapshot stands
-- for them, exactly as an assumeutxo snapshot stands for them in Bitcoin
-- Core until its background validation has replayed them.
data SnapshotStart = SnapshotStart
  { -- | the height of the base block
    height :: !BlockHeight,
    -- | the base block
    blockHash :: !BlockHash,
    -- | the number of coins
    coins :: !Word64,
    -- | Bitcoin: the transactions of the chain up to the base block, from
    -- the constant of the node (@m_chain_tx_count@)
    chainTxCount :: !(Maybe Word64),
    trust :: !SnapshotTrust,
    -- | Bitcoin: the check against a pin of this library; on Bitcoin Cash
    -- always 'PinMatched' or the trust is 'TrustCaller'
    pinCheck :: !PinCheck,
    -- | the state to connect the block at @height + 1@ with, carrying the
    -- running hash of the coins if it was computed, and on Bitcoin Cash
    -- the state of the size limit of the file
    state :: !ChainState
  }
  deriving (Eq, Show)

-- | Check a snapshot of Bitcoin as @loadtxoutset@ does, against the
-- constants of Bitcoin Core for the network.
verifyBitcoinSnapshot :: Network -> ReadSummary -> Either SnapshotFileError SnapshotStart
verifyBitcoinSnapshot net = verifyBitcoinSnapshotWith (assumeutxoData net) net

-- | 'verifyBitcoinSnapshot' against these entries: the base block must be
-- one of them, at the height the reader used, the coins must be in the
-- order of the node, and their @hash_serialized_3@ must be that of the
-- entry. Then, where the network pins a commitment at that height, the
-- pinned block must be the base block and, if the hash was computed, the
-- MuHash of the coins must be the commitment.
verifyBitcoinSnapshotWith :: [AssumeutxoData] -> Network -> ReadSummary -> Either SnapshotFileError SnapshotStart
verifyBitcoinSnapshotWith table net s = do
  ensure (net.chain == Bitcoin) WrongChain
  d <- maybe (Left (UnknownBase s.metadata.baseHash)) Right (assumeutxoForHash table s.metadata.baseHash)
  ensure (d.height == s.baseHeight) (BaseHeightMismatch s.baseHeight d.height)
  maybe (Right ()) (Left . NotInNodeOrder) s.outOfOrder
  ours <- maybe (Left WrongChain) Right s.hashSerialized
  ensure (ours == d.hashSerialized) (HashSerializedMismatch d.hashSerialized ours)
  pin <- case pinnedCommitment net d.height of
    Nothing -> Right NoPinAtHeight
    Just (pinnedHash, pinned)
      | pinnedHash /= d.blockHash -> Left (PinnedBlockDiffers d.height pinnedHash d.blockHash)
      | otherwise -> case s.utxoHash of
          Nothing -> Right PinNotComputed
          Just h
            | utxoCommitment h == pinned -> Right PinMatched
            | otherwise -> Left (CommitmentMismatch d.height pinned (utxoCommitment h))
  return
    SnapshotStart
      { height = d.height,
        blockHash = d.blockHash,
        coins = s.coins,
        chainTxCount = Just d.chainTxCount,
        trust = TrustNodeConstant,
        pinCheck = pin,
        state = maybe id withUtxoHash s.utxoHash (chainStateFromAbla Nothing)
      }

-- | The state of the adaptive block size limit that the library pins
-- after the block at a height of a network of Bitcoin Cash, next to the
-- commitment pinned there. Today only the parent of the anchor has one
-- ('Haskoin.Validation.Anchor.anchorAblaState'); a later pinned height
-- needs its state added here, read from the node with the commitment
-- (@getblockheader@ prints it as @ablastate@: @blocksize@, @epsilon@ for
-- the control size and @beta@ for the elastic buffer).
pinnedAblaState :: Network -> BlockHeight -> Maybe AblaState
pinnedAblaState net h
  | h == anchorParentHeight net = anchorAblaState net
  | otherwise = Nothing

-- | Check a snapshot of Bitcoin Cash against what the library pins for the
-- network at the base height: the commitment and the state of the size
-- limit.
verifyCashSnapshot :: Network -> ReadSummary -> Either SnapshotFileError SnapshotStart
verifyCashSnapshot net = verifyCashSnapshotWith (pinnedAblaState net) net

-- | 'verifyCashSnapshot' with these pinned states of the size limit.
verifyCashSnapshotWith ::
  (BlockHeight -> Maybe AblaState) ->
  Network ->
  ReadSummary ->
  Either SnapshotFileError SnapshotStart
verifyCashSnapshotWith ablaPins net s = do
  let h = s.baseHeight
  (pinnedHash, pinned) <- maybe (Left (NoPinnedCommitmentAt h)) Right (pinnedCommitment net h)
  abla <- maybe (Left (NoPinnedAblaState h)) Right (ablaPins h)
  cashCheck net s TrustLibraryPin pinnedHash pinned (Just abla)

-- | What a caller read from a node of its own, for a snapshot of Bitcoin
-- Cash at a height that the library does not pin: @gettxoutsetinfo ecmh
-- \<height\>@ (with @-coinstatsindex=1@) for the commitment, and
-- @getblockheader@ of the block for the state of the size limit.
data CallerCommitment = CallerCommitment
  { height :: !BlockHeight,
    blockHash :: !BlockHash,
    commitment :: !UtxoCommitment,
    ablaState :: !(Maybe AblaState)
  }
  deriving (Eq, Show)

-- | Check a snapshot of Bitcoin Cash against values the caller gives. The
-- result says 'TrustCaller': it proves only that the file is the set those
-- values describe.
verifyCashSnapshotAgainst :: CallerCommitment -> Network -> ReadSummary -> Either SnapshotFileError SnapshotStart
verifyCashSnapshotAgainst c net s = do
  ensure (c.height == s.baseHeight) (BaseHeightMismatch s.baseHeight c.height)
  cashCheck net s TrustCaller c.blockHash c.commitment c.ablaState

-- | The checks of a snapshot of Bitcoin Cash against a block hash, a
-- commitment and a state of the size limit.
cashCheck ::
  Network ->
  ReadSummary ->
  SnapshotTrust ->
  BlockHash ->
  UtxoCommitment ->
  Maybe AblaState ->
  Either SnapshotFileError SnapshotStart
cashCheck net s trust expectedHash expected abla = do
  let h = s.baseHeight
  ensure (net.chain == BitcoinCash) WrongChain
  ensure (expectedHash == s.metadata.baseHash) (PinnedBlockDiffers h expectedHash s.metadata.baseHash)
  maybe (Right ()) (Left . NotInNodeOrder) s.outOfOrder
  ensure (abla == s.metadata.ablaState) (AblaStateMismatch abla s.metadata.ablaState)
  hash <- maybe (Left UtxoHashNotComputed) Right s.utxoHash
  ensure (utxoCommitment hash == expected) (CommitmentMismatch h expected (utxoCommitment hash))
  return
    SnapshotStart
      { height = h,
        blockHash = s.metadata.baseHash,
        coins = s.coins,
        chainTxCount = Nothing,
        trust,
        pinCheck = PinMatched,
        state = withUtxoHash hash (chainStateFromAbla s.metadata.ablaState)
      }

ensure :: Bool -> e -> Either e ()
ensure ok e = if ok then Right () else Left e

-------------------------------------------------------------------------------
-- Writing
-------------------------------------------------------------------------------

-- | A writer of a snapshot in the middle of its file.
data SnapshotWriter = SnapshotWriter
  { net :: !Network,
    expected :: !Word64,
    base :: !BlockHeight,
    written :: !Word64,
    -- | the transaction of the coins held, and its coins, newest first
    group :: !(Maybe (TxHash, [(Word32, Utxo)])),
    lastCoin :: !(Maybe OutPoint)
  }

-- | Start a snapshot of the network after the block at this height: the
-- writer, and the bytes of the metadata. The coins must then come in the
-- order of the node ('inNodeOrder'), as a database of coins keyed by
-- outpoint gives them, exactly as many as the metadata says.
newSnapshotWriter :: Network -> BlockHeight -> SnapshotMetadata -> (SnapshotWriter, ByteString)
newSnapshotWriter net base m =
  ( SnapshotWriter {net, expected = m.coinCount, base, written = 0, group = Nothing, lastCoin = Nothing},
    metadataBytes m {version = versionOf net, networkMagic = net.magic}
  )

-- | Write a coin: the bytes of the coins of the previous transaction, if
-- this coin is of another one. Refused: a coin not after the previous one,
-- one coin too many, a coin above the base height or out of the money
-- range, and a script that would not read back (over 10,000 bytes on
-- Bitcoin; on Bitcoin Cash, over 10,000 bytes after its token prefix).
writeSnapshotCoin :: SnapshotWriter -> (OutPoint, Utxo) -> Either SnapshotFileError (SnapshotWriter, Builder)
writeSnapshotCoin w (op, u) = do
  ensure (maybe True (`inNodeOrder` op) w.lastCoin) (WriterOutOfOrder op)
  ensure (w.written < w.expected) (WriterCountMismatch w.expected (w.written + 1))
  ensure (u.height <= w.base) (WriterBadCoin op "above the base height")
  ensure (u.output.value <= maxMoney) (WriterBadCoin op "out of the money range")
  ensure (fromIntegral (B.length u.output.script) <= maxSize) (WriterBadCoin op "script too long")
  ensure (B.length (scriptLimitOf u.output.script) <= maxScriptSize) (WriterBadCoin op "script too long")
  let w' = w {written = w.written + 1, lastCoin = Just op}
  return $ case w.group of
    Just (txid, coins)
      | txid == op.hash -> (w' {group = Just (txid, (op.index, u) : coins)}, mempty)
      | otherwise -> (w' {group = Just (op.hash, [(op.index, u)])}, groupBytes txid coins)
    Nothing -> (w' {group = Just (op.hash, [(op.index, u)])}, mempty)
  where
    scriptLimitOf s = case w.net.chain of
      Bitcoin -> s
      BitcoinCash -> lockingScript s

-- | The bytes of the coins of one transaction (@write_coins_to_file@).
groupBytes :: TxHash -> [(Word32, Utxo)] -> Builder
groupBytes txid newestFirst =
  byteString (runPutS (serialize txid))
    <> compact (length coins)
    <> mconcat [compact (fromIntegral n) <> putCoin u | (n, u) <- coins]
  where
    coins = reverse newestFirst
    compact :: Int -> Builder
    compact = byteString . runPutS . serialize . VarInt . fromIntegral

-- | End the file: the bytes of the last transaction. Refused if fewer
-- coins were written than the metadata says.
finishSnapshotWriter :: SnapshotWriter -> Either SnapshotFileError Builder
finishSnapshotWriter w = do
  ensure (w.written == w.expected) (WriterCountMismatch w.expected w.written)
  return (maybe mempty (uncurry groupBytes) w.group)

-- | The writer as a conduit: coins in, the bytes of the file out (the
-- metadata first), in chunks of about 64 kB.
writeSnapshotC ::
  (Monad m) =>
  Network ->
  BlockHeight ->
  SnapshotMetadata ->
  ConduitT (OutPoint, Utxo) ByteString m (Either SnapshotFileError ())
writeSnapshotC net base m = do
  let (w0, header) = newSnapshotWriter net base m
  yield header
  go w0 mempty 0
  where
    go w acc size =
      await >>= \case
        Nothing -> case finishSnapshotWriter w of
          Left e -> return (Left e)
          Right b -> do
            let bytes = BL.toStrict (toLazyByteString (acc <> b))
            if B.null bytes then return () else yield bytes
            return (Right ())
        Just c -> case writeSnapshotCoin w c of
          Left e -> return (Left e)
          Right (w', b) -> do
            let bytes = BL.toStrict (toLazyByteString b)
                size' = size + B.length bytes
            if size' >= 65536
              then yield (BL.toStrict (toLazyByteString (acc <> byteString bytes))) >> go w' mempty 0
              else go w' (acc <> byteString bytes) size'
