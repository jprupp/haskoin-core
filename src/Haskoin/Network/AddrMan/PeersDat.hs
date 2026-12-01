{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.AddrMan.PeersDat
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The files of the address manager: @peers.dat@ (@AddrMan::Serialize@ and
-- @Unserialize@, and @addrdb.cpp@) and Bitcoin Core's @anchors.dat@.
--
-- A program that runs beside a node, such as an indexer started on the same
-- machine, can begin from the node's @peers.dat@ instead of from nothing,
-- and a node can load a file that the library wrote: both directions are
-- tested against the real nodes. The file holds the secret key of the
-- manager; keep it private.
--
-- = The format
--
-- After four bytes of network magic: a format byte, a compatibility byte,
-- the key, the counts of new and tried entries, the number of new buckets
-- (XOR @2^30@, so that the first version of the format refuses it), the new
-- entries, the tried entries, the list of new entries of each new bucket,
-- and the version of the asmap; then the double SHA-256 of everything
-- before it. The tables themselves are not written: the reader puts each
-- tried entry back where its hash says, and each new entry back into the
-- buckets of the list, if the number of buckets and the asmap are the same,
-- or else where its first source puts it. Entries that find their place
-- taken are lost.
--
-- Bitcoin Core 32.1 writes format 4 (several ports for one address) with
-- the compatibility byte 36 (it can be read by a node that knows format 4)
-- and reads formats 0 to 4 and any later format that says it can be read as
-- format 4. Bitcoin Cash Node 29.2.0 writes format 3 with the byte 32 (the
-- size of the key) and reads formats 0 to 3. Neither reads the other's
-- files: Bitcoin Cash Node refuses format 4, and Bitcoin Core refuses the
-- version field that Bitcoin Cash Node writes before each address. The
-- magic also differs: Bitcoin Core writes the magic of its messages,
-- Bitcoin Cash Node a magic of its own for files ('peersDatMagic').
--
-- The nodes write the entries in the order of a hash map; the library
-- writes them in the order they were made. A file read and written again
-- may therefore differ in that order, but holds the same entries.
module Haskoin.Network.AddrMan.PeersDat
  ( -- * peers.dat
    encodeAddrMan,
    decodeAddrMan,
    encodePeersDat,
    decodePeersDat,
    peersDatMagic,
    isVersionError,

    -- * anchors.dat
    encodeAnchors,
    decodeAnchors,
    maxBlockRelayOnlyAnchors,
  )
where

import Control.Monad (forM, replicateM, when)
import Crypto.Hash (Digest, SHA256, hash)
import Data.Bits (shiftR, xor)
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Int (Int32)
import Data.IntMap.Strict qualified as IntMap
import Data.Map.Strict qualified as Map
import Data.Sequence qualified as Seq
import Data.Word (Word32)
import Haskoin.Network.AddrMan.Address
import Haskoin.Network.AddrMan.Asmap (asmapVersion)
import Haskoin.Network.AddrMan.Internal
import Haskoin.Network.AddrMan.Random (Gen, rand256)
import Haskoin.Network.AddrMan.Serial
import Haskoin.Network.Data (ChainFamily (..), Network (..))

-- | The four bytes at the start of @peers.dat@ of a network: the magic of
-- its messages for Bitcoin, the magic of files (@diskMagic@) for Bitcoin
-- Cash, which for its main network, @testnet3@ and @regtest@ is the magic
-- of the Bitcoin network of the same name.
peersDatMagic :: Network -> ByteString
peersDatMagic net = case net.chain of
  Bitcoin -> be32 net.magic
  BitcoinCash -> case net.name of
    "bch" -> be32 0xf9beb4d9
    "bchtest3" -> be32 0x0b110907
    "bchtest4" -> be32 0xcd22a792
    "bchreg" -> be32 0xfabfb5da
    _ -> be32 net.magic
  where
    be32 :: Word32 -> ByteString
    be32 w = B.pack [fromIntegral (w `shiftR` s) | s <- [24, 16, 8, 0]]

-- | Whether the node starts afresh on this error (after keeping the old
-- file as @peers.dat.bak@) rather than refuse to start: the file is of a
-- format it does not know.
isVersionError :: SerialError -> Bool
isVersionError = \case
  UnsupportedFormat _ _ -> True
  _ -> False

putInfo :: ChainFamily -> AddrInfo -> Builder
putInfo fam i =
  putAddressDisk fam V2 i.address
    <> putNetAddr V2 i.source
    <> putInt64le i.lastSuccess
    <> putInt32le i.attempts

getInfo :: ChainFamily -> Encoding -> Reader AddrInfo
getInfo fam e = do
  address <- getAddressDisk fam e
  source <- getNetAddr fam e
  lastSuccess <- getInt64le
  attempts <- getInt32le
  return
    AddrInfo
      { address,
        source,
        lastTry = 0,
        lastCountAttempt = 0,
        lastSuccess,
        attempts,
        refCount = 0,
        inTried = False,
        randomPos = -1
      }

-- | The manager as @peers.dat@ holds it after the magic
-- (@AddrMan::Serialize@), in the format of its node.
encodeAddrMan :: AddrMan -> ByteString
encodeAddrMan m =
  toStrict $
    header
      <> putBytes m.key
      <> putInt32le (fromIntegral m.newCount)
      <> putInt32le (fromIntegral m.triedCount)
      <> putInt32le (fromIntegral newBucketCount `xor` (1 * 2 ^ (30 :: Int)))
      <> foldMap (putInfo fam) newEntries
      <> foldMap (putInfo fam) triedEntries
      <> foldMap bucketList [0 .. newBucketCount - 1]
      <> putBytes (asmapVersion fam m.params.asmap)
  where
    fam = m.params.family
    header = case fam of
      Bitcoin -> putWord8 4 <> putWord8 (32 + 4)
      BitcoinCash -> putWord8 3 <> putWord8 32
    entries = IntMap.toAscList m.infos
    newEntries = [i | (_, i) <- entries, i.refCount > 0]
    triedEntries = [i | (_, i) <- entries, i.inTried]
    newIds = IntMap.fromList (zip [n | (n, i) <- entries, i.refCount > 0] [0 :: Int32 ..])
    bucketList b =
      let ids = [i | p <- [0 .. bucketSize - 1], Just i <- [IntMap.lookup (slot b p) m.newTable]]
       in putInt32le (fromIntegral (length ids))
            <> foldMap (\i -> putInt32le (IntMap.findWithDefault 0 i newIds)) ids

-- | A manager of the bytes of @peers.dat@ after the magic
-- (@AddrMan::Unserialize@), with the parameters and generator of a new
-- manager. The checks and the order of the node, so that the first error is
-- the node's; then the consistency check, as Bitcoin Core runs it (Bitcoin
-- Cash Node runs it only in debug builds). Bytes after
-- the manager are left alone, as the node leaves them in its stream. Bitcoin Cash
-- Node draws a new key from the generator before it reads the one of the
-- file (@Clear@), so the generator moves on by 32 bytes there.
decodeAddrMan :: Params -> Gen -> ByteString -> Either SerialError AddrMan
decodeAddrMan p g bs = fst <$> runReaderPartial (addrManReader p g) bs

-- | The reader of 'decodeAddrMan'.
addrManReader :: Params -> Gen -> Reader AddrMan
addrManReader p g0 = do
  format <- getWord8
  let g = case fam of
        Bitcoin -> g0
        BitcoinCash -> snd (rand256 g0)
  enc <- case fam of
    Bitcoin -> do
      compat <- getWord8
      when (compat < 32) $ readerFail (CompatTooLow compat)
      let lowest = compat - 32
      when (lowest > 4) $ readerFail (UnsupportedFormat format lowest)
      return (if format >= 3 then V2 else V1)
    BitcoinCash -> do
      when (format > 3) $ readerFail (UnsupportedFormat format format)
      keySize <- getWord8
      when (keySize /= 32) $ readerFail (BadKeySize keySize)
      return (if format >= 3 then V2 else V1)
  key <- getBytes 32
  nNew <- getInt32le
  nTried <- getInt32le
  nUBuckets0 <- getInt32le
  let nUBuckets = if format >= 1 then nUBuckets0 `xor` (2 ^ (30 :: Int)) else nUBuckets0
  when (nNew > fromIntegral (newBucketCount * bucketSize) || nNew < 0) $ readerFail (BadNewCount nNew)
  when (nTried > fromIntegral (triedBucketCount * bucketSize) || nTried < 0) $ readerFail (BadTriedCount nTried)
  newInfos <- replicateM (fromIntegral nNew) (getInfo fam enc)
  let m0 = empty p key g
      m1 = foldl addNewEntry m0 (zip [0 ..] newInfos)
      m2 = m1 {idCount = fromIntegral nNew}
  triedInfos <- replicateM (fromIntegral nTried) (getInfo fam enc)
  let m3 = foldl addTriedEntry m2 triedInfos
  bucketEntries <- fmap concat . forM [0 .. nUBuckets - 1] $ \b -> do
    n <- getInt32le
    idxs <- replicateM (fromIntegral (max 0 n)) getInt32le
    return [(fromIntegral b, fromIntegral i) | i <- idxs, i >= 0, i < nNew]
  serialized <- if format >= 2 then getBytes 32 else return (B.replicate 32 0)
  let supplied = asmapVersion fam p.asmap
      m4 = case fam of
        Bitcoin ->
          let restore = nUBuckets == fromIntegral newBucketCount && serialized == supplied
           in foldl (placeCore restore) m3 bucketEntries
        BitcoinCash ->
          let restore = format >= 2 && nUBuckets == fromIntegral newBucketCount && serialized == supplied
              toBucket = Map.fromList [(i, b) | (b, i) <- bucketEntries]
           in foldl (placeBchn restore toBucket) m3 [0 .. fromIntegral nNew - 1]
      orphans = [i | (i, ai) <- IntMap.toAscList m4.infos, not ai.inTried, ai.refCount == 0]
      m5 = foldl (flip delete) m4 orphans
  -- Bitcoin Cash Node checks only in debug builds
  case (fam, checkAddrMan m5) of
    (Bitcoin, code) | code /= 0 -> readerFail (ConsistencyFailed code)
    _ -> return m5
  where
    fam = p.family
    addNewEntry m (n, ai0) =
      let ai = ai0 {randomPos = Seq.length m.randomOrder}
       in netCount (infoNet m ai) (addNew 1) $
            m
              { infos = IntMap.insert n ai m.infos,
                index = Map.insert (indexKey fam ai.address.service) n m.index,
                randomOrder = m.randomOrder Seq.|> n,
                newCount = m.newCount + 1
              }
    addTriedEntry m ai0 =
      let kb = infoTriedBucket m ai0
          kp = infoPosition m False kb ai0
       in if isValid fam ai0.address.service.addr && not (IntMap.member (slot kb kp) m.triedTable)
            then
              let n = m.idCount
                  ai = ai0 {randomPos = Seq.length m.randomOrder, inTried = True}
               in netCount (infoNet m ai) (addTried 1) $
                    m
                      { infos = IntMap.insert n ai m.infos,
                        index = Map.insert (indexKey fam ai.address.service) n m.index,
                        randomOrder = m.randomOrder Seq.|> n,
                        triedTable = IntMap.insert (slot kb kp) n m.triedTable,
                        idCount = n + 1,
                        triedCount = m.triedCount + 1
                      }
            else m
    place n b m =
      let pos = maybe 0 (\ai -> infoPosition m True b ai) (IntMap.lookup n m.infos)
       in if IntMap.member (slot b pos) m.newTable
            then Nothing
            else
              Just
                m
                  { newTable = IntMap.insert (slot b pos) n m.newTable,
                    infos = IntMap.adjust (\ai -> ai {refCount = ai.refCount + 1}) n m.infos
                  }
    primary n m = case IntMap.lookup n m.infos of
      Nothing -> m
      Just ai -> maybe m id (place n (infoNewBucket m ai ai.source) m)
    placeCore restore m (b, n) = case IntMap.lookup n m.infos of
      Nothing -> m
      Just ai
        | not (isValid fam ai.address.service.addr) -> m
        | ai.refCount >= newBucketsPerAddress -> m
        | restore, Just m' <- place n b m -> m'
        | otherwise -> primary n m
    placeBchn restore toBucket m n = case IntMap.lookup n m.infos of
      Nothing -> m
      Just ai ->
        let b = Map.findWithDefault 0 n toBucket
         in if restore && ai.refCount < newBucketsPerAddress
              then maybe (primary n m) id (place n b m)
              else primary n m

doubleSha :: ByteString -> ByteString
doubleSha bs =
  let h1 = BA.convert (hash bs :: Digest SHA256) :: ByteString
   in BA.convert (hash h1 :: Digest SHA256)

-- | The whole @peers.dat@ (@DumpPeerAddresses@): the magic of four bytes,
-- the manager, and the double SHA-256 of both.
encodePeersDat :: ByteString -> AddrMan -> ByteString
encodePeersDat magic m =
  let body = magic <> encodeAddrMan m
   in body <> doubleSha body

-- | A manager of a whole @peers.dat@ (@LoadAddrman@): the magic must be
-- that of the network, and the hash at the end must match. Bytes after the
-- hash are ignored, as the node ignores them.
decodePeersDat :: ByteString -> Params -> Gen -> ByteString -> Either SerialError AddrMan
decodePeersDat magic p g bs = do
  let (start, rest) = B.splitAt 4 bs
  when (B.length start < 4) $ Left EndOfData
  when (start /= magic) $ Left (BadMagic start)
  (m, left) <- runReaderPartial (addrManReader p g) rest
  let used = B.length rest - B.length left
      sumBytes = B.take 32 left
  when (B.length sumBytes < 32) $ Left EndOfData
  when (sumBytes /= doubleSha (B.take (4 + used) bs)) $ Left ChecksumMismatch
  return m

-- | The most addresses kept in @anchors.dat@ (@MAX_BLOCK_RELAY_ONLY_ANCHORS@): 2.
maxBlockRelayOnlyAnchors :: Int
maxBlockRelayOnlyAnchors = 2

-- | @anchors.dat@ of Bitcoin Core (@DumpAnchors@): the addresses of the
-- block-relay-only peers the node had when it stopped, which it tries first
-- when it starts again, so that an attacker who can make it restart does
-- not get to choose its peers. The magic, the addresses in the BIP 155 form
-- of the disk, and the double SHA-256.
encodeAnchors :: ByteString -> [Address] -> ByteString
encodeAnchors magic as =
  let body =
        magic
          <> toStrict
            (putCompactSize (fromIntegral (length as)) <> foldMap (putAddressDisk Bitcoin V2) as)
   in body <> doubleSha body

-- | The addresses of @anchors.dat@ (@ReadAnchors@). The node reads at most
-- 'maxBlockRelayOnlyAnchors' of them, deletes the file, and treats any
-- error as no anchors.
decodeAnchors :: ByteString -> ByteString -> Either SerialError [Address]
decodeAnchors magic bs = do
  let (start, rest) = B.splitAt 4 bs
  when (B.length start < 4) $ Left EndOfData
  when (start /= magic) $ Left (BadMagic start)
  (as, left) <- runReaderPartial reader rest
  let used = B.length rest - B.length left
      sumBytes = B.take 32 left
  when (B.length sumBytes < 32) $ Left EndOfData
  when (sumBytes /= doubleSha (B.take (4 + used) bs)) $ Left ChecksumMismatch
  return as
  where
    reader = do
      n <- getCompactSize
      replicateM (fromIntegral n) (getAddressDisk Bitcoin V2)
