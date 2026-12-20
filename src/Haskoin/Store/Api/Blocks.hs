{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Blocks
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The endpoints of the blocks of the API of Haskoin Store, as values of
-- warpy: blocks by hash, height and time, the best and the latest blocks,
-- and their serialized form. Their inputs are the request types of
-- "Haskoin.Store.WebCommon".
--
-- The endpoints whose answers hold addresses or depend on SegWit are
-- functions of the network, as the codecs of their answers are.
module Haskoin.Store.Api.Blocks
  ( getBlockBest,
    getBlockBestRaw,
    getBlockLatest,
    getBlock,
    getBlockRaw,
    getBlocks,
    getBlockHeight,
    getBlockHeightRaw,
    getBlockTime,
    getBlockTimeRaw,
    getBlockMTP,
    getBlockMTPRaw,
    getBlockHeights,
  )
where

import Data.ByteString (ByteString)
import Haskoin.Block (Block)
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Network.Data (Network)
import Haskoin.Store.Api.Common
  ( blockHashWithExample,
    blockHashesWithExample,
    heightWithExample,
    heightsWithExample,
    jsonAnswer,
    listAnswer,
    noTxRequest,
    rawAnswer,
    timeWithExample,
  )
import Haskoin.Store.Api.Docs (documented, explained)
import Haskoin.Store.Api.Docs.Native
import Haskoin.Store.Api.Json (blockDataJson, rawResultJson, rawResultListJson, serialHexJson)
import Haskoin.Store.Data (BlockData)
import Haskoin.Store.WebCommon
import Warpy.Endpoint (Endpoint, alsoPost, get)
import Warpy.Request (capture, path, required, segment)
import Warpy.Response (jsonStream)
import Warpy.Stream (JsonForm (..), Stream)

-- | @GET \/block\/best@: the best block.
getBlockBest :: (KnownNetwork n) => Network n -> Endpoint GetBlockBest (BlockData n)
getBlockBest net =
  documented getBlockHeadDoc $
    get
      "The best block"
      (path "block/best" *> (GetBlockBest <$> noTxRequest (\(GetBlockBest t) -> t)))
      (jsonAnswer (blockDataJson net))

-- | @GET \/block\/best\/raw@: the best block, serialized.
getBlockBestRaw :: forall n. Network n -> Endpoint GetBlockBestRaw (Stream ByteString)
getBlockBestRaw _ =
  documented getRawBlockHeadDoc $
    get
      "The best block, serialized"
      (GetBlockBestRaw <$ path "block/best/raw")
      (rawAnswer (rawResultJson @(Block n) "RawBlock"))

-- | @GET \/block\/latest@: the newest blocks.
getBlockLatest :: (KnownNetwork n) => Network n -> Endpoint GetBlockLatest (Stream (BlockData n))
getBlockLatest net =
  documented getLatestBlocksDoc $
    get
      "The newest blocks"
      (path "block/latest" *> (GetBlockLatest <$> noTxRequest (\(GetBlockLatest t) -> t)))
      (listAnswer (blockDataJson net))

-- | @GET \/block\/:block@: a block by hash.
getBlock :: (KnownNetwork n) => Network n -> Endpoint GetBlock (BlockData n)
getBlock net =
  documented getBlockDoc $
    get
      "A block by hash"
      ( segment "block"
          *> ( GetBlock
                 <$> explained
                   blockParamDoc
                   (\c -> capture "block" c (\(GetBlock h _) -> h))
                   (blockHashWithExample net)
                 <*> noTxRequest (\(GetBlock _ t) -> t)
             )
      )
      (jsonAnswer (blockDataJson net))

-- | @GET \/block\/:block\/raw@: a block by hash, serialized.
getBlockRaw :: forall n. Network n -> Endpoint GetBlockRaw (Stream ByteString)
getBlockRaw net =
  documented getRawBlockDoc $
    get
      "A block by hash, serialized"
      ( segment "block"
          *> ( GetBlockRaw
                 <$> explained
                   blockParamDoc
                   (\c -> capture "block" c (\(GetBlockRaw h) -> h))
                   (blockHashWithExample net)
             )
          <* segment "raw"
      )
      (rawAnswer (rawResultJson @(Block n) "RawBlock"))

-- | @GET \/blocks@: blocks by hash; also under @POST@, with the hashes in a
-- form.
getBlocks :: (KnownNetwork n) => Network n -> Endpoint GetBlocks (Stream (BlockData n))
getBlocks net =
  alsoPost . documented getBlocksDoc $
    get
      "Blocks by hash"
      ( segment "blocks"
          *> ( GetBlocks
                 <$> explained
                   blocksParamDoc
                   (\c -> required "blocks" c (\(GetBlocks hs _) -> hs))
                   (blockHashesWithExample net)
                 <*> noTxRequest (\(GetBlocks _ t) -> t)
             )
      )
      (listAnswer (blockDataJson net))

-- | @GET \/block\/height\/:height@: the blocks at a height, those of other
-- chains included.
getBlockHeight :: (KnownNetwork n) => Network n -> Endpoint GetBlockHeight (Stream (BlockData n))
getBlockHeight net =
  documented getBlocksAtHeightDoc $
    get
      "Blocks at a height"
      ( path "block/height"
          *> ( GetBlockHeight
                 <$> explained
                   blockHeightParamDoc
                   (\c -> capture "height" c (\(GetBlockHeight h _) -> h))
                   heightWithExample
                 <*> noTxRequest (\(GetBlockHeight _ t) -> t)
             )
      )
      (listAnswer (blockDataJson net))

-- | @GET \/block\/height\/:height\/raw@: the blocks at a height, serialized.
getBlockHeightRaw :: forall n. Endpoint GetBlockHeightRaw (Stream (Block n))
getBlockHeightRaw =
  documented getRawBlocksAtHeightDoc $
    get
      "Blocks at a height, serialized"
      ( path "block/height"
          *> ( GetBlockHeightRaw
                 <$> explained
                   blockHeightParamDoc
                   (\c -> capture "height" c (\(GetBlockHeightRaw h) -> h))
                   heightWithExample
             )
          <* segment "raw"
      )
      (jsonStream (rawResultListJson @(Block n) "RawBlocks") (ArrayOf (serialHexJson "RawBlockHex")))

-- | @GET \/block\/time\/:time@: the last block mined at or before a time.
getBlockTime :: (KnownNetwork n) => Network n -> Endpoint GetBlockTime (BlockData n)
getBlockTime net =
  documented getBlockAtTimeDoc $
    get
      "The block of a time"
      ( path "block/time"
          *> ( GetBlockTime
                 <$> explained timeParamDoc (\c -> capture "time" c (\(GetBlockTime u _) -> u)) (timeWithExample net)
                 <*> noTxRequest (\(GetBlockTime _ t) -> t)
             )
      )
      (jsonAnswer (blockDataJson net))

-- | @GET \/block\/time\/:time\/raw@: the block of a time, serialized.
getBlockTimeRaw :: forall n. Network n -> Endpoint GetBlockTimeRaw (Stream ByteString)
getBlockTimeRaw net =
  documented getRawBlockAtTimeDoc $
    get
      "The block of a time, serialized"
      ( path "block/time"
          *> ( GetBlockTimeRaw
                 <$> explained timeParamDoc (\c -> capture "time" c (\(GetBlockTimeRaw u) -> u)) (timeWithExample net)
             )
          <* segment "raw"
      )
      (rawAnswer (rawResultJson @(Block n) "RawBlock"))

-- | @GET \/block\/mtp\/:time@: the last block whose median time past is at
-- or before a time.
getBlockMTP :: (KnownNetwork n) => Network n -> Endpoint GetBlockMTP (BlockData n)
getBlockMTP net =
  documented getBlockMTPDoc $
    get
      "The block of a median time past"
      ( path "block/mtp"
          *> ( GetBlockMTP
                 <$> explained timeParamDoc (\c -> capture "time" c (\(GetBlockMTP u _) -> u)) (timeWithExample net)
                 <*> noTxRequest (\(GetBlockMTP _ t) -> t)
             )
      )
      (jsonAnswer (blockDataJson net))

-- | @GET \/block\/mtp\/:time\/raw@: the block of a median time past,
-- serialized.
getBlockMTPRaw :: forall n. Network n -> Endpoint GetBlockMTPRaw (Stream ByteString)
getBlockMTPRaw net =
  documented getRawBlockMTPDoc $
    get
      "The block of a median time past, serialized"
      ( path "block/mtp"
          *> ( GetBlockMTPRaw
                 <$> explained timeParamDoc (\c -> capture "time" c (\(GetBlockMTPRaw u) -> u)) (timeWithExample net)
             )
          <* segment "raw"
      )
      (rawAnswer (rawResultJson @(Block n) "RawBlock"))

-- | @GET \/block\/heights@: the blocks at several heights; also under
-- @POST@, with the heights in a form.
getBlockHeights :: (KnownNetwork n) => Network n -> Endpoint GetBlockHeights (Stream (BlockData n))
getBlockHeights net =
  alsoPost . documented getBlocksAtHeightsDoc $
    get
      "Blocks at several heights"
      ( path "block/heights"
          *> ( GetBlockHeights
                 <$> explained
                   blockHeightsParamDoc
                   (\c -> required "heights" c (\(GetBlockHeights hs _) -> hs))
                   heightsWithExample
                 <*> noTxRequest (\(GetBlockHeights _ t) -> t)
             )
      )
      (listAnswer (blockDataJson net))
