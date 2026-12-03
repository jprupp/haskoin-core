{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | A made-up chain for the locator specs of both protocol machines, and an
-- environment of it that knows only some of its blocks, as a real caller's
-- does.
--
-- The driver of haskoin-node (@gather@ of @Haskoin.Node.Driver@) reads for
-- each step only what the step names: the tip, the best header, the blocks
-- of the input and of the state of the connection, twenty ancestors of the
-- parent of a @headers@ message, and the locators of the best header, of the
-- tip, of the blocks it was told about and of their parents. Its
-- @blockAtHeight@ holds the heights of those blocks alone. The specs of the
-- machines had complete environments, so a machine that built a locator by
-- walking @blockAtHeight@ passed them, and sent a locator cut short to real
-- peers. The environment here has the holes of the driver's.
module ProtocolChain
  ( madeChain,
    chainHashAt,
    chainLocator,
    partialEnv,
    partialEnvWith,
  )
where

import Data.Map.Strict qualified as Map
import Data.Word (Word32)
import Haskoin.Block
import Haskoin.Network.Protocol.Types

-- | A chain of so many headers after a genesis header, genesis first, each
-- the child of the one before. The last has the given time, and each one
-- before it is ten minutes older.
madeChain :: BlockHeader -> Int -> Word32 -> [BlockHeader]
madeChain g n t = take (n + 1) (iterate child g)
  where
    child p =
      let i = p.nonce + 1 - g.nonce
       in p {prev = headerHash p, nonce = p.nonce + 1, timestamp = t - 600 * (fromIntegral n - i)}

-- | The hash of the header of a chain at a height.
chainHashAt :: [BlockHeader] -> BlockHeight -> BlockHash
chainHashAt hs n = case drop (fromIntegral n) hs of
  h : _ -> headerHash h
  [] -> error ("chainHashAt: the chain has no height " <> show n)

-- | The whole locator of the block of a chain at a height, as the nodes
-- build it.
chainLocator :: [BlockHeader] -> BlockHeight -> BlockLocator
chainLocator hs n = map (chainHashAt hs) (locatorHeights n)

-- | An environment of a chain whose active part ends at a height, which is
-- also the best header, that knows only the blocks at some heights besides
-- the tip, and the locators of some blocks besides those of the tip, the
-- best header and their parents. Any other locator is an error, as in the driver. The headers of
-- the chain above the tip are not in the node's index: a test sends them.
partialEnv :: Env n -> [BlockHeader] -> BlockHeight -> [BlockHeight] -> [BlockHeight] -> Env n
partialEnv e0 hs tipHeight = partialEnvWith e0 hs tipHeight tipHeight

-- | 'partialEnv' of a node whose index holds the headers of the chain up to
-- a height at or above the tip, the last of them its best header. The
-- ancestors of any block of the index are known at every height
-- (@ancestorOf@), as the driver must give them; those of a block outside it
-- are an error.
partialEnvWith :: Env n -> [BlockHeader] -> BlockHeight -> BlockHeight -> [BlockHeight] -> [BlockHeight] -> Env n
partialEnvWith e0 hs tipHeight indexHeight heights locatedHeights =
  e0
    { tip = tipInfo,
      bestHeader = infoAt indexHeight,
      lookupBlock = \h -> fst <$> Map.lookup h known,
      headerOf = \h -> snd <$> Map.lookup h known,
      blockAtHeight = (`Map.lookup` byHeight),
      blockData = const Nothing,
      locatorFrom = \h -> case Map.lookup h located of
        Just n -> chainLocator hs n
        Nothing -> error ("partialEnv: no locator was gathered for block " <> show h),
      locatorBelow = \h top -> case Map.lookup h located of
        Just n -> map (chainHashAt hs) (filter (<= n) (locatorHeights top))
        Nothing -> error ("partialEnv: no locator was gathered below block " <> show h),
      ancestorOf = \h n -> case Map.lookup h indexed of
        Just top | n <= top -> infoAt n
        _ -> error ("partialEnv: no ancestor at height " <> show n <> " of block " <> show h)
    }
  where
    infos = zipWith3 info [0 ..] hs (scanl1 (+) (map headerWork hs))
    info n h w =
      ( BlockInfo
          { hash = headerHash h,
            height = n,
            status = if n <= tipHeight then HaveData else HeaderOnly,
            inActiveChain = n <= tipHeight,
            work = w,
            time = h.timestamp
          },
        h
      )
    infoAt n = case drop (fromIntegral n) infos of
      (i, _) : _ -> i
      [] -> error ("partialEnv: the chain has no height " <> show n)
    tipInfo = infoAt tipHeight
    indexed = Map.fromList [(i.hash, i.height) | (i, _) <- infos, i.height <= indexHeight]
    wanted = tipHeight : indexHeight : heights
    -- the driver gathers the locators of the tip, the best header and their
    -- parents
    withParent n = n : [n - 1 | n > 0]
    known = Map.fromList [(i.hash, x) | x@(i, _) <- infos, i.height `elem` wanted]
    byHeight = Map.fromList [(i.height, i) | (i, _) <- Map.elems known, i.inActiveChain]
    located =
      Map.fromList
        [ (chainHashAt hs n, n)
        | n <- concatMap withParent [tipHeight, indexHeight] <> locatedHeights
        ]
