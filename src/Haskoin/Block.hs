{-# LANGUAGE DuplicateRecordFields #-}

-- |
-- Module      : Haskoin.Block
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Blocks and their headers as data: their types, serialization, JSON and
-- hashes, the compact form of a target, and the Merkle root of the
-- transactions of a block. The library does not keep a chain of headers,
-- check proof of work or apply the rules of a chain: a node does.
module Haskoin.Block
  ( module Haskoin.Block.Common,
    module Haskoin.Block.Merkle,
  )
where

import Haskoin.Block.Common
import Haskoin.Block.Merkle
