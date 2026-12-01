{-# LANGUAGE DuplicateRecordFields #-}

-- |
-- Module      : Haskoin
-- Description : Bitcoin (BTC/BCH) Libraries for Haskell
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- This module exports almost all of Haskoin Core, excluding only a few highly
-- specialized address and block-related functions. Of validation it exports
-- the entry for both chains, "Haskoin.Validation"; the modules of each chain
-- (@Haskoin.Validation.BitcoinCore.*@, @Haskoin.Validation.BitcoinCashNode.*@)
-- are imported on purpose, as their names (@BlockError@, @Policy@) repeat
-- from one chain to the other.
module Haskoin
  ( module Address,
    module Block,
    module Transaction,
    module Script,
    module Crypto,
    module Network,
    module Util,
    module Validation,
  )
where

import Haskoin.Address as Address
import Haskoin.Block as Block
import Haskoin.Crypto as Crypto
import Haskoin.Network as Network
import Haskoin.Script as Script
import Haskoin.Transaction as Transaction
import Haskoin.Util as Util
import Haskoin.Validation as Validation
