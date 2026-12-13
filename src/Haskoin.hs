{-# LANGUAGE DuplicateRecordFields #-}

-- |
-- Module      : Haskoin
-- Description : Bitcoin (BTC and BCH) Libraries for Haskell
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- This module re-exports the core modules of the library: "Haskoin.Address",
-- "Haskoin.Block", "Haskoin.Transaction", "Haskoin.Script", "Haskoin.Crypto"
-- (hashes, keys, BIP 39 mnemonics, signatures), "Haskoin.Network" and
-- "Haskoin.Util" (marshalling and helpers).
--
-- It does not export the modules that a program needs only now and then.
-- Import each of these on its own: "Haskoin.Crypto.Keys.Slip39",
-- "Haskoin.Crypto.Hash.Kernel", "Haskoin.Util.Direct", the modules under
-- @Haskoin.Bitcoind@ and the modules under @Haskoin.Store@.
module Haskoin
  ( module Address,
    module Block,
    module Transaction,
    module Script,
    module Crypto,
    module Network,
    module Util,
  )
where

import Haskoin.Address as Address
import Haskoin.Block as Block
import Haskoin.Crypto as Crypto
import Haskoin.Network as Network
import Haskoin.Script as Script
import Haskoin.Transaction as Transaction
import Haskoin.Util as Util
