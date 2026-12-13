{-# LANGUAGE DuplicateRecordFields #-}

-- |
-- Module      : Haskoin.Network
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The parts of this module:
--
-- * the networks that the library knows ("Haskoin.Network.Constants");
-- * the record that sets one network apart from another
--   ("Haskoin.Network.Data");
-- * the variable-length integers and strings of the serialization
--   ("Haskoin.Network.Common");
-- * the Bloom filters of BIP 37 ("Haskoin.Network.Bloom"), which a client
--   of Haskoin Store sends to choose the events it hears of;
-- * the ticks of a chain, with the subsidy that they give
--   ("Haskoin.Network.Ticks"), for the one-minute blocks of Bitcoin Cash.
module Haskoin.Network
  ( module Data,
    module Constants,
    module Common,
    module Bloom,
    module Ticks,
  )
where

import Haskoin.Network.Bloom as Bloom
import Haskoin.Network.Common as Common
import Haskoin.Network.Constants as Constants
import Haskoin.Network.Data as Data
import Haskoin.Network.Ticks as Ticks
