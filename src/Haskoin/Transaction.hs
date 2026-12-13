{-# LANGUAGE DuplicateRecordFields #-}

-- |
-- Module      : Haskoin.Transaction
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Transactions and related code. This module re-exports:
--
-- * "Haskoin.Transaction.Common": transactions, inputs, outputs, hashes
--   and their serialization.
-- * "Haskoin.Transaction.Builder": building, signing, merging and
--   verifying standard transactions.
-- * "Haskoin.Transaction.Segwit": segregated witness data (BIP 141).
-- * "Haskoin.Transaction.Taproot": Taproot keys, script trees and
--   signatures (BIPs 340 to 342).
-- * "Haskoin.Transaction.Psbt": partially signed transactions (BIP 174 and
--   BIP 370).
-- * "Haskoin.Transaction.Genesis": the coinbase transactions of the
--   genesis blocks.
module Haskoin.Transaction
  ( module Common,
    module Builder,
    module Segwit,
    module Taproot,
    module Psbt,
    module Genesis,
  )
where

import Haskoin.Transaction.Builder as Builder
import Haskoin.Transaction.Common as Common
import Haskoin.Transaction.Genesis as Genesis
import Haskoin.Transaction.Psbt as Psbt
import Haskoin.Transaction.Segwit as Segwit
import Haskoin.Transaction.Taproot as Taproot
