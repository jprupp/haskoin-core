{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Ephemeral
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Ephemeral dust, as Bitcoin Core 32.1 has it (@policy\/ephemeral_policy.cpp@).
--
-- An output below the dust threshold costs more to spend than it is worth,
-- so the node does not relay a transaction that makes one, with one
-- exception that contracts need: a transaction may have one dust output
-- (an anchor of zero value, say) if it pays no fee at all, and a child
-- spends that output in the same package or while both are in the pool.
-- The parent cannot be mined alone for its fee, there is none, and the
-- dust is gone as soon as the child is mined with it, so the coin set does
-- not grow.
--
-- Two checks make this rule: 'preCheckEphemeralTx', in the checks of one
-- transaction (the dust is allowed only without a fee), and
-- 'checkEphemeralSpends', on a package or a child with its parents in the
-- pool (every dust output of a parent is spent by the child).
module Haskoin.Validation.BitcoinCore.Mempool.Ephemeral
  ( preCheckEphemeralTx,
    EphemeralError (..),
    ephemeralMessage,
    checkEphemeralSpends,
  )
where

import Control.Monad (when)
import Data.HashMap.Strict qualified as HashMap
import Data.Int (Int64)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..), txHash, txHashToHex, txWitnessHash)
import Haskoin.Validation.BitcoinCore.Mempool.Interface (MempoolEngine, getTx)
import Haskoin.Validation.BitcoinCore.Policy (FeeRate, getDust, isDust)
import Haskoin.Validation.BitcoinCore.Transaction (TxError (DustWithFee))

-- | @PreCheckEphemeralTx@: a transaction with a dust output pays no fee,
-- neither in fact nor after @prioritisetransaction@ (@dust@, with the
-- message @tx with dust output must be 0-fee@).
preCheckEphemeralTx :: FeeRate -> Tx -> Int64 -> Int64 -> Either TxError ()
preCheckEphemeralTx rate tx baseFee modifiedFee =
  when ((baseFee /= 0 || modifiedFee /= 0) && not (null (getDust rate tx))) $ Left DustWithFee

-- | A child that leaves dust of a parent unspent: its id and witness id.
-- The reject string is @missing-ephemeral-spends@.
data EphemeralError = MissingEphemeralSpends !TxHash !TxHash
  deriving (Eq, Show)

-- | The debug message of the node.
ephemeralMessage :: EphemeralError -> Text
ephemeralMessage (MissingEphemeralSpends t w) =
  T.concat ["tx ", txHashToHex t, " (wtxid=", txHashToHex w, ") did not spend parent's ephemeral dust"]

-- | @CheckEphemeralSpends@: for each transaction of the package in order,
-- every dust output of each of its parents, in the package or in the pool,
-- is spent by it. The first that leaves one is the error.
{-# INLINEABLE checkEphemeralSpends #-}
checkEphemeralSpends :: (MempoolEngine p) => FeeRate -> p -> [Tx] -> Either EphemeralError ()
checkEphemeralSpends rate pool package = mapM_ check package
  where
    byId = HashMap.fromList [(txHash t, t) | t <- package]
    parent :: TxHash -> Maybe Tx
    parent h = maybe (getTx h pool) Just (HashMap.lookup h byId)
    check :: Tx -> Either EphemeralError ()
    check tx = do
      let parentIds = Set.toList (Set.fromList [i.outpoint.hash | i <- tx.inputs])
          dust =
            Set.fromList
              [ OutPoint h (fromIntegral n)
              | h <- parentIds,
                Just p <- [parent h],
                (n, o) <- zip [0 :: Int ..] p.outputs,
                isDust rate o
              ]
          unspent = foldl' (flip Set.delete) dust [i.outpoint | i <- tx.inputs]
      when (not (Set.null unspent)) $ Left (MissingEphemeralSpends (txHash tx) (txWitnessHash tx))
