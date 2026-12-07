{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Transaction.Judge
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The largest transaction that a block of a network can hold.
--
-- A program that takes transactions from others, such as a server that
-- publishes what its clients post, needs a bound on what it reads before
-- it has read it: the client of Haskoin Store and its server size the body
-- of @POST \/transactions@ by it ("Haskoin.Store.Api.Transactions"). It is
-- a rule of the chain, not of relay, so no node takes a larger
-- transaction whatever its policy.
--
-- This module held the checks of a transaction without a node until 4.0.0
-- (@judge@, @judgeRelayed@ and their rules), which nothing called once
-- Haskoin Store left them to its node. Its name stays for the callers of
-- 'maxTxSize'. The verdicts on the signatures of the inputs are those of
-- 'Haskoin.Transaction.Builder.judgeInputs'.
module Haskoin.Transaction.Judge
  ( maxTxSize,
  )
where

import Haskoin.Network.Data (Network (..))

-- | The largest transaction that a block of the network can hold, in
-- bytes. With SegWit a block weighs four million units at most, and a byte
-- of witness weighs one, so a transaction that is nearly all witness comes
-- close to four million bytes. Without it, the rule of Bitcoin Cash is a
-- million bytes for a transaction (@MAX_TX_SIZE@ of Bitcoin Cash Node),
-- which its one-minute blocks of May 2027 do not change.
--
-- Nodes relay far smaller ones only, a hundred thousand bytes or so. That
-- rule is theirs to change: this is the size past which no node can take
-- the transaction.
maxTxSize :: Network -> Int
maxTxSize net
  | net.segWit = 4000000
  | otherwise = 1000000
