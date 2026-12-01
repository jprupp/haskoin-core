{-# LANGUAGE DataKinds #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE StandaloneDeriving #-}

-- |
-- Module      : Haskoin.Network.Protocol
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Pure state machines that model how the reference node of each supported
-- network treats one peer: Bitcoin Core 32.1 for the Bitcoin networks, and
-- Bitcoin Cash Node 29.2.0 for the Bitcoin Cash networks.
--
-- The problem they solve: the peer-to-peer protocol is defined by what these
-- nodes do, not by a specification. The BIPs leave out most of what decides
-- whether a connection lives: which messages are dropped before the
-- handshake, which ones count as misbehaviour, when the node pings and how
-- long it waits, what a whitelisted peer may do that others may not. A
-- program that talks to these nodes, such as haskoin-node, needs that map to
-- behave correctly, and its tests need an oracle to compare against. Each
-- machine is a translation of the upstream source, with a t'Cite' of the file
-- and line behind every t'Effect', so the map can be checked against the code
-- and brought forward to a new release.
--
-- Pick a machine for a network with 'machine', open a 'Connection' with
-- 'start', and feed it 'Input's with 'step':
--
-- > case machine btc of
-- >   SomeMachine m ->
-- >     let c0 = start m setup
-- >         (c1, effects) = step env c0 (Receive (MVersion ver))
-- >      in ...
--
-- A machine, its connections, its t'Env', its inputs and its effects all
-- carry the t'Node' as a type parameter, so that each machine is given only
-- the verdicts and notifications that its node has (see
-- "Haskoin.Network.Protocol.Types"). A program that serves one network knows
-- its node and writes the t'Machine' directly, such as
-- @'BitcoinCore' ('Haskoin.Network.Protocol.BitcoinCore.defaultOptions' btc)@;
-- one that picks the network when it runs gets a t'SomeMachine' from
-- 'machine', and matches on the t'Machine' inside to learn the node.
--
-- The vocabulary is in "Haskoin.Network.Protocol.Types". The rules of each
-- node, with the options it reads, are in
-- "Haskoin.Network.Protocol.BitcoinCore" and
-- "Haskoin.Network.Protocol.BitcoinCashNode". The report
-- @doc\/protocol\/README.md@ of the repository describes the protocol of both
-- nodes in prose, with the same references, and is kept in step with these
-- modules.
--
-- What the machines leave out, and why:
--
-- * Validation of blocks and transactions, and the state of the chain and the
--   mempool. A machine asks the t'Env' for verdicts instead. Translating
--   consensus is a different job, and a verdict is all that the protocol
--   needs.
-- * Decisions that span peers, such as which peer to download a block from or
--   which inbound peer to evict. Where one of them changes what a peer sees,
--   it comes in as a 'Notification'.
-- * Bytes. A machine sees whole messages, and framing errors as 'FrameError'.
--   A payload that the parser of the library refuses comes as 'BadPayload',
--   with its bytes: a node reads some of those payloads, and a machine can
--   then answer from the bytes as its node does.
module Haskoin.Network.Protocol
  ( -- * Machines
    Machine (..),
    SomeMachine (..),
    machine,
    upstreamOf,
    networkOf,

    -- * Connections
    Connection (..),
    start,
    step,

    -- * Vocabulary
    module Haskoin.Network.Protocol.Types,
  )
where

import Control.DeepSeq (NFData (..))
import Haskoin.Network.Data (ChainFamily (..), Network (..))
import Haskoin.Network.Protocol.BitcoinCashNode qualified as BCHN
import Haskoin.Network.Protocol.BitcoinCore qualified as Core
import Haskoin.Network.Protocol.Types

-- | The rules of one node on one network, with its options. The parameter is
-- the node: matching on the constructor tells the type of the t'Env' and of
-- the t'Input's that the machine takes.
data Machine (n :: Node) where
  -- | Bitcoin Core, which serves the Bitcoin networks
  BitcoinCore :: !Core.Options -> Machine 'Core
  -- | Bitcoin Cash Node, which serves the Bitcoin Cash networks
  BitcoinCashNode :: !BCHN.Options -> Machine 'Bchn

deriving instance Eq (Machine n)

deriving instance Show (Machine n)

instance NFData (Machine n) where
  rnf (BitcoinCore o) = rnf o
  rnf (BitcoinCashNode o) = rnf o

-- | A machine whose node is known only when the program runs, as the one
-- that 'machine' picks for a network. Match on it to get the t'Machine'.
data SomeMachine where
  SomeMachine :: !(Machine n) -> SomeMachine

instance Show SomeMachine where
  showsPrec d (SomeMachine m) =
    showParen (d > 10) $ showString "SomeMachine " . showsPrec 11 m

instance NFData SomeMachine where
  rnf (SomeMachine m) = rnf m

-- | The machine of the reference node of a network, with the options that
-- node has when started with none: Bitcoin Cash Node for a network whose
-- 'chain' is 'BitcoinCash', Bitcoin Core otherwise.
machine :: Network -> SomeMachine
machine net = case net.chain of
  BitcoinCash -> SomeMachine (BitcoinCashNode (BCHN.defaultOptions net))
  Bitcoin -> SomeMachine (BitcoinCore (Core.defaultOptions net))

-- | The upstream release that a machine translates.
upstreamOf :: Machine n -> Upstream
upstreamOf (BitcoinCore _) = Core.upstream
upstreamOf (BitcoinCashNode _) = BCHN.upstream

-- | The network of a machine.
networkOf :: Machine n -> Network
networkOf (BitcoinCore o) = o.network
networkOf (BitcoinCashNode o) = o.network

-- | One connection as a node sees it: the rules and the state it keeps about
-- the peer. The two travel together so that a state can never be stepped by
-- the rules of the other node.
data Connection (n :: Node) where
  -- | a connection to Bitcoin Core
  CoreConnection :: !Core.Options -> !Core.State -> Connection 'Core
  -- | a connection to Bitcoin Cash Node
  BchnConnection :: !BCHN.Options -> !BCHN.State -> Connection 'Bchn

deriving instance Eq (Connection n)

deriving instance Show (Connection n)

instance NFData (Connection n) where
  rnf (CoreConnection o s) = rnf o `seq` rnf s
  rnf (BchnConnection o s) = rnf o `seq` rnf s

-- | Open a connection.
start :: Machine n -> Setup n -> Connection n
start (BitcoinCore o) s = CoreConnection o (Core.start o s)
start (BitcoinCashNode o) s = BchnConnection o (BCHN.start o s)

-- | Feed one input to a connection: the new connection and what the node did,
-- in the order it did it.
step :: Env n -> Connection n -> Input n -> (Connection n, [Effect n])
step env (CoreConnection o s) i =
  let (s', es) = Core.step o env s i
   in (CoreConnection o s', es)
step env (BchnConnection o s) i =
  let (s', es) = BCHN.step o env s i
   in (BchnConnection o s', es)
