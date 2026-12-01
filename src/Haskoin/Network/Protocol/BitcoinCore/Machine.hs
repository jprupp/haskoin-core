{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DataKinds #-}
{-# LANGUAGE MonoLocalBinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Protocol.BitcoinCore.Machine
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The small state monad in which the handlers of
-- "Haskoin.Network.Protocol.BitcoinCore" are written, and the primitives
-- that every handler uses: send a message, drop one, disconnect, flag
-- misbehaviour, draw randomness.
--
-- The handlers are translations of C++ functions that mutate the state of
-- a peer and push messages as they go, and stop early with @return@. A
-- state monad that collects t'Effect's in order keeps the translation close
-- to that shape, so that a reader can follow both side by side. The
-- alternative, threading a state and a list of effects through every
-- function by hand, made the handlers twice as long and hid the order of the
-- decisions, which is what the machine is for.
--
-- A handler stops early with 'stop', as the C++ function returns; 'scoped'
-- runs a sub-handler whose early return ends only that sub-handler.
--
-- 'send' applies the one filter of the transport that a peer can observe:
-- on a private broadcast connection, the node sends only @version@,
-- @verack@, @inv@, @tx@ and @ping@ (@CConnman::PushMessage@,
-- @src\/net.cpp@).
module Haskoin.Network.Protocol.BitcoinCore.Machine
  ( M,
    Run (..),
    runM,
    stop,
    scoped,
    opts,
    env,
    learnHeaders,
    now,
    getS,
    putS,
    modifyS,
    modifyBlocks,
    modifyTxRelay,
    emit,
    send,
    ignore,
    process,
    disconnect,
    misbehaving,
    random,
    isConn,
    isInbound,
    isPrivateBroadcast,
    whenM,
    unlessM,
  )
where

import Control.Applicative ((<|>))
import Control.Monad (ap, liftM, unless, when)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Maybe (mapMaybe)
import Haskoin.Block.Common (BlockHeader (..), BlockHeight)
import Haskoin.Network.Message (Message (..))
import Haskoin.Network.Protocol.BitcoinCore.State
import Haskoin.Network.Protocol.Types

-- | What a step works on: the options and the environment, which do not
-- change, the state of the peer, and the effects so far, newest first.
data Run = Run
  { options :: !Options,
    environment :: Env 'Core,
    state :: !State,
    effects :: ![Effect 'Core]
  }

-- | The monad of the handlers: a function from the t'Run' before to a
-- result and the t'Run' after, with an early exit: 'Nothing' is a handler
-- that called 'stop', and keeps what it did up to there. It does what a
-- state monad with an exception would, written out so that the library
-- needs no monad transformer.
newtype M a = M (Run -> (Maybe a, Run))

instance Functor M where
  fmap = liftM

instance Applicative M where
  pure a = M (\r -> (Just a, r))
  (<*>) = ap

instance Monad M where
  M f >>= k = M $ \r -> case f r of
    (Just a, r') -> case k a of
      M g -> g r'
    (Nothing, r') -> (Nothing, r')

-- | Run a handler: the new state and the effects in the order they
-- happened.
runM :: Options -> Env 'Core -> State -> M () -> (State, [Effect 'Core])
runM o e s m =
  let r = execM (scoped m) (Run o e s [])
   in (r.state, reverse r.effects)
  where
    execM (M f) r0 = snd (f r0)

-- | Return from the handler now, keeping what it did so far.
stop :: M a
stop = M (\r -> (Nothing, r))

-- | Run a sub-handler; its 'stop' returns to here.
scoped :: M () -> M ()
scoped (M f) = M (\r -> case f r of (_, r') -> (Just (), r'))

-- | A part of the t'Run'.
gets :: (Run -> a) -> M a
gets g = M (\r -> (Just (g r), r))

-- | Change the t'Run', forcing the new one.
modify' :: (Run -> Run) -> M ()
modify' g = M (\r -> let !r' = g r in (Just (), r'))

-- | The options of the node.
opts :: M Options
opts = gets (.options)

-- | The environment of this step.
env :: M (Env 'Core)
env = gets (.environment)

-- | Headers that validation has just accepted join the block index for the
-- rest of the step, as @ProcessNewBlockHeaders@ adds them upstream before
-- the handler goes on: the peer's best block, @sendheaders@ and the direct
-- fetch look them up. What the t'Env' already knows comes first.
--
-- The locator of a new header (@GetLocator@) is built here, by walking its
-- ancestors: the t'Env' cannot know it yet.
learnHeaders :: [(BlockHeader, BlockInfo)] -> M ()
learnHeaders xs = modify' $ \r ->
  let e = r.environment
      known = Map.fromList [(i.hash, (h, i)) | (h, i) <- xs]
      lookup' h = e.lookupBlock h <|> (snd <$> Map.lookup h known)
      header' h = e.headerOf h <|> (fst <$> Map.lookup h known)
      -- the ancestor of a block at a height, on the active chain by height
      ancestor target b
        | b.height == target = Just b.hash
        | b.height < target = Nothing
        | b.inActiveChain = (.hash) <$> e.blockAtHeight target
        | otherwise = header' b.hash >>= lookup' . (.prev) >>= ancestor target
      locator h = case Map.lookup h known of
        Nothing -> e.locatorFrom h
        Just (_, i) -> mapMaybe (`ancestor` i) (locatorHeights i.height)
   in r
        { environment =
            e
              { lookupBlock = lookup',
                headerOf = header',
                locatorFrom = locator
              }
        }

-- | The heights of a block locator from a height (@LocatorEntries@,
-- @src\/chain.cpp@): eleven one apart, then steps that double, each taken
-- before it doubles, and the genesis block.
locatorHeights :: BlockHeight -> [BlockHeight]
locatorHeights = go 1 (0 :: Int)
  where
    go stride count h
      | h == 0 = [0]
      | otherwise =
          let next = if stride >= h then 0 else h - stride
              stride' = if count + 1 > 10 then stride * 2 else stride
           in h : go stride' (count + 1) next

-- | The time of this step.
now :: M Micros
now = gets (.environment.now)

-- | The state of the peer.
getS :: M State
getS = gets (.state)

-- | Replace the state of the peer.
putS :: State -> M ()
putS s = modify' $ \r -> r {state = s}

-- | Change the state of the peer.
modifyS :: (State -> State) -> M ()
modifyS f = modify' $ \r -> r {state = f r.state}

-- | Change the block download state.
modifyBlocks :: (BlockState -> BlockState) -> M ()
modifyBlocks f = modifyS $ \s -> s {blocks = f s.blocks}

-- | Change the transaction relay state, if there is one.
modifyTxRelay :: (TxRelay -> TxRelay) -> M ()
modifyTxRelay f = modifyS $ \s -> s {txRelay = f <$> s.txRelay}

-- | Record an effect.
emit :: Action 'Core -> Cite -> M ()
emit a c = modify' $ \r -> r {effects = Effect a c : r.effects}

-- | Send a message, and note the time of the last send for the inactivity
-- checks. On a private broadcast connection, only the messages that
-- @CConnman::PushMessage@ lets through are sent; the others are dropped
-- without a trace, as upstream does.
send :: Message -> Cite -> M ()
send m c = do
  pb <- isPrivateBroadcast
  unless (pb && not (allowed m)) $ do
    t <- now
    modifyS $ \s -> s {lastSend = Just t}
    emit (Send m) c
  where
    allowed (MVersion _) = True
    allowed MVerAck = True
    allowed (MInv _) = True
    allowed (MTx _) = True
    allowed (MPing _) = True
    allowed _ = False

-- | Drop the message without an answer.
ignore :: Cite -> M ()
ignore = emit Ignore

-- | An effect on the rest of the node that the peer does not see.
process :: Text -> Cite -> M ()
process t = emit (Process t)

-- | Close the connection (@fDisconnect = true@). Nothing more is processed
-- for the peer after this.
disconnect :: DisconnectReason -> Cite -> M ()
disconnect r c = do
  modifyS $ \s -> s {disconnected = True}
  emit (Disconnect r) c

-- | @Misbehaving@: flag the peer for discouragement, which
-- @MaybeDiscourageAndDisconnect@ acts on before the node sends anything
-- more. There is no score in Bitcoin Core 32.1: one call is enough. The
-- t'Cite' is kept to explain the 'Discourage' effect when it comes.
misbehaving :: Cite -> M ()
misbehaving c = modifyS $ \s -> s {shouldDiscourage = Just c}

-- | Draw from the randomness of the node.
random :: (Rng -> (a, Rng)) -> M a
random f = do
  s <- getS
  let (a, g) = f s.rng
  putS s {rng = g}
  return a

-- | The connection is of this type.
isConn :: ConnectionType 'Core -> M Bool
isConn t = (== t) . (.connectionType) <$> getS

-- | The peer connected to the node.
isInbound :: M Bool
isInbound = isConn Inbound

-- | A private broadcast connection.
isPrivateBroadcast :: M Bool
isPrivateBroadcast = isConn PrivateBroadcast

-- | Run an action if a condition holds.
whenM :: M Bool -> M () -> M ()
whenM c a = c >>= \b -> when b a

-- | Run an action unless a condition holds.
unlessM :: M Bool -> M () -> M ()
unlessM c a = c >>= \b -> unless b a
