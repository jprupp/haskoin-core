{-# LANGUAGE ImportQualifiedPost #-}

-- | A regtest node of Bitcoin Core for the tests that check the library
-- against it: Bitcoin Core makes and checks what the library signs, and the
-- library must combine and finalize what Bitcoin Core does, as Bitcoin Core
-- does. The node runs as "Nodes" says: a plain process under Nix, a pod of
-- Podman otherwise, one node for each group of tests.
--
-- This module is part of the test suite only, not of the library.
module BitcoinCore
  ( -- * Running a node
    Node,
    aroundNode,
    aroundNodeWith,
    coreVersion,

    -- * Calls
    RpcError (..),
    rpc,
    walletRpc,
    at,
    textAt,
  )
where

import Nodes (Node, NodeKind (..), RpcError (..), at, release, rpc, textAt, walletRpc)
import Nodes qualified
import Test.Hspec (Spec, SpecWith)

-- | Release of Bitcoin Core that the tests expect.
coreVersion :: String
coreVersion = release BitcoinCore

-- | Run a group of tests with a node of Bitcoin Core of its own, after a
-- setup ("Nodes.aroundNode").
aroundNode :: (Node -> IO a) -> SpecWith a -> Spec
aroundNode = Nodes.aroundNode BitcoinCore

-- | 'aroundNode' with options of the node that replace the defaults of the
-- same name, such as @-par=4@ for a node that checks the scripts of a
-- block on a queue of threads, as a node with several cores does by
-- default.
aroundNodeWith :: [String] -> (Node -> IO a) -> SpecWith a -> Spec
aroundNodeWith = Nodes.aroundNodeWith BitcoinCore
