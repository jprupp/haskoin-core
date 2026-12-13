{-# LANGUAGE ImportQualifiedPost #-}

-- | A regtest node of Bitcoin Cash Node for the tests that sign coins that
-- hold CashTokens ("Haskoin.Transaction.BchnTokensSpec"). The node runs as
-- "Nodes" says: a plain process under Nix, a pod of Podman otherwise, one
-- node for each group of tests.
--
-- This module is part of the test suite only, not of the library.
module BitcoinCashNode
  ( -- * Running a node
    Node,
    aroundNode,
    aroundNodeWith,
    bchnVersion,

    -- * Calls
    RpcError (..),
    rpc,
    at,
    textAt,
  )
where

import Nodes (Node, NodeKind (..), RpcError (..), at, release, rpc, textAt)
import Nodes qualified
import Test.Hspec (Spec, SpecWith)

-- | Release of Bitcoin Cash Node that the tests expect.
bchnVersion :: String
bchnVersion = release BitcoinCashNode

-- | Run a group of tests with a node of Bitcoin Cash Node of its own, after
-- a setup ("Nodes.aroundNode").
aroundNode :: (Node -> IO a) -> SpecWith a -> Spec
aroundNode = Nodes.aroundNode BitcoinCashNode

-- | 'aroundNode' with options of the node that replace the defaults of the
-- same name, or come after them.
aroundNodeWith :: [String] -> (Node -> IO a) -> SpecWith a -> Spec
aroundNodeWith = Nodes.aroundNodeWith BitcoinCashNode
