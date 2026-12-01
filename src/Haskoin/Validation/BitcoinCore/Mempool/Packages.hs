{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Packages
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Packages of transactions as Bitcoin Core 32.1 takes them
-- (@policy\/packages.cpp@): the rules on the form of a package that need
-- no mempool, and the hash that names a package.
--
-- A package lets a child pay for a parent whose fee rate alone is below
-- what the mempool asks (CPFP): the node judges the fee rate of the two
-- together. To keep that judgement cheap and the attacks on it few, the
-- node takes only small packages of a simple form: at most 25
-- transactions and 404 000 weight units, in an order where every parent
-- comes before its children, with no two transactions spending the same
-- output ('isWellFormedPackage'), and for @submitpackage@ and the relay of
-- a parent with its orphan child, one child with some of its parents
-- ('isChildWithParents', 'isChildWithParentsTree').
--
-- The errors of a whole package are t'PackageError': its reject string
-- ('packageReason') and its class (t'PackageValidationResult'), as
-- @PackageValidationState@ holds them.
module Haskoin.Validation.BitcoinCore.Mempool.Packages
  ( -- * Constants of the node
    maxPackageCount,
    maxPackageWeight,

    -- * Errors of a package
    PackageValidationResult (..),
    PackageError (..),
    packageResult,
    packageReason,
    packageDetails,
    packageStateString,

    -- * The rules
    isTopoSortedPackage,
    isConsistentPackage,
    isWellFormedPackage,
    isChildWithParents,
    isChildWithParentsTree,
    packageHash,
  )
where

import Control.Monad (when)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.HashSet qualified as HashSet
import Data.List (sortBy)
import Data.Ord (comparing)
import Data.Text (Text)
import Haskoin.Crypto.Hash (Hash256 (get), sha256)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxIn (..), txHash, txWitnessHash)
import Haskoin.Validation.BitcoinCore.Transaction (transactionWeight)

-- | @MAX_PACKAGE_COUNT@
maxPackageCount :: Int
maxPackageCount = 25

-- | @MAX_PACKAGE_WEIGHT@
maxPackageWeight :: Int
maxPackageWeight = 404000

-- | @PackageValidationResult@ of @policy\/packages.h@: whether the package
-- itself breaks a rule, or one of its transactions does.
data PackageValidationResult
  = -- | the package breaks a rule (@PCKG_POLICY@)
    PackagePolicy
  | -- | a transaction of the package was refused (@PCKG_TX@)
    PackageTx
  | -- | the mempool failed (@PCKG_MEMPOOL_ERROR@)
    PackageMempoolError
  deriving (Eq, Show, Enum, Bounded)

-- | Why the node refuses a package as a whole: each constructor is one
-- reject string of Bitcoin Core 32.1 ('packageReason'), with what its
-- debug message names ('packageDetails').
data PackageError
  = -- | @package-too-many-transactions@
    PackageTooManyTransactions
  | -- | @package-too-large@: over 'maxPackageWeight', for more than one
    -- transaction
    PackageTooLarge
  | -- | @package-contains-duplicates@: two transactions of one id
    PackageContainsDuplicates
  | -- | @package-not-sorted@: a parent after its child
    PackageNotSorted
  | -- | @conflict-in-package@: two transactions spend one output, or one
    -- has no input
    ConflictInPackage
  | -- | @package-not-child-with-parents@: not one child and parents of it
    PackageNotChildWithParents
  | -- | @TRUC-violation@ of a package, with the message of the rule
    PackageTrucViolation !Text
  | -- | @package RBF failed: package must be 1-parent-1-child@
    PackageRbfNotOneParentOneChild
  | -- | @package RBF failed: new transaction cannot have mempool ancestors@
    PackageRbfMempoolAncestors
  | -- | @package RBF failed: too many potential replacements@, with the
    -- message
    PackageRbfTooManyReplacements !Text
  | -- | @package RBF failed: insufficient anti-DoS fees@, with the message
    PackageRbfInsufficientFees !Text
  | -- | @package RBF failed: package feerate is less than or equal to
    -- parent feerate@, with the message
    PackageRbfFeerateNotAboveParent !Text
  | -- | @package RBF failed: @ and the reason the diagram check gives
    PackageRbfDiagram !Text
  | -- | @too-large-cluster@: the package would make a cluster too large
    PackageTooLargeCluster
  | -- | @transaction failed@: a transaction of the package was refused,
    -- and its own result says why
    PackageTransactionFailed
  | -- | @unspent-dust@: a child leaves dust of its parent unspent
    PackageUnspentDust
  deriving (Eq, Show)

-- | The class of a package error.
packageResult :: PackageError -> PackageValidationResult
packageResult e = case e of
  PackageTransactionFailed -> PackageTx
  PackageUnspentDust -> PackageTx
  _ -> PackagePolicy

-- | The reject string of the node.
packageReason :: PackageError -> Text
packageReason e = case e of
  PackageTooManyTransactions -> "package-too-many-transactions"
  PackageTooLarge -> "package-too-large"
  PackageContainsDuplicates -> "package-contains-duplicates"
  PackageNotSorted -> "package-not-sorted"
  ConflictInPackage -> "conflict-in-package"
  PackageNotChildWithParents -> "package-not-child-with-parents"
  PackageTrucViolation _ -> "TRUC-violation"
  PackageRbfNotOneParentOneChild -> "package RBF failed: package must be 1-parent-1-child"
  PackageRbfMempoolAncestors -> "package RBF failed: new transaction cannot have mempool ancestors"
  PackageRbfTooManyReplacements _ -> "package RBF failed: too many potential replacements"
  PackageRbfInsufficientFees _ -> "package RBF failed: insufficient anti-DoS fees"
  PackageRbfFeerateNotAboveParent _ ->
    "package RBF failed: package feerate is less than or equal to parent feerate"
  PackageRbfDiagram why -> "package RBF failed: " <> why
  PackageTooLargeCluster -> "too-large-cluster"
  PackageTransactionFailed -> "transaction failed"
  PackageUnspentDust -> "unspent-dust"

-- | The debug message of the node, empty where it has none.
packageDetails :: PackageError -> Text
packageDetails e = case e of
  PackageTrucViolation m -> m
  PackageRbfTooManyReplacements m -> m
  PackageRbfInsufficientFees m -> m
  PackageRbfFeerateNotAboveParent m -> m
  _ -> ""

-- | @ValidationState::ToString@: the reject string, and the debug message
-- after a comma if there is one. This is the @package_msg@ of
-- @submitpackage@ and the @package-error@ of @testmempoolaccept@.
packageStateString :: PackageError -> Text
packageStateString e
  | packageDetails e == "" = packageReason e
  | otherwise = packageReason e <> ", " <> packageDetails e

-- | @IsTopoSortedPackage@: no transaction spends an output of one that
-- comes after it.
isTopoSortedPackage :: [Tx] -> Bool
isTopoSortedPackage txs = go (HashSet.fromList (map txHash txs)) txs
  where
    go :: HashSet.HashSet TxHash -> [Tx] -> Bool
    go _ [] = True
    go later (t : ts)
      | any (\i -> HashSet.member i.outpoint.hash later) t.inputs = False
      | otherwise = go (HashSet.delete (txHash t) later) ts

-- | @IsConsistentPackage@: no two transactions spend one output, and every
-- transaction has an input. Two inputs of one transaction that spend one
-- output are left to 'Haskoin.Validation.BitcoinCore.Transaction.checkTransaction',
-- which refuses them for a block too.
isConsistentPackage :: [Tx] -> Bool
isConsistentPackage = go HashSet.empty
  where
    go :: HashSet.HashSet OutPoint -> [Tx] -> Bool
    go _ [] = True
    go seen (t : ts)
      | null t.inputs = False
      | any (\i -> HashSet.member i.outpoint seen) t.inputs = False
      | otherwise = go (foldr (HashSet.insert . (.outpoint)) seen t.inputs) ts

-- | @IsWellFormedPackage@: the rules on the form of a package, in the order
-- of the node. The weight of a package of one transaction is left to the
-- rule of its own weight.
isWellFormedPackage :: [Tx] -> Either PackageError ()
isWellFormedPackage txs = do
  let count = length txs
  when (count > maxPackageCount) $ Left PackageTooManyTransactions
  when (count > 1 && sum (map transactionWeight txs) > maxPackageWeight) $ Left PackageTooLarge
  when (HashSet.size (HashSet.fromList (map txHash txs)) /= count) $ Left PackageContainsDuplicates
  when (not (isTopoSortedPackage txs)) $ Left PackageNotSorted
  when (not (isConsistentPackage txs)) $ Left ConflictInPackage

-- | @IsChildWithParents@: at least two transactions, and every one but the
-- last is a parent of the last.
isChildWithParents :: [Tx] -> Bool
isChildWithParents txs = case reverse txs of
  child : parents@(_ : _) ->
    let spent = HashSet.fromList [i.outpoint.hash | i <- child.inputs]
     in all (\p -> HashSet.member (txHash p) spent) parents
  _ -> False

-- | @IsChildWithParentsTree@: 'isChildWithParents', and no parent spends
-- another.
isChildWithParentsTree :: [Tx] -> Bool
isChildWithParentsTree txs
  | not (isChildWithParents txs) = False
  | otherwise =
      let parents = take (length txs - 1) txs
          ids = HashSet.fromList (map txHash parents)
       in not (any (\p -> any (\i -> HashSet.member i.outpoint.hash ids) p.inputs) parents)

-- | @GetPackageHash@: the SHA-256 of the witness ids of the transactions,
-- sorted as numbers in little-endian order and written one after another.
-- The node puts it in its filter of rejected packages.
packageHash :: [Tx] -> Hash256
packageHash txs = sha256 (B.concat (sortBy (comparing B.reverse) (map wtxidBytes txs)))
  where
    wtxidBytes t = let TxHash h = txWitnessHash t in fromShort h.get
