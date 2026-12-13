{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The flake of this package as the tests that run in Podman see it: the
-- programs that the tests need and that its @flake.nix@ builds, the nodes
-- ("Nodes") and the validator of the OpenAPI file ("Haskoin.Store.ApiSpec"),
-- which Nix fetches into a volume from the binary caches, as testbed's
-- "Testbed.Container.Flake" does. This module is part of the test suite only.
module TestFlake
  ( flakeFolder,
    packageAttribute,
  )
where

import Control.Monad (forM_, unless)
import Crypto.Hash (Digest, SHA256, hash)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import System.Directory (XdgDirectory (XdgCache), createDirectoryIfMissing, doesFileExist, getXdgDirectory, renameFile)
import System.FilePath (takeDirectory, (</>))
import System.Info (arch)
import System.Posix.Process (getProcessID)

-- | The flake for Podman: a copy of the files of this package's flake that
-- its programs need, in a folder of the cache of this user named after
-- their hash, so that the folder that Podman mounts and labels is small,
-- and is made once for each version of the files. The tests run from the
-- folder of the package, as Stack and Cabal run them.
flakeFolder :: IO FilePath
flakeFolder = do
  contents <- mapM (\f -> (,) f <$> B.readFile f) flakeFiles
  let digest = hash (B.concat (concatMap (\(f, b) -> [C.pack f, "\0", b, "\0"]) contents)) :: Digest SHA256
      tag = take 16 (show digest)
  cache <- getXdgDirectory XdgCache "haskoin-core-tests"
  let dir = cache </> ("flake-" <> tag)
  forM_ contents $ \(f, bytes) -> do
    let target = dir </> f
    there <- doesFileExist target
    unless there $ do
      createDirectoryIfMissing True (takeDirectory target)
      -- written whole under a name of this process first: test processes
      -- that run at once may write the same file
      pid <- getProcessID
      let partial = target <> ".partial-" <> tag <> "-" <> show pid
      B.writeFile partial bytes
      renameFile partial target
  return dir

-- | The files of the flake that its programs need: the nodes, and the
-- validator of the OpenAPI file with its script and the schemas that it
-- reads, which @flake.nix@ takes from the same paths.
flakeFiles :: [FilePath]
flakeFiles =
  [ "flake.nix",
    "flake.lock",
    "nix/bitcoind.nix",
    "nix/bitcoin-cash-node.nix",
    "scripts/validate-openapi.py",
    "test/data/oas-3.1-dialect-base.json",
    "test/data/oas-3.1-meta-base.json",
    "test/data/oas-3.1-schema-base.json",
    "test/data/oas-3.1-schema.json"
  ]

-- | The attribute of a package of the flake on this machine, such as
-- @packages.x86_64-linux.bitcoind@ for @bitcoind@.
packageAttribute :: String -> String
packageAttribute name = "packages." <> arch <> "-linux." <> name
