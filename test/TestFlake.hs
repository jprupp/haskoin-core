{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The flake of jprupp\/haskoin as the tests that run in Podman see it: the
-- programs that the tests need and that its @flake.nix@ builds, the nodes
-- ("Nodes"), which Nix fetches into a volume from the binary caches, as testbed's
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
import Data.List (sort)
import System.Directory
  ( XdgDirectory (XdgCache),
    createDirectoryIfMissing,
    doesDirectoryExist,
    doesFileExist,
    getCurrentDirectory,
    getXdgDirectory,
    listDirectory,
    renameFile,
  )
import System.Environment (lookupEnv)
import System.FilePath (takeDirectory, (</>))
import System.Info (arch)
import System.Posix.Process (getProcessID)

-- | The flake for Podman: a copy of the files of the flake that its
-- programs need, in a folder of the cache of this user named after
-- their hash, so that the folder that Podman mounts and labels is small,
-- and is made once for each version of the files.
flakeFolder :: IO FilePath
flakeFolder = do
  root <- workspace
  files <- flakeFiles root
  contents <- mapM (\f -> (,) f <$> B.readFile (root </> f)) files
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

-- | The files of the flake that its programs need, by their paths in the
-- folder of the flake.
flakeFiles :: FilePath -> IO [FilePath]
flakeFiles root = (["flake.nix", "flake.lock"] <>) <$> under "nix"
  where
    under dir = concat <$> (listDirectory (root </> dir) >>= mapM (entry . (dir </>)) . sort)
    entry path = do
      folder <- doesDirectoryExist (root </> path)
      if folder then under path else return [path]

-- | The folder of jprupp\/haskoin, whose flake builds the programs: the one
-- that @HASKELL_DEV_WORKSPACE@ names, as for @haskell-dev@, or else the
-- nearest above the folder of the tests that has a @flake.nix@.
workspace :: IO FilePath
workspace = lookupEnv "HASKELL_DEV_WORKSPACE" >>= maybe (getCurrentDirectory >>= nearest) return
  where
    nearest dir = do
      here <- doesFileExist (dir </> "flake.nix")
      next here (takeDirectory dir)
      where
        next True _ = return dir
        next False above
          | above /= dir = nearest above
          | otherwise =
              ioError . userError $
                "The tests take their programs from the flake of jprupp/haskoin: run them in a clone of it, "
                  <> "or name one in HASKELL_DEV_WORKSPACE"

-- | The attribute of a package of the flake on this machine, such as
-- @packages.x86_64-linux.bitcoind@ for @bitcoind@.
packageAttribute :: String -> String
packageAttribute name = "packages." <> arch <> "-linux." <> name
