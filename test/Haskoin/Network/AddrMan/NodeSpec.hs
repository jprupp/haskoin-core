{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The address manager against the real nodes, in Podman.
--
-- Bitcoin Core 32.1, started with @-test=addrman@ (the deterministic key
-- and generator of its unit tests), is given addresses with the RPC
-- @addpeeraddress@; the library's manager is given the same. The answers of
-- the RPC, every entry of @getrawaddrman@ with its bucket and place, and the
-- order of @getnodeaddresses@ (which the random generator decides) must be
-- the library's.
--
-- Then, for both nodes, the library writes a @peers.dat@ with a key of its
-- own choosing, a second node in the same container loads it, takes more
-- addresses, and writes its @peers.dat@ on shutdown, which the library
-- reads: every entry and place must be where the library put them. Bitcoin
-- Core also shows what it loaded with @getrawaddrman@. Bitcoin Cash Node has
-- no @getrawaddrman@ and no deterministic mode, so its first node is only
-- asked whether each address was added.
module Haskoin.Network.AddrMan.NodeSpec (spec) where

import BitcoinCashNode qualified as BCHN
import BitcoinCore qualified as Core
import Control.Concurrent (threadDelay)
import Control.Exception (SomeException, try)
import Control.Monad (forM, forM_, when)
import Crypto.Hash (Digest, SHA256, hash)
import Data.Aeson (Value (..), eitherDecodeStrict)
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Bits (shiftR, (.&.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Int (Int64)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromJust)
import Data.Scientific (toBoundedInteger)
import Data.Text qualified as T
import Data.Vector qualified as V
import Data.Word (Word16, Word32, Word64)
import Haskoin.Network.AddrMan
import Haskoin.Network.AddrMan.Address
import Haskoin.Network.AddrMan.PeersDat
import Haskoin.Network.AddrMan.Random
import Haskoin.Network.Data (ChainFamily (..))
import System.Directory (createDirectoryIfMissing, getTemporaryDirectory, removePathForcibly)
import System.FilePath ((</>))
import Test.Hspec

-- | The mock time of the nodes.
t0 :: Int64
t0 = 1750000000

-- | Addresses spread over many /16 groups, with some in the same group and
-- some with two ports, and whether to ask for the tried table: a fixed
-- pseudo-random sequence.
inputs :: Int -> Word32 -> [(String, Word16, Bool)]
inputs n seed = take n (go seed)
  where
    go x =
      let x' = x * 1103515245 + 12345
          a = 20 + (x' `shiftR` 24) `mod` 70
          b = (x' `shiftR` 16) .&. 0x1f
          c = (x' `shiftR` 8) .&. 0xff
          d = 1 + x' .&. 0x7f
          port = if (x' `shiftR` 3) .&. 7 == 0 then 18444 else 8333 :: Word32
          tried = (x' `shiftR` 5) .&. 3 == 0
       in (show a <> "." <> show b <> "." <> show c <> "." <> show d, fromIntegral port, tried) : go x'

servicesCore :: Word64
servicesCore = 1 + 8

servicesBchn :: Word64
servicesBchn = 1

-- | What @addpeeraddress@ does, on the library's manager: the address
-- announces itself, at the time of the node; with @tried@, it is then
-- marked good. The answer is the RPC's @success@.
addPeerAddress :: ChainFamily -> Int64 -> AddrMan -> (String, Word16, Bool) -> (Bool, AddrMan)
addPeerAddress fam t m (s, p, tried) =
  let a = Address (Service (fromJust (lookupHost fam s)) p) t services
      services = if fam == Bitcoin then servicesCore else servicesBchn
      (added, m1) = add t [a] a.service.addr 0 m
   in if added && tried && fam == Bitcoin
        then good t a.service m1
        else (added, m1)

libraryEntries :: Bool -> AddrMan -> Map String (String, Int, Word64, Int64, String)
libraryEntries fromTried m =
  Map.fromList
    [ ( show p.bucket <> "/" <> show p.position,
        ( toStringAddr i.address.service.addr,
          fromIntegral i.address.service.port,
          i.address.services,
          i.address.time,
          toStringAddr i.source
        )
      )
    | (i, p) <- fst (getEntries fromTried m)
    ]

nodeEntries :: Value -> T.Text -> IO (Map String (String, Int, Word64, Int64, String))
nodeEntries v table = case v of
  Object o | Just (Object t) <- KeyMap.lookup (Key.fromText table) o ->
    Map.fromList <$> mapM entry (KeyMap.toList t)
  _ -> fail ("no table " <> T.unpack table)
  where
    entry (k, e) = do
      a <- textField "address" e
      p <- intField "port" e
      s <- intField "services" e
      t <- intField "time" e
      src <- textField "source" e
      return (Key.toString k, (a, fromIntegral p, fromIntegral s, fromIntegral t, src))

textField :: T.Text -> Value -> IO String
textField k = \case
  Object o | Just (String s) <- KeyMap.lookup (Key.fromText k) o -> return (T.unpack s)
  v -> fail ("no text " <> T.unpack k <> " in " <> take 200 (show v))

intField :: T.Text -> Value -> IO Integer
intField k = \case
  Object o
    | Just (Number n) <- KeyMap.lookup (Key.fromText k) o,
      Just i <- toBoundedInteger n ->
        return (fromIntegral (i :: Int64))
  v -> fail ("no number " <> T.unpack k <> " in " <> take 200 (show v))

boolField :: T.Text -> Value -> IO Bool
boolField k = \case
  Object o | Just (Bool b) <- KeyMap.lookup (Key.fromText k) o -> return b
  v -> fail ("no boolean " <> T.unpack k <> " in " <> take 200 (show v))

-- | The differences of two tables, a few of them, to show on failure.
differences :: Map String Row -> Map String Row -> (Int, Int, [String])
differences a b =
  let ks = Map.keys (Map.union a b)
      bad = [k | k <- ks, Map.lookup k a /= Map.lookup k b]
      showOne k = k <> ": " <> show (Map.lookup k a) <> " /= " <> show (Map.lookup k b)
   in (Map.size a, Map.size b, take 5 (map showOne bad))

-- | An entry of a table: address, port, services, time, source.
type Row = (String, Int, Word64, Int64, String)

-- | The entries of a manager without its places: what any file of it holds.
sameTables :: AddrMan -> AddrMan -> Expectation
sameTables a b = do
  let (nA, nB, d1) = differences (libraryEntries False a) (libraryEntries False b)
      (tA, tB, d2) = differences (libraryEntries True a) (libraryEntries True b)
  (nA, d1) `shouldBe` (nB, [])
  (tA, d2) `shouldBe` (tB, [])

regtestMagic :: ByteString
regtestMagic = B.pack [0xfa, 0xbf, 0xb5, 0xda]

-- | A key the library chooses for a file.
chosenKey :: ByteString
chosenKey = BA.convert (hash (C.pack "haskoin-core addrman test key") :: Digest SHA256)

-- | A manager with the chosen key, holding addresses announced by other
-- peers, some of them tried, and some Tor v3 and I2P addresses, which only
-- the BIP 155 form of the file can hold.
libraryManager :: ChainFamily -> AddrMan
libraryManager fam =
  let m0 = fromJust (newAddrManWithKey (defaultParams fam) chosenKey (zeroGen fam))
      services = if fam == Bitcoin then servicesCore else servicesBchn
      ips = inputs 160 77
      sources = [fromJust (lookupHost fam ("30." <> show i <> ".1.1")) | i <- [1 .. 16 :: Int]]
      step m (k, (s, p, tried)) =
        let a = Address (Service (fromJust (lookupHost fam s)) p) (t0 - fromIntegral k) services
            (_, m') = add t0 [a] (sources !! (k `mod` 16)) 0 m
         in if tried then snd (good t0 a.service m') else m'
      m1 = foldl' step m0 (zip [0 ..] ips)
      onions =
        [ Address (Service (fromJust (torV3 (B.replicate 31 3 <> B.singleton w))) 8333) t0 services
        | w <- [1 .. 5]
        ]
      i2ps = [Address (Service (fromJust (i2p (B.replicate 31 4 <> B.singleton w))) 0) t0 services | w <- [1 .. 5]]
   in snd (add t0 (onions <> i2ps) (fromJust (lookupHost fam "30.1.1.1")) 0 m1)

-- | The manager as a node that loads its file has it: what the file holds,
-- a new generator, no collisions waiting.
reloaded :: ChainFamily -> AddrMan -> AddrMan
reloaded fam lib =
  either (error . show) id $
    decodePeersDat regtestMagic (defaultParams fam) (zeroGen fam) (encodePeersDat regtestMagic lib)

spec :: Spec
spec = do
  describe "Bitcoin Core 32.1" $ do
    Core.aroundNodeWith ["-test=addrman", "-connect=0", "-dnsseed=0", "-fixedseeds=0"] return $ do
      it "adds and places every address as the node does, and draws the same random order" $ \node -> do
        _ <- Core.rpc node "setmocktime" [Number (fromIntegral t0)]
        let ins = inputs 300 2024
        answers <- forM ins $ \(s, p, tried) ->
          Core.rpc node "addpeeraddress" [String (T.pack s), Number (fromIntegral p), Bool tried]
            >>= boolField "success"
        let step (acc, m) i = let (r, m') = addPeerAddress Bitcoin t0 m i in (r : acc, m')
            (revOk, lib) = foldl' step ([], newDeterministic (defaultParams Bitcoin)) ins
        answers `shouldBe` reverse revOk
        raw <- Core.rpc node "getrawaddrman" []
        newNode <- nodeEntries raw "new"
        triedNode <- nodeEntries raw "tried"
        let (a1, b1, d1) = differences newNode (libraryEntries False lib)
            (a2, b2, d2) = differences triedNode (libraryEntries True lib)
        (a1, d1) `shouldBe` (b1, [])
        (a2, d2) `shouldBe` (b2, [])
        a2 `shouldSatisfy` (> 0)
        -- getnodeaddresses draws the order of GetAddr, twice
        let pick v =
              (,,,)
                <$> textField "address" v
                <*> intField "port" v
                <*> intField "time" v
                <*> intField "services" v
            fromOne :: Address -> (String, Integer, Integer, Integer)
            fromOne a =
              (toStringAddr a.service.addr, fromIntegral a.service.port, fromIntegral a.time, fromIntegral a.services)
            fromLib = map fromOne
            (g1, lib1) = getAddr t0 0 0 Nothing True lib
            (g2, _) = getAddr t0 0 0 Nothing True lib1
        forM_ [g1, g2] $ \expected -> do
          v <- Core.rpc node "getnodeaddresses" [Number 0]
          got <- case v of
            Array xs -> mapM pick (V.toList xs)
            _ -> fail "getnodeaddresses gave no list"
          (length got, take 5 (filter (uncurry (/=)) (zip got (fromLib expected))))
            `shouldBe` (length expected, [])

      it "loads a peers.dat that the library wrote, and the library loads the one it writes" $ \node -> do
        let lib = libraryManager Bitcoin
            more = inputs 40 99
            start = reloaded Bitcoin lib
        (loaded, written) <- secondNode coreSecond node lib more
        -- what the node loaded, bucket by bucket
        sameRaw <- case loaded of
          Just raw -> do
            newNode <- nodeEntries raw "new"
            triedNode <- nodeEntries raw "tried"
            return
              ( differences newNode (libraryEntries False start),
                differences triedNode (libraryEntries True start)
              )
          Nothing -> fail "no getrawaddrman"
        let ((a1, b1, d1), (a2, b2, d2)) = sameRaw
        (a1, d1) `shouldBe` (b1, [])
        (a2, d2) `shouldBe` (b2, [])
        let t1 = t0 + 1000
            expected = foldl' (\m i -> snd (addPeerAddress Bitcoin t1 m i)) start more
        case decodePeersDat regtestMagic (defaultParams Bitcoin) (zeroGen Bitcoin) written of
          Left e -> expectationFailure ("the library cannot read the node's peers.dat: " <> show e)
          Right m -> do
            addrManKey m `shouldBe` chosenKey
            sameTables m expected

  describe "Bitcoin Cash Node 29.2.0" $ do
    BCHN.aroundNodeWith ["-connect=0", "-dnsseed=0"] return $ do
      it "adds every address as the node does, once for each address whatever the port" $ \node -> do
        _ <- BCHN.rpc node "setmocktime" [Number (fromIntegral t0)]
        let ins = [(s, p, False) | (s, p, _) <- inputs 60 5] <> [(s, 8334, False) | (s, _, _) <- inputs 10 5]
        answers <- forM ins $ \(s, p, _) ->
          BCHN.rpc node "addpeeraddress" [String (T.pack s), Number (fromIntegral p)] >>= boolField "success"
        let step (acc, m) i = let (r, m') = addPeerAddress BitcoinCash t0 m i in (r : acc, m')
            (revOk, _) = foldl' step ([], newDeterministic (defaultParams BitcoinCash)) ins
        answers `shouldBe` reverse revOk
        drop 60 answers `shouldBe` replicate 10 False

      it "loads a peers.dat that the library wrote, and the library loads the one it writes" $ \node -> do
        let lib = libraryManager BitcoinCash
            more = [(s, p, False) | (s, p, _) <- inputs 40 99]
            start = reloaded BitcoinCash lib
        (_, written) <- secondNode bchnSecond node lib more
        let t1 = t0 + 1000
            expected = foldl' (\m i -> snd (addPeerAddress BitcoinCash t1 m i)) start more
        case decodePeersDat regtestMagic (defaultParams BitcoinCash) (zeroGen BitcoinCash) written of
          Left e -> expectationFailure ("the library cannot read the node's peers.dat: " <> show e)
          Right m -> do
            addrManKey m `shouldBe` chosenKey
            sameTables m expected

-- | How to run a second node in the container of a test node.
data Second node = Second
  { family :: ChainFamily,
    bin :: String,
    copyTo :: node -> FilePath -> FilePath -> IO (),
    copyFrom :: node -> FilePath -> FilePath -> IO (),
    run :: node -> [String] -> IO String,
    name :: node -> String,
    options :: [String],
    rawAddrMan :: Bool
  }

coreSecond :: Second Core.Node
coreSecond =
  Second
    { family = Bitcoin,
      bin = "/opt/bitcoin-core/bin",
      copyTo = Core.copyToNode,
      copyFrom = Core.copyFromNode,
      run = Core.execNode,
      name = Core.nodeName,
      options = ["-test=addrman"],
      rawAddrMan = True
    }

bchnSecond :: Second BCHN.Node
bchnSecond =
  Second
    { family = BitcoinCash,
      bin = "/opt/bchn/bin",
      copyTo = BCHN.copyToNode,
      copyFrom = BCHN.copyFromNode,
      run = BCHN.execNode,
      name = BCHN.nodeName,
      options = ["-disablewallet"],
      rawAddrMan = False
    }

-- | Start a second node in the container of the test node with the
-- library's @peers.dat@, read its tables (Bitcoin Core), give it more
-- addresses at a later time, stop it, and give its @peers.dat@.
secondNode :: Second node -> node -> AddrMan -> [(String, Word16, Bool)] -> IO (Maybe Value, ByteString)
secondNode sec node lib more = do
  tmp <- getTemporaryDirectory
  let dir = tmp </> ("haskoin-addrman-" <> sec.name node)
      datadir = "/tmp/addrman-second"
      cli args =
        sec.run node $
          [ sec.bin <> "/bitcoin-cli",
            "-regtest",
            "-datadir=" <> datadir,
            "-rpcport=18500",
            "-rpcuser=test",
            "-rpcpassword=test"
          ]
            <> args
      json args = cli args >>= either fail return . eitherDecodeStrict . C.pack
  removePathForcibly dir
  createDirectoryIfMissing True dir
  B.writeFile (dir </> "peers.dat") (encodePeersDat regtestMagic lib)
  _ <- sec.run node ["mkdir", "-p", datadir <> "/regtest"]
  sec.copyTo node (dir </> "peers.dat") (datadir <> "/regtest/peers.dat")
  _ <-
    sec.run node $
      [ sec.bin <> "/bitcoind",
        "-regtest",
        "-datadir=" <> datadir,
        "-daemon",
        "-rpcport=18500",
        "-port=18501",
        "-listen=0",
        "-connect=0",
        "-dnsseed=0",
        "-rpcuser=test",
        "-rpcpassword=test"
      ]
        <> sec.options
  _ <- cli ["-rpcwait", "-rpcwaittimeout=60", "getblockcount"]
  loaded <- if sec.rawAddrMan then Just <$> json ["getrawaddrman"] else return Nothing
  _ <- cli ["setmocktime", show (t0 + 1000)]
  forM_ more $ \(s, p, tried) ->
    cli (["addpeeraddress", s, show p] <> (if sec.family == Bitcoin then [if tried then "true" else "false"] else []))
  _ <- cli ["stop"]
  waitGone (sec.run node ["test", "-e", datadir <> "/regtest/bitcoind.pid"]) (120 :: Int)
  sec.copyFrom node (datadir <> "/regtest/peers.dat") (dir </> "written.dat")
  written <- B.readFile (dir </> "written.dat")
  removePathForcibly dir
  return (loaded, written)
  where
    waitGone check n = do
      r <- try @SomeException check
      case r of
        Left _ -> return ()
        Right _ -> do
          when (n <= 0) $ fail "the second node did not stop"
          threadDelay 500000
          waitGone check (n - 1)
