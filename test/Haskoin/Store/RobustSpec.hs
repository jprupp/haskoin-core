{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Inputs that broke the package, each held here by the input that showed
-- it: values that failed with 'error' after their parser had answered,
-- numbers that wrapped around, a loop, and a client that lost what the
-- server said.
module Haskoin.Store.RobustSpec (spec) where

import Control.Concurrent (forkIO, threadDelay)
import Control.Exception (bracket, evaluate)
import Control.Monad (forM_, void)
import Data.Aeson qualified as A
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Aeson.Types qualified as A
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.ByteString.Lazy qualified as BL
import Data.Bytes.Get (runGetS)
import Data.Bytes.Serial (deserialize)
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.IntMap qualified as IntMap
import Data.List (isInfixOf)
import Data.Maybe (fromJust, isJust)
import Data.Text (Text)
import Haskoin
import Haskoin.Store.Api.Addresses (getAddrBalance)
import Haskoin.Store.Api.Client
import Haskoin.Store.Api.Errors (ApiError (..))
import Haskoin.Store.Api.Events (noEvents)
import Haskoin.Store.Api.Transactions (getTxs)
import Haskoin.Store.Data
import Haskoin.Store.Gen
import Haskoin.Store.WebCommon
import Haskoin.Util.Arbitrary
import Network.HTTP.Types (status404, status502)
import Network.Socket qualified as S
import Network.Socket.ByteString qualified as S
import System.IO.Temp (withSystemTempDirectory)
import Test.Hspec
import Test.QuickCheck (generate)
import Warpy.Error (Failure (..))

-- | Change a field of an object.
with :: A.Key -> A.Value -> A.Value -> A.Value
with k v (A.Object o) = A.Object (KeyMap.insert k v o)
with _ _ other = other

failed :: Either String a -> Bool
failed = either (const True) (const False)

-- | A server on a Unix socket of a folder of its own that answers one
-- request with these pieces, a moment apart, and closes. The action is given
-- a client of it, for a network.
serving :: [B.ByteString] -> ((Network -> IO StoreClient) -> IO a) -> IO a
serving pieces go =
  withSystemTempDirectory "haskoin-store-" $ \dir -> do
    let path = dir <> "/server.sock"
    bracket (open path) S.close $ \sock -> do
      void . forkIO $ do
        (conn, _) <- S.accept sock
        void (S.recv conn 65536)
        forM_ pieces $ \piece -> S.sendAll conn piece >> threadDelay 50000
        S.close conn
      go (clientAt path)
  where
    open path = do
      sock <- S.socket S.AF_UNIX S.Stream S.defaultProtocol
      S.bind sock (S.SockAddrUnix path)
      S.listen sock 1
      return sock

-- | A client of a server that is not there: a Unix socket in a folder of
-- its own, that nothing listens on.
nowhere :: ((Network -> IO StoreClient) -> IO a) -> IO a
nowhere go =
  withSystemTempDirectory "haskoin-store-" $ \dir ->
    go (clientAt (dir <> "/nothing.sock"))

-- | A client of the store on a network that talks through a Unix socket.
clientAt :: FilePath -> Network -> IO StoreClient
clientAt path net =
  newStoreClient (storeConfig net "http://localhost/") {socket = Just path}
    >>= either (fail . show) return

-- | The head of a response whose body comes in chunks.
chunked :: B.ByteString -> B.ByteString
chunked status =
  "HTTP/1.1 " <> status <> "\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"

chunk :: B.ByteString -> B.ByteString
chunk bytes = C.pack (hex (B.length bytes)) <> "\r\n" <> bytes <> "\r\n"
  where
    hex n = let (q, r) = n `divMod` 16 in (if q > 0 then hex q else "") <> [("0123456789abcdef" !! r)]

spec :: Spec
spec = do
  describe "Parsers" $ do
    it "refuse a path of an xpub that is not one, instead of failing later" $ do
      key <- generate (arbitraryXPubKey)
      let good = marshalValue btc BinfoXPubPath {key = key, deriv = Deriv :/ idx 0 :/ idx 1}
          parse v = A.parseEither (unmarshalValue btc) v :: Either String BinfoXPubPath
      parse good `shouldSatisfy` (not . failed)
      forM_ ["M/0'/1", "0/1", "nonsense"] $ \path ->
        evaluate (failed (parse (with "path" (A.String path) good))) `shouldReturn` True
    it "read an error that they do not know, and one with an odd message" $ do
      let parse = A.parseEither A.parseJSON :: A.Value -> Either String Except
      parse (A.object ["error" A..= ("rate-limited" :: Text), "message" A..= ("slow down" :: Text)])
        `shouldBe` Right (StringError "rate-limited: slow down")
      parse (A.object ["error" A..= ("user-error" :: Text), "message" A..= (5 :: Int)])
        `shouldBe` Right (UserError "5")
    it "refuse bytes after a raw value" $ do
      tx <- generate (arbitraryTx btc)
      let good = A.toJSON (RawResult tx)
          hex = case good of
            A.Object o | Just (A.String t) <- KeyMap.lookup "result" o -> t
            _ -> error "No result"
          parse v = A.parseEither A.parseJSON v :: Either String (RawResult Tx)
      parse good `shouldBe` Right (RawResult tx)
      parse (with "result" (A.String (hex <> "deadbeef")) good) `shouldSatisfy` failed
      (A.parseEither A.parseJSON (A.toJSON [hex <> "00"]) :: Either String (RawResultList Tx))
        `shouldSatisfy` failed
    it "refuse an address that is not text, instead of reading none" $ do
      unspent <- generate (arbitraryUnspent btc)
      let parse v = A.parseEither (unmarshalValue btc) v :: Either String Unspent
      parse (marshalValue btc unspent) `shouldBe` Right unspent
      parse (with "address" (A.Number 12345) (marshalValue btc unspent)) `shouldSatisfy` failed
      parse (with "address" A.Null (marshalValue btc unspent)) `shouldSatisfy` (not . failed)
    it "refuse a derivation type that they do not know" $ do
      (runGetS deserialize (B.singleton 9) :: Either String DeriveType) `shouldSatisfy` failed
      -- the first tag after the last kind, taproot (3)
      (runGetS deserialize (B.singleton 4) :: Either String DeriveType) `shouldSatisfy` failed
    it "say what is missing of a place in the chain" $
      (A.parseEither A.parseJSON (A.object ["height" A..= (1 :: Int)]) :: Either String BlockRef)
        `shouldSatisfy` either ("height and position" `isInfixOf`) (const False)

  describe "Numbers" $ do
    it "of parameters are decimal digits that fit, and nothing else" $ do
      parseBinfoBlockId "7" `shouldBe` Just (BinfoBlockIndex 7)
      -- a height above 32 bits is read, and kept as its digits
      parseBinfoBlockId "4294967296" `shouldBe` Just (BinfoBlockPast "4294967296")
      forM_ ["-1", "0x10", " 7", "7 ", "", "1e3"] $ \t ->
        (t, parseBinfoBlockId t) `shouldBe` (t, Nothing)
      parseBinfoTxId "18446744073709551616" `shouldBe` Nothing
      parseBinfoFilter " 0x6 " `shouldSatisfy` (not . isJust)
      parseBinfoFilter "6" `shouldSatisfy` isJust
      (parseParam btc ["-1"] :: Maybe TimeParam) `shouldBe` Nothing
      (parseParam btc ["18446744073709551616"] :: Maybe TimeParam) `shouldBe` Nothing
      (parseParam btc ["1700000000"] :: Maybe TimeParam) `shouldBe` Just (TimeParam 1700000000)
      (parseParam btc ["-5"] :: Maybe StartParam) `shouldBe` Nothing
      (parseParam btc [" 5"] :: Maybe LimitParam) `shouldBe` Nothing
      (parseParam btc ["0x10"] :: Maybe OffsetParam) `shouldBe` Nothing
      (parseParam btc ["5"] :: Maybe LimitParam) `shouldBe` Just (LimitParam 5)
    it "of a date before 1970 are refused" $ do
      parseBinfoDate "01-01-1960" `shouldBe` Nothing
      parseBinfoDate "01-01-2020" `shouldBe` Just (BinfoDate 1577836800)
    it "do not wrap around when one is taken from a smaller one" $ do
      td <- generate (arbitraryTxData)
      txDataFee td {prevs = IntMap.empty} `shouldBe` 0
      let far = BlocksHealth {headers = Just 3000000000, blocks = 10, maxLag = 2, age = 0, maxAge = Just 60}
      blocksLag far `shouldBe` Just 2999999990
      (blocksCheck far).status `shouldBe` Failing

  describe "Order" $
    it "of xpub paths has no two different ones equal" $ do
      k <- generate (arbitraryXPubKey)
      let a = BinfoXPubPath {key = k, deriv = Deriv :/ idx 0}
          next = case k of XPubKey {index = i, ..} -> XPubKey {index = i + 1, ..}
          b = BinfoXPubPath {key = next, deriv = Deriv :/ idx 0}
      (a == b, compare a b == EQ) `shouldBe` (False, False)

  describe "Client" $ do
    let segwit = fromJust (textToAddr btc "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        balance sc = storeCall sc (getAddrBalance sc.network) (GetAddrBalance segwit)
        unreached (Left (Unreachable _)) = True
        unreached _ = False
    it "fails an address that the network cannot write, before it sends anything" $
      nowhere $ \conf -> do
        sc <- conf bch
        r <- balance sc
        r `shouldSatisfy` \case Left (Unwritable _ _) -> True; _ -> False
    it "answers a failure, and throws nothing, when there is no server" $ nowhere $ \conf -> do
      sc <- conf btc
      r <- balance sc
      r `shouldSatisfy` unreached
      e <- storeEventLines sc noEvents (\_ -> return True)
      e `shouldSatisfy` unreached
    it "ends a batch of size zero" $ nowhere $ \conf -> do
      sc <- conf btc
      r <- storeBatch sc 0 (getTxs sc.network) (GetTxs [TxHash (sha256 ("a" :: B.ByteString))])
      r `shouldSatisfy` unreached
    it "reads an error that comes in pieces" $ do
      let body = BL.toStrict (A.encode ThingNotFound)
          (one, two) = B.splitAt 10 body
      r <- serving [chunked "404 Not Found", chunk one, chunk two, "0\r\n\r\n"] $ \conf ->
        conf btc >>= balance
      r `shouldBe` Left (Refused status404 (ApiExcept ThingNotFound))
    it "says the status and the start of an answer that is not from the server" $ do
      let page = "<html>Bad Gateway</html>"
          answer =
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: "
              <> C.pack (show (B.length page))
              <> "\r\n\r\n"
              <> page
      r <- serving [answer] $ \conf -> conf btc >>= balance
      r `shouldBe` Left (Unexpected status502 (BL.fromStrict page))
    it "goes on after a line of events that it does not know" $ do
      let one = TxHash (sha256 ("one" :: B.ByteString))
          two = TxHash (sha256 ("two" :: B.ByteString))
          line e = BL.toStrict (A.encode e) <> "\n"
          (start, end) = B.splitAt 20 (line (EventTx two))
      heard <- newIORef []
      r <- serving
        [ chunked "200 OK",
          chunk (line (EventTx one) <> "{\"type\":\"reorg\",\"id\":\"00\"}\n" <> start),
          chunk end,
          "0\r\n\r\n"
        ]
        $ \conf -> do
          sc <- conf btc
          storeEventLines sc noEvents (\e -> modifyIORef' heard (<> [e]) >> return True)
      r `shouldBe` Right ()
      readIORef heard `shouldReturn` [EventTx one, EventTx two]
