{-# LANGUAGE DataKinds #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}

-- | The readers of address text against golden vectors:
-- data/address_decode.txt holds what the readers of haskoin-core 4.0.0 gave
-- for texts that are not addresses, or nearly are, and for some that are,
-- before the readers were replaced by ones that read the text where it is.
-- Every reader must still take and refuse the same texts, and give the same
-- answers. The file is never written again from the readers that it tests.
--
-- The texts are those of data/address_text.txt read on the other networks,
-- and changed: a character replaced, dropped, added or swapped, the case of
-- one letter or of all, white space around, the prefix or the
-- human-readable part cut, doubled or changed. Others are built with a
-- checksum that holds: every witness version and program length, version
-- bytes and lengths of CashAddr, padding that is not canonical, strings of
-- the longest length and one more, and legacy addresses with a wrong
-- version byte, a wrong length or zero bytes in front.
--
-- A line has five fields, with one space between them:
--
-- > addr NET F TEXT R        cashToAddr, bech32ToAddr, base58ToAddr and textToAddr
-- > b58 - F TEXT R           decodeBase58
-- > b58check - F TEXT R      decodeBase58Check
-- > bech32 - F TEXT R        bech32Decode
-- > segwit HRP F TEXT R      segwitDecode
-- > cashaddr NET F TEXT R    cashAddrDecode
-- > cash32type - F TEXT R    cash32decodeType
-- > cash32 - F TEXT R        cash32decode
-- > base256 - x HEX R        toBase256 of the five-bit groups HEX
--
-- F is @t@ when TEXT is the text and @x@ when it is the hex of its UTF-8,
-- for a text that is empty or has a character that is not printable ASCII. R
-- is @-@ for a refusal. For @addr@ it is otherwise the answer of each
-- reader that takes the text, in the order above, as @c:@, @b:@ or @l:@
-- and the hex of the serialized bytes of the address: 'textToAddr' gives the
-- first. For the others it is @+@ and the parts of the answer, in hex but
-- for a version and a CashAddr prefix, with commas between them.
module Haskoin.Address.ReadSpec (spec) where

import Control.Monad (forM_)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Maybe (catMaybes, listToMaybe)
import Data.Bytewise (put, runPut)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (decodeUtf8, encodeUtf8)
import Data.Text.IO qualified as T
import Haskoin.Address
import Haskoin.Network.Constants
import Haskoin.Network.Data
import Haskoin.Util (decodeHex, encodeHex)
import Test.Hspec

spec :: Spec
spec = describe "Address readers" $ do
  vectors <- runIO (map (T.splitOn " ") . T.lines <$> T.readFile "data/address_decode.txt")
  it "has the golden vectors of every reader" $ do
    length vectors `shouldBe` goldenLines
    length (filter ((/= "-") . last) vectors) `shouldBe` goldenTaken
  it "takes and refuses the golden texts as the readers of 4.0.0 did, with the same answers" $
    forM_ vectors $ \fields -> case fields of
      [kind, arg, form, field, result] -> do
        let text = if form == "t" then field else decodeUtf8 (bytesOf field)
        (fields, answer kind arg text (bytesOf field)) `shouldBe` (fields, Just result)
      _ -> expectationFailure ("bad line: " <> show fields)

-- | The lines of the golden file, and those with an answer that is not a
-- refusal.
goldenLines, goldenTaken :: Int
goldenLines = 9100
goldenTaken = 1854

-- | What a reader gives for a text, written as the golden file has it.
-- 'Nothing' for a line that names no reader. The bytes are those of the hex
-- of the field, for the one reader that takes no text.
answer :: Text -> Text -> Text -> ByteString -> Maybe Text
answer kind arg text bytes = case kind of
  "addr" -> onNet arg (\net -> addrAnswer net text)
  "b58" -> Just (found encodeHex (decodeBase58 text))
  "b58check" -> Just (found encodeHex (decodeBase58Check text))
  "bech32" -> Just (found bech32Answer (bech32Decode text))
  "segwit" -> Just (found versioned (segwitDecode arg text))
  "cashaddr" -> onNet arg (\net -> found versioned (cashAddrDecode net text))
  "cash32type" -> Just (found (\(p, v, b) -> T.intercalate "," [p, shown v, encodeHex b]) (cash32decodeType text))
  "cash32" -> Just (found (\(p, b) -> p <> "," <> encodeHex b) (cash32decode text))
  "base256" -> Just (found (encodeHex . B.pack) (toBase256 (map word5 (B.unpack bytes))))
  _ -> Nothing
  where
    versioned (v, b) = shown v <> "," <> encodeHex b
    bech32Answer (enc, hrp, groups) =
      T.intercalate
        ","
        [if enc == Bech32 then "b" else "m", encodeHex (encodeUtf8 hrp), encodeHex (B.pack (map fromWord5 groups))]
    onNet :: Text -> (forall n. (KnownNetwork n) => Network n -> Text) -> Maybe Text
    onNet name f = (\sn -> withNetwork sn f) <$> netByName (T.unpack name)

-- | A refusal, or the answer after a plus sign.
found :: (a -> Text) -> Maybe a -> Text
found f = maybe "-" (("+" <>) . f)

shown :: (Show a) => a -> Text
shown = T.pack . show

-- | The answers of the three readers of addresses of a network for a text.
-- 'textToAddr' must give the first of them.
addrAnswer :: forall n. (KnownNetwork n) => Network n -> Text -> Text
addrAnswer _ text
  | fmap bytesOfAddr (textToAddr @n text) /= listToMaybe (map snd three) = "textToAddr is not the first reader"
  | null three = "-"
  | otherwise = T.intercalate "," [tag <> ":" <> encodeHex b | (tag, b) <- three]
  where
    three =
      catMaybes
        [ (,) "c" . bytesOfAddr <$> cashToAddr @n text,
          (,) "b" . bytesOfAddr <$> bech32ToAddr @n text,
          (,) "l" . bytesOfAddr <$> base58ToAddr @n text
        ]
    bytesOfAddr :: Address n -> ByteString
    bytesOfAddr = runPut . put

bytesOf :: Text -> ByteString
bytesOf hex = maybe B.empty id (decodeHex hex)
