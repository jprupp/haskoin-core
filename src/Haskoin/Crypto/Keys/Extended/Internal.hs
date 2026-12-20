{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

module Haskoin.Crypto.Keys.Extended.Internal
  ( Fingerprint (..),
    fingerprintToText,
    textToFingerprint,
  )
where

import Control.DeepSeq (NFData)
import Control.Monad (unless)
import Data.Aeson
  ( FromJSON (parseJSON),
    ToJSON (toEncoding, toJSON),
    withText,
  )
import Data.Aeson.Encoding (text)
import Data.ByteString qualified as B
import Data.Hashable (Hashable)
import Data.Persist (Persist (..), getBE, putBE)
import Data.String (IsString (..))
import Data.Text (Text)
import Data.Text qualified as Text
import Data.Word (Word32)
import GHC.Generics (Generic)
import Haskoin.Util.Helpers (decodeHex, encodeHex, encodingToValue)
import Haskoin.Util.Marshal (decodeSerial, encodeSerial)
import Text.Read (readPrec)

-- | Fingerprint of parent
newtype Fingerprint = Fingerprint {get :: Word32}
  deriving (Eq, Ord, Hashable, Generic, NFData)

-- | The eight hexadecimal digits of a fingerprint, its four bytes most
-- significant first, as BIP 32 and the derivation records of descriptors and
-- PSBTs write it. 'textToFingerprint' reads it back.
fingerprintToText :: Fingerprint -> Text
fingerprintToText = encodeHex . encodeSerial

-- | Read a fingerprint from exactly eight hex digits.
textToFingerprint :: Text -> Either String Fingerprint
textToFingerprint t = do
  bs <- maybe (Left "Fingerprint: invalid hex") Right (decodeHex t)
  unless (B.length bs == 4) $ Left "Fingerprint: expected 4 bytes"
  decodeSerial bs

instance Show Fingerprint where
  show = show . Text.unpack . fingerprintToText

instance Read Fingerprint where
  readPrec = readPrec >>= either fail pure . textToFingerprint

instance IsString Fingerprint where
  fromString =
    either (error . ("Fingerprint literal: " <>)) id
      . textToFingerprint
      . Text.pack

instance Persist Fingerprint where
  put = putBE @Word32 . (.get)
  get = Fingerprint <$> getBE @Word32

instance FromJSON Fingerprint where
  parseJSON = withText "Fingerprint" $ either fail pure . textToFingerprint

instance ToJSON Fingerprint where
  toEncoding = text . fingerprintToText

  toJSON = encodingToValue . toEncoding
