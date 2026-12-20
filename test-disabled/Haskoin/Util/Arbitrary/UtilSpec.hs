{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE DerivingVia #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedStrings #-}

-- | 'testIdentity' of "Haskoin.Util.Arbitrary.Util" and the five tests it
-- makes. Every other spec, here and in the programs built on this library,
-- trusts them to fail for a type whose written form does not come back as
-- the value. Nothing else checks that they can fail: a helper that
-- compared nothing would leave every identity test green.
--
-- So the helpers are run here on types made for them: one whose five forms
-- are right, which must pass, and types with one fault each, which must
-- fail in the example of that fault and in no other. The identity tests of
-- such a type are run apart from the suite ('outcomes'), and each test
-- states which of their examples passed and which failed.
--
-- A rule between two forms of a type has types of its own: the forms are
-- each right, and one differs from the other. So 'ExtraMember' for the two
-- JSON encoders, and 'CerealWrites', 'CerealReads', 'BinaryWrites' and
-- 'BinaryReads' for the cereal and the binary instance against 'Serial'.
module Haskoin.Util.Arbitrary.UtilSpec (spec) where

import Data.Aeson (FromJSON (..), ToJSON (..), object, pairs, withObject, (.:), (.=))
import Data.Binary qualified as Binary
import Data.Bytes.Get (getBytes, getWord8)
import Data.Bytes.Put (putWord8)
import Data.Bytes.Serial (Serial (..))
import Data.Default (def)
import Data.List (intercalate)
import Data.Serialize qualified as Cereal
import Data.Word (Word8)
import Haskoin.Util
import Haskoin.Util.Arbitrary
import Test.Hspec
import Test.Hspec.Runner
import Test.QuickCheck (Gen, sized)

spec :: Spec
spec = do
  describe "testIdentity" $ do
    it "makes one group for each form, and names each example after the form and the type" $
      def
        { readTests = [ReadBox (pure (Sound 3))],
          jsonTests = [JsonBox (pure (Sound 3))],
          marshalJsonTests = [MarshalJsonBox (pure ((), Sound 3))],
          serialTests = [SerialBox (pure (Sound 3))],
          marshalTests = [MarshalBox (pure ((), Sound 3))]
        }
        `gives` [ Passed "Read/Show Encoding" "read/show identity for Sound",
                  Passed "Data.Aeson Encoding" "Data.Aeson toJSON/fromJSON identity for Sound",
                  Passed "Data.Aeson Encoding" "Data.Aeson toEncoding/fromJSON identity for Sound",
                  Passed "Data.Aeson Encoding" "Data.Aeson toEncoding agrees with toJSON for Sound",
                  Passed "MarshalJSON Encoding" "MarshalJSON marshalValue/unmarshalValue identity for Sound",
                  Passed "MarshalJSON Encoding" "MarshalJSON marshalEncoding/unmarshalValue identity for Sound",
                  Passed "MarshalJSON Encoding" "MarshalJSON marshalEncoding agrees with marshalValue for Sound",
                  Passed "Binary Encoding" "Binary encoding/decoding identity for Sound",
                  Passed "Binary Encoding" "Data.Serialize agrees with Serial for Sound",
                  Passed "Binary Encoding" "Data.Binary agrees with Serial for Sound",
                  Passed "Marshal Encoding" "Marshal marshalPut/marshalGet identity for Sound"
                ]
    it "sees in every form a fault that only the larger half of the sizes shows" $
      def
        { readTests = [ReadBox (WrongText <$> largeOnly)],
          jsonTests = [JsonBox (WrongParse <$> largeOnly)],
          marshalJsonTests = [MarshalJsonBox ((,) () . WrongParse <$> largeOnly)],
          serialTests = [SerialBox (WrongRead <$> largeOnly)],
          marshalTests = [MarshalBox ((,) () . WrongRead <$> largeOnly)]
        }
        `gives` [ Failed "Read/Show Encoding" "read/show identity for WrongText",
                  Failed "Data.Aeson Encoding" "Data.Aeson toJSON/fromJSON identity for WrongParse",
                  Failed "Data.Aeson Encoding" "Data.Aeson toEncoding/fromJSON identity for WrongParse",
                  Passed "Data.Aeson Encoding" "Data.Aeson toEncoding agrees with toJSON for WrongParse",
                  Failed "MarshalJSON Encoding" "MarshalJSON marshalValue/unmarshalValue identity for WrongParse",
                  Failed "MarshalJSON Encoding" "MarshalJSON marshalEncoding/unmarshalValue identity for WrongParse",
                  Passed "MarshalJSON Encoding" "MarshalJSON marshalEncoding agrees with marshalValue for WrongParse",
                  Failed "Binary Encoding" "Binary encoding/decoding identity for WrongRead",
                  Failed "Binary Encoding" "Data.Serialize agrees with Serial for WrongRead",
                  Failed "Binary Encoding" "Data.Binary agrees with Serial for WrongRead",
                  Failed "Marshal Encoding" "Marshal marshalPut/marshalGet identity for WrongRead"
                ]
    it "sees between two forms of a type a fault that only the larger half of the sizes shows" $
      def
        { jsonTests = [JsonBox (ExtraMember <$> largeOnly)],
          marshalJsonTests = [MarshalJsonBox ((,) () . ExtraMember <$> largeOnly)],
          serialTests = [SerialBox (CerealReads <$> largeOnly), SerialBox (BinaryWrites <$> largeOnly)]
        }
        `gives` [ Passed "Data.Aeson Encoding" "Data.Aeson toJSON/fromJSON identity for ExtraMember",
                  Passed "Data.Aeson Encoding" "Data.Aeson toEncoding/fromJSON identity for ExtraMember",
                  Failed "Data.Aeson Encoding" "Data.Aeson toEncoding agrees with toJSON for ExtraMember",
                  Passed "MarshalJSON Encoding" "MarshalJSON marshalValue/unmarshalValue identity for ExtraMember",
                  Passed "MarshalJSON Encoding" "MarshalJSON marshalEncoding/unmarshalValue identity for ExtraMember",
                  Failed "MarshalJSON Encoding" "MarshalJSON marshalEncoding agrees with marshalValue for ExtraMember",
                  Passed "Binary Encoding" "Binary encoding/decoding identity for CerealReads",
                  Failed "Binary Encoding" "Data.Serialize agrees with Serial for CerealReads",
                  Passed "Binary Encoding" "Data.Binary agrees with Serial for CerealReads",
                  Passed "Binary Encoding" "Binary encoding/decoding identity for BinaryWrites",
                  Passed "Binary Encoding" "Data.Serialize agrees with Serial for BinaryWrites",
                  Failed "Binary Encoding" "Data.Binary agrees with Serial for BinaryWrites"
                ]

  describe "a ReadBox" $ do
    it "fails for a type whose text reads as another value" $
      def {readTests = [ReadBox (pure (WrongText 3))]}
        `gives` [Failed "Read/Show Encoding" "read/show identity for WrongText"]
    it "fails for a type whose text does not read" $
      def {readTests = [ReadBox (pure (NoText 3))]}
        `gives` [Failed "Read/Show Encoding" "read/show identity for NoText"]

  describe "a SerialBox" $ do
    it "fails under each class for a codec that reads another value than the one written" $
      def {serialTests = [SerialBox (pure (WrongRead 3))]}
        `gives` [ Failed "Binary Encoding" "Binary encoding/decoding identity for WrongRead",
                  Failed "Binary Encoding" "Data.Serialize agrees with Serial for WrongRead",
                  Failed "Binary Encoding" "Data.Binary agrees with Serial for WrongRead"
                ]
    it "fails under each class for a codec that reads a byte more than it writes" $
      def {serialTests = [SerialBox (pure (ByteShort 3))]}
        `gives` [ Failed "Binary Encoding" "Binary encoding/decoding identity for ByteShort",
                  Failed "Binary Encoding" "Data.Serialize agrees with Serial for ByteShort",
                  Failed "Binary Encoding" "Data.Binary agrees with Serial for ByteShort"
                ]
    it "fails under each class for a codec that writes a byte more than it reads" $
      def {serialTests = [SerialBox (pure (ByteLeft 3))]}
        `gives` [ Failed "Binary Encoding" "Binary encoding/decoding identity for ByteLeft",
                  Failed "Binary Encoding" "Data.Serialize agrees with Serial for ByteLeft",
                  Failed "Binary Encoding" "Data.Binary agrees with Serial for ByteLeft"
                ]
    it "fails for a codec that the strict reader alone refuses, but not under binary, which reads lazily" $
      def {serialTests = [SerialBox (pure (StrictRefuses 3))]}
        `gives` [ Failed "Binary Encoding" "Binary encoding/decoding identity for StrictRefuses",
                  Failed "Binary Encoding" "Data.Serialize agrees with Serial for StrictRefuses",
                  Passed "Binary Encoding" "Data.Binary agrees with Serial for StrictRefuses"
                ]
    it "fails the cereal example alone for a type whose cereal instance writes other bytes" $
      def {serialTests = [SerialBox (pure (CerealWrites 3))]}
        `gives` [ Passed "Binary Encoding" "Binary encoding/decoding identity for CerealWrites",
                  Failed "Binary Encoding" "Data.Serialize agrees with Serial for CerealWrites",
                  Passed "Binary Encoding" "Data.Binary agrees with Serial for CerealWrites"
                ]
    it "fails the cereal example alone for a type whose cereal instance reads another value" $
      def {serialTests = [SerialBox (pure (CerealReads 3))]}
        `gives` [ Passed "Binary Encoding" "Binary encoding/decoding identity for CerealReads",
                  Failed "Binary Encoding" "Data.Serialize agrees with Serial for CerealReads",
                  Passed "Binary Encoding" "Data.Binary agrees with Serial for CerealReads"
                ]
    it "fails the binary example alone for a type whose binary instance writes other bytes" $
      def {serialTests = [SerialBox (pure (BinaryWrites 3))]}
        `gives` [ Passed "Binary Encoding" "Binary encoding/decoding identity for BinaryWrites",
                  Passed "Binary Encoding" "Data.Serialize agrees with Serial for BinaryWrites",
                  Failed "Binary Encoding" "Data.Binary agrees with Serial for BinaryWrites"
                ]
    it "fails the binary example alone for a type whose binary instance reads another value" $
      def {serialTests = [SerialBox (pure (BinaryReads 3))]}
        `gives` [ Passed "Binary Encoding" "Binary encoding/decoding identity for BinaryReads",
                  Passed "Binary Encoding" "Data.Serialize agrees with Serial for BinaryReads",
                  Failed "Binary Encoding" "Data.Binary agrees with Serial for BinaryReads"
                ]

  describe "a JsonBox" $ do
    it "fails both identities for a type whose parser gives another value" $
      def {jsonTests = [JsonBox (pure (WrongParse 3))]}
        `gives` [ Failed "Data.Aeson Encoding" "Data.Aeson toJSON/fromJSON identity for WrongParse",
                  Failed "Data.Aeson Encoding" "Data.Aeson toEncoding/fromJSON identity for WrongParse",
                  Passed "Data.Aeson Encoding" "Data.Aeson toEncoding agrees with toJSON for WrongParse"
                ]
    it "passes the toJSON identity alone for a type whose toEncoding writes another value" $
      def {jsonTests = [JsonBox (pure (WrongEncoding 3))]}
        `gives` [ Passed "Data.Aeson Encoding" "Data.Aeson toJSON/fromJSON identity for WrongEncoding",
                  Failed "Data.Aeson Encoding" "Data.Aeson toEncoding/fromJSON identity for WrongEncoding",
                  Failed "Data.Aeson Encoding" "Data.Aeson toEncoding agrees with toJSON for WrongEncoding"
                ]
    it "fails the comparison of the encoders alone for a type whose toEncoding adds a member that no parser reads" $
      def {jsonTests = [JsonBox (pure (ExtraMember 3))]}
        `gives` [ Passed "Data.Aeson Encoding" "Data.Aeson toJSON/fromJSON identity for ExtraMember",
                  Passed "Data.Aeson Encoding" "Data.Aeson toEncoding/fromJSON identity for ExtraMember",
                  Failed "Data.Aeson Encoding" "Data.Aeson toEncoding agrees with toJSON for ExtraMember"
                ]

  describe "a MarshalBox" $ do
    it "fails for a codec that reads another value than the one written" $
      def {marshalTests = [MarshalBox (pure ((), WrongRead 3))]}
        `gives` [Failed "Marshal Encoding" "Marshal marshalPut/marshalGet identity for WrongRead"]
    it "fails for a codec that writes a byte more than it reads" $
      def {marshalTests = [MarshalBox (pure ((), ByteLeft 3))]}
        `gives` [Failed "Marshal Encoding" "Marshal marshalPut/marshalGet identity for ByteLeft"]

  describe "a MarshalJsonBox" $ do
    it "fails both identities for a type whose parser gives another value" $
      def {marshalJsonTests = [MarshalJsonBox (pure ((), WrongParse 3))]}
        `gives` [ Failed "MarshalJSON Encoding" "MarshalJSON marshalValue/unmarshalValue identity for WrongParse",
                  Failed "MarshalJSON Encoding" "MarshalJSON marshalEncoding/unmarshalValue identity for WrongParse",
                  Passed "MarshalJSON Encoding" "MarshalJSON marshalEncoding agrees with marshalValue for WrongParse"
                ]
    it "passes the marshalValue identity alone for a type whose marshalEncoding writes another value" $
      def {marshalJsonTests = [MarshalJsonBox (pure ((), WrongEncoding 3))]}
        `gives` [ Passed "MarshalJSON Encoding" "MarshalJSON marshalValue/unmarshalValue identity for WrongEncoding",
                  Failed
                    "MarshalJSON Encoding"
                    "MarshalJSON marshalEncoding/unmarshalValue identity for WrongEncoding",
                  Failed
                    "MarshalJSON Encoding"
                    "MarshalJSON marshalEncoding agrees with marshalValue for WrongEncoding"
                ]
    it
      "fails the comparison of the encoders alone for a type whose marshalEncoding adds a member that \
      \no parser reads"
      $ def {marshalJsonTests = [MarshalJsonBox (pure ((), ExtraMember 3))]}
        `gives` [ Passed "MarshalJSON Encoding" "MarshalJSON marshalValue/unmarshalValue identity for ExtraMember",
                  Passed "MarshalJSON Encoding" "MarshalJSON marshalEncoding/unmarshalValue identity for ExtraMember",
                  Failed "MarshalJSON Encoding" "MarshalJSON marshalEncoding agrees with marshalValue for ExtraMember"
                ]

-- | What one example of the identity tests did: its group, its name, and
-- whether it passed.
data Outcome
  = Passed String String
  | Failed String String
  deriving (Eq, Show)

-- | The identity tests must give these outcomes, one for each example, in
-- the order of the run.
gives :: IdentityTests -> [Outcome] -> Expectation
gives tests expected = outcomes tests `shouldReturn` expected

-- | Run identity tests apart from the suite and give the outcome of each
-- example. The run prints nothing, and takes nothing from the command line
-- of the suite: a @--match@ given to the suite would leave it without an
-- example.
outcomes :: IdentityTests -> IO [Outcome]
outcomes tests = do
  (config, examples) <- evalSpec silent (testIdentity tests)
  map outcome . specResultItems <$> runSpecForest examples config
  where
    silent = defaultConfig {configFormat = Just (\_ -> return (\_ -> return ()))}
    outcome item = verdict item (intercalate "/" groups) name
      where
        (groups, name) = resultItemPath item
    verdict item
      | resultItemIsFailure item = Failed
      | otherwise = Passed

-- The types that the helpers are run on. Each holds one byte. A fault
-- shows on the byte 3 only, unless the type says otherwise: a helper sees
-- it only when it tests the value that it is given.

-- | The cereal and the binary instance of a type that has one codec under
-- the three class names, as the types of the library have:
-- @deriving (Cereal.Serialize, Binary.Binary) via AsSerial T@.
newtype AsSerial a = AsSerial a

instance (Serial a) => Cereal.Serialize (AsSerial a) where
  put (AsSerial value) = serialize value
  get = AsSerial <$> deserialize

instance (Serial a) => Binary.Binary (AsSerial a) where
  put (AsSerial value) = serialize value
  get = AsSerial <$> deserialize

-- | A byte with five right forms
newtype Sound = Sound Word8
  deriving stock (Eq, Show, Read)
  deriving newtype (ToJSON, FromJSON)
  deriving (Cereal.Serialize, Binary.Binary) via AsSerial Sound

instance Serial Sound where
  serialize (Sound byte) = putWord8 byte
  deserialize = Sound <$> getWord8

instance Marshal () Sound where
  marshalPut () = serialize
  marshalGet () = deserialize

instance MarshalJSON () Sound where
  marshalValue () = toJSON
  unmarshalValue () = parseJSON

-- | The fault of a form that gives another value: 4 where the byte is 3
threeAsFour :: Word8 -> Word8
threeAsFour 3 = 4
threeAsFour byte = byte

-- | The byte 3, which shows a fault, at the sizes of 50 and more, and the
-- byte 0 below them. Of the 100 cases of a property, the first 50 are
-- below: a helper that ran one case, or small values only, would pass.
largeOnly :: Gen Word8
largeOnly = sized $ \size -> pure (if size >= 50 then 3 else 0)

-- | Its text for the byte 3 is the text of the byte 4
newtype WrongText = WrongText Word8
  deriving stock (Eq, Read)

instance Show WrongText where
  show (WrongText byte) = "WrongText " <> show (threeAsFour byte)

-- | Its text for the byte 3 is no text that 'read' takes
newtype NoText = NoText Word8
  deriving stock (Eq, Read)

instance Show NoText where
  show (NoText 3) = "three"
  show (NoText byte) = "NoText " <> show byte

-- | Its binary readers give 4 where the byte 3 was written
newtype WrongRead = WrongRead Word8
  deriving stock (Eq, Show)
  deriving (Cereal.Serialize, Binary.Binary) via AsSerial WrongRead

instance Serial WrongRead where
  serialize (WrongRead byte) = putWord8 byte
  deserialize = WrongRead . threeAsFour <$> getWord8

instance Marshal () WrongRead where
  marshalPut () = serialize
  marshalGet () = deserialize

-- | Its binary readers read two bytes where one was written, for every
-- value
newtype ByteShort = ByteShort Word8
  deriving stock (Eq, Show)
  deriving (Cereal.Serialize, Binary.Binary) via AsSerial ByteShort

instance Serial ByteShort where
  serialize (ByteShort byte) = putWord8 byte
  deserialize = ByteShort <$> getWord8 <* getWord8

-- | Its binary writers write a zero byte after the value, which its
-- readers leave unread, for every value
newtype ByteLeft = ByteLeft Word8
  deriving stock (Eq, Show)
  deriving (Cereal.Serialize, Binary.Binary) via AsSerial ByteLeft

instance Serial ByteLeft where
  serialize (ByteLeft byte) = putWord8 byte >> putWord8 0
  deserialize = ByteLeft <$> getWord8

instance Marshal () ByteLeft where
  marshalPut () = serialize
  marshalGet () = deserialize

-- | Its binary readers ask for a negative number of bytes before the
-- value, for every value. The strict reader, which is that of cereal,
-- refuses that. The lazy reader, which is that of binary, reads nothing
-- and goes on, so the value comes back.
newtype StrictRefuses = StrictRefuses Word8
  deriving stock (Eq, Show)
  deriving (Cereal.Serialize, Binary.Binary) via AsSerial StrictRefuses

instance Serial StrictRefuses where
  serialize (StrictRefuses byte) = putWord8 byte
  deserialize = getBytes (-1) >> StrictRefuses <$> getWord8

-- | Its cereal instance writes 4 for the byte 3. 'Serial' and the binary
-- instance are right, and so is the cereal reader.
newtype CerealWrites = CerealWrites Word8
  deriving stock (Eq, Show)
  deriving (Binary.Binary) via AsSerial CerealWrites

instance Serial CerealWrites where
  serialize (CerealWrites byte) = putWord8 byte
  deserialize = CerealWrites <$> getWord8

instance Cereal.Serialize CerealWrites where
  put (CerealWrites byte) = putWord8 (threeAsFour byte)
  get = deserialize

-- | Its cereal instance reads 4 where the byte 3 was written. 'Serial' and
-- the binary instance are right, and so is the cereal writer.
newtype CerealReads = CerealReads Word8
  deriving stock (Eq, Show)
  deriving (Binary.Binary) via AsSerial CerealReads

instance Serial CerealReads where
  serialize (CerealReads byte) = putWord8 byte
  deserialize = CerealReads <$> getWord8

instance Cereal.Serialize CerealReads where
  put = serialize
  get = CerealReads . threeAsFour <$> getWord8

-- | Its binary instance writes 4 for the byte 3. 'Serial' and the cereal
-- instance are right, and so is the binary reader.
newtype BinaryWrites = BinaryWrites Word8
  deriving stock (Eq, Show)
  deriving (Cereal.Serialize) via AsSerial BinaryWrites

instance Serial BinaryWrites where
  serialize (BinaryWrites byte) = putWord8 byte
  deserialize = BinaryWrites <$> getWord8

instance Binary.Binary BinaryWrites where
  put (BinaryWrites byte) = putWord8 (threeAsFour byte)
  get = deserialize

-- | Its binary instance reads 4 where the byte 3 was written. 'Serial' and
-- the cereal instance are right, and so is the binary writer.
newtype BinaryReads = BinaryReads Word8
  deriving stock (Eq, Show)
  deriving (Cereal.Serialize) via AsSerial BinaryReads

instance Serial BinaryReads where
  serialize (BinaryReads byte) = putWord8 byte
  deserialize = BinaryReads <$> getWord8

instance Binary.Binary BinaryReads where
  put = serialize
  get = BinaryReads . threeAsFour <$> getWord8

-- | Its JSON parsers give 4 where the byte 3 was written
newtype WrongParse = WrongParse Word8
  deriving stock (Eq, Show)
  deriving newtype (ToJSON)

instance FromJSON WrongParse where
  parseJSON = fmap (WrongParse . threeAsFour) . parseJSON

instance MarshalJSON () WrongParse where
  marshalValue () = toJSON
  unmarshalValue () = parseJSON

-- | Its JSON encodings write 4 for the byte 3. The JSON values that
-- 'toJSON' and 'marshalValue' make are right.
newtype WrongEncoding = WrongEncoding Word8
  deriving stock (Eq, Show)
  deriving newtype (FromJSON)

instance ToJSON WrongEncoding where
  toJSON (WrongEncoding byte) = toJSON byte
  toEncoding (WrongEncoding byte) = toEncoding (threeAsFour byte)

instance MarshalJSON () WrongEncoding where
  marshalValue () = toJSON
  marshalEncoding () = toEncoding
  unmarshalValue () = parseJSON

-- | Its JSON encodings give the object of the byte 3 a member @size@ more,
-- which its parsers do not read: the byte comes back from them. The JSON
-- values that 'toJSON' and 'marshalValue' make hold the member @byte@
-- alone.
newtype ExtraMember = ExtraMember Word8
  deriving stock (Eq, Show)

instance ToJSON ExtraMember where
  toJSON (ExtraMember byte) = object ["byte" .= byte]
  toEncoding (ExtraMember byte) = pairs ("byte" .= byte <> extra)
    where
      extra = if byte == 3 then "size" .= (0 :: Word8) else mempty

instance FromJSON ExtraMember where
  parseJSON = withObject "ExtraMember" $ \members -> ExtraMember <$> members .: "byte"

instance MarshalJSON () ExtraMember where
  marshalValue () = toJSON
  marshalEncoding () = toEncoding
  unmarshalValue () = parseJSON
