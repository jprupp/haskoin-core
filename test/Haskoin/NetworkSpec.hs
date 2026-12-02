{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# OPTIONS_GHC -Wno-deprecations #-}

module Haskoin.NetworkSpec (spec) where

import Control.Exception (evaluate)
import Control.Monad (forM_)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Default (def)
import Data.List (isInfixOf, nub)
import Data.Maybe (fromJust)
import Data.Sequence qualified as S
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32)
import Haskoin.Address
import Haskoin.Block hiding (hash2)
import Haskoin.Crypto hiding (msg)
import Haskoin.Network
import Haskoin.Script
import Haskoin.Transaction
import Haskoin.Util
import Haskoin.Util.Arbitrary
import Network.Socket (SockAddr (..), tupleToHostAddress)
import Test.Hspec hiding (after)
import Test.Hspec.QuickCheck
import Test.QuickCheck

-- Helpers -------------------------------------------------------------------

-- | Bytes of a hex string.
hex :: Text -> ByteString
hex = fromJust . decodeHex

-- | Hex of the serialization of a value.
hexOf :: (Serial a) => a -> Text
hexOf = encodeHex . runPutS . serialize

-- | Parse bytes as a value.
parse :: (Serial a) => ByteString -> Either String a
parse = runGetS deserialize

-- | The parse must fail and the error must mention the given words.
failsWith :: (Show a) => Either String a -> String -> Expectation
failsWith result msg =
  case result of
    Left e | msg `isInfixOf` e -> return ()
    _ ->
      expectationFailure $
        "expected a failure mentioning " ++ show msg ++ ", got " ++ show result

-- Hashes whose hex is the same read in either direction, so their bytes on
-- the wire are the hex below whether or not the type reverses them.
h1, h2, h3 :: Hash256
h1 = fromString' (T.replicate 32 "11")
h2 = fromString' (T.replicate 32 "22")
h3 = fromString' (T.replicate 32 "33")

fromString' :: Text -> Hash256
fromString' = either error id . runGetS deserialize . hex

h1Hex, h2Hex, h3Hex :: Text
h1Hex = T.replicate 32 "11"
h2Hex = T.replicate 32 "22"
h3Hex = T.replicate 32 "33"

bh1 :: BlockHash
bh1 = "1111111111111111111111111111111111111111111111111111111111111111"

bh1Hex :: Text
bh1Hex = T.replicate 32 "11"

-- | 10.0.0.1 port 8333 as an IPv4-mapped IPv6 address.
ipv4Host :: HostAddress
ipv4Host = fromJust (sockToHostAddress (SockAddrInet 8333 (tupleToHostAddress (10, 0, 0, 1))))

-- | Ten zero bytes, two 0xff bytes, the four address bytes, then the port in
-- network byte order.
ipv4Bytes :: Text
ipv4Bytes = "00000000000000000000ffff0a000001208d"

-- | 2001:db8::1 port 8333.
ipv6Host :: HostAddress
ipv6Host = fromJust (sockToHostAddress (SockAddrInet6 8333 0 (0x20010db8, 0, 0, 1) 0))

ipv6Bytes :: Text
ipv6Bytes = "20010db8000000000000000000000001208d"

-- | 0.0.0.0 port 0, the address of the documentation's version message.
zeroHost :: HostAddress
zeroHost = fromJust (sockToHostAddress (SockAddrInet 0 (tupleToHostAddress (0, 0, 0, 0))))

-- | The sample version message of the Bitcoin wiki protocol documentation,
-- sent with protocol 60002, before the relay flag existed.
versionPayloadHex :: Text
versionPayloadHex =
  "62ea0000" -- protocol 60002
    <> "0100000000000000" -- services NODE_NETWORK
    <> "11b2d05000000000" -- timestamp 1355854353
    <> "010000000000000000000000000000000000ffff000000000000" -- addr_recv
    <> "010000000000000000000000000000000000ffff000000000000" -- addr_from
    <> "3b2eb35d8ce61765" -- nonce
    <> "0f2f5361746f7368693a302e372e322f" -- "/Satoshi:0.7.2/"
    <> "c03e0300" -- start height 212672

versionMessageHex :: Text
versionMessageHex =
  "f9beb4d9" -- mainnet magic
    <> "76657273696f6e0000000000" -- "version"
    <> "64000000" -- 100 payload bytes
    <> "3b648d5a" -- checksum
    <> versionPayloadHex

wikiVersion :: Version
wikiVersion =
  Version
    { version = 60002,
      services = 1,
      timestamp = 1355854353,
      addrRecv = NetworkAddress 1 zeroHost,
      addrSend = NetworkAddress 1 zeroHost,
      nonce = 7284544412836900411, -- 0x6517e68c5db32e3b
      userAgent = VarString "/Satoshi:0.7.2/",
      startHeight = 212672,
      relay = True
    }

-- | The sample addr message of the Bitcoin wiki protocol documentation:
-- one entry, seen at 1292899810, services NODE_NETWORK, 10.0.0.1:8333.
addrMessageHex :: Text
addrMessageHex =
  "f9beb4d9"
    <> "61646472"
    <> "0000000000000000" -- "addr"
    <> "1f000000" -- 31 payload bytes
    <> "ed52399b" -- checksum
    <> "01" -- one entry
    <> "e215104d" -- time 1292899810
    <> "0100000000000000" -- services
    <> ipv4Bytes

-- | A ping with nonce 1. The checksum is the first four bytes of the double
-- SHA-256 of the eight payload bytes.
pingMessageHex :: Text
pingMessageHex =
  "f9beb4d9"
    <> "70696e670000000000000000" -- "ping"
    <> "08000000"
    <> "08533f6b"
    <> "0100000000000000"

-- | A verack. The checksum of an empty payload is 5df6e0e2.
verackMessageHex :: Text
verackMessageHex = "f9beb4d9" <> "76657261636b000000000000" <> "00000000" <> "5df6e0e2"

-- | Pay-to-pubkey-hash output script for the hash
-- 03f47604ea2736334151081e13265b4fe38e6fa8.
p2pkhHash :: ByteString
p2pkhHash = hex "03f47604ea2736334151081e13265b4fe38e6fa8"

p2pkhScript :: ByteString
p2pkhScript = hex "76a914" <> p2pkhHash <> hex "88ac"

-- | A transaction with one input and the given output scripts, each paying
-- 1000 satoshi.
txPaying :: [ByteString] -> Tx
txPaying scripts =
  Tx
    { version = 1,
      inputs =
        [ TxIn
            { outpoint = OutPoint "35fe9017b7e3af592920b56fa06ac02faf0c52cdb19dcb416129ac71c95d060e" 1,
              script = B.empty,
              sequence = 0xffffffff
            }
        ],
      outputs = [TxOut {value = 1000, script = s} | s <- scripts],
      witness = [],
      locktime = 0
    }

-- | The bytes of the outpoint of an output of a transaction, as inserted in
-- a bloom filter.
outpointBytes :: Tx -> Word32 -> ByteString
outpointBytes tx i = runPutS $ serialize $ OutPoint (txHash tx) i

-- | 'txPaying' [p2pkhScript] serialized: version, one input (outpoint hash
-- in internal byte order, index 1, empty script, sequence), one output
-- (1000 satoshi, 25-byte script), lock time.
oneInputTxHex :: Text
oneInputTxHex =
  "01000000"
    <> "01"
    <> "0e065dc971ac296141cb9db1cd520caf2fc06aa06fb5202959afe3b71790fe35"
    <> "01000000"
    <> "00"
    <> "ffffffff"
    <> "01"
    <> "e803000000000000"
    <> "19"
    <> "76a91403f47604ea2736334151081e13265b4fe38e6fa888ac"
    <> "00000000"

genesisHeaderHex :: Text
genesisHeaderHex =
  "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c"

knownCommands :: [MessageCommand]
knownCommands =
  [ MCVersion,
    MCVerAck,
    MCAddr,
    MCAddrV2,
    MCSendAddrV2,
    MCInv,
    MCGetData,
    MCNotFound,
    MCGetBlocks,
    MCGetHeaders,
    MCTx,
    MCBlock,
    MCMerkleBlock,
    MCHeaders,
    MCGetAddr,
    MCFilterLoad,
    MCFilterAdd,
    MCFilterClear,
    MCPing,
    MCPong,
    MCAlert,
    MCMempool,
    MCReject,
    MCSendHeaders,
    MCFeeFilter,
    MCSendCmpct,
    MCCmpctBlock,
    MCGetBlockTxn,
    MCBlockTxn,
    MCGetCFilters,
    MCCFilter,
    MCGetCFHeaders,
    MCCFHeaders,
    MCGetCFCheckpt,
    MCCFCheckpt,
    MCWtxidRelay,
    MCSendTxRcncl
  ]

-- Identity tests --------------------------------------------------------------

identityTests :: IdentityTests
identityTests =
  def
    { readTests =
        [ ReadBox arbitraryVarInt,
          ReadBox arbitraryVarString,
          ReadBox arbitraryAddressNetwork,
          ReadBox arbitraryNetworkAddressV2,
          ReadBox arbitraryInvType,
          ReadBox arbitraryAlert,
          ReadBox arbitraryFeeFilter,
          ReadBox arbitrarySendTxRcncl,
          ReadBox arbitraryReject,
          ReadBox arbitraryRejectCode,
          ReadBox arbitraryPing,
          ReadBox arbitraryPong,
          ReadBox arbitraryMessageCommand,
          ReadBox arbitraryBloomFlags,
          ReadBox arbitraryBloomFilter,
          ReadBox arbitraryFilterLoad,
          ReadBox arbitraryFilterAdd,
          ReadBox arbitrarySendCompact
        ],
      serialTests =
        [ SerialBox arbitraryVarInt,
          SerialBox arbitraryVarString,
          SerialBox arbitraryNetworkAddress,
          SerialBox arbitraryNetworkAddressV2,
          SerialBox ((.address) <$> arbitraryNetworkAddress),
          SerialBox arbitraryAddrV2,
          SerialBox arbitraryInvType,
          SerialBox arbitraryInvVector,
          SerialBox arbitraryInv1,
          SerialBox arbitraryVersion,
          SerialBox arbitraryAddr1,
          SerialBox arbitraryAlert,
          SerialBox arbitraryFeeFilter,
          SerialBox arbitrarySendTxRcncl,
          SerialBox arbitraryReject,
          SerialBox arbitraryRejectCode,
          SerialBox arbitraryGetData,
          SerialBox arbitraryNotFound,
          SerialBox arbitraryPing,
          SerialBox arbitraryPong,
          SerialBox arbitraryMessageCommand,
          SerialBox arbitraryMessageHeader,
          SerialBox arbitraryBloomFlags,
          SerialBox arbitraryBloomFilter,
          SerialBox arbitraryFilterLoad,
          SerialBox arbitraryFilterAdd,
          SerialBox arbitrarySendCompact,
          SerialBox arbitraryGetBlockTxn,
          SerialBox (arbitraryCompactBlock =<< arbitraryNetwork),
          SerialBox (arbitraryBlockTxn =<< arbitraryNetwork),
          SerialBox arbitraryGetCFilters,
          SerialBox arbitraryCFilter,
          SerialBox arbitraryGetCFHeaders,
          SerialBox arbitraryCFHeaders,
          SerialBox arbitraryGetCFCheckpt,
          SerialBox arbitraryCFCheckpt
        ]
    }

spec :: Spec
spec = do
  testIdentity identityTests
  describe "Custom identity tests" $ do
    prop "Data.Serialize Encoding for type Message" $
      forAll arbitraryNetwork $ \net ->
        forAll (arbitraryMessage net) $
          customCerealID (getMessage net) (putMessage net)
    prop "msgType is the command a message is sent with" $
      forAll arbitraryNetwork $ \net ->
        forAll (arbitraryMessage net) $ \m ->
          fmap (.cmd) (parse (runPutS (putMessage net m)) :: Either String MessageHeader)
            == Right (msgType m)
  varIntSpec
  listSpec
  commandSpec
  inventorySpec
  addressSpec
  addrV2Spec
  versionSpec
  smallMessagesSpec
  rejectSpec
  framingSpec
  directFramingSpec
  bloomSpec
  compactBlockSpec
  blockFilterSpec
  constantsSpec
  sizeLimitSpec
  itemLimitSpec
  compactPositionSpec
  sendCompactSpec
  witnessFormatSpec
  bloomMatchSpec
  bloomCashSpec
  boundarySpec

-- VarInt ----------------------------------------------------------------------

varIntSpec :: Spec
varIntSpec = describe "VarInt" $ do
  it "writes the shortest encoding at every boundary" $ do
    hexOf (VarInt 0) `shouldBe` "00"
    hexOf (VarInt 0xfc) `shouldBe` "fc"
    hexOf (VarInt 0xfd) `shouldBe` "fdfd00"
    hexOf (VarInt 0xffff) `shouldBe` "fdffff"
    hexOf (VarInt 0x10000) `shouldBe` "fe00000100"
    hexOf (VarInt 0xffffffff) `shouldBe` "feffffffff"
    hexOf (VarInt 0x100000000) `shouldBe` "ff0000000001000000"
    hexOf (VarInt 0xffffffffffffffff) `shouldBe` "ffffffffffffffffff"
  it "reads each encoding back" $ do
    parse (hex "00") `shouldBe` Right (VarInt 0)
    parse (hex "fc") `shouldBe` Right (VarInt 0xfc)
    parse (hex "fdfd00") `shouldBe` Right (VarInt 0xfd)
    parse (hex "fdffff") `shouldBe` Right (VarInt 0xffff)
    parse (hex "fe00000100") `shouldBe` Right (VarInt 0x10000)
    parse (hex "feffffffff") `shouldBe` Right (VarInt 0xffffffff)
    parse (hex "ff0000000001000000") `shouldBe` Right (VarInt 0x100000000)
    parse (hex "ffffffffffffffffff") `shouldBe` Right (VarInt 0xffffffffffffffff)
  it "refuses a three-byte encoding of a value below 253" $
    (parse (hex "fd0100") :: Either String VarInt) `failsWith` "non-canonical"
  it "refuses a five-byte encoding of a value below 0x10000" $
    (parse (hex "fe01000000") :: Either String VarInt) `failsWith` "non-canonical"
  it "refuses a nine-byte encoding of a value below 0x100000000" $
    (parse (hex "ff0100000000000000") :: Either String VarInt) `failsWith` "non-canonical"
  it "writes an Int with putVarInt like a VarInt" $
    encodeHex (runPutS (putVarInt (300 :: Int))) `shouldBe` "fd2c01"

-- Lists and byte strings -----------------------------------------------------

listSpec :: Spec
listSpec = describe "lists and byte strings" $ do
  it "limits counts to the MAX_SIZE of Bitcoin Core" $
    maxListSize `shouldBe` 33554432
  it "writes a byte string with its length in front" $ do
    hexOf (VarString "abc") `shouldBe` "03616263"
    hexOf (VarString "") `shouldBe` "00"
  it "reads a byte string" $
    parse (hex "03616263") `shouldBe` Right (VarString "abc")
  it "refuses a byte count above the limit" $
    -- 0x02000001 is one above the limit
    (parse (hex "fe01000002") :: Either String VarString) `failsWith` "Byte count too large"
  it "writes bytes with their count" $
    encodeHex (runPutS (putVarIntBytes "abc")) `shouldBe` "03616263"
  it "reads a list with its count" $
    runGetS (getVarIntList getWord8) (hex "020102") `shouldBe` Right [1, 2]
  it "writes a list with its count" $
    encodeHex (runPutS (putVarIntList putWord8 [1, 2])) `shouldBe` "020102"
  it "writes the count of a list of 253 elements in three bytes" $
    -- 253 = 0xfd is the first count that does not fit one byte
    B.take 4 (runPutS (putVarIntList putWord8 (replicate 253 7))) `shouldBe` hex "fdfd0007"
  it "reads a list of 253 elements" $
    fmap length (runGetS (getVarIntList getWord8) (hex "fdfd00" <> B.replicate 253 7)) `shouldBe` Right 253
  it "refuses a list above a given limit as soon as the count is read" $ do
    runGetS (getVarIntListMax "test" 2 getWord8) (hex "03") `failsWith` "test: too many entries: 3, the limit is 2"
    runGetS (getVarIntListMax "test" 2 getWord8) (hex "020102") `shouldBe` Right [1, 2]
  it "knows the item limits of the protocol" $
    -- MAX_INV_SZ, MAX_ADDR_TO_SEND, MAX_HEADERS_RESULTS, MAX_LOCATOR_SZ, and BIP 157
    [maxInvSize, maxAddrSize, maxHeadersSize, maxLocatorSize, maxFilterHashes] `shouldBe` [50000, 1000, 2000, 101, 2000]
  it "refuses a list count above the limit" $
    runGetS (getVarIntList getWord8) (hex "fe01000002") `failsWith` "List count too large"

-- Message commands -----------------------------------------------------------

commandSpec :: Spec
commandSpec = describe "message commands" $ do
  it "names every known command as Bitcoin Core does" $
    map commandToString knownCommands
      `shouldBe` [ "version",
                   "verack",
                   "addr",
                   "addrv2",
                   "sendaddrv2",
                   "inv",
                   "getdata",
                   "notfound",
                   "getblocks",
                   "getheaders",
                   "tx",
                   "block",
                   "merkleblock",
                   "headers",
                   "getaddr",
                   "filterload",
                   "filteradd",
                   "filterclear",
                   "ping",
                   "pong",
                   "alert",
                   "mempool",
                   "reject",
                   "sendheaders",
                   "feefilter",
                   "sendcmpct",
                   "cmpctblock",
                   "getblocktxn",
                   "blocktxn",
                   "getcfilters",
                   "cfilter",
                   "getcfheaders",
                   "cfheaders",
                   "getcfcheckpt",
                   "cfcheckpt",
                   "wtxidrelay",
                   "sendtxrcncl"
                 ]
  it "reads every known name back to its command" $
    forM_ knownCommands $ \c ->
      stringToCommand (commandToString c) `shouldBe` c
  it "reads an unknown name as an unknown command" $
    stringToCommand "foo" `shouldBe` MCOther "foo"
  it "pads a name with NUL bytes to twelve" $ do
    hexOf MCVersion `shouldBe` "76657273696f6e0000000000"
    hexOf MCPing `shouldBe` "70696e670000000000000000"
    hexOf MCSendTxRcncl `shouldBe` "73656e64747872636e636c00"
    hexOf (MCOther "foo") `shouldBe` "666f6f000000000000000000"
  it "reads a padded name" $ do
    parse (hex "76657273696f6e0000000000") `shouldBe` Right MCVersion
    parse (hex "666f6f000000000000000000") `shouldBe` Right (MCOther "foo")
  it "reads twelve NUL bytes as an empty unknown command" $
    parse (hex "000000000000000000000000") `shouldBe` Right (MCOther "")
  it "refuses a byte after the NUL terminator" $
    (parse "ping\0garbage" :: Either String MessageCommand) `failsWith` "after its NUL terminator"
  it "refuses a name with a byte outside printable ASCII" $
    -- "ping" followed by a line feed
    (parse (hex "70696e670a00000000000000") :: Either String MessageCommand) `failsWith` "printable ASCII"
  it "refuses to serialize a name longer than twelve bytes" $
    evaluate (runPutS (serialize (MCOther "averyverylongcommand"))) `shouldThrow` anyErrorCall
  it "refuses to serialize a name with a byte outside printable ASCII" $
    evaluate (runPutS (serialize (MCOther "ping\n"))) `shouldThrow` anyErrorCall
  it "shows and reads a command as its name" $ do
    show MCPing `shouldBe` "\"ping\""
    read "\"ping\"" `shouldBe` MCPing
    read "\"foo\"" `shouldBe` MCOther "foo"
    ("ping" :: MessageCommand) `shouldBe` MCPing

-- Inventory ------------------------------------------------------------------

inventorySpec :: Spec
inventorySpec = describe "inventory" $ do
  it "numbers every inventory type as Bitcoin Core does" $ do
    hexOf InvError `shouldBe` "00000000"
    hexOf InvTx `shouldBe` "01000000"
    hexOf InvBlock `shouldBe` "02000000"
    hexOf InvMerkleBlock `shouldBe` "03000000"
    hexOf InvCompactBlock `shouldBe` "04000000"
    hexOf InvWTx `shouldBe` "05000000"
    -- MSG_WITNESS_FLAG is 1 << 30, so 0x40000001 little-endian
    hexOf InvWitnessTx `shouldBe` "01000040"
    hexOf InvWitnessBlock `shouldBe` "02000040"
    hexOf InvWitnessMerkleBlock `shouldBe` "03000040"
    hexOf (InvType 7) `shouldBe` "07000000"
  it "reads every inventory type" $ do
    parse (hex "01000000") `shouldBe` Right InvTx
    parse (hex "05000000") `shouldBe` Right InvWTx
    parse (hex "02000040") `shouldBe` Right InvWitnessBlock
  it "reads an unknown inventory type as a number" $
    parse (hex "06000000") `shouldBe` Right (InvType 6)
  it "writes an inventory vector as its type then its hash" $
    hexOf (InvVector InvTx h1) `shouldBe` "01000000" <> h1Hex
  it "writes inv, getdata and notfound as a counted list of vectors" $ do
    hexOf (Inv [InvVector InvTx h1, InvVector InvBlock h2])
      `shouldBe` "02" <> "01000000" <> h1Hex <> "02000000" <> h2Hex
    hexOf (GetData [InvVector InvWitnessTx h1]) `shouldBe` "01" <> "01000040" <> h1Hex
    hexOf (NotFound [InvVector InvTx h1]) `shouldBe` "01" <> "01000000" <> h1Hex
  it "reads inv, getdata and notfound" $ do
    parse (hex ("01" <> "01000000" <> h1Hex)) `shouldBe` Right (Inv [InvVector InvTx h1])
    parse (hex ("01" <> "02000000" <> h1Hex)) `shouldBe` Right (GetData [InvVector InvBlock h1])
    parse (hex ("00")) `shouldBe` Right (NotFound [])

-- Network addresses ----------------------------------------------------------

addressSpec :: Spec
addressSpec = describe "network addresses" $ do
  it "maps an IPv4 address into IPv6 with the port in network byte order" $
    hexOf ipv4Host `shouldBe` ipv4Bytes
  it "reads an IPv4-mapped address back as an IPv4 socket address" $
    fmap hostToSockAddr (parse (hex ipv4Bytes))
      `shouldBe` Right (SockAddrInet 8333 (tupleToHostAddress (10, 0, 0, 1)))
  it "writes an IPv6 address as sixteen bytes then the port" $
    hexOf ipv6Host `shouldBe` ipv6Bytes
  it "reads an IPv6 address back" $
    fmap hostToSockAddr (parse (hex ipv6Bytes))
      `shouldBe` Right (SockAddrInet6 8333 0 (0x20010db8, 0, 0, 1) 0)
  it "gives no host address to a Unix socket" $
    sockToHostAddress (SockAddrUnix "/tmp/socket") `shouldBe` Nothing
  it "builds the host addresses of IPv4 and IPv6 directly" $ do
    inetHostAddress 8333 (tupleToHostAddress (10, 0, 0, 1)) `shouldBe` ipv4Host
    inet6HostAddress 8333 (0x20010db8, 0, 0, 1) `shouldBe` ipv6Host
  it "refuses an address shorter than 18 bytes" $
    (parse (hex "00000000000000000000ffff0a000001") :: Either String HostAddress)
      `failsWith` "too few bytes"
  it "writes the services before the address" $
    hexOf (NetworkAddress 1 ipv4Host) `shouldBe` "0100000000000000" <> ipv4Bytes
  it "writes an addr entry with its time first" $
    hexOf (Addr [(1292899810, NetworkAddress 1 ipv4Host)])
      `shouldBe` "01" <> "e215104d" <> "0100000000000000" <> ipv4Bytes
  it "reads an addr message" $
    parse (hex ("01" <> "e215104d" <> "0100000000000000" <> ipv4Bytes))
      `shouldBe` Right (Addr [(1292899810, NetworkAddress 1 ipv4Host)])

-- addrv2 ----------------------------------------------------------------------

addrV2Spec :: Spec
addrV2Spec = describe "addrv2" $ do
  let ipv4Entry = NetworkAddressV2 1292899810 1 AddrIPv4 (hex "0a000001") 8333
      ipv4EntryHex = "e215104d" <> "01" <> "01" <> "04" <> "0a000001" <> "208d"
  it "numbers the networks as BIP 155 does" $
    map addressNetworkId [AddrIPv4, AddrIPv6, AddrTorV2, AddrTorV3, AddrI2P, AddrCJDNS, AddrYggdrasil, AddrUnknown 9]
      `shouldBe` [1, 2, 3, 4, 5, 6, 7, 9]
  it "knows the address length of every network" $
    map addressNetworkLength [AddrIPv4, AddrIPv6, AddrTorV2, AddrTorV3, AddrI2P, AddrCJDNS, AddrYggdrasil, AddrUnknown 9]
      `shouldBe` [Just 4, Just 16, Just 10, Just 32, Just 32, Just 16, Just 16, Nothing]
  it "limits an address to 512 bytes" $
    maxAddrV2Size `shouldBe` 512
  it "writes an IPv4 entry with time, services as a VarInt, network, address and port" $
    hexOf ipv4Entry `shouldBe` ipv4EntryHex
  it "writes services of more than one byte as a VarInt" $
    -- 1024 is NODE_NETWORK_LIMITED
    hexOf (NetworkAddressV2 0 1024 AddrIPv6 (B.replicate 16 0) 0)
      `shouldBe` "00000000" <> "fd0004" <> "02" <> "10" <> T.replicate 32 "0" <> "0000"
  it "writes a Tor v3 entry with 32 address bytes and no port" $
    hexOf (NetworkAddressV2 0 0 AddrTorV3 (B.replicate 32 0xab) 0)
      `shouldBe` "00000000" <> "00" <> "04" <> "20" <> T.replicate 32 "ab" <> "0000"
  it "reads an entry" $
    parse (hex ipv4EntryHex) `shouldBe` Right ipv4Entry
  it "refuses an IPv4 entry whose address is not four bytes" $
    (parse (hex ("00000000" <> "00" <> "01" <> "05" <> "0a00000102" <> "208d")) :: Either String NetworkAddressV2)
      `failsWith` "should be 4"
  it "keeps an entry of an unknown network with its bytes" $
    parse (hex ("00000000" <> "00" <> "c8" <> "03" <> "aabbcc" <> "0000"))
      `shouldBe` Right (NetworkAddressV2 0 0 (AddrUnknown 200) (hex "aabbcc") 0)
  it "accepts an address of 512 bytes" $
    parse (hex ("00000000" <> "00" <> "c8" <> "fd0002") <> B.replicate 512 0x11 <> hex "0000")
      `shouldBe` Right (NetworkAddressV2 0 0 (AddrUnknown 200) (B.replicate 512 0x11) 0)
  it "refuses an address of 513 bytes" $
    (parse (hex ("00000000" <> "00" <> "c8" <> "fd0102") <> B.replicate 513 0x11 <> hex "0000") :: Either String NetworkAddressV2)
      `failsWith` "too long"
  it "writes an addrv2 message as a counted list of entries" $
    hexOf (AddrV2 [ipv4Entry, ipv4Entry]) `shouldBe` "02" <> ipv4EntryHex <> ipv4EntryHex
  it "turns an addr entry into an addrv2 entry" $
    toNetworkAddressV2 (1292899810, NetworkAddress 1 ipv4Host) `shouldBe` ipv4Entry
  it "keeps an IPv6 entry as sixteen bytes" $
    toNetworkAddressV2 (0, NetworkAddress 0 ipv6Host)
      `shouldBe` NetworkAddressV2 0 0 AddrIPv6 (hex "20010db8000000000000000000000001") 8333
  it "turns an addrv2 entry back into an addr entry" $ do
    fromNetworkAddressV2 ipv4Entry `shouldBe` Just (1292899810, NetworkAddress 1 ipv4Host)
    fromNetworkAddressV2 (NetworkAddressV2 0 0 AddrIPv6 (hex "20010db8000000000000000000000001") 8333)
      `shouldBe` Just (0, NetworkAddress 0 ipv6Host)
  it "has no addr form for a Tor address" $
    fromNetworkAddressV2 (NetworkAddressV2 0 0 AddrTorV3 (B.replicate 32 0) 0) `shouldBe` Nothing

-- Version ---------------------------------------------------------------------

versionSpec :: Spec
versionSpec = describe "version" $ do
  it "reads the version message of the protocol documentation" $
    (parse (hex versionPayloadHex) :: Either String Version) `shouldBe` Right wikiVersion
  it "reads the relay flag" $ do
    parse (hex (versionPayloadHex <> "00")) `shouldBe` Right wikiVersion {relay = False}
    parse (hex (versionPayloadHex <> "01")) `shouldBe` Right wikiVersion
  it "treats any other relay byte as true, as Bitcoin Core does" $
    parse (hex (versionPayloadHex <> "07")) `shouldBe` Right wikiVersion
  it "writes the relay flag after the start height" $
    hexOf wikiVersion `shouldBe` versionPayloadHex <> "01"
  it "limits the user agent to 256 bytes" $
    maxUserAgentLength `shouldBe` 256
  it "accepts a user agent of 256 bytes" $
    -- the 80 bytes before the user agent, then a 256-byte agent of "A"s
    let ua = hex "fd0001" <> B.replicate 256 0x41
        payload = hex (T.take 160 versionPayloadHex) <> ua <> hex "c03e030001"
     in fmap (\v -> B.length v.userAgent.get) (parse payload :: Either String Version)
          `shouldBe` Right 256
  it "refuses a user agent of 257 bytes" $
    let ua = hex "fd0101" <> B.replicate 257 0x41
        payload = hex (T.take 160 versionPayloadHex) <> ua <> hex "c03e030001"
     in (parse payload :: Either String Version) `failsWith` "too long"

-- Ping, pong, feefilter, sendtxrcncl, alert ----------------------------------

smallMessagesSpec :: Spec
smallMessagesSpec = describe "small messages" $ do
  it "writes ping and pong as a little-endian nonce" $ do
    hexOf (Ping 1) `shouldBe` "0100000000000000"
    hexOf (Pong 0x0102030405060708) `shouldBe` "0807060504030201"
  it "reads ping and pong" $ do
    parse (hex "0100000000000000") `shouldBe` Right (Ping 1)
    parse (hex "0807060504030201") `shouldBe` Right (Pong 0x0102030405060708)
  it "writes feefilter as a little-endian fee rate" $
    hexOf (FeeFilter 1000) `shouldBe` "e803000000000000"
  it "reads feefilter" $
    parse (hex "e803000000000000") `shouldBe` Right (FeeFilter 1000)
  it "writes sendtxrcncl as version then salt" $
    hexOf (SendTxRcncl 1 0x0102030405060708) `shouldBe` "01000000" <> "0807060504030201"
  it "reads sendtxrcncl" $
    parse (hex ("01000000" <> "0807060504030201")) `shouldBe` Right (SendTxRcncl 1 0x0102030405060708)
  it "writes an alert as two byte strings" $
    hexOf (Alert (VarString "ab") (VarString "c")) `shouldBe` "026162" <> "0163"
  it "reads an alert" $
    parse (hex ("026162" <> "0163")) `shouldBe` Right (Alert (VarString "ab") (VarString "c"))

-- Reject ----------------------------------------------------------------------

rejectSpec :: Spec
rejectSpec = describe "reject" $ do
  it "uses the code bytes of BIP 61" $
    map hexOf [RejectMalformed, RejectInvalid, RejectObsolete, RejectDuplicate, RejectNonStandard, RejectDust, RejectInsufficientFee, RejectCheckpoint]
      `shouldBe` ["01", "10", "11", "12", "40", "41", "42", "43"]
  it "reads every code" $
    forM_ [RejectMalformed, RejectInvalid, RejectObsolete, RejectDuplicate, RejectNonStandard, RejectDust, RejectInsufficientFee, RejectCheckpoint] $ \c ->
      parse (runPutS (serialize c)) `shouldBe` Right c
  -- BIP 61 gives the code as a uint8_t and names eight values. Bitcoin Cash
  -- Node reads any byte (net_processing.cpp, ProcessMessage, "uint8_t ccode").
  it "reads a code that BIP 61 does not name" $
    parse (hex "44") `shouldBe` Right (RejectCode 0x44)
  it "writes a code that has no name as its byte" $
    hexOf (RejectCode 0x44) `shouldBe` "44"
  it "gives one value for one byte, so the code of the byte 0x41 is RejectDust" $
    map RejectCode [0x01, 0x10, 0x11, 0x12, 0x40, 0x41, 0x42, 0x43]
      `shouldBe` [ RejectMalformed,
                   RejectInvalid,
                   RejectObsolete,
                   RejectDuplicate,
                   RejectNonStandard,
                   RejectDust,
                   RejectInsufficientFee,
                   RejectCheckpoint
                 ]
  it "matches a code against its name" $
    [n :: Int | c <- map RejectCode [0x40, 0x41, 0x44], n <- case c of RejectDust -> [1]; _ -> [0]]
      `shouldBe` [0, 1, 0]
  it "shows a named code by its name and another code by its byte" $ do
    show RejectDust `shouldBe` "RejectDust"
    -- 0x44 = 68
    show (RejectCode 0x44) `shouldBe` "RejectCode 68"
    show (Just (RejectCode 0x44)) `shouldBe` "Just (RejectCode 68)"
  it "reads a shown code back, by its name or by its byte" $ do
    read "RejectDust" `shouldBe` RejectCode 0x41
    read "RejectCode 68" `shouldBe` RejectCode 0x44
    read "RejectCode 65" `shouldBe` RejectDust
    read "Just (RejectCode 68)" `shouldBe` Just (RejectCode 0x44)
  it "reads a reject message with a code that has no name" $
    -- command "tx", code 0x44, reason "r"
    runGetS (getMessage bch) (frame bch "reject" (hex ("027478" <> "44" <> "0172")))
      `shouldBe` Right (MReject (Reject MCTx (RejectCode 0x44) (VarString "r") Nothing))
  it "builds a reject without a hash" $
    (reject MCTx RejectDust "dust").extra `shouldBe` Nothing
  it "writes the command, code and reason, and no hash when there is none" $
    hexOf (reject MCTx RejectInvalid "bad") `shouldBe` "027478" <> "10" <> "03626164"
  it "writes the hash after the reason" $
    hexOf (Reject MCBlock RejectCheckpoint (VarString "") (Just h1))
      `shouldBe` "05626c6f636b" <> "43" <> "00" <> h1Hex
  it "reads a reject without a hash" $
    parse (hex ("027478" <> "10" <> "03626164")) `shouldBe` Right (reject MCTx RejectInvalid "bad")
  it "reads a reject with a hash" $
    parse (hex ("05626c6f636b" <> "43" <> "00" <> h1Hex))
      `shouldBe` Right (Reject MCBlock RejectCheckpoint (VarString "") (Just h1))
  -- Bitcoin Cash Node reads a hash after the reason of a reject of a block or
  -- of a transaction, and a reject that it cannot read costs the peer nothing.
  it "reads a reject with 31 bytes after its reason as a reject without a hash" $
    parse (hex ("027478" <> "10" <> "00" <> T.replicate 31 "11"))
      `shouldBe` Right (reject MCTx RejectInvalid "")

-- Message framing -------------------------------------------------------------

framingSpec :: Spec
framingSpec = describe "message framing" $ do
  it "writes a header as big-endian magic, padded command, little-endian length and checksum" $
    encodeHex (runPutS (putMessage btc MVerAck)) `shouldBe` verackMessageHex
  it "writes the payload after the header" $
    encodeHex (runPutS (putMessage btc (MPing (Ping 1)))) `shouldBe` pingMessageHex
  it "uses the magic of the network" $
    T.take 8 (encodeHex (runPutS (putMessage bch MVerAck))) `shouldBe` "e3e1f3e8"
  it "reads a header" $
    fmap (\h -> (h.magic, h.cmd, h.size)) (parse (hex verackMessageHex) :: Either String MessageHeader)
      `shouldBe` Right (0xf9beb4d9, MCVerAck, 0)
  it "writes a header back as it was" $
    fmap hexOf (parse (hex verackMessageHex) :: Either String MessageHeader) `shouldBe` Right verackMessageHex
  it "reads the verack message of the protocol documentation" $
    runGetS (getMessage btc) (hex verackMessageHex) `shouldBe` Right MVerAck
  it "reads the version message of the protocol documentation" $
    runGetS (getMessage btc) (hex versionMessageHex) `shouldBe` Right (MVersion wikiVersion)
  it "reads the addr message of the protocol documentation" $
    runGetS (getMessage btc) (hex addrMessageHex)
      `shouldBe` Right (MAddr (Addr [(1292899810, NetworkAddress 1 ipv4Host)]))
  it "refuses a message of another network" $
    runGetS (getMessage btcTest) (hex pingMessageHex) `failsWith` "Invalid network magic"
  it "refuses a message whose checksum does not match its payload" $
    runGetS (getMessage btc) (B.take 24 (hex pingMessageHex) <> hex "0200000000000000")
      `failsWith` "Invalid message checksum"
  it "refuses a length above maxMessageSize before reading the payload" $
    -- 4000001 is one above the limit of btc, written little-endian
    runGetS (getMessage btc) (hex ("f9beb4d9" <> "70696e670000000000000000" <> "01093d00" <> "5df6e0e2"))
      `failsWith` "larger than the limit"
  it "reads one message and leaves the next one in the stream" $
    runGetS ((,) <$> getMessage btc <*> getMessage btc) (hex (pingMessageHex <> verackMessageHex))
      `shouldBe` Right (MPing (Ping 1), MVerAck)
  it "hands the payload parser only the declared bytes" $
    -- a ping declared as 4 bytes, followed by 4 bytes that belong to nothing
    let payload = hex "01000000"
        msg = hex ("f9beb4d9" <> "70696e670000000000000000" <> "04000000") <> runPutS (serialize (checkSum32 payload)) <> payload <> hex "deadbeef"
     in runGetS (getMessage btc) msg `failsWith` "too few bytes"
  it "accepts a payload on a message type that carries none" $
    let payload = hex "00"
        msg = hex ("f9beb4d9" <> "76657261636b000000000000" <> "01000000") <> runPutS (serialize (checkSum32 payload)) <> payload
     in runGetS (getMessage btc) msg `shouldBe` Right MVerAck
  it "refuses a message type that needs a payload without one" $
    runGetS (getMessage btc) (hex ("f9beb4d9" <> "70696e670000000000000000" <> "00000000" <> "5df6e0e2"))
      `failsWith` "too few bytes"
  it "keeps the command and payload of an unknown message" $
    let payload = hex "616263"
        msg = hex ("f9beb4d9" <> "666f6f000000000000000000" <> "03000000") <> runPutS (serialize (checkSum32 payload)) <> payload
     in do
          runGetS (getMessage btc) msg `shouldBe` Right (MOther "foo" "abc")
          runPutS (putMessage btc (MOther "foo" "abc")) `shouldBe` msg
  it "gives each message its command" $ do
    msgType MVerAck `shouldBe` MCVerAck
    msgType (MPing (Ping 1)) `shouldBe` MCPing
    msgType MWtxidRelay `shouldBe` MCWtxidRelay
    msgType MSendAddrV2 `shouldBe` MCSendAddrV2
    msgType (MOther "foo" "") `shouldBe` MCOther "foo"

-- | 'messagePayload' and 'encodeMessage' write with 'encodeDirect' what
-- they wrote through cereal: the same bytes, compared here with the payload
-- written through 'runPutS' as before. On a network with SegWit the message
-- is sent as it is, so the old payload is that of its value.
directFramingSpec :: Spec
directFramingSpec = describe "message framing without a builder" $ do
  prop "messagePayload writes the bytes that runPutS wrote, on a network with SegWit" $
    forAll (elements [btc, btcTest, btcTest4, btcRegTest]) $ \net ->
      forAll (arbitraryMessage net) $ \m ->
        messagePayload net m === (msgType m, cerealPayload m)
  prop "encodeMessage writes the bytes of putMessage" $
    forAll arbitraryNetwork $ \net ->
      forAll (arbitraryMessage net) $ \m ->
        encodeMessage net m === runPutS (putMessage net m)
  prop "encodeMessage ends with the payload of messagePayload" $
    forAll arbitraryNetwork $ \net ->
      forAll (arbitraryMessage net) $ \m ->
        B.drop 24 (encodeMessage net m) === snd (messagePayload net m)
  where
    cerealPayload :: Message -> ByteString
    cerealPayload msg = case msg of
      MVersion m -> runPutS (serialize m)
      MAddr m -> runPutS (serialize m)
      MAddrV2 m -> runPutS (serialize m)
      MInv m -> runPutS (serialize m)
      MGetData m -> runPutS (serialize m)
      MNotFound m -> runPutS (serialize m)
      MGetBlocks m -> runPutS (serialize m)
      MGetHeaders m -> runPutS (serialize m)
      MTx m -> runPutS (serialize m)
      MBlock m -> runPutS (serialize m)
      MMerkleBlock m -> runPutS (serialize m)
      MHeaders m -> runPutS (serialize m)
      MFilterLoad m -> runPutS (serialize m)
      MFilterAdd m -> runPutS (serialize m)
      MPing m -> runPutS (serialize m)
      MPong m -> runPutS (serialize m)
      MAlert m -> runPutS (serialize m)
      MReject m -> runPutS (serialize m)
      MFeeFilter m -> runPutS (serialize m)
      MSendCompact m -> runPutS (serialize m)
      MCompactBlock m -> runPutS (serialize m)
      MGetBlockTxn m -> runPutS (serialize m)
      MBlockTxn m -> runPutS (serialize m)
      MGetCFilters m -> runPutS (serialize m)
      MCFilter m -> runPutS (serialize m)
      MGetCFHeaders m -> runPutS (serialize m)
      MCFHeaders m -> runPutS (serialize m)
      MGetCFCheckpt m -> runPutS (serialize m)
      MCFCheckpt m -> runPutS (serialize m)
      MSendTxRcncl m -> runPutS (serialize m)
      MOther _ p -> p
      _ -> B.empty

-- Bloom filters ---------------------------------------------------------------

bloomSpec :: Spec
bloomSpec = describe "bloom filters" $ do
  describe "test vectors of Bitcoin Core" $ do
    it "bloom filter vector 1" bloomFilter1
    it "bloom filter vector 2" bloomFilter2
    it "bloom filter vector 3" $ bloomFilter3
  describe "bloomCreate" $ do
    it "sizes the filter for the elements and false positive rate" $ do
      -- 3 elements at 1%: 3 bytes and 5 hash functions, as in the vectors
      let f = bloomCreate 3 0.01 0 BloomUpdateAll
      S.length f.array `shouldBe` 3
      f.functions `shouldBe` 5
      -- 20000 elements at 0.1%: 20000 * 6.9078 / 0.48045 = 287552 bits,
      -- 35943 bytes; 35943 * 8 / 20000 * 0.6931 = 9.97, so 9 functions
      let g = bloomCreate 20000 0.001 0 BloomUpdateAll
      S.length g.array `shouldBe` 35943
      g.functions `shouldBe` 9
    it "caps the size at 36000 bytes and the hash functions at 50" $ do
      let f = bloomCreate 100000 0.01 0 BloomUpdateAll
      S.length f.array `shouldBe` 36000
      -- 36000 * 8 / 100000 * 0.6931 = 1.99, so 1 function
      f.functions `shouldBe` 1
      -- 1 element at 1e-20: 46.05 / 0.48045 = 95.85 bits, 11 bytes;
      -- 11 * 8 * 0.6931 = 60.99, capped at 50 functions
      let g = bloomCreate 1 1e-20 0 BloomUpdateAll
      S.length g.array `shouldBe` 11
      g.functions `shouldBe` 50
    it "gives zero hash functions when the elements outnumber the capped size" $
      -- 36000 * 8 / 1000000 * 0.6931 = 0.19
      (bloomCreate 1000000 0.01 0 BloomUpdateAll).functions `shouldBe` 0
    it "makes an empty filter for zero elements" $ do
      let f = bloomCreate 0 0.01 0 BloomUpdateAll
      S.length f.array `shouldBe` 0
      f.functions `shouldBe` 0
    it "keeps the tweak and flags" $ do
      let f = bloomCreate 3 0.01 7 BloomUpdateP2PubKeyOnly
      f.tweak `shouldBe` 7
      f.flags `shouldBe` BloomUpdateP2PubKeyOnly
    describe "arguments without sense" $ do
      let shape count rate =
            let f = bloomCreate count rate 0 BloomUpdateNone
             in (S.length f.array, f.functions)
      it "gives the filter of no bytes for a rate of 1 or more" $
        map (shape 10) [1, 2, 1 / 0] `shouldBe` [(0, 0), (0, 0), (0, 0)]
      it "gives the filter of no bytes for a count below 0" $ do
        shape (-5) 0.01 `shouldBe` (0, 0)
        shape minBound 0.5 `shouldBe` (0, 0)
      it "gives the filter of no bytes for a count below 0 and a rate above 1" $
        shape (-1000) 2 `shouldBe` (0, 0)
      it "keeps the largest filter for a rate of 0 or less, or one that is no number" $
        -- 36000 * 8 / 10 * 0.6931 = 19962, capped at 50 functions
        map (shape 10) [0, -1, 0 / 0] `shouldBe` [(36000, 50), (36000, 50), (36000, 50)]
  describe "bloomContains and bloomInsert" $ do
    it "does not match data that was not inserted" $
      bloomContains (bloomCreate 3 0.01 0 BloomUpdateAll) "abc" `shouldBe` False
    it "matches everything with no hash functions" $
      bloomContains (BloomFilter (S.replicate 10 0xaa) 0 0 BloomUpdateAll) "abc" `shouldBe` True
    it "changes nothing when inserting with no hash functions" $
      bloomInsert (BloomFilter (S.replicate 2 0) 0 0 BloomUpdateAll) "abc"
        `shouldBe` BloomFilter (S.replicate 2 0) 0 0 BloomUpdateAll
    it "matches everything with an empty filter" $
      bloomContains (BloomFilter S.empty 5 0 BloomUpdateAll) "abc" `shouldBe` True
    it "changes nothing when inserting into an empty filter" $
      bloomInsert (BloomFilter S.empty 5 0 BloomUpdateAll) "abc"
        `shouldBe` BloomFilter S.empty 5 0 BloomUpdateAll
    it "matches everything when every bit is set" $
      bloomContains (BloomFilter (S.replicate 3 0xff) 5 0 BloomUpdateAll) "abc" `shouldBe` True
  describe "serialization" $ do
    it "writes the bytes with their count, then functions, tweak and flags" $
      -- the first vector of Bitcoin Core after inserting its three elements
      hexOf (BloomFilter (S.fromList [0x61, 0x4e, 0x9b]) 5 0 BloomUpdateAll)
        `shouldBe` "03614e9b" <> "05000000" <> "00000000" <> "01"
    it "reads a filter" $
      parse (hex ("03614e9b" <> "05000000" <> "00000000" <> "01"))
        `shouldBe` Right (BloomFilter (S.fromList [0x61, 0x4e, 0x9b]) 5 0 BloomUpdateAll)
    it "writes the flags as one byte" $
      map hexOf [BloomUpdateNone, BloomUpdateAll, BloomUpdateP2PubKeyOnly] `shouldBe` ["00", "01", "02"]
    it "reads only the two low bits of the flags, as Bitcoin Core does" $ do
      parse (hex "03") `shouldBe` Right BloomUpdateNone
      parse (hex "81") `shouldBe` Right BloomUpdateAll
      parse (hex "82") `shouldBe` Right BloomUpdateP2PubKeyOnly
    it "accepts the largest filter a peer may load" $
      -- 36000 bytes and 50 hash functions. Only sizes are compared: showing
      -- two filters of this size in a failure report needs gigabytes.
      let f = BloomFilter (S.replicate 36000 0x55) 50 0 BloomUpdateAll
          result = parse (runPutS (serialize f)) :: Either String BloomFilter
       in do
            fmap (\g -> (S.length g.array, g.functions, g.tweak, g.flags)) result
              `shouldBe` Right (36000, 50, 0, BloomUpdateAll)
            fmap (== f) result `shouldBe` Right True
    it "refuses a filter of 36001 bytes" $
      (parse (runPutS (serialize (BloomFilter (S.replicate 36001 0) 1 0 BloomUpdateAll))) :: Either String BloomFilter)
        `failsWith` "too large"
    it "refuses a filter with 51 hash functions" $
      (parse (runPutS (serialize (BloomFilter (S.replicate 1 0) 51 0 BloomUpdateAll))) :: Either String BloomFilter)
        `failsWith` "too many"
    it "refuses a filter that announces 2^64 - 1 bytes" $
      -- the count is above the 36000 bytes a filter may have
      (parse (hex ("ffffffffffffffffff" <> "01000000" <> "00000000" <> "01")) :: Either String BloomFilter)
        `failsWith` "too large"
    it "writes filterload as the filter" $
      hexOf (FilterLoad (BloomFilter (S.fromList [0x61]) 1 0 BloomUpdateNone)) `shouldBe` "0161" <> "01000000" <> "00000000" <> "00"
    it "writes filteradd as the element with its length" $
      hexOf (FilterAdd "abc") `shouldBe` "03616263"
    it "accepts a filteradd element of 520 bytes" $
      parse (hex "fd0802" <> B.replicate 520 0x11) `shouldBe` Right (FilterAdd (B.replicate 520 0x11))
    it "refuses a filteradd element of 521 bytes" $
      (parse (hex "fd0902" <> B.replicate 521 0x11) :: Either String FilterAdd) `failsWith` "too long"
  describe "limits" $ do
    it "knows the limits of BIP 37" $ do
      maxBloomSize `shouldBe` 36000
      maxHashFuncs `shouldBe` 50
      maxFilterAddSize `shouldBe` 520
    it "isBloomValid accepts the limits and refuses one more" $ do
      isBloomValid (BloomFilter (S.replicate 36000 0) 50 0 BloomUpdateAll) `shouldBe` True
      isBloomValid (BloomFilter (S.replicate 36001 0) 50 0 BloomUpdateAll) `shouldBe` False
      isBloomValid (BloomFilter (S.replicate 36000 0) 51 0 BloomUpdateAll) `shouldBe` False
    it "isBloomEmpty is true for all-zero bytes" $ do
      isBloomEmpty (BloomFilter (S.fromList [0, 0]) 1 0 BloomUpdateAll) `shouldBe` True
      isBloomEmpty (BloomFilter (S.fromList [0, 1]) 1 0 BloomUpdateAll) `shouldBe` False
    it "isBloomFull is true for all-0xff bytes" $ do
      isBloomFull (BloomFilter (S.fromList [0xff, 0xff]) 1 0 BloomUpdateAll) `shouldBe` True
      isBloomFull (BloomFilter (S.fromList [0xff, 0xfe]) 1 0 BloomUpdateAll) `shouldBe` False
    it "isBloomEmpty and isBloomFull are both true for a filter of no bytes" $ do
      isBloomEmpty (BloomFilter S.empty 1 0 BloomUpdateAll) `shouldBe` True
      isBloomFull (BloomFilter S.empty 1 0 BloomUpdateAll) `shouldBe` True
    it "acceptsFilters looks at the NODE_BLOOM bit" $ do
      acceptsFilters 4 `shouldBe` True
      acceptsFilters 5 `shouldBe` True
      acceptsFilters 1 `shouldBe` False
      acceptsFilters 0 `shouldBe` False
  describe "scriptPushData" $ do
    it "lists the data pushed by a pay-to-pubkey-hash script" $
      scriptPushData p2pkhScript `shouldBe` [p2pkhHash]
    it "lists nothing for a script without pushes" $
      scriptPushData (hex "51") `shouldBe` []
    it "lists every push of an OP_RETURN script" $
      scriptPushData (hex "6a" <> hex "0111" <> hex "022233") `shouldBe` [hex "11", hex "2233"]
    it "leaves out empty pushes" $
      scriptPushData (hex "00" <> hex "0111") `shouldBe` [hex "11"]
    it "leaves out an empty push written with OP_PUSHDATA1" $
      scriptPushData (hex "4c00" <> hex "0111") `shouldBe` [hex "11"]
    it "keeps the pushes before a truncated one" $
      -- a two-byte push, then OP_PUSHDATA1 with no length byte
      scriptPushData (hex "02aabb" <> hex "4c") `shouldBe` [hex "aabb"]
  describe "bloomRelevantUpdate" $ do
    it "inserts the outpoint of a matching output under BloomUpdateAll" relevantOutputUpdated
    it "gives Nothing for a transaction with no matching output" irrelevantOutputNotUpdated
    it "leaves the filter as it is for a matching pay-to-pubkey-hash output under BloomUpdateP2PubKeyOnly" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateP2PubKeyOnly) p2pkhHash
      bloomRelevantUpdate btc bf (txPaying [p2pkhScript]) `shouldBe` Just bf
    it "inserts the outpoint of a matching pay-to-pubkey output under BloomUpdateP2PubKeyOnly" $ do
      let k = fromJust $ fromWif btc "5Kg1gnAjaLfKiwhhPpGS3QfRg2m6awQvaj98JCZBZQ5SuS2F15C"
          p = derivePublicKey k
          bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateP2PubKeyOnly) (encodeSerial p)
          tx = txPaying [encodeSerial (PayPK p)]
      fmap (`bloomContains` outpointBytes tx 0) (bloomRelevantUpdate btc bf tx) `shouldBe` Just True
    it "leaves the filter as it is under BloomUpdateNone" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateNone) p2pkhHash
      bloomRelevantUpdate btc bf (txPaying [p2pkhScript]) `shouldBe` Just bf
    it "scans a non-standard output script without failing" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateAll) p2pkhHash
      bloomRelevantUpdate btc bf (txPaying [hex "51"]) `shouldBe` Nothing
    it "matches a push inside a non-standard output script" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateAll) p2pkhHash
          -- push the hash, drop it, then OP_TRUE
          tx = txPaying [hex "14" <> p2pkhHash <> hex "7551"]
      fmap (`bloomContains` outpointBytes tx 0) (bloomRelevantUpdate btc bf tx) `shouldBe` Just True
    it "still finds the matching output next to a non-standard one" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateAll) p2pkhHash
          tx = txPaying [hex "51", p2pkhScript]
      fmap (`bloomContains` outpointBytes tx 1) (bloomRelevantUpdate btc bf tx) `shouldBe` Just True
    it "matches every output with an empty filter and changes nothing" $ do
      let bf = BloomFilter S.empty 0 0 BloomUpdateAll
      bloomRelevantUpdate btc bf (txPaying [hex "51"]) `shouldBe` Just bf
    it "does not insert the outpoint of an output that does not match" $ do
      let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateAll) p2pkhHash
          tx = txPaying [p2pkhScript, hex "76a914" <> B.replicate 20 0x42 <> hex "88ac"]
      fmap (`bloomContains` outpointBytes tx 1) (bloomRelevantUpdate btc bf tx) `shouldBe` Just False

bloomFilter :: Word32 -> Text -> Expectation
bloomFilter n x = do
  bloomContains f1 v1 `shouldBe` True
  bloomContains f1 v2 `shouldBe` False
  bloomContains f3 v3 `shouldBe` True
  bloomContains f4 v4 `shouldBe` True
  runPutS (serialize f4) `shouldBe` bs
  where
    f0 = bloomCreate 3 0.01 n BloomUpdateAll
    f1 = bloomInsert f0 v1
    f3 = bloomInsert f1 v3
    f4 = bloomInsert f3 v4
    v1 = hex "99108ad8ed9bb6274d3980bab5a85c048f0950c8"
    v2 = hex "19108ad8ed9bb6274d3980bab5a85c048f0950c8"
    v3 = hex "b5a2c786d9ef4658287ced5914b37a1b4aa32eee"
    v4 = hex "b9300670b4c5366e95b2699e8b18bc75e5f729c5"
    bs = hex x

bloomFilter1 :: Expectation
bloomFilter1 = bloomFilter 0 "03614e9b050000000000000001"

bloomFilter2 :: Expectation
bloomFilter2 = bloomFilter 2147483649 "03ce4299050000000100008001"

bloomFilter3 :: Expectation
bloomFilter3 =
  runPutS (serialize f2) `shouldBe` bs
  where
    f0 = bloomCreate 2 0.001 0 BloomUpdateAll
    f1 = bloomInsert f0 $ encodeSerial p
    f2 = bloomInsert f1 $ runPutS $ serialize $ fromJust $ addressHash160 $ pubKeyAddr p
    k = fromJust $ fromWif btc "5Kg1gnAjaLfKiwhhPpGS3QfRg2m6awQvaj98JCZBZQ5SuS2F15C"
    p = derivePublicKey k
    bs = hex "038fc16b080000000000000001"

-- | The first output of 'relevantTx' pays the hash in the filter. Its
-- outpoint, which 'spendRelevantTx' spends with its first input, must be in
-- the updated filter. The second output pays somewhere else and its outpoint
-- must not be.
relevantOutputUpdated :: Expectation
relevantOutputUpdated = do
  bloomContains bf2 (outpoint <> hex "00000000") `shouldBe` True
  bloomContains bf2 (outpoint <> hex "01000000") `shouldBe` False
  where
    bf0 = bloomCreate 10 0.000001 0 BloomUpdateAll
    bf1 = bloomInsert bf0 p2pkhHash
    bf2 = fromJust $ bloomRelevantUpdate btc bf1 relevantTx
    -- txid 57dc904f32ad4daab7b321dd469e8791ad09df784cdd273a73985150a4f225e9
    -- in internal byte order
    outpoint = hex "e925f2a4505198733a27dd4c78df09ad91879e46dd21b3b7aa4dad324f90dc57"

irrelevantOutputNotUpdated :: Expectation
irrelevantOutputNotUpdated = bloomRelevantUpdate btc bf1 unrelatedTx `shouldBe` Nothing
  where
    bf0 = bloomCreate 10 0.000001 0 BloomUpdateAll
    bf1 = bloomInsert bf0 p2pkhHash

-- Random transaction (57dc904f32ad4daab7b321dd469e8791ad09df784cdd273a73985150a4f225e9)
relevantTx :: Tx
relevantTx =
  Tx
    { version = 1,
      inputs =
        [ TxIn
            { outpoint = OutPoint "35fe9017b7e3af592920b56fa06ac02faf0c52cdb19dcb416129ac71c95d060e" 1,
              script = fromJust $ decodeHex "473044022032fc8eef299b7e94b9a986a6aa2dcb9733ab804bef80df995e443b9c1f8c604202203335df7a2e2b4789451cdb4b2b05a786a81c51519eb6a567fd6fe8cd7b2d33fe014104272502dc63a512dad1473cb82a71be9baf4f4303abd1ff6028fc8a78e1f3aec1218907119dec14f07354850758ff0948e88a904fa411c4df7d5444414ec64ad6",
              sequence = 4294967295
            }
        ],
      outputs =
        [ TxOut {value = 100000000, script = fromJust $ decodeHex "76a91403f47604ea2736334151081e13265b4fe38e6fa888ac"},
          TxOut {value = 107980000, script = fromJust $ decodeHex "76a91481cc186a2f4a69f633ed4bf10ef4a78be13effdd88ac"}
        ],
      witness = [],
      locktime = 0
    }

-- This random transaction is unrelated to the others
unrelatedTx :: Tx
unrelatedTx =
  Tx
    { version = 1,
      inputs =
        [ TxIn
            { outpoint = OutPoint "3ec3a71431c68e5d978a5fb4a0a1081d8bee8384d8aa4c06b1fbaf9413e2214f" 20,
              script = fromJust $ decodeHex "483045022100ec9c202c9d3140b973aca9d7f21a82138aa4cfa43fddc5419098ac5e26a6f152022010848fd688f290ae010fb5cb493410caa03145fc12445900ec1ad2bde33aecd9012102c7445e72d723f99a0064526c28269d07f47c8fd81531a94a8d3bf5ebd5e23ef1",
              sequence = 4294967295
            }
        ],
      outputs =
        [ TxOut {value = 12600000, script = fromJust $ decodeHex "76a9148fef3b7051de8cc44e966159e7ea37f4520187e888ac"}
        ],
      witness = [],
      locktime = 0
    }

-- Compact blocks --------------------------------------------------------------

compactBlockSpec :: Spec
compactBlockSpec = describe "compact blocks" $ do
  it "writes sendcmpct as a flag byte and a little-endian version" $
    hexOf (SendCompact True 2) `shouldBe` "01" <> "0200000000000000"
  it "reads sendcmpct" $
    parse (hex ("00" <> "0100000000000000")) `shouldBe` Right (SendCompact False 1)
  it "limits short ids to six bytes" $
    maxShortId `shouldBe` 0xffffffffffff
  it "writes getblocktxn positions as the distance from the previous one minus one" $
    hexOf (GetBlockTxn bh1 [0, 1, 5]) `shouldBe` bh1Hex <> "03" <> "00" <> "00" <> "03"
  it "reads getblocktxn positions" $
    parse (hex (bh1Hex <> "03" <> "00" <> "00" <> "03")) `shouldBe` Right (GetBlockTxn bh1 [0, 1, 5])
  it "reads a first position that is not zero" $
    parse (hex (bh1Hex <> "02" <> "07" <> "00")) `shouldBe` Right (GetBlockTxn bh1 [7, 8])
  it "refuses positions that do not increase" $
    evaluate (runPutS (serialize (GetBlockTxn bh1 [1, 1]))) `shouldThrow` anyErrorCall
  it "refuses a position beyond 32 bits" $
    -- 0 then a distance of 0xffffffff, which lands on 2^32
    (parse (hex (bh1Hex <> "02" <> "00" <> "feffffffff")) :: Either String GetBlockTxn)
      `failsWith` "does not fit 32 bits"
  it "writes a compact block as header, nonce, short ids and prefilled transactions" $
    hexOf (CompactBlock btc.genesisHeader 0x0102030405060708 [1, maxShortId] [PrefilledTx 0 (txPaying [p2pkhScript])])
      `shouldBe` genesisHeaderHex
        <> "0807060504030201"
        <> "02"
        <> "010000000000"
        <> "ffffffffffff"
        <> "01"
        <> "00"
        <> oneInputTxHex
  it "reads a compact block" $
    parse (hex (genesisHeaderHex <> "0807060504030201" <> "02" <> "010000000000" <> "ffffffffffff" <> "01" <> "00" <> oneInputTxHex))
      `shouldBe` Right (CompactBlock btc.genesisHeader 0x0102030405060708 [1, maxShortId] [PrefilledTx 0 (txPaying [p2pkhScript])])
  it "writes prefilled positions as distances too" $
    let tx = txPaying [p2pkhScript]
     in hexOf (CompactBlock btc.genesisHeader 0 [] [PrefilledTx 0 tx, PrefilledTx 2 tx])
          `shouldBe` genesisHeaderHex <> "0000000000000000" <> "00" <> "02" <> "00" <> oneInputTxHex <> "01" <> oneInputTxHex
  it "refuses a short id wider than six bytes" $
    evaluate (runPutS (serialize (CompactBlock btc.genesisHeader 0 [maxShortId + 1] []))) `shouldThrow` anyErrorCall
  it "writes blocktxn as the block hash and the transactions" $
    hexOf (BlockTxn bh1 [txPaying [p2pkhScript]]) `shouldBe` bh1Hex <> "01" <> oneInputTxHex
  it "reads blocktxn" $
    parse (hex (bh1Hex <> "01" <> oneInputTxHex)) `shouldBe` Right (BlockTxn bh1 [txPaying [p2pkhScript]])

-- Block filters ---------------------------------------------------------------

blockFilterSpec :: Spec
blockFilterSpec = describe "block filters" $ do
  it "numbers the basic filter type zero" $
    basicFilterType `shouldBe` 0
  it "writes getcfilters as type, little-endian start height and stop hash" $
    hexOf (GetCFilters 0 1000 bh1) `shouldBe` "00" <> "e8030000" <> bh1Hex
  it "reads getcfilters" $
    parse (hex ("00" <> "e8030000" <> bh1Hex)) `shouldBe` Right (GetCFilters 0 1000 bh1)
  it "writes cfilter as type, block hash and the filter with its length" $
    hexOf (CFilter 0 bh1 (hex "abcd")) `shouldBe` "00" <> bh1Hex <> "02abcd"
  it "reads cfilter" $
    parse (hex ("00" <> bh1Hex <> "02abcd")) `shouldBe` Right (CFilter 0 bh1 (hex "abcd"))
  it "writes getcfheaders like getcfilters" $
    hexOf (GetCFHeaders basicFilterType 2000 bh1) `shouldBe` "00" <> "d0070000" <> bh1Hex
  it "reads getcfheaders" $
    parse (hex ("00" <> "d0070000" <> bh1Hex)) `shouldBe` Right (GetCFHeaders 0 2000 bh1)
  it "writes cfheaders as type, stop hash, previous header and the counted hashes" $
    hexOf (CFHeaders 0 bh1 h1 [h2, h3]) `shouldBe` "00" <> bh1Hex <> h1Hex <> "02" <> h2Hex <> h3Hex
  it "reads cfheaders" $
    parse (hex ("00" <> bh1Hex <> h1Hex <> "02" <> h2Hex <> h3Hex)) `shouldBe` Right (CFHeaders 0 bh1 h1 [h2, h3])
  it "writes getcfcheckpt as type and stop hash" $
    hexOf (GetCFCheckpt 0 bh1) `shouldBe` "00" <> bh1Hex
  it "reads getcfcheckpt" $
    parse (hex ("00" <> bh1Hex)) `shouldBe` Right (GetCFCheckpt 0 bh1)
  it "writes cfcheckpt as type, stop hash and the counted headers" $
    hexOf (CFCheckpt 0 bh1 [h1]) `shouldBe` "00" <> bh1Hex <> "01" <> h1Hex
  it "reads cfcheckpt" $
    parse (hex ("00" <> bh1Hex <> "01" <> h1Hex)) `shouldBe` Right (CFCheckpt 0 bh1 [h1])

-- Constants -------------------------------------------------------------------

constantsSpec :: Spec
constantsSpec = describe "network constants" $ do
  it "lists eight networks with distinct names and magics" $ do
    map (.name) allNets `shouldBe` ["btc", "bch", "btctest", "btctest4", "bchtest4", "bchtest3", "btcreg", "bchreg"]
    length (nub (map (.magic) allNets)) `shouldBe` 8
  it "finds every network by name" $
    forM_ allNets $
      \n -> netByName n.name `shouldBe` Just n
  it "finds nothing for an unknown name" $
    netByName "ltc" `shouldBe` Nothing
  it "uses the magic bytes of each network" $
    map (.magic) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchRegTest]
      `shouldBe` [0xf9beb4d9, 0x0b110907, 0x1c163f28, 0xfabfb5da, 0xe3e1f3e8, 0xf4e5f3f4, 0xe2b7daaf, 0xdab5bffa]
  it "uses the default port of each network" $
    map (.defaultPort) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchRegTest]
      `shouldBe` [8333, 18333, 48333, 18444, 8333, 18333, 28333, 18444]
  it "has the genesis block of each network" $
    map (headerHash . (.genesisHeader)) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchRegTest]
      `shouldBe` [ "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
                   "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
                   "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
                   "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
                   "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
                   "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
                   "000000001dd410c49a788668ce26751718cc797474d3152a5fc073dd44fd9f7b",
                   "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
                 ]
  it "limits messages to 4 MB on bitcoin and twice the block size on bitcoin cash" $
    map (.maxMessageSize) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchRegTest]
      `shouldBe` [4000000, 4000000, 4000000, 4000000, 64000000, 64000000, 4000000, 64000000]
  it "knows the block size of each network" $
    map (.maxBlockSize) [btc, bch, bchTest3, bchTest4, bchRegTest]
      `shouldBe` [1000000, 32000000, 32000000, 2000000, 32000000]
  it "activates BIP34, BIP65 and BIP66 at height 1 on bitcoin regtest, as Bitcoin Core does" $ do
    btcRegTest.bip34Height `shouldBe` 1
    btcRegTest.bip34Hash `shouldBe` Nothing
    btcRegTest.bip65Height `shouldBe` 1
    btcRegTest.bip66Height `shouldBe` 1
  it "keeps the activation heights of Bitcoin Cash Node on bitcoin cash regtest" $ do
    bchRegTest.bip34Height `shouldBe` 100000000
    bchRegTest.bip34Hash `shouldBe` Nothing
    bchRegTest.bip65Height `shouldBe` 1351
    bchRegTest.bip66Height `shouldBe` 1251
  it "starts late on bitcoin cash regtest only the rules that Bitcoin Cash Node starts late there" $ do
    -- src/chainparams.cpp, CRegTestParams: CSVHeight 576, BIP65Height 1351, BIP66Height 1251,
    -- BIP34Height 100000000, BIP34Hash zero (so BIP 30 on every block)
    bchRegTest.lateRules
      `shouldBe` Just
        LateRules {csvHeight = 576, cltvHeight = 1351, derSigHeight = 1251, coinbaseHeight = 100000000, bip30 = True}
    map (.lateRules) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4] `shouldBe` replicate 7 Nothing
  it "pins the BIP34 block on mainnet" $ do
    btc.bip34Height `shouldBe` 227931
    btc.bip34Hash `shouldBe` Just "000000000000024b89b42a942fe0d9fea3bb44ab7bd1b19115dd6a759c0808b8"
    btc.bip65Height `shouldBe` 388381
    btc.bip66Height `shouldBe` 363725
  it "pins no BIP34 block on testnet4, as Bitcoin Core does" $ do
    -- kernel/chainparams.cpp, CTestNet4Params: BIP34Height = 1, BIP34Hash = uint256{}
    btcTest4.bip34Height `shouldBe` 1
    btcTest4.bip34Hash `shouldBe` Nothing
  it "uses the BIP44 coin type of each network" $
    map (.bip44Coin) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchRegTest]
      `shouldBe` [0, 1, 1, 1, 145, 1, 1, 1]
  it "lists the Bitcoin Forks seed for bitcoin cash" $
    bch.seeds `shouldSatisfy` elem "seed-bch.bitcoinforks.org"
  it "numbers the service bits as Bitcoin Core does" $ do
    nodeNone `shouldBe` 0
    nodeNetwork `shouldBe` 1
    nodeGetUTXO `shouldBe` 2
    nodeBloom `shouldBe` 4
    nodeWitness `shouldBe` 8
    nodeXThin `shouldBe` 16
    nodeCompactFilters `shouldBe` 64
    nodeNetworkLimited `shouldBe` 1024
    nodeP2PV2 `shouldBe` 2048

-- Message sizes per command -----------------------------------------------------

-- | A P2P message as it is on the wire: magic, command padded with NUL
-- bytes, payload length, checksum and payload.
frame :: Network -> ByteString -> ByteString -> ByteString
frame net cmd payload =
  runPutS $ do
    putWord32be net.magic
    putByteString (cmd <> B.replicate (12 - B.length cmd) 0)
    putWord32le (fromIntegral (B.length payload))
    serialize (checkSum32 payload)
    putByteString payload

-- | A message header that announces a payload of the given length, with no
-- payload after it. Reading it fails either on the length or, when the
-- length is allowed, on the missing payload.
headerOnly :: Network -> ByteString -> Word32 -> ByteString
headerOnly net cmd len =
  runPutS $ do
    putWord32be net.magic
    putByteString (cmd <> B.replicate (12 - B.length cmd) 0)
    putWord32le len
    putWord32be 0

sizeLimitSpec :: Spec
sizeLimitSpec = describe "message size per command" $ do
  -- Bitcoin Cash Node, CMessageHeader::IsOversized: a message above
  -- MAX_PROTOCOL_MESSAGE_LENGTH (2 * 1024 * 1024 = 2097152) is oversized
  -- unless it is block, cmpctblock or blocktxn. Those three may be twice the
  -- block size: 2 * 32000000 = 64000000.
  it "refuses an inv of 2097153 bytes on bitcoin cash before reading the payload" $
    runGetS (getMessage bch) (headerOnly bch "inv" 2097153) `failsWith` "larger than the limit"
  it "accepts the length of an inv of 2097152 bytes on bitcoin cash" $
    runGetS (getMessage bch) (headerOnly bch "inv" 2097152) `failsWith` "too few bytes"
  it "refuses a getblocktxn, a merkleblock and a tx of 2097153 bytes on bitcoin cash" $
    forM_ ["getblocktxn", "merkleblock", "tx", "headers", "addr", "foo"] $ \cmd ->
      runGetS (getMessage bch) (headerOnly bch cmd 2097153) `failsWith` "larger than the limit"
  it "accepts the length of a block, a cmpctblock and a blocktxn of 64000000 bytes on bitcoin cash" $
    forM_ ["block", "cmpctblock", "blocktxn"] $ \cmd ->
      runGetS (getMessage bch) (headerOnly bch cmd 64000000) `failsWith` "too few bytes"
  it "refuses a block of 64000001 bytes on bitcoin cash" $
    forM_ ["block", "cmpctblock", "blocktxn"] $ \cmd ->
      runGetS (getMessage bch) (headerOnly bch cmd 64000001) `failsWith` "larger than the limit"
  it "accepts the length of a block of 64000001 bytes when the caller raises maxMessageSize" $
    -- Bitcoin Cash Node allows twice a block size limit that grows with the
    -- blocks. The library has a fixed number, which is a field to set.
    let raised = bch {maxMessageSize = 128000000}
     in forM_ ["block", "cmpctblock", "blocktxn"] $ \cmd ->
          runGetS (getMessage raised) (headerOnly bch cmd 64000001) `failsWith` "too few bytes"
  it "accepts the length of any message of 4000000 bytes on bitcoin" $
    forM_ ["inv", "block", "tx", "foo"] $ \cmd ->
      runGetS (getMessage btc) (headerOnly btc cmd 4000000) `failsWith` "too few bytes"
  it "refuses any message of 4000001 bytes on bitcoin" $
    forM_ ["inv", "block", "tx", "foo"] $ \cmd ->
      runGetS (getMessage btc) (headerOnly btc cmd 4000001) `failsWith` "larger than the limit"
  it "reads a message whose payload is exactly the limit" $
    -- an unknown command with 4000000 payload bytes on bitcoin
    let result = runGetS (getMessage btc) (frame btc "foo" (B.replicate 4000000 0x61))
     in fmap (\m -> case m of MOther c p -> (c, B.length p); _ -> ("", 0)) result
          `shouldBe` Right ("foo", 4000000)
  it "gives the limit of each command on bitcoin cash" $ do
    map (maxPayloadSize bch) [MCBlock, MCCmpctBlock, MCBlockTxn] `shouldBe` [64000000, 64000000, 64000000]
    map (maxPayloadSize bch) [MCInv, MCTx, MCMerkleBlock, MCGetBlockTxn, MCHeaders, MCOther "foo"]
      `shouldBe` replicate 6 2097152
  it "gives 4000000 for every command on bitcoin" $
    map (maxPayloadSize btc) [MCBlock, MCCmpctBlock, MCBlockTxn, MCInv, MCTx, MCOther "foo"]
      `shouldBe` replicate 6 4000000
  it "gives twice the 2 MB block size for a block on bitcoin cash testnet4" $ do
    maxPayloadSize bchTest4 MCBlock `shouldBe` 4000000
    maxPayloadSize bchTest4 MCInv `shouldBe` 2097152
  it "limits messages without block content to 4 MB on bitcoin and 2 MiB on bitcoin cash" $
    -- MAX_PROTOCOL_MESSAGE_LENGTH: 4 * 1000 * 1000 in Bitcoin Core, 2 * 1024 * 1024 in Bitcoin Cash Node
    map (.maxProtocolMessageSize) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchRegTest]
      `shouldBe` [4000000, 4000000, 4000000, 4000000, 2097152, 2097152, 2097152, 2097152]
  it "checks the magic before the command name" $
    -- magic 00000000 and the command "ping" followed by a line feed
    runGetS (getMessage btc) (hex ("00000000" <> "70696e670a00000000000000" <> "00000000" <> "5df6e0e2"))
      `failsWith` "Invalid network magic"

-- Item counts ---------------------------------------------------------------------

itemLimitSpec :: Spec
itemLimitSpec = describe "item counts" $ do
  -- Bitcoin Core net_processing.cpp and Bitcoin Cash Node net.h:
  -- MAX_INV_SZ = 50000, MAX_ADDR_TO_SEND = 1000, MAX_HEADERS_RESULTS = 2000,
  -- MAX_LOCATOR_SZ = 101. BIP 157: at most 2000 filter hashes.
  let invEntry = hex ("01000000" <> h1Hex)
      addrEntry = hex ("e215104d" <> "0100000000000000" <> ipv4Bytes)
      addrV2Entry = hex ("e215104d" <> "01" <> "01" <> "04" <> "0a000001" <> "208d")
      headerEntry = hex (genesisHeaderHex <> "00")
      -- counts as three-byte compact sizes, little-endian
      -- 50000 = 0xc350, 50001 = 0xc351, 1000 = 0x03e8, 1001 = 0x03e9,
      -- 2000 = 0x07d0, 2001 = 0x07d1
      many :: Text -> Int -> ByteString -> ByteString
      many count n entry = hex count <> B.concat (replicate n entry)
  it "accepts an inv of 50000 entries" $
    fmap (\(Inv xs) -> length xs) (parse (many "fd50c3" 50000 invEntry)) `shouldBe` Right 50000
  it "refuses an inv of 50001 entries" $
    fmap (\(Inv xs) -> length xs) (parse (many "fd51c3" 50001 invEntry)) `failsWith` "too many"
  it "accepts a getdata of 50000 entries and refuses 50001" $ do
    fmap (\(GetData xs) -> length xs) (parse (many "fd50c3" 50000 invEntry)) `shouldBe` Right 50000
    fmap (\(GetData xs) -> length xs) (parse (many "fd51c3" 50001 invEntry)) `failsWith` "too many"
  it "accepts an addr of 1000 entries and refuses 1001" $ do
    fmap (\(Addr xs) -> length xs) (parse (many "fde803" 1000 addrEntry)) `shouldBe` Right 1000
    fmap (\(Addr xs) -> length xs) (parse (many "fde903" 1001 addrEntry)) `failsWith` "too many"
  it "accepts an addrv2 of 1000 entries and refuses 1001" $ do
    fmap (\(AddrV2 xs) -> length xs) (parse (many "fde803" 1000 addrV2Entry)) `shouldBe` Right 1000
    fmap (\(AddrV2 xs) -> length xs) (parse (many "fde903" 1001 addrV2Entry)) `failsWith` "too many"
  it "accepts a headers message of 2000 entries and refuses 2001" $ do
    fmap (\(Headers xs) -> length xs) (parse (many "fdd007" 2000 headerEntry)) `shouldBe` Right 2000
    fmap (\(Headers xs) -> length xs) (parse (many "fdd107" 2001 headerEntry)) `failsWith` "too many"
  it "accepts a getheaders locator of 101 hashes and refuses 102" $ do
    -- version 70001 = 0x00011171, then the locator, then the stop hash
    fmap (\g -> length g.locator) (parse (hex "71110100" <> many "65" 101 (hex h1Hex) <> hex h2Hex) :: Either String GetHeaders)
      `shouldBe` Right 101
    fmap (\g -> length g.locator) (parse (hex "71110100" <> many "66" 102 (hex h1Hex) <> hex h2Hex) :: Either String GetHeaders)
      `failsWith` "too many"
  it "accepts a getblocks locator of 101 hashes and refuses 102" $ do
    fmap (\g -> length g.locator) (parse (hex "71110100" <> many "65" 101 (hex h1Hex) <> hex h2Hex) :: Either String GetBlocks)
      `shouldBe` Right 101
    fmap (\g -> length g.locator) (parse (hex "71110100" <> many "66" 102 (hex h1Hex) <> hex h2Hex) :: Either String GetBlocks)
      `failsWith` "too many"
  it "accepts a cfheaders of 2000 filter hashes and refuses 2001" $ do
    fmap (\c -> length c.filterHashes) (parse (hex ("00" <> bh1Hex <> h1Hex) <> many "fdd007" 2000 (hex h2Hex)) :: Either String CFHeaders)
      `shouldBe` Right 2000
    fmap (\c -> length c.filterHashes) (parse (hex ("00" <> bh1Hex <> h1Hex) <> many "fdd107" 2001 (hex h2Hex)) :: Either String CFHeaders)
      `failsWith` "too many"

-- Compact block positions per network -----------------------------------------------

compactPositionSpec :: Spec
compactPositionSpec = describe "compact block positions" $ do
  -- BIP 152 and Bitcoin Core (blockencodings.h) use 16-bit positions:
  -- BlockTransactionsRequest::indexes is std::vector<uint16_t>, and a
  -- cmpctblock with more than 65535 transactions fails with "indexes
  -- overflowed 16 bits". Bitcoin Cash Node uses uint32_t in both places.
  let requestFrame positions = frame btc "getblocktxn" (hex (bh1Hex <> positions))
      indexes = fmap (\m -> case m of MGetBlockTxn g -> g.indexes; _ -> [])
      tx = hex oneInputTxHex
      compact n prefilled =
        hex (genesisHeaderHex <> "0000000000000000")
          <> runPutS (putVarInt (n :: Int))
          <> B.concat (replicate n (hex "010000000000"))
          <> prefilled
      counts = fmap (\m -> case m of MCompactBlock c -> (length c.shortIds, map (.index) c.prefilled); _ -> (0, []))
      -- the distance 2^64 - 1 as a number of nine bytes
      wrappingDistance = "ffffffffffffffffff"
      -- two positions: 5, then that distance
      wrapping = "02" <> "05" <> wrappingDistance
  it "reads the position 65535 in a getblocktxn on bitcoin" $
    indexes (runGetS (getMessage btc) (requestFrame "01fdffff")) `shouldBe` Right [65535]
  it "refuses the position 65536 in a getblocktxn on bitcoin" $
    indexes (runGetS (getMessage btc) (requestFrame "01fe00000100")) `failsWith` "16 bits"
  it "refuses a getblocktxn position reached by adding distances beyond 65535 on bitcoin" $
    -- 65535, then a distance of 0, which is position 65536
    indexes (runGetS (getMessage btc) (requestFrame "02fdffff00")) `failsWith` "16 bits"
  -- Bitcoin Core, blockencodings.h, DifferenceFormatter: "differential value
  -- overflow". The position 5, then the distance 2^64 - 1: the next position
  -- is 5 + 1 + 2^64 - 1, which is 5 again in 64 bits.
  it "refuses a getblocktxn distance that makes the position wrap around 64 bits on bitcoin" $
    indexes (runGetS (getMessage btc) (requestFrame wrapping))
      `failsWith` "Block position does not fit 16 bits: 18446744073709551615"
  it "refuses a getblocktxn distance that makes the position wrap around 64 bits on bitcoin cash" $
    indexes (runGetS (getMessage bch) (frame bch "getblocktxn" (hex (bh1Hex <> wrapping))))
      `failsWith` "Block position does not fit 32 bits: 18446744073709551615"
  it "refuses a distance that makes the position wrap around 64 bits in the form without a network" $
    (parse (hex (bh1Hex <> wrapping)) :: Either String GetBlockTxn)
      `failsWith` "Block position does not fit 32 bits: 18446744073709551615"
  it "refuses a prefilled distance that makes the position wrap around 64 bits on bitcoin cash" $
    counts (runGetS (getMessage bch) (frame bch "cmpctblock" (compact 0 (hex "0205" <> tx <> hex wrappingDistance))))
      `failsWith` "Block position does not fit 32 bits: 18446744073709551615"
  it "reads the position 65536 in a getblocktxn on bitcoin cash" $
    indexes (runGetS (getMessage bch) (frame bch "getblocktxn" (hex (bh1Hex <> "01fe00000100"))))
      `shouldBe` Right [65536]
  it "refuses a prefilled transaction at position 65536 on bitcoin" $
    counts (runGetS (getMessage btc) (frame btc "cmpctblock" (compact 0 (hex "01fe00000100" <> tx))))
      `failsWith` "16 bits"
  it "reads a compact block of 65535 transactions on bitcoin" $
    -- 65534 short ids and one prefilled transaction
    counts (runGetS (getMessage btc) (frame btc "cmpctblock" (compact 65534 (hex "0100" <> tx))))
      `shouldBe` Right (65534, [0])
  it "refuses a compact block of 65536 transactions on bitcoin" $
    -- 65535 short ids and one prefilled transaction
    counts (runGetS (getMessage btc) (frame btc "cmpctblock" (compact 65535 (hex "0100" <> tx))))
      `failsWith` "16 bits"
  it "reads a compact block of 65536 transactions on bitcoin cash" $
    counts (runGetS (getMessage bch) (frame bch "cmpctblock" (compact 65535 (hex "0100" <> tx))))
      `shouldBe` Right (65535, [0])
  it "allows positions of 16 bits on bitcoin and of 32 bits on bitcoin cash" $
    map (.maxCompactBlockIndex) [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchRegTest]
      `shouldBe` [65535, 65535, 65535, 65535, 4294967295, 4294967295, 4294967295, 4294967295]
  it "keeps 32-bit positions in the form without a network" $ do
    parse (hex (bh1Hex <> "01feffffffff")) `shouldBe` Right (GetBlockTxn bh1 [4294967295])
    hexOf (GetBlockTxn bh1 [4294967295]) `shouldBe` bh1Hex <> "01feffffffff"
  it "refuses a getblocktxn count above the list limit" $
    -- 0x02000001 positions announced
    (parse (hex (bh1Hex <> "fe01000002")) :: Either String GetBlockTxn) `failsWith` "List count too large"
  it "reads any non-zero announce byte of sendcmpct as true in the form without a network" $
    parse (hex ("02" <> "0100000000000000")) `shouldBe` Right (SendCompact True 1)

-- The announce byte of sendcmpct per network ----------------------------------------

sendCompactSpec :: Spec
sendCompactSpec = describe "sendcmpct announce byte" $ do
  -- BIP 152: "The first integer SHALL be interpreted as a boolean (and MUST
  -- have a value of either 1 or 0)". Bitcoin Core (net_processing.cpp) calls
  -- another value misbehaviour: "invalid sendcmpct announce field". Bitcoin
  -- Cash Node reads the byte into a bool, so any byte but 0 is true.
  let sendCompact net byte = runGetS (getMessage net) (frame net "sendcmpct" (hex (byte <> "0200000000000000")))
  it "reads the announce bytes 0 and 1 on bitcoin" $ do
    sendCompact btc "00" `shouldBe` Right (MSendCompact (SendCompact False 2))
    sendCompact btc "01" `shouldBe` Right (MSendCompact (SendCompact True 2))
  it "refuses the announce byte 2 on bitcoin" $
    sendCompact btc "02" `failsWith` "sendcmpct: the announce byte must be 0 or 1, and it is 2"
  it "refuses the announce byte 255 on bitcoin" $
    sendCompact btc "ff" `failsWith` "sendcmpct: the announce byte must be 0 or 1, and it is 255"
  it "reads the announce byte 2 as true on bitcoin cash" $
    sendCompact bch "02" `shouldBe` Right (MSendCompact (SendCompact True 2))
  it "refuses the announce byte 2 on the networks of bitcoin and reads it on those of bitcoin cash" $
    [ either (const False) (const True) (sendCompact net "02")
    | net <- [btc, btcTest, btcTest4, btcRegTest, bch, bchTest3, bchTest4, bchRegTest]
    ]
      `shouldBe` [False, False, False, False, True, True, True, True]
  it "refuses a sendcmpct that is cut short for its length, whatever its announce byte" $
    -- Bitcoin Core reads both fields before it looks at the first
    runGetS (getMessage btc) (frame btc "sendcmpct" (hex "0202000000")) `failsWith` "too few bytes"

-- SegWit format on networks without SegWit -------------------------------------------

witnessFormatSpec :: Spec
witnessFormatSpec = describe "transaction format per network" $ do
  -- A transaction in the extended format of BIP 144: version, marker 00,
  -- flag 01, one input, one output, one witness stack with the item ab, lock
  -- time. The outpoint hash is 32 bytes of 0x11.
  let witnessTx =
        hex $
          "01000000"
            <> "0001"
            <> "01"
            <> h1Hex
            <> "00000000"
            <> "00"
            <> "ffffffff"
            <> "01"
            <> "e803000000000000"
            <> "0151"
            <> "0101ab"
            <> "00000000"
      shape = fmap (\m -> case m of MTx t -> (length t.inputs, length t.outputs, t.witness); _ -> (-1, -1, []))
  it "reads the witness of a tx message on bitcoin" $
    shape (runGetS (getMessage btc) (frame btc "tx" witnessTx)) `shouldBe` Right (1, 1, [[hex "ab"]])
  it "does not read the extended format in a tx message on bitcoin cash" $
    -- Bitcoin Cash Node has no witness format. It reads the marker as an
    -- input count of zero and the flag as an output count of one.
    shape (runGetS (getMessage bch) (frame bch "tx" witnessTx)) `shouldBe` Right (0, 1, [])
  it "does not read the extended format in a block message on bitcoin cash" $
    let block = hex genesisHeaderHex <> hex "01" <> witnessTx
        txShape = fmap (\m -> case m of MBlock b -> map (\t -> (length t.inputs, t.witness)) b.txs; _ -> [])
     in txShape (runGetS (getMessage bch) (frame bch "block" block)) `shouldBe` Right [(0, [])]
  it "reads a transaction in the old format only on a network without SegWit" $ do
    fmap (\t -> (length t.inputs, t.witness)) (runGetS (getNetworkTx btc) witnessTx) `shouldBe` Right (1, [[hex "ab"]])
    fmap (\t -> (length t.inputs, t.witness)) (runGetS (getNetworkTx bch) witnessTx) `shouldBe` Right (0, [])
  it "does not read the extended format in a blocktxn or a cmpctblock message on bitcoin cash" $ do
    let blockTxn = hex bh1Hex <> hex "01" <> witnessTx
        compact = hex (genesisHeaderHex <> "0000000000000000" <> "00" <> "0100") <> witnessTx
    fmap
      (\m -> case m of MBlockTxn b -> map (\t -> length t.inputs) b.transactions; _ -> [])
      (runGetS (getMessage bch) (frame bch "blocktxn" blockTxn))
      `shouldBe` Right [0]
    fmap
      (\m -> case m of MCompactBlock c -> map (\x -> length x.tx.inputs) c.prefilled; _ -> [])
      (runGetS (getMessage bch) (frame bch "cmpctblock" compact))
      `shouldBe` Right [0]
  -- The same transaction in the old format: without the marker, the flag
  -- and the witness stack
  let oldTx =
        hex $
          "01000000"
            <> "01"
            <> h1Hex
            <> "00000000"
            <> "00"
            <> "ffffffff"
            <> "01"
            <> "e803000000000000"
            <> "0151"
            <> "00000000"
      -- The payload as a network writes it, when it was read on Bitcoin
      written net cmd payload =
        runPutS . putMessage net <$> runGetS (getMessage btc) (frame btc cmd payload)
  it "writes the witness of a tx message on bitcoin" $
    written btc "tx" witnessTx `shouldBe` Right (frame btc "tx" witnessTx)
  it "writes a tx message in the old format on bitcoin cash" $
    -- Bitcoin Cash Node has no witness format: it would read the marker as
    -- an input count of zero, and so another transaction
    written bch "tx" witnessTx `shouldBe` Right (frame bch "tx" oldTx)
  -- Each of the three messages below has two transactions: the first
  -- without witness, and the second the one given
  it "writes the transactions of a block message in the old format on bitcoin cash" $ do
    let block tx = hex genesisHeaderHex <> hex "02" <> oldTx <> tx
    written bch "block" (block witnessTx) `shouldBe` Right (frame bch "block" (block oldTx))
    written btc "block" (block witnessTx) `shouldBe` Right (frame btc "block" (block witnessTx))
  it "writes the transactions of a blocktxn message in the old format on bitcoin cash" $ do
    let blockTxn tx = hex bh1Hex <> hex "02" <> oldTx <> tx
    written bch "blocktxn" (blockTxn witnessTx) `shouldBe` Right (frame bch "blocktxn" (blockTxn oldTx))
    written btc "blocktxn" (blockTxn witnessTx) `shouldBe` Right (frame btc "blocktxn" (blockTxn witnessTx))
  it "writes the prefilled transactions of a cmpctblock message in the old format on bitcoin cash" $ do
    -- header, nonce, no short id, two prefilled transactions at the
    -- positions 0 and 1: each has a distance of 0 before it
    let compact tx = hex (genesisHeaderHex <> "0000000000000000" <> "00" <> "02" <> "00") <> oldTx <> hex "00" <> tx
    written bch "cmpctblock" (compact witnessTx) `shouldBe` Right (frame bch "cmpctblock" (compact oldTx))
    written btc "cmpctblock" (compact witnessTx) `shouldBe` Right (frame btc "cmpctblock" (compact witnessTx))
  prop "a tx message of a network without SegWit is read back as the transaction without its witness" $
    forAll (arbitraryWitnessTx bch) $ \tx ->
      runGetS (getMessage bch) (runPutS (putMessage bch (MTx tx))) === Right (MTx (tx :: Tx) {witness = []})
  it "reads an empty witness item as an empty byte string" $
    -- one input with a witness stack of three empty items
    let tx3 =
          hex $
            "01000000"
              <> "0001"
              <> "01"
              <> h1Hex
              <> "00000000"
              <> "00"
              <> "ffffffff"
              <> "01"
              <> "e803000000000000"
              <> "0151"
              <> "03000000"
              <> "00000000"
     in fmap (.witness) (parse tx3 :: Either String Tx) `shouldBe` Right [["", "", ""]]

-- Bloom filter matching -----------------------------------------------------------

-- | The transaction of the bloom_match case of Bitcoin Core
-- (src/test/bloom_tests.cpp),
-- b4749f017444b051c44dfd2720e88f314ff94f3dd6d56d40ef65854fcd7fff6b.
bloomMatchTx :: Tx
bloomMatchTx =
  either error id . parse . hex $
    "01000000010b26e9b7735eb6aabdf358bab62f9816a21ba9ebdb719d5299e88607d722c190000000008b4830450220070aca44506c5cef3a16ed519d7c3c39f8aab192c4e1c90d065f37b8a4af6141022100a8e160b856c2d43d27d8fba71e5aef6405b8643ac4cb7cb3c462aced7f14711a0141046d11fee51b0e60666d5049a9101a72741df480b96ee26488a4d3466b95c9a40ac5eeef87e10a5cd336c19a84565f80fa6c547957b7700ff4dfbdefe76036c339ffffffff021bff3d11000000001976a91404943fdd508053c75000106d3bc6e2754dbcff1988ac2f15de00000000001976a914a266436d2965547608b9e15d9032a7b9d64fa43188ac00000000"

-- | The transaction that spends output 0 of 'bloomMatchTx' in the same case,
-- e2769b09e784f32f62ef849763d4f45b98e07ba658647343b915ff832b110436.
bloomSpendingTx :: Tx
bloomSpendingTx =
  either error id . parse . hex $
    "01000000016bff7fcd4f8565ef406dd5d63d4ff94f318fe82027fd4dc451b04474019f74b4000000008c493046022100da0dc6aecefe1e06efdf05773757deb168820930e3b0d03f46f5fcf150bf990c022100d25b5c87040076e4f253f8262e763e2dd51e7ff0be157727c4bc42807f17bd39014104e6c26ef67dc610d2cd192484789a6cf9aea9930b944b7e2db5342b9d9e5b9ff79aff9a2ee1978dd7fd01dfc522ee02283d3b06a9d03acf8096968d7dbb0f9178ffffffff028ba7940e000000001976a914badeecfdef0507247fc8f74241d73bc039972d7b88ac4094a802000000001976a914c10932483fec93ed51f5fe95e72559f2cc7043f988ac00000000"

bloomMatchSpec :: Spec
bloomMatchSpec = describe "bloom filter matching, the bloom_match case of Bitcoin Core" $ do
  let fresh = bloomCreate 10 0.000001 0 BloomUpdateAll
      matches element = bloomRelevantUpdate btc (bloomInsert fresh element) bloomMatchTx /= Nothing
      -- the outpoint 90c122d7...260b:n that the transaction spends
      spent n = hex "0b26e9b7735eb6aabdf358bab62f9816a21ba9ebdb719d5299e88607d722c190" <> hex n
  it "matches the transaction hash" $
    -- the hash in internal byte order
    matches (hex "6bff7fcd4f8565ef406dd5d63d4ff94f318fe82027fd4dc451b04474019f74b4") `shouldBe` True
  it "matches the signature of an input" $
    matches (hex "30450220070aca44506c5cef3a16ed519d7c3c39f8aab192c4e1c90d065f37b8a4af6141022100a8e160b856c2d43d27d8fba71e5aef6405b8643ac4cb7cb3c462aced7f14711a01") `shouldBe` True
  it "matches the public key of an input" $
    matches (hex "046d11fee51b0e60666d5049a9101a72741df480b96ee26488a4d3466b95c9a40ac5eeef87e10a5cd336c19a84565f80fa6c547957b7700ff4dfbdefe76036c339") `shouldBe` True
  it "matches the address of each output" $ do
    matches (hex "04943fdd508053c75000106d3bc6e2754dbcff19") `shouldBe` True
    matches (hex "a266436d2965547608b9e15d9032a7b9d64fa431") `shouldBe` True
  it "matches the outpoint that an input spends" $
    matches (spent "00000000") `shouldBe` True
  it "does not match another transaction hash" $
    matches (hex "36041132b83ff15b9143736458a67be0985bf4d4639784ef622ff384e7090000") `shouldBe` False
  it "does not match another address" $
    matches (hex "0000006d2965547608b9e15d9032a7b9d64fa431") `shouldBe` False
  it "does not match another output of the spent transaction" $
    matches (spent "01000000") `shouldBe` False
  it "matches the transaction that spends a matched output" $
    -- "Simple Bloom filter didn't add output" in Bitcoin Core
    let address = bloomInsert fresh (hex "04943fdd508053c75000106d3bc6e2754dbcff19")
        updated = bloomRelevantUpdate btc address bloomMatchTx
     in fmap (\f -> bloomRelevantUpdate btc f bloomSpendingTx /= Nothing) updated `shouldBe` Just True
  it "leaves the filter as it is when only the transaction hash matches" $
    let f = bloomInsert fresh (hex "6bff7fcd4f8565ef406dd5d63d4ff94f318fe82027fd4dc451b04474019f74b4")
     in bloomRelevantUpdate btc f bloomMatchTx `shouldBe` Just f
  describe "pay-to-pubkey test of BloomUpdateP2PubKeyOnly, as Solver in Bitcoin Core" $ do
    -- Solver checks the size and the first byte of a key, not the curve.
    let hybridKey = hex "06" <> B.replicate 64 0x11
        offCurveKey = hex "02" <> B.replicate 32 0xff
        g = hex "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        k2 = hex "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        -- 65 bytes that are no key: the first byte of a key of that size is
        -- 04, 06 or 07
        long05 = hex "05" <> B.replicate 64 0x11
        long02 = hex "02" <> B.replicate 64 0x11
        -- a number of direct pushes of the key k2
        pushes n = B.concat (replicate n (hex "21" <> k2))
        insertedOn net key script =
          let bf = bloomInsert (bloomCreate 10 0.000001 0 BloomUpdateP2PubKeyOnly) key
              tx = txPaying [script]
           in fmap (`bloomContains` outpointBytes tx 0) (bloomRelevantUpdate net bf tx)
        inserted = insertedOn btc
    it "inserts the outpoint of a pay-to-pubkey output with a hybrid key" $
      inserted hybridKey (hex "41" <> hybridKey <> hex "ac") `shouldBe` Just True
    it "inserts the outpoint of a pay-to-pubkey output whose key is not on the curve" $
      inserted offCurveKey (hex "21" <> offCurveKey <> hex "ac") `shouldBe` Just True
    it "inserts the outpoint of a bare multisig output with a key that is not on the curve" $
      inserted g (hex "51" <> hex "21" <> g <> hex "21" <> offCurveKey <> hex "52ae") `shouldBe` Just True
    it "inserts the outpoint of a bare 1-of-2 multisig output" $
      inserted g (hex "51" <> hex "21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just True
    it "inserts the outpoint of a bare multisig output of 17 keys, the count written as the push 01 11" $
      inserted g (hex "51" <> hex "21" <> g <> pushes 16 <> hex "0111ae") `shouldBe` Just True
    it "inserts the outpoint of a bare multisig output of 20 keys" $
      inserted g (hex "51" <> hex "21" <> g <> pushes 19 <> hex "0114ae") `shouldBe` Just True
    it "does not insert the outpoint of a multisig output of 21 keys" $
      inserted g (hex "51" <> hex "21" <> g <> pushes 20 <> hex "0115ae") `shouldBe` Just False
    it "inserts the outpoint of a multisig output with a key pushed by OP_PUSHDATA1" $
      inserted g (hex "51" <> hex "4c21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just True
    it "does not insert the outpoint of a multisig output whose count is not its number of keys" $ do
      -- one key and the count 2, then two keys and the count 1
      inserted g (hex "51" <> hex "21" <> g <> hex "52ae") `shouldBe` Just False
      inserted g (hex "51" <> hex "21" <> g <> hex "21" <> k2 <> hex "51ae") `shouldBe` Just False
    it "does not insert the outpoint of a multisig output with a number below 17 written as a push" $ do
      -- the count as 01 02, then the signatures asked for as 01 01
      inserted g (hex "51" <> hex "21" <> g <> hex "21" <> k2 <> hex "0102ae") `shouldBe` Just False
      inserted g (hex "0101" <> hex "21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just False
    it "does not insert the outpoint of a multisig output that asks for no signature" $
      inserted g (hex "00" <> hex "21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just False
    it "does not insert the outpoint of a multisig output that asks for more signatures than it has keys" $
      inserted g (hex "52" <> hex "21" <> g <> hex "51ae") `shouldBe` Just False
    it "does not take 65 bytes that start with 05 for a key" $ do
      inserted long05 (hex "41" <> long05 <> hex "ac") `shouldBe` Just False
      inserted g (hex "51" <> hex "21" <> g <> hex "41" <> long05 <> hex "52ae") `shouldBe` Just False
    it "does not take 65 bytes that start with 02 for a key" $ do
      inserted long02 (hex "41" <> long02 <> hex "ac") `shouldBe` Just False
      inserted g (hex "51" <> hex "21" <> g <> hex "41" <> long02 <> hex "52ae") `shouldBe` Just False
    it "does not insert the outpoint of a pay-to-pubkey-hash output" $
      inserted p2pkhHash p2pkhScript `shouldBe` Just False
    it "does not insert the outpoint of a script that only starts like pay-to-pubkey" $
      -- a 33-byte push and OP_CHECKSIG followed by OP_NOP
      inserted g (hex "21" <> g <> hex "ac61") `shouldBe` Just False
    describe "on Bitcoin Cash, as Solver in Bitcoin Cash Node" $ do
      -- The node inserted the outpoint of the first three shapes and of none
      -- of the others, on regtest.
      let insertedCash = insertedOn bch
      it "inserts the outpoint of a pay-to-pubkey output" $
        insertedCash g (hex "21" <> g <> hex "ac") `shouldBe` Just True
      it "inserts the outpoint of a bare 1-of-2 multisig output" $
        insertedCash g (hex "51" <> hex "21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just True
      it "inserts the outpoint of a bare multisig output of 16 keys" $
        insertedCash g (hex "51" <> hex "21" <> g <> pushes 15 <> hex "60ae") `shouldBe` Just True
      it "does not insert the outpoint of a multisig output of 17 keys" $
        insertedCash g (hex "51" <> hex "21" <> g <> pushes 16 <> hex "0111ae") `shouldBe` Just False
      it "does not insert the outpoint of a multisig output of 20 keys" $
        insertedCash g (hex "51" <> hex "21" <> g <> pushes 19 <> hex "0114ae") `shouldBe` Just False
      it "does not insert the outpoint of a multisig output with a key pushed by OP_PUSHDATA1" $ do
        insertedCash g (hex "51" <> hex "4c21" <> g <> hex "21" <> k2 <> hex "52ae") `shouldBe` Just False
        insertedCash g (hex "51" <> hex "21" <> g <> hex "4c21" <> k2 <> hex "52ae") `shouldBe` Just False
      it "does not insert the outpoint of a pay-to-pubkey-hash output" $
        insertedCash p2pkhHash p2pkhScript `shouldBe` Just False
  it "reads the flags byte 05 as update-all, since only the two low bits count" $
    (parse (hex "05") :: Either String BloomFlags) `shouldBe` Right BloomUpdateAll
  it "picks the number of hash functions with the integer division of Bitcoin Core" $
    -- 5 elements at a rate of 0.08: -1 / ln(2)^2 * 5 * ln(0.08) = 26.2 bits,
    -- 3 bytes. Then 3 * 8 / 5 = 4 in integers, and 4 * ln(2) = 2.77, so 2.
    let f = bloomCreate 5 0.08 0 BloomUpdateNone
     in (S.length f.array, f.functions) `shouldBe` (3, 2)

-- Bloom filter matching on Bitcoin Cash, and of a whole block ---------------------

-- | A block of a regtest chain of Bitcoin Cash Node 29.2.0, in the order of
-- the block, which is by transaction id. A pays to public key 1 (output 0),
-- to the hash of that key (output 1) and to a bare 1-of-2 multisig of the
-- keys 1 and 2 (output 2). B spends output 0, C output 1 and D output 2, and
-- B and D stand before A. The answers of the node for this block are the
-- expected values of the tests.
cashBlock :: [(String, Tx)]
cashBlock =
  map
    (fmap (either error id . parse . hex))
    [ ( "coinbase",
      "02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0b016a0101062f4142\
      \4c412fffffffff01c824062a010000001976a9149719fdff367ec566529f6d3814fb456a2d823c1e88ac00000000"
    ),
      ( "B",
      "020000000191a68a31a9faa6fdc99809d951948c48637d1b4202a99e98fa19084d4c45ddba000000004241348ba3ffd94a86\
      \071a000dc57dfa4219614344cbb7e956580fb506d260e555fa74eaf50c1be73693f1153bf6c2a3ec24257298f528546b4883\
      \d140c857505e6641ffffffff01384a0000000000001976a9149719fdff367ec566529f6d3814fb456a2d823c1e88ac000000\
      \00"
    ),
      ( "D",
      "020000000191a68a31a9faa6fdc99809d951948c48637d1b4202a99e98fa19084d4c45ddba0200000043514106fee5288b88\
      \339462082f109a0a130420639571ce490d7981b285fccedea5599979dcb8d627920c361242df7acc0695eac433cff5d54257\
      \4fd9d58b4e1bba0441ffffffff01384a0000000000001976a9149719fdff367ec566529f6d3814fb456a2d823c1e88ac0000\
      \0000"
    ),
      ( "C",
      "020000000191a68a31a9faa6fdc99809d951948c48637d1b4202a99e98fa19084d4c45ddba0100000064410c748a44982c13\
      \360e73ca7a273d4be1cb1c258afa1889fde1998ff0faae230af33feb0f419958a4cf966d95060d5967af1e550472cf2499fc\
      \2b0dc41e2992ab4121034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaffffffff01384a00\
      \00000000001976a9149719fdff367ec566529f6d3814fb456a2d823c1e88ac00000000"
    ),
      ( "A",
      "0200000001020af1380c0d9d46073eb5cc1d63f76bc9bcdd44bf8d15374185d080d6ccab4b00000000644173cabc1809aeb3\
      \8ff9903abc235a1730e7152728fd2f96de918a32341103301cc4191333f7a5fa30c621dc21b923e5c6efa9f3473c1a7ed2e0\
      \6f81957631025d4121037fcb1e62ebae9cf963b71ddfe979f44408294b7770713eb9ed9bcdce4801499bffffffff04204e00\
      \00000000002321034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaac204e00000000000019\
      \76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac204e000000000000475121034f355bdcb7cc0af728ef3cceb9\
      \615d90684bb5b2ca5f859ab0f0b704075871aa2102466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1b\
      \ae3f2752ae90e0042a010000001976a9149719fdff367ec566529f6d3814fb456a2d823c1e88ac00000000"
    )
    ]

bloomCashSpec :: Spec
bloomCashSpec = describe "bloom filter matching on Bitcoin Cash, and of a whole block" $ do
  let key1 = hex "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
      key2 = hex "02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"
      hash1 = hex "fc7250a211deddc70ee5a2738de5f07817351cef"
      -- the filter that the node was given: 10 elements, tweak 5
      filterOf flags = bloomInsert (bloomCreate 10 0.000000001 5 flags)
  describe "bloomRelevantBlock on a block of Bitcoin Cash, as CMerkleBlock in Bitcoin Cash Node" $ do
    let flagsOf f = fst (bloomRelevantBlock bchRegTest f (map snd cashBlock))
        matched flags element = [name | ((name, _), True) <- zip cashBlock (flagsOf (filterOf flags element))]
    it "matches the transactions that stand before the one they spend, when key outputs update the filter" $
      matched BloomUpdateP2PubKeyOnly key1 `shouldBe` ["B", "D", "C", "A"]
    it "matches them when every output updates the filter" $
      matched BloomUpdateAll key1 `shouldBe` ["B", "D", "C", "A"]
    it "matches only what the filter of the client holds when nothing updates it" $
      -- C spends the output that pays to the hash of key 1, so it pushes key 1
      matched BloomUpdateNone key1 `shouldBe` ["C", "A"]
    it "matches the spender of the multisig output for its second key" $
      matched BloomUpdateP2PubKeyOnly key2 `shouldBe` ["D", "A"]
    it "matches the spender of a pay-to-pubkey-hash output when every output updates the filter" $
      matched BloomUpdateAll hash1 `shouldBe` ["C", "A"]
    it "does not match that spender when only key outputs update the filter" $
      matched BloomUpdateP2PubKeyOnly hash1 `shouldBe` ["A"]
    it "matches the transaction that spends an outpoint of the filter" $
      matched BloomUpdateNone (hex "020af1380c0d9d46073eb5cc1d63f76bc9bcdd44bf8d15374185d080d6ccab4b00000000")
        `shouldBe` ["A"]
    it "gives back the filter with the outpoints of the key outputs that matched" $
      -- the id of A in internal byte order, then the index of the output
      let idOfA = hex "91a68a31a9faa6fdc99809d951948c48637d1b4202a99e98fa19084d4c45ddba"
          after = snd (bloomRelevantBlock bchRegTest (filterOf BloomUpdateP2PubKeyOnly key1) (map snd cashBlock))
       in map (\n -> bloomContains after (idOfA <> hex n)) ["00000000", "01000000", "02000000"]
            `shouldBe` [True, False, True]
    it "does not match one of those spenders when it is tested alone" $
      -- B, the second transaction of the block
      bloomRelevantUpdate bchRegTest (filterOf BloomUpdateAll key1) (snd (cashBlock !! 1)) `shouldBe` Nothing
  describe "bloomRelevantBlock on the two transactions of the bloom_match case" $ do
    let address = filterOf BloomUpdateAll (hex "04943fdd508053c75000106d3bc6e2754dbcff19")
    it "matches a transaction of Bitcoin that comes after the one it spends" $
      fst (bloomRelevantBlock btc address [bloomMatchTx, bloomSpendingTx]) `shouldBe` [True, True]
    it "tests a transaction of Bitcoin once, in the order of the block, as CMerkleBlock in Bitcoin Core" $
      -- no block of Bitcoin holds this order: it shows that the inputs of a
      -- transaction are tested before the later ones update the filter
      fst (bloomRelevantBlock btc address [bloomSpendingTx, bloomMatchTx]) `shouldBe` [False, True]
    it "tests the inputs of a transaction of Bitcoin Cash after the whole block updated the filter" $
      fst (bloomRelevantBlock bch address [bloomSpendingTx, bloomMatchTx]) `shouldBe` [True, True]
    it "matches every transaction with a filter of no bytes, and leaves it as it is" $
      let none = BloomFilter S.empty 0 0 BloomUpdateAll
       in map (\net -> bloomRelevantBlock net none [bloomSpendingTx, bloomMatchTx]) [btc, bch]
            `shouldBe` [([True, True], none), ([True, True], none)]
  describe "an output of Bitcoin Cash that carries tokens, as Bitcoin Cash Node reads it" $ do
    -- The two outputs of a transaction that the node matched on regtest:
    -- the prefix byte, the category, the flags byte 10 for an amount alone,
    -- the amount (1000 and 500), then the locking script.
    let category = hex "7aff1e87eb474ad897975e133d665ed15e2c905827e3ed72d77b15f89b8f7284"
        hash2 = hex "531260aa2a199e228c537dfa42c82bea2c7c1f4d"
        key3 = hex "023c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1"
        tx =
          txPaying
            [ hex "ef" <> category <> hex "10fde803" <> hex "76a914" <> hash2 <> hex "88ac",
              hex "ef" <> category <> hex "10fdf401" <> hex "21" <> key3 <> hex "ac"
            ]
        matches flags element = bloomRelevantUpdate bch (filterOf flags element) tx /= Nothing
    it "matches the hash that the locking script pays" $
      matches BloomUpdateNone hash2 `shouldBe` True
    it "matches the key that the locking script pays" $
      matches BloomUpdateNone key3 `shouldBe` True
    it "inserts the outpoint of a pay-to-pubkey output" $
      fmap (`bloomContains` outpointBytes tx 1) (bloomRelevantUpdate bch (filterOf BloomUpdateP2PubKeyOnly key3) tx)
        `shouldBe` Just True
    it "does not match the category of the tokens" $
      matches BloomUpdateNone category `shouldBe` False
    it "is read as it stands on Bitcoin, which has no tokens" $
      -- Read as a script, the field pushes 29 bytes of the category with the
      -- flags byte, then 76a914, then 18 bytes of the hash: never the hash.
      bloomRelevantUpdate btc (filterOf BloomUpdateNone hash2) tx `shouldBe` Nothing
    it "reads a field whose token prefix is not well formed as a locking script" $
      -- the prefix byte, then a push of 20 bytes: too short for a category
      let pushed = B.replicate 20 0xa1
          oddOne = txPaying [hex "ef14" <> pushed]
       in bloomRelevantUpdate bch (filterOf BloomUpdateNone pushed) oddOne /= Nothing `shouldBe` True

-- Boundaries --------------------------------------------------------------------------

boundarySpec :: Spec
boundarySpec = describe "boundaries" $ do
  it "refuses the largest value that a three-byte encoding does not need" $
    (parse (hex "fdfc00") :: Either String VarInt) `failsWith` "non-canonical"
  it "refuses the largest value that a five-byte encoding does not need" $
    (parse (hex "feffff0000") :: Either String VarInt) `failsWith` "non-canonical"
  it "refuses the largest value that a nine-byte encoding does not need" $
    (parse (hex "ffffffffff00000000") :: Either String VarInt) `failsWith` "non-canonical"
  it "accepts a list count equal to the limit and then fails on the missing elements" $
    -- 0x02000000 elements announced, none present
    runGetS (getVarIntList getWord8) (hex "fe00000002") `failsWith` "too few bytes"
  it "accepts a byte count equal to the limit and then fails on the missing bytes" $
    (parse (hex "fe00000002") :: Either String VarString) `failsWith` "too few bytes"
  it "accepts a space and a tilde in a command name" $ do
    -- 0x20 and 0x7e are the first and the last printable ASCII characters
    parse (hex "612062000000000000000000") `shouldBe` Right (MCOther "a b")
    parse (hex "617e62000000000000000000") `shouldBe` Right (MCOther "a~b")
  it "refuses the bytes 0x1f and 0x7f in a command name" $ do
    (parse (hex "611f62000000000000000000") :: Either String MessageCommand) `failsWith` "printable ASCII"
    (parse (hex "617f62000000000000000000") :: Either String MessageCommand) `failsWith` "printable ASCII"
  it "reads a version message with negative fields as negative numbers" $
    -- Bitcoin Core reads int nVersion, int64_t nTime and int starting_height
    let payload =
          hex "ffffffff"
            <> hex "0100000000000000"
            <> hex "ffffffffffffffff"
            <> B.drop 20 (hex (T.take 160 versionPayloadHex))
            <> hex "00"
            <> hex "ffffffff"
     in fmap (\v -> (toInteger v.version, toInteger v.timestamp, toInteger v.startHeight)) (parse payload :: Either String Version)
          `shouldBe` Right (-1, -1, -1)
  it "reads back the shown form of a command name with a byte above 0x7f" $
    read (show (MCOther "\200")) `shouldBe` MCOther "\200"
  it "reads back the shown form of a reject that names such a command" $
    -- command of one byte c8, code 0x10, empty reason
    let r = either error id (parse (hex "01c8" <> hex "10" <> hex "00")) :: Reject
     in read (show r) `shouldBe` r
  describe "addrv2" $ do
    it "keeps a Tor v2 entry whatever its length, since BIP 155 says to ignore it" $
      parse (hex ("00000000" <> "00" <> "03" <> "05" <> "0102030405" <> "0000"))
        `shouldBe` Right (NetworkAddressV2 0 0 AddrTorV2 (hex "0102030405") 0)
    it "reads the entries after a Tor v2 entry of the wrong length" $
      fmap
        (\(AddrV2 xs) -> map (.network) xs)
        (parse (hex ("02" <> "00000000" <> "00" <> "03" <> "05" <> "0102030405" <> "0000" <> "e215104d" <> "01" <> "01" <> "04" <> "0a000001" <> "208d")))
        `shouldBe` Right [AddrTorV2, AddrIPv4]
    it "has no addr form for an IPv6 entry that holds an IPv4-mapped address" $
      fromNetworkAddressV2 (NetworkAddressV2 0 0 AddrIPv6 (hex "00000000000000000000ffff0a000001") 8333) `shouldBe` Nothing
    it "has no addr form for an IPv6 entry that holds an OnionCat address" $
      fromNetworkAddressV2 (NetworkAddressV2 0 0 AddrIPv6 (hex "fd87d87eeb4301020304050607080910") 8333) `shouldBe` Nothing
    it "turns an OnionCat addr entry into a Tor v2 entry of ten bytes" $
      toNetworkAddressV2 (0, NetworkAddress 0 (either error id (parse (hex "fd87d87eeb4301020304050607080910" <> hex "208d"))))
        `shouldBe` NetworkAddressV2 0 0 AddrTorV2 (hex "01020304050607080910") 8333
