{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The address tests of Bitcoin Core 32.1 that the address manager rests
-- on: the parts of @netbase_tests.cpp@ about networks, properties, groups
-- and the serialisation of addresses, and the parts of @net_tests.cpp@
-- about @CNetAddr@ and its serialisation; with the rules of Bitcoin Cash
-- Node 29.2.0 where they differ.
--
-- Left out, each for a reason: @netbase_splithost@ and
-- @netbase_lookupnumeric@ (host and port parsing, which the library leaves
-- to the caller), @subnet_test@, @netpermissions_test@ and the subnet half
-- of @netbase_dont_resolve_strings_with_embedded_nul_characters@ (no
-- subnets or permissions in the address manager), and the scoped address
-- @fe80::1%32@ of @cnetaddr_basic@ (the manager keeps no IPv6 scope).
module Haskoin.Network.AddrMan.AddressSpec (spec) where

import Control.Monad (forM_)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Base16.Types (extractBase16)
import Data.ByteString.Base16 qualified as B16
import Data.Bits ((.|.))
import Data.Maybe (fromJust, isJust, isNothing)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Haskoin.Network.AddrMan.Address
import Haskoin.Network.AddrMan.NetGroup
import Haskoin.Network.AddrMan.Serial
import Haskoin.Network.Common (AddressNetwork (..), NetworkAddressV2 (..))
import Haskoin.Network.Data (ChainFamily (..))
import Test.Hspec

hex :: T.Text -> ByteString
hex t = either (error . show) id (B16.decodeBase16Untyped (encodeUtf8 t))

toHex :: ByteString -> T.Text
toHex = extractBase16 . B16.encodeBase16

ip :: String -> NetAddr
ip s = fromJust (lookupHost Bitcoin s)

-- | @ResolveIP@ of the tests: the address, or the default @::@.
resolve :: String -> NetAddr
resolve s = maybe nullNetAddr id (lookupHost Bitcoin s)

internal :: ByteString -> NetAddr
internal = fromJust . internalAddr

v2 :: ByteString -> Either SerialError NetAddr
v2 = runReader (getNetAddr Bitcoin V2)

spec :: Spec
spec = describe "Bitcoin Core 32.1 netbase_tests.cpp and net_tests.cpp" $ do
  it "netbase_networks" $ do
    getNetwork Bitcoin (ip "127.0.0.1") `shouldBe` NetUnroutable
    getNetwork Bitcoin (ip "::1") `shouldBe` NetUnroutable
    getNetwork Bitcoin (ip "8.8.8.8") `shouldBe` NetIPv4
    getNetwork Bitcoin (ip "2001::8888") `shouldBe` NetIPv6
    getNetwork Bitcoin (ip "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion") `shouldBe` NetOnion
    getNetwork Bitcoin (internal "foo.com") `shouldBe` NetInternal

  it "netbase_properties" $ do
    isIPv4 (ip "127.0.0.1") `shouldBe` True
    isIPv4 (ip "::FFFF:192.168.1.1") `shouldBe` True
    isIPv6 (ip "::1") `shouldBe` True
    isRFC1918 (ip "10.0.0.1") `shouldBe` True
    isRFC1918 (ip "192.168.1.1") `shouldBe` True
    isRFC1918 (ip "172.31.255.255") `shouldBe` True
    isRFC2544 (ip "198.18.0.0") `shouldBe` True
    isRFC2544 (ip "198.19.255.255") `shouldBe` True
    isRFC3849 (ip "2001:0DB8::") `shouldBe` True
    isRFC9637 (ip "3FFF::") `shouldBe` True
    isRFC9637 (ip "3FFF:0FFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF") `shouldBe` True
    isRFC9637 (ip "3FFF:1000::") `shouldBe` False
    isRFC3927 (ip "169.254.1.1") `shouldBe` True
    isRFC3964 (ip "2002::1") `shouldBe` True
    isRFC4193 (ip "FC00::") `shouldBe` True
    isRFC4380 (ip "2001::2") `shouldBe` True
    isRFC4843 (ip "2001:10::") `shouldBe` True
    isRFC7343 (ip "2001:20::") `shouldBe` True
    isRFC4862 (ip "FE80::") `shouldBe` True
    isRFC6052 (ip "64:FF9B::") `shouldBe` True
    isTor (ip "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion") `shouldBe` True
    isLocal (ip "127.0.0.1") `shouldBe` True
    isLocal (ip "::1") `shouldBe` True
    isRoutable Bitcoin (ip "8.8.8.8") `shouldBe` True
    isRoutable Bitcoin (ip "2001::1") `shouldBe` True
    isValid Bitcoin (ip "127.0.0.1") `shouldBe` True
    isValid Bitcoin (ip "3FFF::") `shouldBe` False
    isInternal (internal "FD6B:88C0:8724:edb1:8e4:3588:e546:35ca") `shouldBe` True
    isInternal (internal "bar.com") `shouldBe` True

  it "embedded_test" $ do
    let addr2 = ip "::FFFF:0102:0304"
    isIPv4 addr2 `shouldBe` True
    toStringAddr (ip "1.2.3.4") `shouldBe` toStringAddr addr2

  it "netbase_getgroup" $ do
    let g = getGroup Bitcoin Nothing . resolve
        p = B.pack
    g "127.0.0.1" `shouldBe` p [0]
    g "257.0.0.1" `shouldBe` p [0]
    g "10.0.0.1" `shouldBe` p [0]
    g "169.254.1.1" `shouldBe` p [0]
    g "1.2.3.4" `shouldBe` p [1, 1, 2]
    g "::FFFF:0:102:304" `shouldBe` p [1, 1, 2]
    g "64:FF9B::102:304" `shouldBe` p [1, 1, 2]
    g "2002:102:304:9999:9999:9999:9999:9999" `shouldBe` p [1, 1, 2]
    g "2001:0:9999:9999:9999:9999:FEFD:FCFB" `shouldBe` p [1, 1, 2]
    g "2001:470:abcd:9999:9999:9999:9999:9999" `shouldBe` p [2, 32, 1, 4, 112, 175]
    g "2001:2001:9999:9999:9999:9999:9999:9999" `shouldBe` p [2, 32, 1, 32, 1]
    getGroup Bitcoin Nothing (internal "baz.net")
      `shouldBe` p [6, 0x12, 0x92, 0x94, 0x00, 0xeb, 0x46, 0x07, 0xc4, 0xac, 0x07]

  it "netbase_parsenetwork" $ do
    forM_ ["ipv4", "IPv4"] $ \s -> parseNetwork s `shouldBe` NetIPv4
    forM_ ["ipv6", "IPv6"] $ \s -> parseNetwork s `shouldBe` NetIPv6
    forM_ ["onion", "ONION"] $ \s -> parseNetwork s `shouldBe` NetOnion
    forM_ ["cjdns", "CJDNS"] $ \s -> parseNetwork s `shouldBe` NetCJDNS
    forM_ ["tor", "TOR", ":)", "oni\214n", "\xfe\xff", ""] $ \s -> parseNetwork s `shouldBe` NetUnroutable

  it "netbase_dont_resolve_strings_with_embedded_nul_characters" $ do
    isJust (lookupHost Bitcoin "127.0.0.1") `shouldBe` True
    isNothing (lookupHost Bitcoin "127.0.0.1\0") `shouldBe` True
    isNothing (lookupHost Bitcoin "127.0.0.1\0example.com") `shouldBe` True
    isNothing (lookupHost Bitcoin "127.0.0.1\0example.com\0") `shouldBe` True

  describe "caddress (de)serialization" $ do
    let loopback = fromJust (ipv6 Bitcoin (B.pack (replicate 15 0 <> [1])))
        fixture =
          [ Address (Service loopback 0) 0x4966bc61 0,
            Address (Service loopback 0x00f1) 0x83766279 1,
            Address (Service loopback 0xf1f2) 0xffffffff (8 + 64 + 1024)
          ]
        v1Hex =
          mconcat
            [ "03",
              "61bc6649",
              "0000000000000000",
              "00000000000000000000000000000001",
              "0000",
              "79627683",
              "0100000000000000",
              "00000000000000000000000000000001",
              "00f1",
              "ffffffff",
              "4804000000000000",
              "00000000000000000000000000000001",
              "f1f2"
            ]
        v2Hex =
          mconcat
            [ "03",
              "61bc6649",
              "00",
              "02",
              "10",
              "00000000000000000000000000000001",
              "0000",
              "79627683",
              "01",
              "02",
              "10",
              "00000000000000000000000000000001",
              "00f1",
              "ffffffff",
              "fd4804",
              "02",
              "10",
              "00000000000000000000000000000001",
              "f1f2"
            ]
        list e = putCompactSize 3 <> foldMap (putAddressNetwork e) fixture
        readList' e = do
          n <- getCompactSize
          mapM (const (getAddressNetwork Bitcoin e)) [1 .. n]
    it "caddress_serialize_v1" $ toHex (toStrict (list V1)) `shouldBe` v1Hex
    it "caddress_unserialize_v1" $ runReader (readList' V1) (hex v1Hex) `shouldBe` Right fixture
    it "caddress_serialize_v2" $ toHex (toStrict (list V2)) `shouldBe` v2Hex
    it "caddress_unserialize_v2" $ runReader (readList' V2) (hex v2Hex) `shouldBe` Right fixture

  it "isbadport" $ do
    isBadPort 1 `shouldBe` True
    isBadPort 22 `shouldBe` True
    isBadPort 6000 `shouldBe` True
    isBadPort 80 `shouldBe` False
    isBadPort 443 `shouldBe` False
    isBadPort 8333 `shouldBe` False
    length (filter isBadPort [1 .. 65535]) `shouldBe` 85

  it "cnetaddr_basic" $ do
    let a1 = ip "0.0.0.0"
    isValid Bitcoin a1 `shouldBe` False
    isIPv4 a1 `shouldBe` True
    isBindAny a1 `shouldBe` True
    isAddrV1Compatible a1 `shouldBe` True
    toStringAddr a1 `shouldBe` "0.0.0.0"
    let a2 = ip "255.255.255.255"
    isValid Bitcoin a2 `shouldBe` False
    isIPv4 a2 `shouldBe` True
    isBindAny a2 `shouldBe` False
    toStringAddr a2 `shouldBe` "255.255.255.255"
    let a3 = ip "12.34.56.78"
    isValid Bitcoin a3 `shouldBe` True
    isBindAny a3 `shouldBe` False
    toStringAddr a3 `shouldBe` "12.34.56.78"
    let a4 = ip "::"
    isValid Bitcoin a4 `shouldBe` False
    isIPv6 a4 `shouldBe` True
    isBindAny a4 `shouldBe` True
    isAddrV1Compatible a4 `shouldBe` True
    toStringAddr a4 `shouldBe` "::"
    let a5 = ip "1122:3344:5566:7788:9900:aabb:ccdd:eeff"
    isValid Bitcoin a5 `shouldBe` True
    isIPv6 a5 `shouldBe` True
    toStringAddr a5 `shouldBe` "1122:3344:5566:7788:9900:aabb:ccdd:eeff"
    -- TORv2, no longer supported
    setSpecial Bitcoin "6hzph5hv6337r6p2.onion" `shouldBe` Nothing
    let torv3 = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"
        t = fromJust (setSpecial Bitcoin torv3)
    isValid Bitcoin t `shouldBe` True
    isTor t `shouldBe` True
    isI2P t `shouldBe` False
    isBindAny t `shouldBe` False
    isAddrV1Compatible t `shouldBe` False
    toStringAddr t `shouldBe` torv3
    setSpecial Bitcoin "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscsad.onion" `shouldBe` Nothing
    setSpecial Bitcoin "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscrye.onion" `shouldBe` Nothing
    setSpecial Bitcoin "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd\0wtf.onion" `shouldBe` Nothing
    setSpecial Bitcoin "mfrggzak.onion" `shouldBe` Nothing
    setSpecial Bitcoin "mf*g zak.onion" `shouldBe` Nothing
    let i2pName = "UDHDrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.I2P"
        i = fromJust (setSpecial Bitcoin i2pName)
    isValid Bitcoin i `shouldBe` True
    isI2P i `shouldBe` True
    isTor i `shouldBe` False
    isBindAny i `shouldBe` False
    isAddrV1Compatible i `shouldBe` False
    toStringAddr i `shouldBe` "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p"
    setSpecial Bitcoin "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jn=.b32.i2p" `shouldBe` Nothing
    setSpecial Bitcoin "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna=.b32.i2p" `shouldBe` Nothing
    setSpecial Bitcoin "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v\0wtf.b32.i2p" `shouldBe` Nothing
    setSpecial Bitcoin "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscsad.b32.i2p" `shouldBe` Nothing
    setSpecial Bitcoin "tp*szydbh4dp.b32.i2p" `shouldBe` Nothing
    let n = internal "esffpp"
    isValid Bitcoin n `shouldBe` False
    isInternal n `shouldBe` True
    isBindAny n `shouldBe` False
    isAddrV1Compatible n `shouldBe` True
    toStringAddr n `shouldBe` "esffpvrt3wpeaygy.internal"
    setSpecial Bitcoin "totally bogus" `shouldBe` Nothing

  it "cnetaddr_tostring_canonical_ipv6" $ do
    let vectors =
          [ ("0000:0000:0000:0000:0000:0000:0000:0000", "::"),
            ("000:0000:000:00:0:00:000:0000", "::"),
            ("000:000:000:000:000:000:000:000", "::"),
            ("00:00:00:00:00:00:00:00", "::"),
            ("0:0:0:0:0:0:0:0", "::"),
            ("0:0:0:0:0:0:0:1", "::1"),
            ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
            ("2001:0db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
            ("2001:0db8:85a3:0000:0000:8a2e:0370:7334", "2001:db8:85a3::8a2e:370:7334"),
            ("2001:0db8::0001", "2001:db8::1"),
            ("2001:0db8::0001:0000", "2001:db8::1:0"),
            ("2001:0db8::1:0:0:1", "2001:db8::1:0:0:1"),
            ("2001:db8:0000:0:1::1", "2001:db8::1:0:0:1"),
            ("2001:db8:0000:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
            ("2001:db8:0:0:0:0:2:1", "2001:db8::2:1"),
            ("2001:db8:0:0:0::1", "2001:db8::1"),
            ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
            ("2001:db8:0:0:1::1", "2001:db8::1:0:0:1"),
            ("2001:DB8:0:0:1::1", "2001:db8::1:0:0:1"),
            ("2001:db8:0:0::1", "2001:db8::1"),
            ("2001:db8:0:0:aaaa::1", "2001:db8::aaaa:0:0:1"),
            ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
            ("2001:db8:0::1", "2001:db8::1"),
            ("2001:db8:85a3:0:0:8a2e:370:7334", "2001:db8:85a3::8a2e:370:7334"),
            ("2001:db8::0:1", "2001:db8::1"),
            ("2001:db8::0:1:0:0:1", "2001:db8::1:0:0:1"),
            ("2001:DB8::1", "2001:db8::1"),
            ("2001:db8::1", "2001:db8::1"),
            ("2001:db8::1:0:0:1", "2001:db8::1:0:0:1"),
            ("2001:db8::1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
            ("2001:db8::aaaa:0:0:1", "2001:db8::aaaa:0:0:1"),
            ("2001:db8:aaaa:bbbb:cccc:dddd:0:1", "2001:db8:aaaa:bbbb:cccc:dddd:0:1"),
            ("2001:db8:aaaa:bbbb:cccc:dddd::1", "2001:db8:aaaa:bbbb:cccc:dddd:0:1"),
            ("2001:db8:aaaa:bbbb:cccc:dddd:eeee:0001", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"),
            ("2001:db8:aaaa:bbbb:cccc:dddd:eeee:001", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"),
            ("2001:db8:aaaa:bbbb:cccc:dddd:eeee:01", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"),
            ("2001:db8:aaaa:bbbb:cccc:dddd:eeee:1", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"),
            ("2001:db8:aaaa:bbbb:cccc:dddd:eeee:aaaa", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:aaaa"),
            ("2001:db8:aaaa:bbbb:cccc:dddd:eeee:AAAA", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:aaaa"),
            ("2001:db8:aaaa:bbbb:cccc:dddd:eeee:AaAa", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:aaaa")
          ]
    forM_ vectors $ \(input, expected) -> do
      let a = ip input
      isIPv6 a `shouldBe` True
      toStringAddr a `shouldBe` expected

  it "cnetaddr_serialize_v1" $ do
    let s = toHex . toStrict . putNetAddr V1
    s nullNetAddr `shouldBe` "00000000000000000000000000000000"
    s (ip "1.2.3.4") `shouldBe` "00000000000000000000ffff01020304"
    s (ip "1a1b:2a2b:3a3b:4a4b:5a5b:6a6b:7a7b:8a8b") `shouldBe` "1a1b2a2b3a3b4a4b5a5b6a6b7a7b8a8b"
    setSpecial Bitcoin "6hzph5hv6337r6p2.onion" `shouldBe` Nothing
    s (fromJust (setSpecial Bitcoin "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"))
      `shouldBe` "00000000000000000000000000000000"
    s (internal "a") `shouldBe` "fd6b88c08724ca978112ca1bbdcafac2"

  it "cnetaddr_serialize_v2" $ do
    let s = toHex . toStrict . putNetAddr V2
    s nullNetAddr `shouldBe` "021000000000000000000000000000000000"
    s (ip "1.2.3.4") `shouldBe` "010401020304"
    s (ip "1a1b:2a2b:3a3b:4a4b:5a5b:6a6b:7a7b:8a8b") `shouldBe` "02101a1b2a2b3a3b4a4b5a5b6a6b7a7b8a8b"
    s (fromJust (setSpecial Bitcoin "kpgvmscirrdqpekbqjsvw5teanhatztpp2gl6eee4zkowvwfxwenqaid.onion"))
      `shouldBe` "042053cd5648488c4707914182655b7664034e09e66f7e8cbf1084e654eb56c5bd88"
    s (internal "a") `shouldBe` "0210fd6b88c08724ca978112ca1bbdcafac2"

  it "cnetaddr_unserialize_v2" $ do
    let a = either (error . show) id (v2 (hex "010401020304"))
    isValid Bitcoin a `shouldBe` True
    isIPv4 a `shouldBe` True
    isAddrV1Compatible a `shouldBe` True
    toStringAddr a `shouldBe` "1.2.3.4"
    v2 (hex "01040102") `shouldBe` Left EndOfData
    v2 (hex "010501020304") `shouldBe` Left (BadAddressLength "IPv4" 5 4)
    serialErrorMessage (BadAddressLength "IPv4" 5 4) `shouldBe` "BIP155 IPv4 address with length 5 (should be 4)"
    v2 (hex "01fd010201020304") `shouldBe` Left (AddressTooLong 513)
    serialErrorMessage (AddressTooLong 513) `shouldBe` "Address too long: 513 > 512"
    let b = either (error . show) id (v2 (hex "02100102030405060708090a0b0c0d0e0f10"))
    isValid Bitcoin b `shouldBe` True
    isIPv6 b `shouldBe` True
    toStringAddr b `shouldBe` "102:304:506:708:90a:b0c:d0e:f10"
    let c = either (error . show) id (v2 (hex "0210fd6b88c08724ca978112ca1bbdcafac2"))
    isInternal c `shouldBe` True
    isAddrV1Compatible c `shouldBe` True
    toStringAddr c `shouldBe` "zklycewkdo64v6wc.internal"
    v2 (hex "020400") `shouldBe` Left (BadAddressLength "IPv6" 4 16)
    serialErrorMessage (BadAddressLength "IPv6" 4 16) `shouldBe` "BIP155 IPv6 address with length 4 (should be 16)"
    fmap (isValid Bitcoin) (v2 (hex "021000000000000000000000ffff01020304")) `shouldBe` Right False
    fmap (isValid Bitcoin) (v2 (hex "0210fd87d87eeb430102030405060708090a")) `shouldBe` Right False
    fmap (isValid Bitcoin) (v2 (hex "030af1f2f3f4f5f6f7f8f9fa")) `shouldBe` Right False
    let t = either (error . show) id (v2 (hex "042079bcc625184b05194975c28b66b66b0469f7f6556fb1ac3189a79b40dda32f1f"))
    isValid Bitcoin t `shouldBe` True
    isTor t `shouldBe` True
    isAddrV1Compatible t `shouldBe` False
    toStringAddr t `shouldBe` "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"
    v2 (hex "040000") `shouldBe` Left (BadAddressLength "TORv3" 0 32)
    serialErrorMessage (BadAddressLength "TORv3" 0 32) `shouldBe` "BIP155 TORv3 address with length 0 (should be 32)"
    let i = either (error . show) id (v2 (hex "0520a2894dabaec08c0051a481a6dac88b64f98232ae42d4b6fd2fa81952dfe36a87"))
    isValid Bitcoin i `shouldBe` True
    isI2P i `shouldBe` True
    isAddrV1Compatible i `shouldBe` False
    toStringAddr i `shouldBe` "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p"
    v2 (hex "050300") `shouldBe` Left (BadAddressLength "I2P" 3 32)
    serialErrorMessage (BadAddressLength "I2P" 3 32) `shouldBe` "BIP155 I2P address with length 3 (should be 32)"
    let j = either (error . show) id (v2 (hex "0610fc000001000200030004000500060007"))
    isValid Bitcoin j `shouldBe` True
    isCJDNS j `shouldBe` True
    isAddrV1Compatible j `shouldBe` False
    toStringAddr j `shouldBe` "fc00:1:2:3:4:5:6:7"
    let k = either (error . show) id (v2 (hex "0610aa000001000200030004000500060007"))
    isCJDNS k `shouldBe` True
    isValid Bitcoin k `shouldBe` False
    v2 (hex "060100") `shouldBe` Left (BadAddressLength "CJDNS" 1 16)
    serialErrorMessage (BadAddressLength "CJDNS" 1 16) `shouldBe` "BIP155 CJDNS address with length 1 (should be 16)"
    v2 (hex "aafe0000000201020304050607") `shouldBe` Left (AddressTooLong 33554432)
    serialErrorMessage (AddressTooLong 33554432) `shouldBe` "Address too long: 33554432 > 512"
    fmap (isValid Bitcoin) (v2 (hex "aa0401020304")) `shouldBe` Right False
    fmap (isValid Bitcoin) (v2 (hex "aa00")) `shouldBe` Right False

  describe "Bitcoin Cash Node 29.2.0" $ do
    it "keeps Tor v2 addresses" $ do
      let t = fromJust (setSpecial BitcoinCash "6hzph5hv6337r6p2.onion")
      B.length t.bytes `shouldBe` 10
      isTor t `shouldBe` True
      isAddrV1Compatible t `shouldBe` True
      toStringAddr t `shouldBe` "6hzph5hv6337r6p2.onion"
      toHex (toStrict (putNetAddr V1 t)) `shouldBe` ("fd87d87eeb43" <> toHex t.bytes)
      toHex (toStrict (putNetAddr V2 t)) `shouldBe` ("030a" <> toHex t.bytes)
      runReader (getNetAddr BitcoinCash V2) (hex "030af1f2f3f4f5f6f7f8f9fa")
        `shouldBe` Right (NetAddr NetOnion (hex "f1f2f3f4f5f6f7f8f9fa"))
      runReader (getNetAddr BitcoinCash V2) (hex "030b00")
        `shouldBe` Left (BadAddressLength "TORv2" 11 10)
      setLegacyIPv6 BitcoinCash (hex "fd87d87eeb430102030405060708090a")
        `shouldBe` NetAddr NetOnion (hex "0102030405060708090a")
      getGroup BitcoinCash Nothing t `shouldBe` B.pack [3, B.index t.bytes 0 .|. 0x0f]
    it "accepts 3fff::/20 and CJDNS without its prefix" $ do
      isValid BitcoinCash (ip "3FFF::") `shouldBe` True
      isValid BitcoinCash (NetAddr NetCJDNS (hex "aa000001000200030004000500060007")) `shouldBe` True
    it "groups CJDNS by four bits, where Bitcoin Core takes twelve" $ do
      let j = NetAddr NetCJDNS (hex "fc123401000200030004000500060007")
      getGroup Bitcoin Nothing j `shouldBe` B.pack [5, 0xfc, 0x1f]
      getGroup BitcoinCash Nothing j `shouldBe` B.pack [5, 0xff]
    it "reads I2P names in Bitcoin Core only" $
      setSpecial BitcoinCash "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p" `shouldBe` Nothing

  describe "the address types of Haskoin.Network.Common" $ do
    it "reads an addrv2 entry as the node reads it" $ do
      let entry net bs =
            NetworkAddressV2 {time = 7, services = 1, network = net, address = bs, port = 8333}
          addrOf = fmap (\a -> a.service.addr) . fromNetworkAddressV2' Bitcoin
      addrOf (entry AddrIPv4 (B.pack [1, 2, 3, 4])) `shouldBe` Just (ip "1.2.3.4")
      addrOf (entry AddrTorV2 (B.replicate 10 1)) `shouldBe` Just nullNetAddr
      addrOf (entry (AddrUnknown 42) (B.replicate 3 1)) `shouldBe` Just nullNetAddr
      addrOf (entry AddrIPv4 (B.replicate 5 1)) `shouldBe` Nothing
      let a = Address (Service (ip "1.2.3.4") 8333) 7 1
      fromNetworkAddressV2' Bitcoin (toNetworkAddressV2' a) `shouldBe` Just a
    it "goes to and from addr entries" $ do
      let a = Address (Service (ip "1.2.3.4") 8333) 7 1
          t = Address (Service (fromJust (setSpecial Bitcoin "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion")) 1) 7 1
      fmap (fromNetworkAddressTime Bitcoin) (toNetworkAddressTime a) `shouldBe` Just a
      toNetworkAddressTime t `shouldBe` Nothing

  describe "addresses on disk" $ do
    it "reads the version field as each node does" $ do
      let a = Address (Service (ip "1.2.3.4") 8333) 7 1
          diskCore = toStrict (putAddressDisk Bitcoin V2 a)
          diskBchn = toStrict (putAddressDisk BitcoinCash V2 a)
      runReader (getAddressDisk Bitcoin V2) diskCore `shouldBe` Right a
      runReader (getAddressDisk BitcoinCash V2) diskBchn `shouldBe` Right a
      runReader (getAddressDisk BitcoinCash V2) diskCore `shouldBe` Right a
      runReader (getAddressDisk Bitcoin V2) diskBchn `shouldBe` Left (UnsupportedDiskVersion (29020000 + 0x20000000))
      serialErrorMessage (UnsupportedDiskVersion 0) `shouldBe` "Unsupported CAddress disk format version"
      -- an entry written in BIP 155 in a file of format below 3
      runReader (getAddressDisk Bitcoin V1) diskCore `shouldBe` Left (UnsupportedDiskVersion (220000 + 0x20000000))
    it "reads compact sizes as the node does" $ do
      runReader getCompactSize (hex "fd0100") `shouldBe` Left NonCanonicalCompactSize
      runReader getCompactSize (hex "fe00000100") `shouldBe` Right 0x10000
      runReader getCompactSize (hex "feffff0000") `shouldBe` Left NonCanonicalCompactSize
      runReader getCompactSize (hex "ff0000000001000000") `shouldBe` Left CompactSizeTooLarge
      runReader getCompactSizeUnchecked (hex "ff0000000001000000") `shouldBe` Right 0x100000000
      runReader getCompactSize (hex "ffffffffff00000000") `shouldBe` Left NonCanonicalCompactSize
      runReader getWord8 (hex "0102") `shouldBe` Left (TrailingBytes 1)
      serialErrorMessage NonCanonicalCompactSize `shouldBe` "non-canonical ReadCompactSize()"
      serialErrorMessage CompactSizeTooLarge `shouldBe` "ReadCompactSize(): size too large"

  it "says how reachable an address is" $ do
    let r = getReachabilityFrom Bitcoin
    r (ip "1.2.3.4") (ip "5.6.7.8") `shouldBe` ReachIPv4
    r (ip "2001:470::1") (ip "2a00::1") `shouldBe` ReachIPv6Strong
    r (ip "2002:102:304::1") (ip "2a00::1") `shouldBe` ReachIPv6Weak
    r (ip "2001::1") (ip "2a00::1") `shouldBe` ReachTeredo
    r (ip "10.0.0.1") (ip "5.6.7.8") `shouldBe` ReachUnreachable
    r (ip "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion") (ip "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion")
      `shouldBe` ReachPrivate
