{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.AddrMan.Address
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Peer addresses as the address manager of a node sees them: @CNetAddr@,
-- @CService@ and @CAddress@ of @netaddress.h@ and @protocol.h@, with the
-- rules that sort them into networks and say which ones are worth keeping.
--
-- "Haskoin.Network.Common" has the addresses of the wire: t'NetworkAddress'
-- (sixteen bytes and a port) and t'NetworkAddressV2' (a BIP 155 network
-- identifier and its bytes). That is enough to read and write @addr@ and
-- @addrv2@ messages, but not to manage addresses, which needs what the nodes
-- know about each one: whether it is routable on the Internet, which network
-- it belongs to for the purpose of diversity (an IPv6 address that tunnels
-- an IPv4 one counts as IPv4), the \"internal\" addresses that stand for DNS
-- seeds, the Tor and I2P names, and the bytes that the bucket hashes read.
-- This module adds all of it, function by function from @netaddress.cpp@,
-- and converts from and to the types of "Haskoin.Network.Common".
--
-- The two nodes have drifted apart here too, so the rules that differ take
-- the t'Haskoin.Network.Data.ChainFamily': Bitcoin Core 32.1 for 'Bitcoin', Bitcoin Cash Node
-- 29.2.0 for 'BitcoinCash'. Bitcoin Cash Node still knows Tor v2 addresses
-- (ten bytes, carried in IPv6 under the OnionCat prefix); Bitcoin Core
-- dropped them and reads them as invalid. Bitcoin Core also refuses the IPv6
-- documentation range @3fff::\/20@ and CJDNS addresses without their @fc@
-- prefix, which Bitcoin Cash Node accepts.
--
-- An address keeps no IPv6 scope: the nodes do not keep one in the address
-- manager or write one to disk.
module Haskoin.Network.AddrMan.Address
  ( -- * Networks
    Net (..),
    netName,
    parseNetwork,

    -- * Addresses
    NetAddr (..),
    Service (..),
    Address (..),
    nullNetAddr,
    nullService,
    ipv4,
    ipv6,
    internalAddr,
    torV3,
    i2p,
    cjdns,
    setLegacyIPv6,
    timeInit,

    -- * Properties
    isIPv4,
    isIPv6,
    isTor,
    isI2P,
    isCJDNS,
    isInternal,
    isBindAny,
    isRFC1918,
    isRFC2544,
    isRFC3927,
    isRFC6598,
    isRFC5737,
    isRFC3849,
    isRFC9637,
    isRFC3964,
    isRFC6052,
    isRFC4380,
    isRFC4862,
    isRFC4193,
    isRFC6145,
    isRFC4843,
    isRFC7343,
    isHeNet,
    isLocal,
    isValid,
    isRoutable,
    isRelayable,
    isAddrV1Compatible,
    getNetwork,
    getNetClass,
    hasLinkedIPv4,
    getLinkedIPv4,
    getAddrBytes,
    serviceKey,
    Reachability (..),
    getReachabilityFrom,
    isBadPort,

    -- * Text
    lookupHost,
    lookupService,
    setSpecial,
    toStringAddr,
    toStringAddrPort,
    encodeBase32,
    decodeBase32,

    -- * Binary forms
    Encoding (..),
    putNetAddr,
    getNetAddr,
    putService,
    getService,
    putAddressNetwork,
    getAddressNetwork,
    putAddressDisk,
    getAddressDisk,
    diskVersionAddrV2,

    -- * The types of the wire
    fromNetworkAddressV2',
    toNetworkAddressV2',
    fromNetworkAddressTime,
    toNetworkAddressTime,
  )
where

import Control.DeepSeq (NFData)
import Control.Monad (unless, when)
import Crypto.Hash (Digest, SHA256, SHA3_256, hash)
import Data.Bits (complement, shiftL, shiftR, (.&.), (.|.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.Char (isDigit, isHexDigit, toLower, digitToInt)
import Data.Int (Int64)
import Data.List (intercalate)
import Data.Word (Word16, Word32, Word64, Word8)
import GHC.Generics (Generic)
import Haskoin.Network.AddrMan.Serial
import Haskoin.Network.Common
  ( AddressNetwork (..),
    NetworkAddress (..),
    NetworkAddressTime,
    NetworkAddressV2 (..),
  )
import Haskoin.Network.Data (ChainFamily (..))
import Data.Serialize qualified as S
import Numeric (showHex)

-- | The networks of the nodes (@enum Network@), with their numbers: the
-- number of a network is part of its group ('Haskoin.Network.AddrMan.NetGroup.getGroup').
-- 'NetUnroutable' is the network of an address that is not routable; no
-- address is stored with it.
data Net
  = NetUnroutable
  | NetIPv4
  | NetIPv6
  | NetOnion
  | NetI2P
  | NetCJDNS
  | NetInternal
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | The name of a network (@GetNetworkName@).
netName :: Net -> String
netName = \case
  NetUnroutable -> "not_publicly_routable"
  NetIPv4 -> "ipv4"
  NetIPv6 -> "ipv6"
  NetOnion -> "onion"
  NetI2P -> "i2p"
  NetCJDNS -> "cjdns"
  NetInternal -> "internal"

-- | The network of a name, in any case (@ParseNetwork@ of Bitcoin Core):
-- @ipv4@, @ipv6@, @onion@, @i2p@ and @cjdns@. Anything else is
-- 'NetUnroutable'.
parseNetwork :: String -> Net
parseNetwork s = case map toLower s of
  "ipv4" -> NetIPv4
  "ipv6" -> NetIPv6
  "onion" -> NetOnion
  "i2p" -> NetI2P
  "cjdns" -> NetCJDNS
  _ -> NetUnroutable

-- | An address without a port (@CNetAddr@): the network it is stored under
-- (never 'NetUnroutable') and its bytes, as many as the network has: 4 for
-- IPv4, 16 for IPv6 and CJDNS, 32 for Tor v3 and I2P, 10 for Tor v2
-- (Bitcoin Cash Node only) and for an internal address.
data NetAddr = NetAddr
  { net :: !Net,
    bytes :: !ByteString
  }
  deriving (Eq, Ord, Show, Read, Generic, NFData)

-- | An address and a port (@CService@).
data Service = Service
  { addr :: !NetAddr,
    port :: !Word16
  }
  deriving (Eq, Ord, Show, Read, Generic, NFData)

-- | An address as peers announce it (@CAddress@): when it was last seen, in
-- seconds since 1970, and the services it offers.
data Address = Address
  { service :: !Service,
    time :: !Int64,
    services :: !Word64
  }
  deriving (Eq, Ord, Show, Read, Generic, NFData)

-- | The time of an address that nobody set (@CAddress::TIME_INIT@): 1973,
-- old enough to be terrible.
timeInit :: Int64
timeInit = 100000000

-- | The address that the nodes make by default: the IPv6 address @::@,
-- which is not valid.
nullNetAddr :: NetAddr
nullNetAddr = NetAddr NetIPv6 (B.replicate 16 0)

-- | @::@ with port 0.
nullService :: Service
nullService = Service nullNetAddr 0

-- | An IPv4 address.
ipv4 :: Word8 -> Word8 -> Word8 -> Word8 -> NetAddr
ipv4 a b c d = NetAddr NetIPv4 (B.pack [a, b, c, d])

-- | An IPv6 address of sixteen bytes, read as the nodes read an address of
-- @addr@: 'setLegacyIPv6'.
ipv6 :: ChainFamily -> ByteString -> Maybe NetAddr
ipv6 fam bs
  | B.length bs == 16 = Just (setLegacyIPv6 fam bs)
  | otherwise = Nothing

-- | A Tor v3 address of its 32 bytes of public key.
torV3 :: ByteString -> Maybe NetAddr
torV3 bs
  | B.length bs == 32 = Just (NetAddr NetOnion bs)
  | otherwise = Nothing

-- | An I2P address of its 32 bytes.
i2p :: ByteString -> Maybe NetAddr
i2p bs
  | B.length bs == 32 = Just (NetAddr NetI2P bs)
  | otherwise = Nothing

-- | A CJDNS address of its 16 bytes.
cjdns :: ByteString -> Maybe NetAddr
cjdns bs
  | B.length bs == 16 = Just (NetAddr NetCJDNS bs)
  | otherwise = Nothing

ipv4InIPv6Prefix :: ByteString
ipv4InIPv6Prefix = B.pack [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]

torV2InIPv6Prefix :: ByteString
torV2InIPv6Prefix = B.pack [0xfd, 0x87, 0xd8, 0x7e, 0xeb, 0x43]

internalInIPv6Prefix :: ByteString
internalInIPv6Prefix = B.pack [0xfd, 0x6b, 0x88, 0xc0, 0x87, 0x24]

-- | The address of sixteen bytes of the @addr@ message (@SetLegacyIPv6@):
-- IPv4 under @::ffff:0:0\/96@, an internal address under its prefix, and
-- under the OnionCat prefix a Tor v2 address for Bitcoin Cash Node and the
-- invalid @::@ for Bitcoin Core, which dropped Tor v2. Anything else is
-- IPv6. The bytes must be sixteen.
setLegacyIPv6 :: ChainFamily -> ByteString -> NetAddr
setLegacyIPv6 fam bs
  | ipv4InIPv6Prefix `B.isPrefixOf` bs = NetAddr NetIPv4 (B.drop 12 bs)
  | torV2InIPv6Prefix `B.isPrefixOf` bs = case fam of
      Bitcoin -> nullNetAddr
      BitcoinCash -> NetAddr NetOnion (B.drop 6 bs)
  | internalInIPv6Prefix `B.isPrefixOf` bs = NetAddr NetInternal (B.drop 6 bs)
  | otherwise = NetAddr NetIPv6 bs

-- | The internal address that stands for a name (@SetInternal@): the first
-- ten bytes of its SHA-256. The nodes use these as the source of the
-- addresses that a DNS seed gave. 'Nothing' for the empty name.
internalAddr :: ByteString -> Maybe NetAddr
internalAddr name
  | B.null name = Nothing
  | otherwise = Just (NetAddr NetInternal (B.take 10 (BA.convert (hash name :: Digest SHA256))))

-- | The network an address is stored under (@IsIPv4@, @IsIPv6@, @IsTor@,
-- @IsI2P@, @IsCJDNS@, @IsInternal@).
isIPv4, isIPv6, isTor, isI2P, isCJDNS, isInternal :: NetAddr -> Bool
isIPv4 a = a.net == NetIPv4
isIPv6 a = a.net == NetIPv6
isTor a = a.net == NetOnion
isI2P a = a.net == NetI2P
isCJDNS a = a.net == NetCJDNS
isInternal a = a.net == NetInternal

byte :: NetAddr -> Int -> Word8
byte a i = if i < B.length a.bytes then B.index a.bytes i else 0

hasPrefix :: [Word8] -> NetAddr -> Bool
hasPrefix p a = B.pack p `B.isPrefixOf` a.bytes

-- | @0.0.0.0@ or @::@.
isBindAny :: NetAddr -> Bool
isBindAny a = (isIPv4 a || isIPv6 a) && B.all (== 0) a.bytes

-- | The private and reserved IPv4 ranges of the RFCs that name them
-- (@IsRFC1918@ and the others): private networks, benchmarking,
-- autoconfiguration, shared address space and documentation.
isRFC1918, isRFC2544, isRFC3927, isRFC6598, isRFC5737 :: NetAddr -> Bool
isRFC1918 a =
  isIPv4 a
    && ( byte a 0 == 10
           || (byte a 0 == 192 && byte a 1 == 168)
           || (byte a 0 == 172 && byte a 1 >= 16 && byte a 1 <= 31)
       )
isRFC2544 a = isIPv4 a && byte a 0 == 198 && (byte a 1 == 18 || byte a 1 == 19)
isRFC3927 a = isIPv4 a && hasPrefix [169, 254] a
isRFC6598 a = isIPv4 a && byte a 0 == 100 && byte a 1 >= 64 && byte a 1 <= 127
isRFC5737 a = isIPv4 a && (hasPrefix [192, 0, 2] a || hasPrefix [198, 51, 100] a || hasPrefix [203, 0, 113] a)

-- | The IPv6 ranges of the RFCs that name them: documentation, 6to4,
-- IPv4-embedded, Teredo, link-local and unique local addresses.
isRFC3849, isRFC9637, isRFC3964, isRFC6052, isRFC4380, isRFC4862, isRFC4193 :: NetAddr -> Bool
isRFC3849 a = isIPv6 a && hasPrefix [0x20, 0x01, 0x0d, 0xb8] a
-- @3fff::\/20@ is a documentation range that only Bitcoin Core knows.
isRFC9637 a = isIPv6 a && hasPrefix [0x3f, 0xff] a && byte a 2 .&. 0xf0 == 0
isRFC3964 a = isIPv6 a && hasPrefix [0x20, 0x02] a
isRFC6052 a = isIPv6 a && hasPrefix [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] a
isRFC4380 a = isIPv6 a && hasPrefix [0x20, 0x01, 0, 0] a
isRFC4862 a = isIPv6 a && hasPrefix [0xfe, 0x80, 0, 0, 0, 0, 0, 0] a
isRFC4193 a = isIPv6 a && byte a 0 .&. 0xfe == 0xfc

-- | More IPv6 ranges: IPv4-translated, ORCHID, ORCHIDv2, and Hurricane
-- Electric (@2001:470::\/36@).
isRFC6145, isRFC4843, isRFC7343, isHeNet :: NetAddr -> Bool
isRFC6145 a = isIPv6 a && hasPrefix [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0] a
isRFC4843 a = isIPv6 a && hasPrefix [0x20, 0x01, 0x00] a && byte a 3 .&. 0xf0 == 0x10
isRFC7343 a = isIPv6 a && hasPrefix [0x20, 0x01, 0x00] a && byte a 3 .&. 0xf0 == 0x20
isHeNet a = isIPv6 a && hasPrefix [0x20, 0x01, 0x04, 0x70] a

-- | Loopback: @127.0.0.0\/8@, @0.0.0.0\/8@ and @::1@ (@IsLocal@).
isLocal :: NetAddr -> Bool
isLocal a =
  (isIPv4 a && (byte a 0 == 127 || byte a 0 == 0))
    || (isIPv6 a && a.bytes == B.pack (replicate 15 0 <> [1]))

-- | Whether the address could be that of a host (@IsValid@): not @::@, not
-- @0.0.0.0@ or @255.255.255.255@, not internal, not a documentation range.
-- Bitcoin Core also refuses @3fff::\/20@ and a CJDNS address without its
-- prefix.
isValid :: ChainFamily -> NetAddr -> Bool
isValid fam a
  | isIPv6 a && B.all (== 0) a.bytes = False
  | fam == Bitcoin && isCJDNS a && byte a 0 /= 0xfc = False
  | isRFC3849 a = False
  | fam == Bitcoin && isRFC9637 a = False
  | isInternal a = False
  | isIPv4 a && (a.bytes == B.replicate 4 0 || a.bytes == B.replicate 4 0xff) = False
  | otherwise = True

-- | Whether the address is routable on the Internet (@IsRoutable@): valid,
-- and in none of the private, local and reserved ranges.
isRoutable :: ChainFamily -> NetAddr -> Bool
isRoutable fam a =
  isValid fam a
    && not
      ( isRFC1918 a
          || isRFC2544 a
          || isRFC3927 a
          || isRFC4862 a
          || isRFC6598 a
          || isRFC5737 a
          || isRFC4193 a
          || isRFC4843 a
          || isRFC7343 a
          || isLocal a
          || isInternal a
      )

-- | Whether the address may be relayed to peers (@IsRelayable@).
isRelayable :: NetAddr -> Bool
isRelayable a = a.net `elem` [NetIPv4, NetIPv6, NetOnion, NetI2P, NetCJDNS]

-- | Whether the address fits the sixteen bytes of @addr@
-- (@IsAddrV1Compatible@). A Tor v2 address does, under its prefix.
isAddrV1Compatible :: NetAddr -> Bool
isAddrV1Compatible a = case a.net of
  NetIPv4 -> True
  NetIPv6 -> True
  NetInternal -> True
  NetOnion -> B.length a.bytes == 10
  _ -> False

-- | The network of an address for the counts of the manager and the
-- networks a caller asks for (@GetNetwork@): 'NetInternal', or
-- 'NetUnroutable' for an address that is not routable, or the network the
-- address is stored under.
getNetwork :: ChainFamily -> NetAddr -> Net
getNetwork fam a
  | isInternal a = NetInternal
  | not (isRoutable fam a) = NetUnroutable
  | otherwise = a.net

-- | The network of an address for its group (@GetNetClass@): as
-- 'getNetwork', except that an IPv6 address that carries an IPv4 one is
-- 'NetIPv4'.
getNetClass :: ChainFamily -> NetAddr -> Net
getNetClass fam a
  | isInternal a = NetInternal
  | not (isRoutable fam a) = NetUnroutable
  | hasLinkedIPv4 fam a = NetIPv4
  | otherwise = a.net

-- | Whether a routable address carries an IPv4 address (@HasLinkedIPv4@):
-- IPv4 itself, or IPv6 that maps, translates or tunnels one (RFC 6145,
-- 6052, 3964 and 4380).
hasLinkedIPv4 :: ChainFamily -> NetAddr -> Bool
hasLinkedIPv4 fam a =
  isRoutable fam a && (isIPv4 a || isRFC6145 a || isRFC6052 a || isRFC3964 a || isRFC4380 a)

-- | The IPv4 address that an address carries (@GetLinkedIPv4@), or
-- 'Nothing' where the node would assert.
getLinkedIPv4 :: NetAddr -> Maybe Word32
getLinkedIPv4 a
  | isIPv4 a = Just (be32 0)
  | isRFC6052 a || isRFC6145 a = Just (be32 12)
  | isRFC3964 a = Just (be32 2)
  | isRFC4380 a = Just (complement (be32 12))
  | otherwise = Nothing
  where
    be32 i = foldl' (\acc k -> acc `shiftL` 8 .|. fromIntegral (byte a (i + k))) 0 [0 .. 3]

-- | The bytes of an address as the hashes and groups read them
-- (@GetAddrBytes@): the sixteen bytes of @addr@ for an address that fits
-- them, the bytes of the address otherwise.
getAddrBytes :: NetAddr -> ByteString
getAddrBytes a
  | isAddrV1Compatible a = v1Array a
  | otherwise = a.bytes

-- | The sixteen bytes of @addr@ (@SerializeV1Array@): Tor v3, I2P and
-- CJDNS are zeros.
v1Array :: NetAddr -> ByteString
v1Array a = case a.net of
  NetIPv6 -> a.bytes
  NetIPv4 -> ipv4InIPv6Prefix <> a.bytes
  NetInternal -> internalInIPv6Prefix <> a.bytes
  NetOnion
    | B.length a.bytes == 10 -> torV2InIPv6Prefix <> a.bytes
  _ -> B.replicate 16 0

-- | The bytes that identify an address and its port in the bucket hashes
-- (@CService::GetKey@): 'getAddrBytes' and the port, big-endian.
serviceKey :: Service -> ByteString
serviceKey s =
  getAddrBytes s.addr <> B.pack [fromIntegral (s.port `shiftR` 8), fromIntegral (s.port .&. 0xff)]

-- | How well a local address can be reached from a peer, best last
-- (@GetReachabilityFrom@).
data Reachability
  = ReachUnreachable
  | ReachDefault
  | ReachTeredo
  | ReachIPv6Weak
  | ReachIPv4
  | ReachIPv6Strong
  | ReachPrivate
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

data ExtNet = ExtNet !Net | ExtTeredo
  deriving (Eq)

-- | How well this address can be reached from a partner
-- (@CNetAddr::GetReachabilityFrom@ of Bitcoin Core; Bitcoin Cash Node has
-- the same table).
getReachabilityFrom :: ChainFamily -> NetAddr -> NetAddr -> Reachability
getReachabilityFrom fam self partner
  | not (isRoutable fam self) || isInternal self = ReachUnreachable
  | otherwise = case theirs of
      ExtNet NetIPv4 -> if ours == ExtNet NetIPv4 then ReachIPv4 else ReachDefault
      ExtNet NetIPv6 -> case ours of
        ExtTeredo -> ReachTeredo
        ExtNet NetIPv4 -> ReachIPv4
        ExtNet NetIPv6 -> if tunnel then ReachIPv6Weak else ReachIPv6Strong
        _ -> ReachDefault
      ExtNet NetOnion -> case ours of
        ExtNet NetIPv4 -> ReachIPv4
        ExtNet NetOnion -> ReachPrivate
        _ -> ReachDefault
      ExtNet NetI2P -> if ours == ExtNet NetI2P then ReachPrivate else ReachDefault
      ExtNet NetCJDNS -> if ours == ExtNet NetCJDNS then ReachPrivate else ReachDefault
      ExtTeredo -> case ours of
        ExtTeredo -> ReachTeredo
        ExtNet NetIPv6 -> ReachIPv6Weak
        ExtNet NetIPv4 -> ReachIPv4
        _ -> ReachDefault
      _ -> case ours of
        ExtTeredo -> ReachTeredo
        ExtNet NetIPv6 -> ReachIPv6Weak
        ExtNet NetIPv4 -> ReachIPv4
        ExtNet NetOnion -> ReachPrivate
        _ -> ReachDefault
  where
    ext a = if isRFC4380 a then ExtTeredo else ExtNet (getNetwork fam a)
    ours = ext self
    theirs = ext partner
    tunnel = isRFC3964 self || isRFC6052 self || isRFC6145 self

-- | The ports that Bitcoin Core 32.1 does not connect out to before it has
-- tried many addresses (@IsBadPort@ of @netbase.cpp@): ports of other
-- services, where a connection could be abused.
isBadPort :: Word16 -> Bool
isBadPort p = p `elem` badPorts

badPorts :: [Word16]
badPorts =
  [ 1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102,
    103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465,
    512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993,
    995, 1719, 1720, 1723, 2049, 3306, 3389, 3659, 4045, 5060, 5061, 5432, 5900, 6000, 6566, 6665,
    6666, 6667, 6668, 6669, 6697, 10080, 27017
  ]

--------------------------------------------------------------------------------
-- Text
--------------------------------------------------------------------------------

-- | Base32 of RFC 4648 in lower case (@EncodeBase32@), with padding or
-- without.
encodeBase32 :: Bool -> ByteString -> String
encodeBase32 pad bs =
  let digits = convertBitsPad 8 5 (B.unpack bs)
      s = map ("abcdefghijklmnopqrstuvwxyz234567" !!!) digits
   in if pad then s <> replicate ((8 - length s `mod` 8) `mod` 8) '=' else s
  where
    xs !!! i = case drop (fromIntegral i) xs of
      (c : _) -> c
      [] -> '?'

-- | Regroup bits, padding the last group with zeros (@ConvertBits@ with
-- padding).
convertBitsPad :: Int -> Int -> [Word8] -> [Word8]
convertBitsPad from to = go 0 0
  where
    maxv = (1 `shiftL` to) - 1 :: Word32
    go :: Word32 -> Int -> [Word8] -> [Word8]
    go acc bits (x : xs) =
      let acc' = ((acc `shiftL` from) .|. fromIntegral x) .&. ((1 `shiftL` (from + to - 1)) - 1)
       in emit acc' (bits + from) xs
    go acc bits []
      | bits > 0 = [fromIntegral ((acc `shiftL` (to - bits)) .&. maxv)]
      | otherwise = []
    emit acc bits xs
      | bits >= to = fromIntegral ((acc `shiftR` (bits - to)) .&. maxv) : emit acc (bits - to) xs
      | otherwise = go acc bits xs

-- | Base32 of RFC 4648 in either case (@DecodeBase32@ of Bitcoin Core 32.1):
-- a multiple of eight characters with at most six of padding, and no stray
-- bits.
decodeBase32 :: String -> Maybe ByteString
decodeBase32 str0
  | length str0 `mod` 8 /= 0 = Nothing
  | otherwise = do
      vals <- mapM val (strip str0)
      B.pack <$> convertBitsStrict vals
  where
    strip = dropSuffix "==" . dropSuffix "=" . dropSuffix "==" . dropSuffix "="
    dropSuffix suf s
      | suf `isSuffixOfS` s = take (length s - length suf) s
      | otherwise = s
    isSuffixOfS suf s = reverse suf == take (length suf) (reverse s)
    val c
      | c >= 'a' && c <= 'z' = Just (fromIntegral (fromEnum c - fromEnum 'a'))
      | c >= 'A' && c <= 'Z' = Just (fromIntegral (fromEnum c - fromEnum 'A'))
      | c >= '2' && c <= '7' = Just (fromIntegral (fromEnum c - fromEnum '2' + 26))
      | otherwise = Nothing
    -- ConvertBits<5, 8, false>
    convertBitsStrict :: [Word8] -> Maybe [Word8]
    convertBitsStrict = go 0 (0 :: Int)
      where
        go :: Word32 -> Int -> [Word8] -> Maybe [Word8]
        go acc bits (x : xs) =
          let acc' = ((acc `shiftL` 5) .|. fromIntegral x) .&. 0xfff
           in emit acc' (bits + 5) xs
        go acc bits []
          | bits >= 5 || ((acc `shiftL` (8 - bits)) .&. 0xff) /= 0 = Nothing
          | otherwise = Just []
        emit acc bits xs
          | bits >= 8 = (fromIntegral ((acc `shiftR` (bits - 8)) .&. 0xff) :) <$> emit acc (bits - 8) xs
          | otherwise = go acc bits xs

torChecksum :: ByteString -> ByteString
torChecksum pub =
  B.take 2 (BA.convert (hash (C.pack ".onion checksum" <> pub <> B.singleton 3) :: Digest SHA3_256))

-- | A Tor or I2P name (@SetSpecial@). Bitcoin Core 32.1 reads Tor v3
-- (@.onion@, with its checksum and version) and I2P (52 characters and
-- @.b32.i2p@). Bitcoin Cash Node 29.2.0 reads Tor v2 (16 characters) and
-- Tor v3, and no I2P name.
setSpecial :: ChainFamily -> String -> Maybe NetAddr
setSpecial fam s
  | '\0' `elem` s = Nothing
  | otherwise = case fam of
      Bitcoin -> firstJust (setTor s) (setI2P s)
      BitcoinCash -> setTor s
  where
    firstJust (Just a) _ = Just a
    firstJust Nothing b = b
    setTor str
      | ".onion" `isSuffix` str = do
          input <- decodeBase32 (take (length str - 6) str)
          case B.length input of
            35 -> do
              let (pub, rest) = B.splitAt 32 input
                  (cks, ver) = B.splitAt 2 rest
              unless (ver == B.singleton 3) Nothing
              unless (cks == torChecksum pub) Nothing
              Just (NetAddr NetOnion pub)
            10 | fam == BitcoinCash -> Just (NetAddr NetOnion input)
            _ -> Nothing
      | otherwise = Nothing
    setI2P str
      | length str == 60 && map toLower (drop 52 str) == ".b32.i2p" = do
          bs <- decodeBase32 (take 52 str <> "====")
          unless (B.length bs == 32) Nothing
          Just (NetAddr NetI2P bs)
      | otherwise = Nothing
    isSuffix suf str = reverse suf == take (length suf) (reverse str)

-- | An address written as numbers or as a Tor or I2P name, without a DNS
-- lookup (@LookupHost@ with @fAllowLookup@ false): a dotted IPv4 address of
-- four decimal numbers, an IPv6 address (with @::@ and an IPv4 tail, and in
-- brackets or not), or a name that 'setSpecial' reads. An IPv6 address is
-- read as 'setLegacyIPv6' reads it, so @::ffff:1.2.3.4@ is IPv4. The C
-- library of the nodes also reads some rare forms of IPv4 (@127.1@, octal
-- and hexadecimal parts) that this function refuses.
lookupHost :: ChainFamily -> String -> Maybe NetAddr
lookupHost fam s0
  | null s0 || '\0' `elem` s0 = Nothing
  | otherwise = case setSpecial fam s of
      Just a -> Just a
      Nothing -> case parseIPv4 s of
        Just bs -> Just (NetAddr NetIPv4 bs)
        Nothing -> setLegacyIPv6 fam <$> parseIPv6 s
  where
    s = case s0 of
      ('[' : rest) | not (null rest) && last rest == ']' -> init rest
      _ -> s0

-- | An address and a port, without a DNS lookup: 'lookupHost' of the
-- address.
lookupService :: ChainFamily -> String -> Word16 -> Maybe Service
lookupService fam s p = (`Service` p) <$> lookupHost fam s

parseIPv4 :: String -> Maybe ByteString
parseIPv4 s = case splitOn '.' s of
  parts@[_, _, _, _] -> B.pack <$> mapM octet parts
  _ -> Nothing
  where
    octet p
      | not (null p) && length p <= 3 && all isDigit p =
          let n = read p :: Int in if n <= 255 then Just (fromIntegral n) else Nothing
      | otherwise = Nothing

splitOn :: Char -> String -> [String]
splitOn c s = case break (== c) s of
  (a, []) -> [a]
  (a, _ : rest) -> a : splitOn c rest

parseIPv6 :: String -> Maybe ByteString
parseIPv6 s
  | count "::" > 1 = Nothing
  | otherwise = case breakOn s of
      Nothing -> do
        ws <- groups s
        unless (length ws == 8) Nothing
        Just (toBytes ws)
      Just (l, r) -> do
        wl <- if null l then Just [] else groups l
        wr <- if null r then Just [] else groups r
        let n = length wl + length wr
        when (n > 7) Nothing
        Just (toBytes (wl <> replicate (8 - n) 0 <> wr))
  where
    count pat = length (filter (pat `isPrefixOfS`) (tails' s))
    tails' [] = [[]]
    tails' xs@(_ : rest) = xs : tails' rest
    isPrefixOfS p x = p == take (length p) x
    breakOn str = go [] str
      where
        go acc (':' : ':' : rest) = Just (reverse acc, rest)
        go acc (c : rest) = go (c : acc) rest
        go _ [] = Nothing
    -- groups of hexadecimal, the last of which may be an IPv4 address
    groups str = do
      let parts = splitOn ':' str
      case reverse parts of
        (lastPart : initRev)
          | '.' `elem` lastPart -> do
              v4 <- parseIPv4 lastPart
              hs <- mapM hexGroup (reverse initRev)
              let w1 = fromIntegral (B.index v4 0) `shiftL` 8 .|. fromIntegral (B.index v4 1)
                  w2 = fromIntegral (B.index v4 2) `shiftL` 8 .|. fromIntegral (B.index v4 3)
              Just (hs <> [w1, w2])
        _ -> mapM hexGroup parts
    hexGroup :: String -> Maybe Word16
    hexGroup g
      | not (null g) && length g <= 4 && all isHexDigit g =
          Just (foldl' (\acc ch -> acc * 16 + fromIntegral (digitToInt ch)) 0 g)
      | otherwise = Nothing
    toBytes ws = B.pack (concatMap (\w -> [fromIntegral (w `shiftR` 8), fromIntegral w]) ws)

-- | An address as text (@ToStringAddr@): dotted IPv4, IPv6 compressed as
-- RFC 5952 says, the Tor and I2P names, and an internal address as base32
-- and @.internal@.
toStringAddr :: NetAddr -> String
toStringAddr a = case a.net of
  NetIPv4 -> intercalate "." (map show (B.unpack a.bytes))
  NetIPv6 -> ipv6ToString a.bytes
  NetCJDNS -> ipv6ToString a.bytes
  NetOnion
    | B.length a.bytes == 32 ->
        encodeBase32 True (a.bytes <> torChecksum a.bytes <> B.singleton 3) <> ".onion"
    | otherwise -> encodeBase32 True a.bytes <> ".onion"
  NetI2P -> encodeBase32 False a.bytes <> ".b32.i2p"
  NetInternal -> encodeBase32 True a.bytes <> ".internal"
  NetUnroutable -> "?"

ipv6ToString :: ByteString -> String
ipv6ToString bs =
  let word i = fromIntegral (B.index bs (2 * i)) `shiftL` 8 .|. fromIntegral (B.index bs (2 * i + 1))
      ws = [word i | i <- [0 .. 7]] :: [Word16]
      -- the longest run of zeros, the first of equal runs
      (bestStart, bestLen) = longestZeros ws
      render i w
        | bestLen >= 2 && i >= bestStart && i < bestStart + bestLen = Nothing
        | otherwise = Just (showHex w "")
      go _ [] acc = acc
      go i (w : rest) acc = case render i w of
        Nothing
          | i == bestStart -> go (i + 1) rest (acc <> "::")
          | otherwise -> go (i + 1) rest acc
        Just t ->
          let sep = if not (null acc) && last acc /= ':' then ":" else ""
           in go (i + 1) rest (acc <> sep <> t)
   in go (0 :: Int) ws ""
  where
    longestZeros ws = goZ 0 (0, 0) (0, 0) ws
    goZ :: Int -> (Int, Int) -> (Int, Int) -> [Word16] -> (Int, Int)
    goZ _ best _ [] = best
    goZ i best (cs, cl) (w : rest)
      | w /= 0 = goZ (i + 1) best (i + 1, 0) rest
      | otherwise =
          let cur = (cs, cl + 1)
              best' = if cl + 1 > snd best then cur else best
           in goZ (i + 1) best' cur rest

-- | An address and its port as text (@ToStringAddrPort@): IPv6 and CJDNS
-- in brackets.
toStringAddrPort :: Service -> String
toStringAddrPort s
  | s.addr.net `elem` [NetIPv4, NetOnion, NetI2P, NetInternal] = toStringAddr s.addr <> ":" <> show s.port
  | otherwise = "[" <> toStringAddr s.addr <> "]:" <> show s.port

--------------------------------------------------------------------------------
-- Binary forms
--------------------------------------------------------------------------------

-- | The two encodings of an address: sixteen bytes (@addr@) or BIP 155
-- (@addrv2@).
data Encoding = V1 | V2
  deriving (Eq, Show, Read, Enum, Bounded, Generic, NFData)

-- | The BIP 155 network identifier of an address, and its bytes
-- (@GetBIP155Network@). An internal address is written as IPv6 under its
-- prefix.
bip155 :: NetAddr -> (Word8, ByteString)
bip155 a = case a.net of
  NetIPv4 -> (1, a.bytes)
  NetIPv6 -> (2, a.bytes)
  NetOnion
    | B.length a.bytes == 10 -> (3, a.bytes)
    | otherwise -> (4, a.bytes)
  NetI2P -> (5, a.bytes)
  NetCJDNS -> (6, a.bytes)
  NetInternal -> (2, v1Array a)
  NetUnroutable -> (2, B.replicate 16 0)

-- | Write an address (@CNetAddr::Serialize@).
putNetAddr :: Encoding -> NetAddr -> Builder
putNetAddr V1 a = putBytes (v1Array a)
putNetAddr V2 a =
  let (n, bs) = bip155 a
   in putWord8 n <> putCompactSize (fromIntegral (B.length bs)) <> putBytes bs

-- | Read an address (@CNetAddr::Unserialize@). In BIP 155 an address of an
-- unknown network, an IPv6 address that carries IPv4 or Tor v2, and (Bitcoin
-- Core) a Tor v2 address are read as the invalid @::@, so that the rest of
-- a message can still be read; a known network with an address of the wrong
-- length is an error.
getNetAddr :: ChainFamily -> Encoding -> Reader NetAddr
getNetAddr fam V1 = setLegacyIPv6 fam <$> getBytes 16
getNetAddr fam V2 = do
  n <- getWord8
  len <- getCompactSize
  when (len > 512) $ readerFail (AddressTooLong len)
  let check name net size
        | len == fromIntegral size = return (Just net)
        | otherwise = readerFail (BadAddressLength name len size)
  mnet <- case n of
    1 -> check "IPv4" NetIPv4 (4 :: Int)
    2 -> check "IPv6" NetIPv6 16
    3 -> case fam of
      -- Bitcoin Core 32.1 no longer knows Tor v2: an unknown network
      Bitcoin -> return Nothing
      BitcoinCash -> check "TORv2" NetOnion 10
    4 -> check "TORv3" NetOnion 32
    5 -> check "I2P" NetI2P 32
    6 -> check "CJDNS" NetCJDNS 16
    _ -> return Nothing
  case mnet of
    Nothing -> nullNetAddr <$ skipBytes (fromIntegral len)
    Just net -> do
      bs <- getBytes (fromIntegral len)
      if net /= NetIPv6
        then return (NetAddr net bs)
        else
          if
            | internalInIPv6Prefix `B.isPrefixOf` bs -> return (NetAddr NetInternal (B.drop 6 bs))
            | ipv4InIPv6Prefix `B.isPrefixOf` bs || torV2InIPv6Prefix `B.isPrefixOf` bs -> return nullNetAddr
            | otherwise -> return (NetAddr NetIPv6 bs)

-- | Write an address and its port (@CService::Serialize@).
putService :: Encoding -> Service -> Builder
putService e s = putNetAddr e s.addr <> putWord16be s.port

-- | Read an address and its port.
getService :: ChainFamily -> Encoding -> Reader Service
getService fam e = Service <$> getNetAddr fam e <*> getWord16be

-- | An address as the messages carry it (@CAddress@, network format):
-- four bytes of time, the services (eight bytes in @addr@, a @CompactSize@
-- in @addrv2@), the address and the port. The time is cut to 32 bits, as the
-- node cuts it.
putAddressNetwork :: Encoding -> Address -> Builder
putAddressNetwork e a =
  putWord32le (fromIntegral a.time)
    <> (if e == V2 then putCompactSize a.services else putWord64le a.services)
    <> putService e a.service

-- | Read an address of a message.
getAddressNetwork :: ChainFamily -> Encoding -> Reader Address
getAddressNetwork fam e = do
  t <- getWord32le
  s <- if e == V2 then getCompactSizeUnchecked else getWord64le
  svc <- getService fam e
  return Address {service = svc, time = fromIntegral t, services = s}

-- | The flag of the version field of an address on disk that says it is
-- written in BIP 155 (@DISK_VERSION_ADDRV2@ of Bitcoin Core,
-- @ADDRV2_FORMAT@ of Bitcoin Cash Node): bit 29.
diskVersionAddrV2 :: Word32
diskVersionAddrV2 = 0x20000000

-- | Write an address as the files of a node hold it (@CAddress@, disk
-- format): a version field, then the address as 'putAddressNetwork' writes
-- it. Bitcoin Core writes 220000 and the flag of BIP 155; Bitcoin Cash Node
-- writes its client version, 29020000 for 29.2.0, and the flag. In BIP 155
-- the services are a @CompactSize@.
putAddressDisk :: ChainFamily -> Encoding -> Address -> Builder
putAddressDisk fam e a =
  putWord32le (base .|. (if e == V2 then diskVersionAddrV2 else 0))
    <> putAddressNetwork e a
  where
    base = case fam of
      Bitcoin -> 220000
      BitcoinCash -> 29020000

-- | Read an address of a file of a node. @e@ is the encoding of the file:
-- BIP 155 for @peers.dat@ of format 3 and later and for @anchors.dat@.
--
-- Bitcoin Core ignores the low 19 bits of the version field, and takes the
-- rest as the encoding of the entry: none for sixteen bytes, the flag of BIP
-- 155 (allowed only where @e@ is 'V2'); any other bit is an error. Bitcoin
-- Cash Node takes the flag of the version field for the services only, and
-- reads the address in the encoding of the file.
getAddressDisk :: ChainFamily -> Encoding -> Reader Address
getAddressDisk fam e = do
  v <- getWord32le
  case fam of
    Bitcoin -> do
      let high = v .&. complement 0x7ffff
      useV2 <-
        if
          | high == 0 -> return False
          | high == diskVersionAddrV2 && e == V2 -> return True
          | otherwise -> readerFail (UnsupportedDiskVersion v)
      getAddressNetwork fam (if useV2 then V2 else V1)
    BitcoinCash -> do
      t <- getWord32le
      s <- if v .&. diskVersionAddrV2 /= 0 then getCompactSizeUnchecked else getWord64le
      svc <- getService fam e
      return Address {service = svc, time = fromIntegral t, services = s}

--------------------------------------------------------------------------------
-- The types of the wire
--------------------------------------------------------------------------------

-- | The address of an @addrv2@ entry, read as the node reads it: an entry
-- of an unknown network, an IPv6 entry that carries IPv4 or Tor v2, and
-- (Bitcoin Core) a Tor v2 entry become the invalid @::@ ('isValid' is false,
-- and 'Haskoin.Network.AddrMan.add' drops them). 'Nothing' for an entry of a
-- known network whose address has the wrong length, which the node refuses.
fromNetworkAddressV2' :: ChainFamily -> NetworkAddressV2 -> Maybe Address
fromNetworkAddressV2' fam n = do
  a <- either (const Nothing) Just (runReader (getNetAddr fam V2) raw)
  return Address {service = Service a n.port, time = fromIntegral n.time, services = n.services}
  where
    netId = case n.network of
      AddrIPv4 -> 1
      AddrIPv6 -> 2
      AddrTorV2 -> 3
      AddrTorV3 -> 4
      AddrI2P -> 5
      AddrCJDNS -> 6
      AddrYggdrasil -> 7
      AddrUnknown w -> w
    raw = toStrict (putWord8 netId <> putCompactSize (fromIntegral (B.length n.address)) <> putBytes n.address)

-- | The @addrv2@ entry of an address. An internal address goes as IPv6 under
-- its prefix, as the node writes it to disk; it must not be relayed.
toNetworkAddressV2' :: Address -> NetworkAddressV2
toNetworkAddressV2' a =
  let (n, bs) = bip155 a.service.addr
      network = case n of
        1 -> AddrIPv4
        2 -> AddrIPv6
        3 -> AddrTorV2
        4 -> AddrTorV3
        5 -> AddrI2P
        6 -> AddrCJDNS
        w -> AddrUnknown w
   in NetworkAddressV2
        { time = fromIntegral a.time,
          services = a.services,
          network,
          address = bs,
          port = a.service.port
        }

-- | The address of an @addr@ entry ('setLegacyIPv6').
fromNetworkAddressTime :: ChainFamily -> NetworkAddressTime -> Address
fromNetworkAddressTime fam (t, na) =
  Address
    { service = Service (setLegacyIPv6 fam (B.take 16 (pad bs))) (be16 (B.drop 16 (pad bs))),
      time = fromIntegral t,
      services = na.services
    }
  where
    -- the eight bytes of services, then the address and the port
    bs = B.drop 8 (S.encode na)
    pad x = x <> B.replicate (18 - B.length x) 0
    be16 x = foldl' (\acc w -> acc `shiftL` 8 .|. fromIntegral w) 0 (B.unpack (B.take 2 x))

-- | The @addr@ entry of an address, if it fits sixteen bytes
-- ('isAddrV1Compatible').
toNetworkAddressTime :: Address -> Maybe NetworkAddressTime
toNetworkAddressTime a
  | isAddrV1Compatible a.service.addr =
      either (const Nothing) (\na -> Just (fromIntegral a.time, na)) . S.decode . toStrict $
        putWord64le a.services <> putService V1 a.service
  | otherwise = Nothing
