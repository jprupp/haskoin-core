{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}

-- |
-- Module      : Haskoin.Network.AddrMan.NetGroup
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The group of an address (@netgroup.cpp@ of Bitcoin Core,
-- @CNetAddr::GetGroup@ of Bitcoin Cash Node): the unit of diversity of the
-- address manager and of outbound connections.
--
-- Addresses of one group are cheap to get in bulk: an IPv4 @\/16@, an IPv6
-- @\/32@, or with an asmap the whole autonomous system. Addresses of many
-- groups are not. So the manager spreads the addresses of one group over a
-- few buckets only, and a node makes at most one outbound connection to each
-- group. The group is a short byte string: the network class
-- ('getNetClass'), then the bits of the address that matter. Tor, I2P and
-- CJDNS addresses are hashes of keys, so any bits would do; four of them
-- (twelve for CJDNS in Bitcoin Core, after the fixed first byte) give sixteen
-- groups.
module Haskoin.Network.AddrMan.NetGroup
  ( getGroup,
    getMappedAS,
  )
where

import Data.Bits (shiftL, shiftR, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Word (Word32)
import Haskoin.Network.AddrMan.Address
import Haskoin.Network.AddrMan.Asmap (Asmap, interpret)
import Haskoin.Network.Data (ChainFamily (..))

-- | The autonomous system of an IPv4 or IPv6 address in an asmap
-- (@GetMappedAS@), or 0: without a map, for other networks, and for
-- addresses that the map does not cover. An IPv6 address that carries an
-- IPv4 one is looked up as that IPv4 address.
getMappedAS :: ChainFamily -> Maybe Asmap -> NetAddr -> Word32
getMappedAS _ Nothing _ = 0
getMappedAS fam (Just asmap) a
  | cls /= NetIPv4 && cls /= NetIPv6 = 0
  | otherwise = case interpret asmap ipBytes of
      Just as -> as
      -- @Interpret@ of the node asserts here: a map that passed the check
      -- of 'mkAsmap' always ends its program with an answer
      Nothing -> error "getMappedAS: the asmap program ended without an answer, which mkAsmap rules out"
  where
    cls = getNetClass fam a
    ipBytes = case (hasLinkedIPv4 fam a, getLinkedIPv4 a) of
      (True, Just v4) ->
        B.pack [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
          <> B.pack [fromIntegral (v4 `shiftR` (24 - 8 * i)) | i <- [0 .. 3]]
      _ -> getAddrBytes a

-- | The group of an address (@NetGroupManager::GetGroup@). With an asmap,
-- an IPv4 or IPv6 address that the map covers is grouped by its autonomous
-- system, under the class of IPv6, so that both families of one system
-- share a group. Otherwise: one group for all local addresses, one for all
-- other unroutable ones, each internal address its own, @\/16@ for IPv4 and
-- for IPv6 that carries IPv4, @\/36@ for Hurricane Electric, @\/32@ for other
-- IPv6, and the first four bits for Tor and I2P (and for CJDNS in Bitcoin
-- Cash Node; Bitcoin Core takes twelve, the first byte of CJDNS being fixed).
getGroup :: ChainFamily -> Maybe Asmap -> NetAddr -> ByteString
getGroup fam asmap a
  | asn /= 0 =
      B.pack (fromIntegral (fromEnum NetIPv6) : [fromIntegral (asn `shiftR` (8 * i)) | i <- [0 .. 3]])
  | otherwise = B.singleton (fromIntegral (fromEnum (getNetClass fam a))) <> rest
  where
    asn = getMappedAS fam asmap a
    rest
      | isLocal a = B.empty
      | isInternal a = prefixBits (B.drop start bytes) 80
      | not (isRoutable fam a) = B.empty
      | hasLinkedIPv4 fam a = case getLinkedIPv4 a of
          Just v4 -> B.pack [fromIntegral (v4 `shiftR` 24), fromIntegral (v4 `shiftR` 16)]
          Nothing -> B.empty
      | isTor a || isI2P a = prefixBits bytes 4
      | isCJDNS a = prefixBits bytes (if fam == Bitcoin then 12 else 4)
      | isHeNet a = prefixBits bytes 36
      | otherwise = prefixBits bytes 32
    -- Bitcoin Core reads GetAddrBytes, which puts an internal address under
    -- its six bytes of prefix, and skips them; Bitcoin Cash Node reads the
    -- ten bytes of the address. Both take the same bits.
    bytes = getAddrBytes a
    start = if isInternal a then 6 else 0

-- | The first @n@ bits of the bytes, the last partial byte filled with ones.
prefixBits :: ByteString -> Int -> ByteString
prefixBits bs n =
  let full = n `div` 8
      extra = n `mod` 8
      lastByte
        | extra > 0 && full < B.length bs =
            B.singleton (B.index bs full .|. ((1 `shiftL` (8 - extra)) - 1))
        | otherwise = B.empty
   in B.take full bs <> lastByte
