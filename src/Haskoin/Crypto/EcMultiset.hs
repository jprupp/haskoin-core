{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Crypto.EcMultiset
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The elliptic curve multiset hash (ECMH) of Bitcoin Cash Node, a port of
-- the @multiset@ module of its copy of libsecp256k1
-- (@src\/secp256k1\/src\/modules\/multiset\/main_impl.h@) and of its class
-- @ECMultiSet@ (@ec_multiset.cpp@). The node sums up its set of unspent
-- outputs with it in @gettxoutsetinfo ecmh@.
--
-- = A hash of a multiset, on a curve
--
-- Like "Haskoin.Crypto.MuHash", this hashes a bag of items in no order and
-- updates in place: each item becomes a point of the curve secp256k1, and
-- the multiset is the sum of its points. A sum does not care about the
-- order of its terms, removing an item adds the opposite of its point, and
-- the empty multiset is the point at infinity. Finding two bags with the
-- same sum is believed to be as hard as a discrete logarithm on the curve.
--
-- The point of an item (@ge_from_data_var@): the SHA-256 digest @h@ of the
-- item; then, for a counter @n@ from zero, the SHA-256 digest of the eight
-- bytes of @n@ in little-endian followed by @h@, read as a big-endian
-- coordinate @x@. The first @x@ that is below the order of the field and
-- on the curve gives the point @(x, y)@ with @y@ even; its opposite, with
-- @y@ odd, is what 'remove' adds. Half of the trials succeed.
--
-- The digest of the multiset (@secp256k1_multiset_finalize@) is the
-- SHA-256 digest of the 64 bytes of @x@ and @y@ of the sum in affine form,
-- big-endian; 32 bytes of zero for the empty multiset.
--
-- = Built on the binding of libsecp256k1
--
-- The curve arithmetic is that of libsecp256k1, through the public key
-- functions of secp256k1-haskell: 'importPubKey' of the compressed form
-- @02 || x@ (or @03 || x@ for the opposite) finds @y@ and checks that @x@
-- is on the curve, and 'combinePubKeys' adds two points. Nothing more is
-- needed: the opposite point of an item is parsed from the other prefix,
-- and a sum that is the point at infinity, which libsecp256k1 does not
-- represent as a public key, is the empty multiset here. The state of the
-- node is a point in Jacobian coordinates, with one inverse at the end;
-- here each addition yields an affine point, an inverse each time, which
-- costs a few microseconds more for each item and keeps the state a plain
-- public key.
--
-- Nothing here is secret: the items are public coins. The code makes no
-- attempt to run in constant time, nor does the node's.
--
-- = The state as the node stores it
--
-- 'Serial' writes the state in the 33 bytes of the node (@GetPubKeyBytes@,
-- the field @ecmh_pubkey@ of @gettxoutsetinfo@): the sum as a compressed
-- public key, or 33 bytes of zero for the empty multiset. Reading refuses
-- a first byte of zero followed by anything but zeros, as the class of the
-- node does.
module Haskoin.Crypto.EcMultiset
  ( -- * The state
    EcMultiset,
    emptyEcMultiset,
    ecMultisetOf,
    insert,
    remove,
    changeItems,
    finalize,
    isEmpty,

    -- * The state as bytes
    ecMultisetBytes,
    ecMultisetFromBytes,

    -- * Parts
    itemPoint,
  )
where

import Control.DeepSeq (NFData (..))
import Crypto.Secp256k1 (PubKey, combinePubKeys, exportPubKey, importPubKey)
import Data.Binary (Binary (..))
import Data.Bits (shiftR)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Bytes.Get (getByteString)
import Data.Bytes.Put (putByteString)
import Data.Bytes.Serial (Serial (..))
import Data.Maybe (mapMaybe)
import Data.Serialize (Serialize (..))
import Data.Word (Word64)
import Haskoin.Crypto.Hash (Hash256, sha256)
import Haskoin.Util.Helpers (encodeHex)

-- | The state of an elliptic curve multiset hash: the sum of the points of
-- its items, 'Nothing' for the point at infinity (the empty multiset).
--
-- 'Eq' compares the points, which libsecp256k1 holds in one form only. The
-- 'Semigroup' is the union of two multisets (@secp256k1_multiset_combine@),
-- and 'mempty' the empty one.
newtype EcMultiset = EcMultiset (Maybe PubKey)
  deriving (Eq)

instance Show EcMultiset where
  showsPrec _ m = showString "EcMultiset " . shows (encodeHex (ecMultisetBytes m))

instance NFData EcMultiset where
  rnf (EcMultiset p) = rnf p

instance Semigroup EcMultiset where
  EcMultiset Nothing <> b = b
  a <> EcMultiset Nothing = a
  -- combinePubKeys gives Nothing only for the point at infinity: both
  -- points are valid keys
  EcMultiset (Just a) <> EcMultiset (Just b) = EcMultiset (combinePubKeys [a, b])

instance Monoid EcMultiset where
  mempty = emptyEcMultiset

instance Serial EcMultiset where
  serialize = putByteString . ecMultisetBytes
  deserialize = do
    bytes <- getByteString 33
    maybe (fail "not the state of an EC multiset") return (ecMultisetFromBytes bytes)

instance Binary EcMultiset where
  put = serialize
  get = deserialize

instance Serialize EcMultiset where
  put = serialize
  get = deserialize

-- | The empty multiset, at the point at infinity.
emptyEcMultiset :: EcMultiset
emptyEcMultiset = EcMultiset Nothing

-- | The multiset of one item.
ecMultisetOf :: ByteString -> EcMultiset
ecMultisetOf item = EcMultiset (Just (itemPoint True item))

-- | Add an item (@secp256k1_multiset_add@).
insert :: ByteString -> EcMultiset -> EcMultiset
insert item m = m <> EcMultiset (Just (itemPoint True item))

-- | Remove an item (@secp256k1_multiset_remove@): add the opposite of its
-- point. An item that was never added is removed all the same, and comes
-- back when it is added.
remove :: ByteString -> EcMultiset -> EcMultiset
remove item m = m <> EcMultiset (Just (itemPoint False item))

-- | The multiset of the items of the first list less those of the second:
-- the same as 'insert' and 'remove' of each item from the empty multiset,
-- with the points added in one call of libsecp256k1
-- (@secp256k1_ec_pubkey_combine@) where each 'insert' makes one. Each call
-- turns its sum back into the affine form, which costs an inversion: for
-- the coins of a block this is a quarter faster than one item at a time.
-- The points of the items, by trial and rehash, are most of the cost.
changeItems :: [ByteString] -> [ByteString] -> EcMultiset
changeItems added removed =
  EcMultiset (combinePubKeys (map (itemPoint True) added <> map (itemPoint False) removed))

-- | Whether the multiset is empty (@secp256k1_multiset_is_empty@).
isEmpty :: EcMultiset -> Bool
isEmpty (EcMultiset p) = maybe True (const False) p

-- | The digest of the multiset (@secp256k1_multiset_finalize@), in the
-- order of the bytes of SHA-256; the node prints it reversed, as it prints
-- every @uint256@.
finalize :: EcMultiset -> Hash256
finalize (EcMultiset Nothing) =
  -- the literal is valid hex of 32 bytes
  "0000000000000000000000000000000000000000000000000000000000000000"
finalize (EcMultiset (Just p)) = sha256 (B.drop 1 (exportPubKey False p))

-- | The point of an item, with @y@ even ('True') or odd ('False'), by
-- trial and rehash. Each trial fails with a chance of one half, so 2^64 of
-- them never all fail; if they did, this raises an error, where a 'Nothing'
-- would have made the item count for nothing in the hash.
itemPoint :: Bool -> ByteString -> PubKey
itemPoint even' item = case mapMaybe trial [0 .. maxBound] of
  p : _ -> p
  [] -> error "itemPoint: 2^64 trials found no point of the curve"
  where
    digest = fromShort (sha256 item).get
    prefix = B.singleton (if even' then 0x02 else 0x03)
    trial :: Word64 -> Maybe PubKey
    trial n = importPubKey (prefix <> fromShort (sha256 (le64 n <> digest)).get)

le64 :: Word64 -> ByteString
le64 n = B.pack [fromIntegral (n `shiftR` (8 * i)) | i <- [0 .. 7]]

-- | The state in the 33 bytes of the node: a compressed public key, or
-- zeros for the empty multiset.
ecMultisetBytes :: EcMultiset -> ByteString
ecMultisetBytes (EcMultiset Nothing) = B.replicate 33 0
ecMultisetBytes (EcMultiset (Just p)) = exportPubKey True p

-- | Read the 33 bytes of 'ecMultisetBytes': 'Nothing' for any other
-- length, for a first byte of zero followed by anything but zeros, and for
-- a compressed key that is not on the curve.
ecMultisetFromBytes :: ByteString -> Maybe EcMultiset
ecMultisetFromBytes bytes = case B.uncons bytes of
  Just (0, rest)
    | B.length rest == 32 && B.all (== 0) rest -> Just emptyEcMultiset
    | otherwise -> Nothing
  Just (lead, _)
    | B.length bytes == 33 && (lead == 2 || lead == 3) -> EcMultiset . Just <$> importPubKey bytes
  _ -> Nothing
