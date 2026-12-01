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
-- Module      : Haskoin.Network.AddrMan.Internal
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The state machine of "Haskoin.Network.AddrMan", with every field of the
-- state open, for the readers and writers of its files
-- ("Haskoin.Network.AddrMan.PeersDat") and for tests. A program should use
-- "Haskoin.Network.AddrMan", whose state can only be changed by the
-- operations of the node: a state built by hand here must pass
-- 'checkAddrMan', or the operations may misbehave.
module Haskoin.Network.AddrMan.Internal
  ( -- * Parameters
    Params (..),
    defaultParams,

    -- * The manager
    AddrMan (..),
    AddrInfo (..),
    newAddrMan,
    newAddrManWithKey,
    newDeterministic,
    deterministicKey,
    addrManParams,
    addrManKey,
    addrManGen,
    setAddrManGen,
    addrManCheckFailure,

    -- * Operations
    add,
    good,
    attempt,
    connected,
    setServices,
    select,
    selectTriedCollision,
    resolveCollisions,
    getAddr,
    size,
    AddressPosition (..),
    findAddressEntry,
    findInfo,
    getEntries,
    checkAddrMan,
    collisionCount,

    -- * Rules
    isTerrible,
    getChance,
    triedBucket,
    newBucket,
    bucketPosition,

    -- * Constants
    triedBucketCount,
    newBucketCount,
    bucketSize,
    triedBucketsPerGroup,
    newBucketsPerSourceGroup,
    newBucketsPerAddress,
    horizon,
    retries,
    maxFailures,
    minFail,
    replacement,
    setTriedCollisionSize,
    testWindow,

    -- * The state machine
    lookupId,
    empty,
    check,
    create,
    delete,
    makeTried,
    indexKey,
    infoTriedBucket,
    infoNewBucket,
    infoPosition,
    infoNet,
    netCount,
    addNew,
    addTried,
    slot,
    draw,
  )
where

import Control.DeepSeq (NFData)
import Crypto.Hash (Digest, SHA256, hash)
import Data.Bits (shiftL, (.|.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Int (Int32, Int64)
import Data.IntMap.Strict (IntMap)
import Data.IntMap.Strict qualified as IntMap
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Sequence (Seq)
import Data.Sequence qualified as Seq
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Word (Word32, Word64)
import GHC.Generics (Generic)
import Haskoin.Network.AddrMan.Address
import Haskoin.Network.AddrMan.Asmap (Asmap)
import Haskoin.Network.AddrMan.NetGroup (getGroup)
import Haskoin.Network.AddrMan.Random
import Haskoin.Network.AddrMan.Serial (putBytes, putCompactSize, putInt32le, putWord64le, putWord8, toStrict)
import Haskoin.Network.Data (ChainFamily (..))

--------------------------------------------------------------------------------
-- Constants
--------------------------------------------------------------------------------

-- | Buckets of the tried table (@ADDRMAN_TRIED_BUCKET_COUNT@): 256, in both
-- nodes.
triedBucketCount :: Int
triedBucketCount = 256

-- | Buckets of the new table (@ADDRMAN_NEW_BUCKET_COUNT@): 1024.
newBucketCount :: Int
newBucketCount = 1024

-- | Places in a bucket (@ADDRMAN_BUCKET_SIZE@): 64.
bucketSize :: Int
bucketSize = 64

-- | Over how many tried buckets the addresses of one group spread
-- (@ADDRMAN_TRIED_BUCKETS_PER_GROUP@): 8.
triedBucketsPerGroup :: Word64
triedBucketsPerGroup = 8

-- | Over how many new buckets the addresses from one source group spread
-- (@ADDRMAN_NEW_BUCKETS_PER_SOURCE_GROUP@): 64.
newBucketsPerSourceGroup :: Word64
newBucketsPerSourceGroup = 64

-- | In how many new buckets one address may be (@ADDRMAN_NEW_BUCKETS_PER_ADDRESS@): 8.
newBucketsPerAddress :: Int
newBucketsPerAddress = 8

-- | How old an address may be before it is terrible (@ADDRMAN_HORIZON@):
-- 30 days, in seconds.
horizon :: Int64
horizon = 30 * 24 * 3600

-- | Failed tries of an address never connected to before it is terrible
-- (@ADDRMAN_RETRIES@): 3.
retries :: Int32
retries = 3

-- | Failures in a row before an address is terrible (@ADDRMAN_MAX_FAILURES@): 10 ...
maxFailures :: Int32
maxFailures = 10

-- | ... in at least this time (@ADDRMAN_MIN_FAIL@): 7 days.
minFail :: Int64
minFail = 7 * 24 * 3600

-- | How recent a success protects a tried address from eviction
-- (@ADDRMAN_REPLACEMENT@): 4 hours.
replacement :: Int64
replacement = 4 * 3600

-- | How many collisions of the tried table are kept (@ADDRMAN_SET_TRIED_COLLISION_SIZE@): 10.
setTriedCollisionSize :: Int
setTriedCollisionSize = 10

-- | How long a collision may wait for its test (@ADDRMAN_TEST_WINDOW@): 40 minutes.
testWindow :: Int64
testWindow = 40 * 60

--------------------------------------------------------------------------------
-- Types
--------------------------------------------------------------------------------

-- | What a manager is made with.
data Params = Params
  { -- | the node whose rules to follow: 'Bitcoin' for Bitcoin Core 32.1,
    -- 'BitcoinCash' for Bitcoin Cash Node 29.2.0
    family :: !ChainFamily,
    -- | the asmap, if any ("Haskoin.Network.AddrMan.Asmap")
    asmap :: !(Maybe Asmap),
    -- | run the consistency check before and after one operation in this
    -- many, 0 for never (@-checkaddrman@, Bitcoin Core only). Each
    -- operation then draws a random number twice, as the node does. The
    -- unit tests of Bitcoin Core run with 100.
    checkRatio :: !Int32
  }
  deriving (Eq, Show, Generic, NFData)

-- | The parameters of a node of the family as it runs by default: no
-- asmap, no consistency check.
defaultParams :: ChainFamily -> Params
defaultParams fam = Params {family = fam, asmap = Nothing, checkRatio = 0}

-- | What the manager knows of an address (@AddrInfo@ of Bitcoin Core,
-- @CAddrInfo@ of Bitcoin Cash Node).
data AddrInfo = AddrInfo
  { -- | the address, when it was last seen, its services
    address :: !Address,
    -- | the peer that first announced it
    source :: !NetAddr,
    -- | the last connection attempt, in seconds since 1970
    lastTry :: !Int64,
    -- | the last attempt counted as a failure
    lastCountAttempt :: !Int64,
    -- | the last successful connection
    lastSuccess :: !Int64,
    -- | failed attempts since the last success
    attempts :: !Int32,
    -- | in how many new buckets it is
    refCount :: !Int,
    -- | whether it is in the tried table
    inTried :: !Bool,
    -- | where it is in the random order of 'getAddr'
    randomPos :: !Int
  }
  deriving (Eq, Show, Generic, NFData)

-- | Where an address is (@AddressPosition@): in which table, in how many
-- places, and the bucket and place it has from its first source.
data AddressPosition = AddressPosition
  { tried :: !Bool,
    multiplicity :: !Int,
    bucket :: !Int,
    position :: !Int
  }
  deriving (Eq, Show, Generic, NFData)

-- | The address manager (@AddrManImpl@ of Bitcoin Core, @CAddrMan@ of
-- Bitcoin Cash Node). Its fields are those of the nodes, under the names
-- of the C++ code where it helps.
data AddrMan = AddrMan
  { params :: !Params,
    key :: !ByteString,
    gen :: !Gen,
    idCount :: !Int,
    infos :: !(IntMap AddrInfo),
    index :: !(Map Service Int),
    randomOrder :: !(Seq Int),
    triedCount :: !Int,
    newCount :: !Int,
    triedTable :: !(IntMap Int),
    newTable :: !(IntMap Int),
    lastGood :: !Int64,
    collisions :: !(Set Int),
    netCounts :: !(Map Net (Int, Int)),
    checkFailure :: !(Maybe Int)
  }
  deriving (Show, Generic, NFData)

-- | The parameters of a manager.
addrManParams :: AddrMan -> Params
addrManParams m = m.params

-- | The secret key of a manager. Keep it secret.
addrManKey :: AddrMan -> ByteString
addrManKey m = m.key

-- | The generator of a manager.
addrManGen :: AddrMan -> Gen
addrManGen m = m.gen

-- | Give a manager another generator, for example after reading it from a
-- file, which does not hold one. Use one from real entropy.
setAddrManGen :: Gen -> AddrMan -> AddrMan
setAddrManGen g m = m {gen = g}

-- | The code of the first consistency check that failed, where the node
-- would have stopped on an assertion. 'Nothing' while all passed.
addrManCheckFailure :: AddrMan -> Maybe Int
addrManCheckFailure m = m.checkFailure

-- | How many collisions of the tried table wait for a test.
collisionCount :: AddrMan -> Int
collisionCount m = Set.size m.collisions

-- | An empty manager with a key and a generator.
empty :: Params -> ByteString -> Gen -> AddrMan
empty p k g =
  AddrMan
    { params = p,
      key = k,
      gen = g,
      idCount = 0,
      infos = IntMap.empty,
      index = Map.empty,
      randomOrder = Seq.empty,
      triedCount = 0,
      newCount = 0,
      triedTable = IntMap.empty,
      newTable = IntMap.empty,
      lastGood = 1,
      collisions = Set.empty,
      netCounts = Map.empty,
      checkFailure = Nothing
    }

-- | An empty manager, as a node makes it: the secret key is the first 32
-- bytes that the generator draws (@insecure_rand.rand256()@ of both nodes).
-- The generator must come from real entropy: see "Haskoin.Network.AddrMan.Random".
-- Its family should be that of the parameters.
newAddrMan :: Params -> Gen -> AddrMan
newAddrMan p g = let (k, g') = rand256 g in empty p k g'

-- | An empty manager with a key of 32 bytes, for a test that needs to know
-- where addresses will go. 'Nothing' unless the key has 32 bytes.
newAddrManWithKey :: Params -> ByteString -> Gen -> Maybe AddrMan
newAddrManWithKey p k g
  | B.length k == 32 = Just (empty p k g)
  | otherwise = Nothing

-- | The key of the deterministic manager of the unit tests: 1 for Bitcoin
-- Core (@uint256{1}@, the first byte 1), zero for Bitcoin Cash Node
-- (@nKey.SetNull()@).
deterministicKey :: ChainFamily -> ByteString
deterministicKey Bitcoin = B.cons 1 (B.replicate 31 0)
deterministicKey BitcoinCash = B.replicate 32 0

-- | The deterministic manager of the unit tests (@AddrMan(..., true, ...)@
-- of Bitcoin Core, which a node started with @-test=addrman@ uses too, and
-- @CAddrManTest@ of Bitcoin Cash Node): 'deterministicKey' and 'zeroGen'.
-- Never use it outside tests.
newDeterministic :: Params -> AddrMan
newDeterministic p = empty p (deterministicKey p.family) (zeroGen p.family)

--------------------------------------------------------------------------------
-- Hashes
--------------------------------------------------------------------------------

-- | The first eight bytes of the double SHA-256, little-endian
-- (@HashWriter::GetCheapHash@).
cheapHash :: ByteString -> Word64
cheapHash bs =
  let h1 = BA.convert (hash bs :: Digest SHA256) :: ByteString
      h2 = BA.convert (hash h1 :: Digest SHA256) :: ByteString
   in B.foldr' (\b acc -> acc * 256 + fromIntegral b) 0 (B.take 8 h2)

vec :: ByteString -> ByteString
vec bs = toStrict (putCompactSize (fromIntegral (B.length bs)) <> putBytes bs)

u64 :: Word64 -> ByteString
u64 = toStrict . putWord64le

-- | The tried bucket of an address (@AddrInfo::GetTriedBucket@): a hash of
-- the address and its port picks one of 8 buckets of its group.
triedBucket :: Params -> ByteString -> Service -> Int
triedBucket p k s =
  let h1 = cheapHash (k <> vec (serviceKey s))
      h2 = cheapHash (k <> vec (getGroup p.family p.asmap s.addr) <> u64 (h1 `mod` triedBucketsPerGroup))
   in fromIntegral (h2 `mod` fromIntegral triedBucketCount)

-- | The new bucket of an address announced by a source
-- (@AddrInfo::GetNewBucket@): the group of the source picks 64 buckets, the
-- groups of the address and of the source one of them. The port plays no
-- part.
newBucket :: Params -> ByteString -> NetAddr -> NetAddr -> Int
newBucket p k a src =
  let srcGroup = vec (getGroup p.family p.asmap src)
      h1 = cheapHash (k <> vec (getGroup p.family p.asmap a) <> srcGroup)
      h2 = cheapHash (k <> srcGroup <> u64 (h1 `mod` newBucketsPerSourceGroup))
   in fromIntegral (h2 `mod` fromIntegral newBucketCount)

-- | The place of an address in a bucket (@AddrInfo::GetBucketPosition@):
-- a hash of the table, the bucket, the address and its port.
bucketPosition :: ByteString -> Bool -> Int -> Service -> Int
bucketPosition k isNew b s =
  let tableAndBucket = toStrict (putWord8 (if isNew then 78 else 75) <> putInt32le (fromIntegral b))
      h = cheapHash (k <> tableAndBucket <> vec (serviceKey s))
   in fromIntegral (h `mod` fromIntegral bucketSize)

-- | The key of a place in a table: @bucket * 64 + place@.
slot :: Int -> Int -> Int
slot b p = b * bucketSize + p

-- | The tried bucket of an entry.
infoTriedBucket :: AddrMan -> AddrInfo -> Int
infoTriedBucket m i = triedBucket m.params m.key i.address.service

-- | The new bucket of an entry announced by a source.
infoNewBucket :: AddrMan -> AddrInfo -> NetAddr -> Int
infoNewBucket m i = newBucket m.params m.key i.address.service.addr

-- | The place of an entry in a bucket of the new ('True') or tried table.
infoPosition :: AddrMan -> Bool -> Int -> AddrInfo -> Int
infoPosition m isNew b i = bucketPosition m.key isNew b i.address.service

--------------------------------------------------------------------------------
-- Rules
--------------------------------------------------------------------------------

-- | Whether an address is not worth keeping (@IsTerrible@): seen ten minutes
-- or more in the future, not seen for 30 days, tried three times and never
-- connected, or ten failures with no success for a week. An address tried
-- in the last minute is never terrible. Bitcoin Cash Node also holds an
-- address with the time zero terrible, and ignores a last try of zero.
isTerrible :: ChainFamily -> Int64 -> AddrInfo -> Bool
isTerrible fam now i = case fam of
  Bitcoin
    | now - i.lastTry <= 60 -> False
    | t > now + 600 -> True
    | now - t > horizon -> True
    | i.lastSuccess == 0 && i.attempts >= retries -> True
    | now - i.lastSuccess > minFail && i.attempts >= maxFailures -> True
    | otherwise -> False
  BitcoinCash
    | i.lastTry /= 0 && i.lastTry >= now - 60 -> False
    | t > now + 600 -> True
    | t == 0 || now - t > horizon -> True
    | i.lastSuccess == 0 && i.attempts >= retries -> True
    | now - i.lastSuccess > minFail && i.attempts >= maxFailures -> True
    | otherwise -> False
  where
    t = i.address.time

-- | The relative chance that 'select' takes an address (@GetChance@): a
-- hundredth when it was tried in the last ten minutes, and two thirds less
-- for each failure, up to eight. Bitcoin Cash Node counts a last try in the
-- future as just now.
getChance :: ChainFamily -> Int64 -> AddrInfo -> Double
getChance fam now i =
  let since = case fam of
        Bitcoin -> now - i.lastTry
        BitcoinCash -> max 0 (now - i.lastTry)
      recent = if since < 600 then 0.01 else 1.0
   in recent * (0.66 ** fromIntegral (min i.attempts 8))

--------------------------------------------------------------------------------
-- The state machine
--------------------------------------------------------------------------------

familyOf :: AddrMan -> ChainFamily
familyOf m = m.params.family

-- | The key of an address in the index: Bitcoin Cash Node keys on the
-- address without its port.
indexKey :: ChainFamily -> Service -> Service
indexKey Bitcoin s = s
indexKey BitcoinCash s = s {port = 0}

-- | A random draw from the generator of the manager.
draw :: (Gen -> (a, Gen)) -> AddrMan -> (a, AddrMan)
draw f m = let (a, g) = f m.gen in (a, m {gen = g})

info :: AddrMan -> Int -> Maybe AddrInfo
info m i = IntMap.lookup i m.infos

-- | The entry of an identifier.
lookupId :: Int -> AddrMan -> Maybe AddrInfo
lookupId i m = info m i

modifyInfo :: Int -> (AddrInfo -> AddrInfo) -> AddrMan -> AddrMan
modifyInfo i f m = m {infos = IntMap.adjust f i m.infos}

-- | Change the counts of new and tried entries of a network (Bitcoin
-- Core only; Bitcoin Cash Node keeps none).
netCount :: Net -> ((Int, Int) -> (Int, Int)) -> AddrMan -> AddrMan
netCount n f m = case familyOf m of
  Bitcoin -> m {netCounts = Map.alter (Just . f . fromMaybe (0, 0)) n m.netCounts}
  BitcoinCash -> m

-- | Add to the count of new or tried entries.
addNew, addTried :: Int -> (Int, Int) -> (Int, Int)
addNew d (a, b) = (a + d, b)
addTried d (a, b) = (a, b + d)

-- | The network an entry is counted under ('getNetwork').
infoNet :: AddrMan -> AddrInfo -> Net
infoNet m i = getNetwork (familyOf m) i.address.service.addr

-- | @Find@: the entry of an address (and port, for Bitcoin Core).
find :: AddrMan -> Service -> Maybe (Int, AddrInfo)
find m s = do
  i <- Map.lookup (indexKey (familyOf m) s) m.index
  ai <- info m i
  return (i, ai)

-- | @Find@, and for Bitcoin Cash Node the port must match too
-- (@if (info != addr) return;@).
findExact :: AddrMan -> Service -> Maybe (Int, AddrInfo)
findExact m s = case find m s of
  Just (i, ai)
    | familyOf m == BitcoinCash && ai.address.service /= s -> Nothing
    | otherwise -> Just (i, ai)
  Nothing -> Nothing

-- | @Create@: a new entry, not yet in any bucket.
create :: Address -> NetAddr -> AddrMan -> (Int, AddrMan)
create a src m =
  let i = m.idCount
      ai =
        AddrInfo
          { address = a,
            source = src,
            lastTry = 0,
            lastCountAttempt = 0,
            lastSuccess = 0,
            attempts = 0,
            refCount = 0,
            inTried = False,
            randomPos = Seq.length m.randomOrder
          }
      m' =
        m
          { idCount = i + 1,
            infos = IntMap.insert i ai m.infos,
            index = Map.insert (indexKey (familyOf m) a.service) i m.index,
            randomOrder = m.randomOrder Seq.|> i,
            -- Bitcoin Cash Node counts the entry in Add_, after Create
            newCount = m.newCount + 1
          }
   in (i, netCount (getNetwork (familyOf m) a.service.addr) (addNew 1) m')

-- | @SwapRandom@.
swapRandom :: Int -> Int -> AddrMan -> AddrMan
swapRandom p1 p2 m
  | p1 == p2 = m
  | otherwise = case (Seq.lookup p1 m.randomOrder, Seq.lookup p2 m.randomOrder) of
      (Just i1, Just i2) ->
        let m' = modifyInfo i2 (\ai -> ai {randomPos = p1}) (modifyInfo i1 (\ai -> ai {randomPos = p2}) m)
         in m' {randomOrder = Seq.update p2 i1 (Seq.update p1 i2 m.randomOrder)}
      _ -> m

-- | @Delete@: drop an entry that is in no bucket.
delete :: Int -> AddrMan -> AddrMan
delete i m = case info m i of
  Nothing -> m
  Just ai ->
    let m1 = swapRandom ai.randomPos (Seq.length m.randomOrder - 1) m
        m2 = netCount (infoNet m ai) (addNew (-1)) m1
     in m2
          { randomOrder = Seq.take (Seq.length m2.randomOrder - 1) m2.randomOrder,
            index = Map.delete (indexKey (familyOf m) ai.address.service) m2.index,
            infos = IntMap.delete i m2.infos,
            newCount = m2.newCount - 1
          }

-- | @ClearNew@: empty a place of the new table, and drop its entry if that
-- was its last place.
clearNew :: Int -> Int -> AddrMan -> AddrMan
clearNew b p m = case IntMap.lookup (slot b p) m.newTable of
  Nothing -> m
  Just i ->
    let m1 = modifyInfo i (\ai -> ai {refCount = ai.refCount - 1}) m
        m2 = m1 {newTable = IntMap.delete (slot b p) m1.newTable}
     in case info m2 i of
          Just ai | ai.refCount == 0 -> delete i m2
          _ -> m2

-- | @MakeTried@: move an entry from the new table to the tried table,
-- sending the entry that had its place back to the new table.
makeTried :: Int -> AddrMan -> AddrMan
makeTried i m0 = case info m0 i of
  Nothing -> m0
  Just ai0 ->
    let buckets = case familyOf m0 of
          Bitcoin ->
            let start = infoNewBucket m0 ai0 ai0.source
             in [(start + n) `mod` newBucketCount | n <- [0 .. newBucketCount - 1]]
          BitcoinCash -> [0 .. newBucketCount - 1]
        stopAtZero = familyOf m0 == Bitcoin
        clearAll m [] = m
        clearAll m (b : bs) =
          let p = infoPosition m True b ai0
           in if IntMap.lookup (slot b p) m.newTable == Just i
                then
                  let m' =
                        modifyInfo i (\ai -> ai {refCount = ai.refCount - 1}) $
                          m {newTable = IntMap.delete (slot b p) m.newTable}
                   in if stopAtZero && maybe False ((== 0) . (.refCount)) (info m' i) then m' else clearAll m' bs
                else clearAll m bs
        m1 = clearAll m0 buckets
        m2 = netCount (infoNet m1 ai0) (addNew (-1)) m1 {newCount = m1.newCount - 1}
        kb = infoTriedBucket m2 ai0
        kp = infoPosition m2 False kb ai0
        m3 = case IntMap.lookup (slot kb kp) m2.triedTable of
          Nothing -> m2
          Just evict -> case info m2 evict of
            Nothing -> m2
            Just old ->
              let n1 = modifyInfo evict (\o -> o {inTried = False}) m2
                  n2 =
                    netCount (infoNet n1 old) (addTried (-1)) $
                      n1 {triedTable = IntMap.delete (slot kb kp) n1.triedTable, triedCount = n1.triedCount - 1}
                  ub = infoNewBucket n2 old old.source
                  up = infoPosition n2 True ub old
                  n3 = clearNew ub up n2
                  n4 = modifyInfo evict (\o -> o {refCount = 1}) n3
               in netCount (infoNet n4 old) (addNew 1) $
                    n4 {newTable = IntMap.insert (slot ub up) evict n4.newTable, newCount = n4.newCount + 1}
        m4 =
          modifyInfo i (\ai -> ai {inTried = True}) $
            m3 {triedTable = IntMap.insert (slot kb kp) i m3.triedTable, triedCount = m3.triedCount + 1}
     in netCount (infoNet m4 ai0) (addTried 1) m4

-- | @AddSingle@ (Bitcoin Core) and @Add_@ (Bitcoin Cash Node).
addSingle :: Int64 -> NetAddr -> Int64 -> AddrMan -> Address -> (Bool, AddrMan)
addSingle now src penalty0 m0 a0
  | not (isRoutable f a.service.addr) = (False, m0)
  | otherwise = case find m0 a.service of
      Just (i, ai) -> existing i ai
      Nothing ->
        let (i, m1) = create a src m0
            m2 = modifyInfo i (\x -> x {address = x.address {time = clampTime (max 0 (x.address.time - penalty))}}) m1
         in placeNew True i m2
  where
    f = familyOf m0
    -- Bitcoin Cash Node keeps the time in 32 bits
    clampTime t = if f == BitcoinCash then fromIntegral (fromIntegral t :: Word32) else t
    a = a0 {time = clampTime a0.time}
    penalty = if a.service.addr == src then 0 else penalty0
    existing i ai =
      let online = now - a.time < 24 * 3600
          interval = if online then 3600 else 24 * 3600
          t0 = ai.address.time
          newTime = case f of
            Bitcoin
              | t0 < a.time - interval - penalty -> clampTime (max 0 (a.time - penalty))
            BitcoinCash
              | a.time /= 0 && (t0 == 0 || t0 < a.time - interval - penalty) -> clampTime (max 0 (a.time - penalty))
            _ -> t0
          ai' = ai {address = ai.address {time = newTime, services = ai.address.services .|. a.services}}
          m1 = modifyInfo i (const ai') m0
          noNews = case f of
            Bitcoin -> a.time <= newTime
            BitcoinCash -> a.time == 0 || (newTime /= 0 && a.time <= newTime)
       in if
            | noNews -> (False, m1)
            | ai'.inTried -> (False, m1)
            | ai'.refCount == newBucketsPerAddress -> (False, m1)
            | ai'.refCount > 0 ->
                let (r, m2) = draw (randRange (1 `shiftL` ai'.refCount)) m1
                 in if r /= 0 then (False, m2) else placeNew False i m2
            | otherwise -> placeNew False i m1
    placeNew isNewEntry i m = case info m i of
      Nothing -> (False, m)
      Just ai ->
        let b = infoNewBucket m ai src
            p = infoPosition m True b ai
            occupant = IntMap.lookup (slot b p) m.newTable
            result inserted = case f of
              Bitcoin -> inserted
              BitcoinCash -> isNewEntry
         in if occupant == Just i
              then (result False, m)
              else
                let insert = case occupant >>= info m of
                      Nothing -> True
                      Just ex -> isTerrible f now ex || (ex.refCount > 1 && ai.refCount == 0)
                 in if insert
                      then
                        let m1 = clearNew b p m
                            m2 = modifyInfo i (\x -> x {refCount = x.refCount + 1}) m1
                         in (result True, m2 {newTable = IntMap.insert (slot b p) i m2.newTable})
                      else
                        if ai.refCount == 0
                          then (result False, delete i m)
                          else (result False, m)

-- | @Good_@: a successful connection; the address moves to the tried table,
-- unless test before evict finds its place there taken.
good_ :: Bool -> Int64 -> Service -> AddrMan -> (Bool, AddrMan)
good_ testBeforeEvict time s m0 =
  let m = m0 {lastGood = time}
   in case findExact m s of
        Nothing -> (False, m)
        Just (i, ai0) ->
          let ai = ai0 {lastSuccess = time, lastTry = time, attempts = 0}
              m1 = modifyInfo i (const ai) m
           in if
                | ai.inTried -> (False, m1)
                | otherwise -> case familyOf m1 of
                    Bitcoin
                      | ai.refCount <= 0 -> (False, m1)
                      | otherwise -> toTried i ai m1
                    BitcoinCash ->
                      let (rnd, m2) = draw (randRange (fromIntegral newBucketCount)) m1
                          start = fromIntegral rnd
                          inBucket b = IntMap.lookup (slot b (infoPosition m2 True b ai)) m2.newTable == Just i
                          found = any inBucket [(n + start) `mod` newBucketCount | n <- [0 .. newBucketCount - 1]]
                       in if found then toTried i ai m2 else (False, m2)
  where
    toTried i ai m =
      let kb = infoTriedBucket m ai
          kp = infoPosition m False kb ai
       in if testBeforeEvict && IntMap.member (slot kb kp) m.triedTable
            then
              let cs =
                    if Set.size m.collisions < setTriedCollisionSize
                      then Set.insert i m.collisions
                      else m.collisions
               in (False, m {collisions = cs})
            else (True, makeTried i m)

-- | @Attempt_@.
attempt_ :: Service -> Bool -> Int64 -> AddrMan -> AddrMan
attempt_ s countFailure time m = case findExact m s of
  Nothing -> m
  Just (i, ai) ->
    let ai1 = ai {lastTry = time}
        ai2
          | countFailure && ai1.lastCountAttempt < m.lastGood =
              ai1 {lastCountAttempt = time, attempts = ai1.attempts + 1}
          | otherwise = ai1
     in modifyInfo i (const ai2) m

-- | How many times the loops of 'select' may run before it gives up: the
-- nodes loop until they find an address, which they do with a probability
-- that tends to one; this bound is far beyond any run that has a chance to
-- happen.
selectFuel :: Int
selectFuel = 10000000

-- | @Select_@.
select_ :: Int64 -> Bool -> Set Net -> AddrMan -> (Maybe (Address, Int64), AddrMan)
select_ now newOnly networks m = case familyOf m of
  Bitcoin -> selectCore now newOnly networks m
  BitcoinCash -> selectBchn now newOnly m

selectCore :: Int64 -> Bool -> Set Net -> AddrMan -> (Maybe (Address, Int64), AddrMan)
selectCore now newOnly networks m0
  | Seq.null m0.randomOrder = (Nothing, m0)
  | newOnly && newC == 0 = (Nothing, m0)
  | newC + triedC == 0 = (Nothing, m0)
  | otherwise =
      let (searchTried, m1) =
            if
              | newOnly || triedC == 0 -> (False, m0)
              | newC == 0 -> (True, m0)
              | otherwise -> draw randBool m0
          table = if searchTried then m1.triedTable else m1.newTable
          count = if searchTried then triedBucketCount else newBucketCount
       in loop searchTried table count (1.0 :: Double) selectFuel m1
  where
    (newC, triedC)
      | Set.null networks = (m0.newCount, m0.triedCount)
      | otherwise =
          foldl'
            (\(a, b) n -> let (x, y) = Map.findWithDefault (0, 0) n m0.netCounts in (a + x, b + y))
            (0, 0)
            (Set.toList networks)
    matches m i =
      Set.null networks
        || maybe False (\ai -> getNetwork Bitcoin ai.address.service.addr `Set.member` networks) (info m i)
    loop searchTried table count factor fuel m
      | fuel <= 0 = (Nothing, m)
      | otherwise =
          let (b, m1) = draw (randRange (fromIntegral count)) m
              (p0, m2) = draw (randRange (fromIntegral bucketSize)) m1
              found =
                [ i
                | k <- [0 .. bucketSize - 1],
                  let p = (fromIntegral p0 + k) `mod` bucketSize,
                  Just i <- [IntMap.lookup (slot (fromIntegral b) p) table],
                  matches m2 i
                ]
           in case found of
                [] -> loop searchTried table count factor (fuel - 1) m2
                (i : _) -> case info m2 i of
                  Nothing -> (Nothing, m2)
                  Just ai ->
                    let (r, m3) = draw (randBits 30) m2
                     in if fromIntegral r < factor * getChance Bitcoin now ai * 1073741824
                          then (Just (ai.address, ai.lastTry), m3)
                          else loop searchTried table count (factor * 1.2) (fuel - 1) m3

selectBchn :: Int64 -> Bool -> AddrMan -> (Maybe (Address, Int64), AddrMan)
selectBchn now newOnly m0
  | Seq.null m0.randomOrder = (Nothing, m0)
  | newOnly && m0.newCount == 0 = (Nothing, m0)
  | otherwise =
      let (searchTried, m1) =
            if
              | newOnly || m0.triedCount <= 0 -> (False, m0)
              | m0.newCount == 0 -> (True, m0)
              | otherwise -> let (b, m') = draw randBool m0 in (not b, m')
       in if searchTried
            then loop m1.triedTable triedBucketCount 8 (1.0 :: Double) selectFuel m1
            else loop m1.newTable newBucketCount 10 1.0 selectFuel m1
  where
    loop table count logCount factor fuel m
      | fuel <= 0 = (Nothing, m)
      | otherwise =
          let (b0, m1) = draw (randRange (fromIntegral count)) m
              (p0, m2) = draw (randRange (fromIntegral bucketSize)) m1
           in walk table count logCount factor fuel (fromIntegral b0) (fromIntegral p0) m2
    walk table count logCount factor fuel b p m
      | fuel <= 0 = (Nothing, m)
      | otherwise = case IntMap.lookup (slot b p) table of
          Nothing ->
            let (db, m1) = draw (randBits logCount) m
                (dp, m2) = draw (randBits 6) m1
                b' = (b + fromIntegral db) `mod` count
                p' = (p + fromIntegral dp) `mod` bucketSize
             in walk table count logCount factor (fuel - 1) b' p' m2
          Just i -> case info m i of
            Nothing -> (Nothing, m)
            Just ai ->
              let (r, m1) = draw (randBits 30) m
               in if fromIntegral r < factor * getChance BitcoinCash now ai * 1073741824
                    then (Just (ai.address, ai.lastTry), m1)
                    else loop table count logCount (factor * 1.2) (fuel - 1) m1

-- | @GetAddr_@.
getAddr_ :: Int64 -> Int -> Int -> Maybe Net -> Bool -> AddrMan -> ([Address], AddrMan)
getAddr_ now maxAddresses maxPct network filtered m0 =
  go 0 [] 0 m0
  where
    total = Seq.length m0.randomOrder
    pct = case familyOf m0 of
      Bitcoin -> min maxPct 100
      BitcoinCash -> maxPct
    nodes0 = if maxPct /= 0 then pct * total `div` 100 else total
    nodes = if maxAddresses /= 0 then min nodes0 maxAddresses else nodes0
    go n acc got m
      | n >= total = (reverse acc, m)
      | got >= nodes = (reverse acc, m)
      | otherwise =
          let (r, m1) = draw (randRange (fromIntegral (total - n))) m
              m2 = swapRandom n (fromIntegral r + n) m1
           in case Seq.lookup n m2.randomOrder >>= info m2 of
                Nothing -> go (n + 1) acc got m2
                Just ai ->
                  let wrongNet = case network of
                        Just net -> getNetClass (familyOf m2) ai.address.service.addr /= net
                        Nothing -> False
                      bad = filtered && isTerrible (familyOf m2) now ai
                   in if wrongNet || bad
                        then go (n + 1) acc got m2
                        else go (n + 1) (ai.address : acc) (got + 1) m2

-- | @Connected_@.
connected_ :: Service -> Int64 -> AddrMan -> AddrMan
connected_ s time m = case findExact m s of
  Nothing -> m
  Just (i, ai)
    | time - ai.address.time > 20 * 60 ->
        let t = if familyOf m == BitcoinCash then fromIntegral (fromIntegral time :: Word32) else time
         in modifyInfo i (\x -> x {address = x.address {time = t}}) m
    | otherwise -> m

-- | @SetServices_@.
setServices_ :: Service -> Word64 -> AddrMan -> AddrMan
setServices_ s services m = case findExact m s of
  Nothing -> m
  Just (i, _) -> modifyInfo i (\x -> x {address = x.address {services}}) m

-- | @ResolveCollisions_@.
resolveCollisions_ :: Int64 -> AddrMan -> AddrMan
resolveCollisions_ now m0 = foldl' step m0 (Set.toAscList m0.collisions)
  where
    erase i m = m {collisions = Set.delete i m.collisions}
    step m i = case info m i of
      Nothing -> erase i m
      Just new
        | not (isValid (familyOf m) new.address.service.addr) -> erase i m
        | otherwise ->
            let kb = infoTriedBucket m new
                kp = infoPosition m False kb new
             in case IntMap.lookup (slot kb kp) m.triedTable >>= info m of
                  Nothing -> case familyOf m of
                    -- Bitcoin Core asserts that the place is taken
                    Bitcoin -> erase i m
                    BitcoinCash -> erase i (snd (good_ False now new.address.service m))
                  Just old
                    | now - old.lastSuccess < replacement -> erase i m
                    | now - old.lastTry < replacement ->
                        if now - old.lastTry > 60
                          then erase i (snd (good_ False now new.address.service m))
                          else m
                    | now - new.lastSuccess > testWindow ->
                        erase i (snd (good_ False now new.address.service m))
                    | otherwise -> m

-- | @SelectTriedCollision_@.
selectTriedCollision_ :: AddrMan -> (Maybe (Address, Int64), AddrMan)
selectTriedCollision_ m0
  | Set.null m0.collisions = (Nothing, m0)
  | otherwise =
      let (r, m1) = draw (randRange (fromIntegral (Set.size m0.collisions))) m0
          i = Set.elemAt (fromIntegral r) m1.collisions
       in case info m1 i of
            Nothing -> (Nothing, m1 {collisions = Set.delete i m1.collisions})
            Just new ->
              let kb = infoTriedBucket m1 new
                  kp = infoPosition m1 False kb new
               in case IntMap.lookup (slot kb kp) m1.triedTable >>= info m1 of
                    Nothing -> (Nothing, m1)
                    Just old -> (Just (old.address, old.lastTry), m1)

--------------------------------------------------------------------------------
-- Consistency
--------------------------------------------------------------------------------

-- | The consistency check of the manager (@CheckAddrman@ of Bitcoin Core,
-- @Check_@ of Bitcoin Cash Node): 0 when every index agrees with the
-- tables, or the negative code of the first disagreement, as the nodes
-- number them. The codes about the counts of networks (-20 and -21) are of
-- Bitcoin Core only.
checkAddrMan :: AddrMan -> Int
checkAddrMan m = either id (const 0) $ do
  let total = Seq.length m.randomOrder
  when' (total /= m.triedCount + m.newCount) (-7)
  (setTried, mapNew, local) <- foldlM' entryCheck (Set.empty, IntMap.empty, Map.empty) (IntMap.toList m.infos)
  when' (Set.size setTried /= m.triedCount) (-9)
  when' (IntMap.size mapNew /= m.newCount) (-10)
  setTried' <- foldlM' triedCheck setTried (IntMap.toAscList m.triedTable)
  mapNew' <- foldlM' newCheck mapNew (IntMap.toAscList m.newTable)
  when' (not (Set.null setTried')) (-13)
  when' (not (IntMap.null mapNew')) (-15)
  when' (B.all (== 0) m.key) (-16)
  case familyOf m of
    Bitcoin -> do
      when' (Map.size m.netCounts < Map.size local) (-20)
      mapM_
        (\(n, c) -> when' (Map.findWithDefault (0, 0) n local /= c) (-21))
        (Map.toList m.netCounts)
    BitcoinCash -> return ()
  where
    when' c code = if c then Left code else Right ()
    foldlM' f z xs = foldl (\acc x -> acc >>= \a -> f a x) (Right z) xs
    entryCheck (st, mn, local) (n, ai) = do
      (st', mn', local') <-
        if ai.inTried
          then do
            when' (ai.lastSuccess == 0) (-1)
            when' (ai.refCount /= 0) (-2)
            return (Set.insert n st, mn, Map.alter (Just . addTried 1 . fromMaybe (0, 0)) (infoNet m ai) local)
          else do
            when' (ai.refCount < 0 || ai.refCount > newBucketsPerAddress) (-3)
            when' (ai.refCount == 0) (-4)
            return
              ( st,
                IntMap.insert n ai.refCount mn,
                Map.alter (Just . addNew 1 . fromMaybe (0, 0)) (infoNet m ai) local
              )
      when' (Map.lookup (indexKey (familyOf m) ai.address.service) m.index /= Just n) (-5)
      when'
        ( ai.randomPos < 0
            || ai.randomPos >= Seq.length m.randomOrder
            || Seq.lookup ai.randomPos m.randomOrder /= Just n
        )
        (-14)
      when' (ai.lastTry < 0) (-6)
      when' (ai.lastSuccess < 0) (-8)
      return (st', mn', local')
    triedCheck st (s, i) = do
      let (b, p) = s `divMod` bucketSize
      when' (not (Set.member i st)) (-11)
      case info m i of
        Nothing -> Left (-17)
        Just ai -> do
          when' (infoTriedBucket m ai /= b) (-17)
          when' (infoPosition m False b ai /= p) (-18)
      return (Set.delete i st)
    newCheck mn (s, i) = do
      let (b, p) = s `divMod` bucketSize
      when' (not (IntMap.member i mn)) (-12)
      case info m i of
        Nothing -> Left (-19)
        Just ai -> when' (infoPosition m True b ai /= p) (-19)
      return (IntMap.update (\c -> if c - 1 == 0 then Nothing else Just (c - 1)) i mn)

-- | @Check@: one time in 'checkRatio' (a random draw), run the check, and
-- keep the code of a failure.
check :: AddrMan -> AddrMan
check m
  | familyOf m /= Bitcoin || m.params.checkRatio <= 0 = m
  | otherwise =
      let (r, m1) = draw (randRange (fromIntegral m.params.checkRatio)) m
       in if r >= 1
            then m1
            else case checkAddrMan m1 of
              0 -> m1
              code -> m1 {checkFailure = Just (fromMaybe code m1.checkFailure)}

-- | An operation between two checks, as the public methods of the node run.
checked :: (AddrMan -> (a, AddrMan)) -> AddrMan -> (a, AddrMan)
checked f m = let (r, m') = f (check m) in (r, check m')

--------------------------------------------------------------------------------
-- Public operations
--------------------------------------------------------------------------------

-- | Add addresses that a peer announced (@AddrMan::Add@). @source@ is the
-- address of that peer, @penalty@ seconds to take from the time of each
-- address (none when a peer announces itself), @now@ the current time.
-- Unroutable addresses are dropped. A known address gets the services
-- announced, a newer time now and then, and with a decreasing chance one
-- more place in the new table.
--
-- Returns whether any address was added: for Bitcoin Core, whether one got
-- a new place in a bucket; for Bitcoin Cash Node, whether one was not known
-- before.
add :: Int64 -> [Address] -> NetAddr -> Int64 -> AddrMan -> (Bool, AddrMan)
add now addrs src penalty = checked $ \m0 ->
  let step (anyAdded, m) a = let (r, m') = addSingle now src penalty m a in (anyAdded || r, m')
   in foldl' step (False, m0) addrs

-- | A connection to the address succeeded (@AddrMan::Good@), at @time@: it
-- moves to the tried table, unless another address has its place there; in
-- that case it is kept as a collision for 'selectTriedCollision' and
-- 'resolveCollisions' (test before evict). Returns whether it moved. The
-- time the address was last seen is left alone, so as not to tell peers
-- whom the node is connected to.
good :: Int64 -> Service -> AddrMan -> (Bool, AddrMan)
good time s = checked (good_ True time s)

-- | A connection to the address was attempted (@AddrMan::Attempt@), at
-- @time@. With @countFailure@, it counts as a failure, once for each
-- success of any address since the last one counted.
attempt :: Int64 -> Service -> Bool -> AddrMan -> AddrMan
attempt time s countFailure = snd . checked (\m -> ((), attempt_ s countFailure time m))

-- | The node was connected to the address until @time@
-- (@AddrMan::Connected@): its time is brought forward if it is more than
-- twenty minutes old. The nodes call it on disconnection, so as not to
-- tell peers whom they are connected to now.
connected :: Int64 -> Service -> AddrMan -> AddrMan
connected time s = snd . checked (\m -> ((), connected_ s time m))

-- | The services that the peer at the address announced itself
-- (@AddrMan::SetServices@), which replace those that others announced.
setServices :: Service -> Word64 -> AddrMan -> AddrMan
setServices s services = snd . checked (\m -> ((), setServices_ s services m))

-- | Choose an address to connect to (@AddrMan::Select@), with the time of
-- its last try. With @newOnly@ only from the new table. With networks (an
-- empty set for all; Bitcoin Core only, Bitcoin Cash Node ignores it) only
-- addresses of those networks. 'Nothing' when there is none.
select :: Int64 -> Bool -> Set Net -> AddrMan -> (Maybe (Address, Int64), AddrMan)
select now newOnly networks = checked (select_ now newOnly networks)

-- | A tried address that another address would push out, chosen at random
-- among the collisions, with the time of its last try
-- (@AddrMan::SelectTriedCollision@): the node makes a feeler connection to
-- it, to see whether it still works.
selectTriedCollision :: AddrMan -> (Maybe (Address, Int64), AddrMan)
selectTriedCollision = checked selectTriedCollision_

-- | Settle the collisions whose test is over (@AddrMan::ResolveCollisions@):
-- an old address that connected in the last four hours keeps its place; one
-- that was tried and failed in the last four hours (and more than a minute
-- ago) gives it up; and when the test did not happen within forty minutes,
-- the new address takes the place anyway.
resolveCollisions :: Int64 -> AddrMan -> AddrMan
resolveCollisions now = snd . checked (\m -> ((), resolveCollisions_ now m))

-- | Addresses for a @getaddr@ answer (@AddrMan::GetAddr@): at most
-- @maxPct@ percent of all (0 for no limit) and at most @maxAddresses@ (0
-- for no limit), chosen at random; with @network@ (Bitcoin Core only) only
-- those of its class; with @filtered@ (Bitcoin Core only; Bitcoin Cash Node
-- always filters) not the terrible ones. The nodes answer a peer with
-- 1000 and 23 percent. The random order is part of the state.
getAddr :: Int64 -> Int -> Int -> Maybe Net -> Bool -> AddrMan -> ([Address], AddrMan)
getAddr now maxAddresses maxPct network filtered =
  checked (getAddr_ now maxAddresses maxPct network filtered)

-- | How many addresses the manager holds (@AddrMan::Size@): of one network
-- or all, in the new table, the tried table or both. The count of a
-- network is of Bitcoin Core only. The node runs its checks here too, so
-- this returns the state.
size :: Maybe Net -> Maybe Bool -> AddrMan -> (Int, AddrMan)
size net inNew = checked $ \m -> case net of
  Nothing -> case inNew of
    Just True -> (m.newCount, m)
    Just False -> (m.triedCount, m)
    Nothing -> (Seq.length m.randomOrder, m)
  Just n -> case Map.lookup n m.netCounts of
    Nothing -> (0, m)
    Just (c1, c2) -> case inNew of
      Just True -> (c1, m)
      Just False -> (c2, m)
      Nothing -> (c1 + c2, m)

-- | What the manager knows of an address (@Find@), without the checks of
-- a public operation: for Bitcoin Core the entry of the address and port,
-- for Bitcoin Cash Node the entry of the address, whatever its port.
findInfo :: Service -> AddrMan -> Maybe AddrInfo
findInfo s m = snd <$> find m s

-- | Where an address is (@AddrMan::FindAddressEntry@, for tests): for a new
-- address, the bucket and place of its first source.
findAddressEntry :: Service -> AddrMan -> (Maybe AddressPosition, AddrMan)
findAddressEntry s = checked $ \m -> case find m s of
  Nothing -> (Nothing, m)
  Just (_, ai)
    | ai.inTried ->
        let b = infoTriedBucket m ai
         in (Just (AddressPosition True 1 b (infoPosition m False b ai)), m)
    | otherwise ->
        let b = infoNewBucket m ai ai.source
         in (Just (AddressPosition False ai.refCount b (infoPosition m True b ai)), m)

-- | Every place of a table and its address (@AddrMan::GetEntries@, which
-- the RPC @getrawaddrman@ of Bitcoin Core shows), bucket by bucket: an
-- address that is in several new buckets comes once for each.
getEntries :: Bool -> AddrMan -> ([(AddrInfo, AddressPosition)], AddrMan)
getEntries fromTried = checked $ \m ->
  let table = if fromTried then m.triedTable else m.newTable
      entries =
        [ (ai, AddressPosition fromTried (if fromTried then 1 else ai.refCount) b p)
        | (s, i) <- IntMap.toAscList table,
          let (b, p) = s `divMod` bucketSize,
          Just ai <- [info m i]
        ]
   in (entries, m)
