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
-- Module      : Haskoin.Network.AddrMan.Outbound
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Which outbound connection a node opens next, and with which address: the
-- decisions of @CConnman::ThreadOpenConnections@ (@net.cpp@ of Bitcoin Core
-- 32.1 and Bitcoin Cash Node 29.2.0) without the sockets, the threads and
-- the sleeps, together with the answer cache of @getaddr@ and the timing of
-- the DNS seeds.
--
-- The address manager makes it hard for an attacker to fill the address
-- book; this logic makes it hard for him to get the connections, which is
-- what an eclipse attack needs. A node keeps eight full-relay outbound
-- connections and (Bitcoin Core) two that relay blocks only, which reveal
-- less about the node and so are harder to find and target; it connects to
-- at most one address of each group, so that one range or one autonomous
-- system cannot hold several of its slots; it keeps the addresses of its
-- block-relay-only peers on disk (@anchors.dat@) and reconnects to them
-- first after a restart; it opens short /feeler/ connections every two
-- minutes or so to test addresses of the new table, and the tried addresses
-- that a collision would evict; when its tip has gone stale it tries one
-- more full-relay peer; it opens a block-relay-only peer now and then just
-- to hear about new blocks; and it tries to keep one peer on each network
-- it can reach. Bitcoin Cash Node has the full-relay slots, the feelers and
-- the extra peer of a stale tip only.
--
-- 'nextConnection' is one turn of the loop of the node: it takes the
-- connections there are, the address manager and the time, and returns
-- what to do. The caller opens the connection, tells the address manager
-- how it went ('Haskoin.Network.AddrMan.attempt', 'Haskoin.Network.AddrMan.good'),
-- and calls again: the node waits half a second between turns. Left to the
-- caller, as it involves names or sockets rather than decisions: the
-- connections of @-connect@, @-addnode@ and @-seednode@, the @addrfetch@
-- connections, the resolution of names, bans, and the eviction of inbound
-- and extra outbound peers (@node\/eviction.cpp@ and @net_processing.cpp@).
module Haskoin.Network.AddrMan.Outbound
  ( -- * Connections
    Micros,
    ConnectionType (..),
    Peer (..),

    -- * Configuration and state
    OutboundConfig (..),
    defaultOutboundConfig,
    OutboundState (..),
    newOutboundState,

    -- * The decision
    Decision (..),
    nextConnection,

    -- * Pieces of the decision
    outboundCounts,
    outboundGroups,
    desirableServiceFlags,
    hasAllDesirableServiceFlags,
    mayHaveUsefulAddressDB,
    reachableEmptyNetworks,
    fixedSeedAddresses,

    -- * The getaddr cache
    AddrResponseCache,
    emptyAddrResponseCache,
    getAddresses,

    -- * DNS seeds
    DnsSeedPlan (..),
    dnsSeedPlan,
    dnsSeedAddresses,
    dnsSeedSource,

    -- * Delays
    randExpDuration,

    -- * Constants
    maxOutboundFullRelayConnections,
    maxBlockRelayOnlyConnections,
    feelerInterval,
    extraBlockRelayOnlyPeerInterval,
    extraNetworkPeerInterval,
    feelerSleepWindow,
    seedOutboundConnectionThreshold,
    maxAddrToSend,
    maxPctAddrToSend,
    nodeNetwork,
    nodeWitness,
    nodeNetworkLimited,
    nodeP2PV2,
  )
where

import Control.DeepSeq (NFData)
import Data.Bits (complement, shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString.Char8 qualified as C
import Data.Int (Int64)
import Data.List (find)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Word (Word16, Word64)
import GHC.Generics (Generic)
import Haskoin.Network.AddrMan.Address
import Haskoin.Network.AddrMan.Asmap (Asmap)
import Haskoin.Network.AddrMan.Internal
  ( AddrMan (netCounts, newCount, params, triedCount),
    Params (asmap, family),
    add,
    getAddr,
    good,
    resolveCollisions,
    select,
    selectTriedCollision,
  )
import Haskoin.Network.AddrMan.NetGroup (getGroup)
import Haskoin.Network.AddrMan.Random
import Haskoin.Network.Data (ChainFamily (..))
import Numeric (showHex)

-- | Microseconds since 1970.
type Micros = Int64

-- | The service bit of a full node (@NODE_NETWORK@).
nodeNetwork :: Word64
nodeNetwork = 1

-- | The service bit of segregated witness (@NODE_WITNESS@).
nodeWitness :: Word64
nodeWitness = 8

-- | The service bit of a node that keeps recent blocks only
-- (@NODE_NETWORK_LIMITED@).
nodeNetworkLimited :: Word64
nodeNetworkLimited = 1024

-- | The service bit of BIP 324 (@NODE_P2P_V2@).
nodeP2PV2 :: Word64
nodeP2PV2 = 2048

-- | Full-relay outbound connections (@MAX_OUTBOUND_FULL_RELAY_CONNECTIONS@,
-- @MAX_OUTBOUND_CONNECTIONS@): 8 in both nodes.
maxOutboundFullRelayConnections :: Int
maxOutboundFullRelayConnections = 8

-- | Block-relay-only outbound connections (@MAX_BLOCK_RELAY_ONLY_CONNECTIONS@):
-- 2 in Bitcoin Core, 0 in Bitcoin Cash Node, which does not have them.
maxBlockRelayOnlyConnections :: ChainFamily -> Int
maxBlockRelayOnlyConnections Bitcoin = 2
maxBlockRelayOnlyConnections BitcoinCash = 0

-- | The mean time between feelers (@FEELER_INTERVAL@): 2 minutes.
feelerInterval :: Micros
feelerInterval = 120 * 1000000

-- | The mean time between extra block-relay-only peers
-- (@EXTRA_BLOCK_RELAY_ONLY_PEER_INTERVAL@, Bitcoin Core): 5 minutes.
extraBlockRelayOnlyPeerInterval :: Micros
extraBlockRelayOnlyPeerInterval = 300 * 1000000

-- | The mean time between peers of another network
-- (@EXTRA_NETWORK_PEER_INTERVAL@, Bitcoin Core): 5 minutes.
extraNetworkPeerInterval :: Micros
extraNetworkPeerInterval = 300 * 1000000

-- | The longest random wait before a feeler (@FEELER_SLEEP_WINDOW@): 1
-- second.
feelerSleepWindow :: Micros
feelerSleepWindow = 1000000

-- | Full-relay peers after which the seeds are no longer needed
-- (@SEED_OUTBOUND_CONNECTION_THRESHOLD@): 2.
seedOutboundConnectionThreshold :: Int
seedOutboundConnectionThreshold = 2

-- | The most addresses of a @getaddr@ answer (@MAX_ADDR_TO_SEND@): 1000.
maxAddrToSend :: Int
maxAddrToSend = 1000

-- | The share of the address manager in a @getaddr@ answer
-- (@MAX_PCT_ADDR_TO_SEND@): 23 percent.
maxPctAddrToSend :: Int
maxPctAddrToSend = 23

-- | Why a connection exists (@ConnectionType@).
data ConnectionType
  = -- | the peer connected to the node
    Inbound
  | -- | an outbound connection that relays everything
    OutboundFullRelay
  | -- | an outbound connection that relays blocks only (Bitcoin Core)
    BlockRelay
  | -- | a connection that the user asked for (@-connect@, @-addnode@)
    Manual
  | -- | a short connection to test an address
    Feeler
  | -- | a short connection to ask for addresses
    AddrFetch
  | -- | a short connection to send one transaction (Bitcoin Core)
    PrivateBroadcast
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | A connection the node has (@CNode@), as far as the choice of the next
-- one cares.
data Peer = Peer
  { address :: !Service,
    connectionType :: !ConnectionType,
    -- | whether the version handshake is done (@fSuccessfullyConnected@)
    successfullyConnected :: !Bool,
    -- | whether it is being disconnected (@fDisconnect@)
    disconnecting :: !Bool
  }
  deriving (Eq, Show, Generic, NFData)

-- | What the node is configured with.
data OutboundConfig = OutboundConfig
  { family :: !ChainFamily,
    -- | full-relay outbound slots: 'maxOutboundFullRelayConnections', or
    -- fewer with a low @-maxconnections@
    maxOutboundFullRelay :: !Int,
    -- | block-relay-only slots
    maxOutboundBlockRelay :: !Int,
    -- | all automatic connections (@m_max_automatic_connections@ of Bitcoin
    -- Core, @nMaxConnections@ of Bitcoin Cash Node), for the rule that
    -- counts failures
    maxAutomaticConnections :: !Int,
    -- | the networks the node can reach (@g_reachable_nets@, @IsReachable@)
    reachable :: !(Set Net),
    -- | the local addresses of the node (@IsLocal@ of @net.cpp@)
    localAddresses :: !(Set NetAddr),
    -- | the addresses of @-addnode@ (@AddedNodesContain@, Bitcoin Core)
    addedNodes :: !(Set Service),
    -- | whether @-addnode@ gave any node
    haveAddedNodes :: !Bool,
    -- | the port of the network (Bitcoin Cash Node prefers it)
    defaultPort :: !Word16,
    -- | @-dnsseed@
    dnsSeed :: !Bool,
    -- | @-fixedseeds@ (Bitcoin Core; Bitcoin Cash Node always has them)
    fixedSeeds :: !Bool,
    -- | whether @-seednode@ gave any node
    useSeedNodes :: !Bool,
    -- | the fixed seeds of the network
    seeds :: ![Service],
    -- | whether the tip is less than 144 blocks old (Bitcoin Core) or the
    -- initial download is over (Bitcoin Cash Node): then a peer that keeps
    -- recent blocks only is good enough
    nearTip :: !Bool
  }
  deriving (Eq, Show, Generic, NFData)

-- | The configuration of a node of the family with no options: every
-- network reachable but CJDNS (which needs @-cjdnsreachable@), no local
-- address, no seeds.
defaultOutboundConfig :: ChainFamily -> Word16 -> OutboundConfig
defaultOutboundConfig fam port =
  OutboundConfig
    { family = fam,
      maxOutboundFullRelay = maxOutboundFullRelayConnections,
      maxOutboundBlockRelay = maxBlockRelayOnlyConnections fam,
      maxAutomaticConnections = 125,
      reachable = Set.fromList [NetIPv4, NetIPv6, NetOnion, NetI2P],
      localAddresses = Set.empty,
      addedNodes = Set.empty,
      haveAddedNodes = False,
      defaultPort = port,
      dnsSeed = True,
      fixedSeeds = True,
      useSeedNodes = False,
      seeds = [],
      nearTip = False
    }

-- | What the loop keeps between turns: its timers, the anchors not yet
-- tried, its flags, and its own generator (the node gives the thread a
-- @FastRandomContext@ of its own).
data OutboundState = OutboundState
  { start :: !Micros,
    nextFeeler :: !Micros,
    nextExtraBlockRelay :: !Micros,
    nextExtraNetworkPeer :: !Micros,
    -- | the addresses of @anchors.dat@ not yet tried, the next one last
    anchors :: ![Address],
    -- | whether the fixed seeds may still be added
    addFixedSeeds :: !Bool,
    -- | the tip is stale: try one more full-relay peer
    -- (@SetTryNewOutboundPeer@, which net_processing sets)
    tryNewOutboundPeer :: !Bool,
    -- | extra block-relay-only peers are on (@StartExtraBlockRelayPeers@,
    -- which net_processing sets once the initial download is over)
    startExtraBlockRelayPeers :: !Bool,
    gen :: !Gen
  }
  deriving (Show, Generic, NFData)

-- | The delay of an exponential distribution of mean @mean@, as each node
-- draws it: @rand_exp_duration@ of Bitcoin Core (a 64-bit draw) and
-- @PoissonNextSend@ of Bitcoin Cash Node (a 48-bit draw).
randExpDuration :: Micros -> Gen -> (Micros, Gen)
randExpDuration mean g = case genFamily g of
  Bitcoin ->
    let (u, g') = rand64 g
        x = fromIntegral (u `shiftR` 11) * (-(2 ** (-53))) :: Double
        unscaled = negate (log1p x)
     in (truncate (unscaled * fromIntegral mean + 0.5), g')
  BitcoinCash ->
    let (u, g') = randRange (1 `shiftL` 48) g
        x = fromIntegral u * (-0.0000000000000035527136788) :: Double
     in (truncate (log1p x * fromIntegral mean * (-1.0) + 0.5), g')
  where
    log1p y = log (1 + y)

-- | The state of the loop when the node starts (the top of
-- @ThreadOpenConnections@), with the anchors read from @anchors.dat@
-- (at most two; Bitcoin Cash Node has none) and a generator from real
-- entropy.
newOutboundState :: Micros -> [Address] -> Gen -> OutboundState
newOutboundState now anchors g0 =
  let (f, g1) = randExpDuration feelerInterval g0
      (b, g2) = randExpDuration extraBlockRelayOnlyPeerInterval g1
      (n, g3) = randExpDuration extraNetworkPeerInterval g2
   in OutboundState
        { start = now,
          nextFeeler = now + f,
          nextExtraBlockRelay = now + b,
          nextExtraNetworkPeer = now + n,
          anchors = take 2 anchors,
          addFixedSeeds = True,
          tryNewOutboundPeer = False,
          startExtraBlockRelayPeers = False,
          gen = g3
        }

-- | What to do on this turn.
data Decision
  = -- | open a connection (@OpenNetworkConnection@)
    Open
      { address :: !Address,
        connectionType :: !ConnectionType,
        -- | whether a failure counts against the address
        -- ('Haskoin.Network.AddrMan.attempt'): only when the node has
        -- peers of at least two groups, so that a node that is offline does
        -- not mark all its addresses as failed
        countFailure :: !Bool,
        -- | wait this long first (a feeler waits a random time, so that
        -- nodes do not act in step)
        delay :: !Micros,
        -- | whether it is an anchor from @anchors.dat@
        isAnchor :: !Bool,
        -- | the network a network-specific connection is for
        preferredNet :: !(Maybe Net)
      }
  | -- | no connection this turn: try again later (the node waits half a
    -- second)
    Wait
  deriving (Eq, Show, Generic, NFData)

-- | How many full-relay and block-relay-only outbound connections there
-- are, counting those not yet through the handshake, as the loop counts
-- them.
outboundCounts :: [Peer] -> (Int, Int)
outboundCounts ps =
  ( length [() | p <- ps, p.connectionType == OutboundFullRelay],
    length [() | p <- ps, p.connectionType == BlockRelay]
  )

-- | The groups of the outbound peers that the diversity rule counts, and
-- the number of Tor, I2P and CJDNS peers. Bitcoin Core counts manual,
-- full-relay and block-relay-only peers, and does not group the peers of
-- privacy networks, whose groups mean nothing; Bitcoin Cash Node counts
-- full-relay, block-relay-only, feeler and @addrfetch@ peers, all grouped.
outboundGroups :: OutboundConfig -> Maybe Asmap -> [Peer] -> (Set ByteString, Int)
outboundGroups cfg asmap ps = foldl step (Set.empty, 0) ps
  where
    step :: (Set ByteString, Int) -> Peer -> (Set ByteString, Int)
    step (gs, privacy) p = case cfg.family of
      Bitcoin
        | p.connectionType `elem` [Manual, OutboundFullRelay, BlockRelay] ->
            if isTor p.address.addr || isI2P p.address.addr || isCJDNS p.address.addr
              then (gs, privacy + 1)
              else (Set.insert (getGroup cfg.family asmap p.address.addr) gs, privacy)
        | otherwise -> (gs, privacy)
      BitcoinCash
        | p.connectionType `elem` [OutboundFullRelay, BlockRelay, AddrFetch, Feeler] ->
            (Set.insert (getGroup cfg.family asmap p.address.addr) gs, privacy)
        | otherwise -> (gs, privacy)

-- | The services a peer must offer to be worth a full outbound slot
-- (@GetDesirableServiceFlags@): a full node, or near the tip one that keeps
-- recent blocks; Bitcoin Core also wants segregated witness.
desirableServiceFlags :: ChainFamily -> Bool -> Word64 -> Word64
desirableServiceFlags fam nearTip services =
  let limited = services .&. nodeNetworkLimited /= 0 && nearTip
   in case fam of
        Bitcoin -> if limited then nodeNetworkLimited .|. nodeWitness else nodeNetwork .|. nodeWitness
        BitcoinCash -> if limited then nodeNetworkLimited else nodeNetwork

-- | Whether a peer offers all the desirable services
-- (@HasAllDesirableServiceFlags@).
hasAllDesirableServiceFlags :: ChainFamily -> Bool -> Word64 -> Bool
hasAllDesirableServiceFlags fam nearTip services =
  desirableServiceFlags fam nearTip services .&. complement services == 0

-- | Whether a peer may keep a useful address book, which is all a feeler
-- asks (@MayHaveUsefulAddressDB@): a full node, or one with recent blocks.
mayHaveUsefulAddressDB :: Word64 -> Bool
mayHaveUsefulAddressDB s = s .&. nodeNetwork /= 0 || s .&. nodeNetworkLimited /= 0

-- | The reachable networks of which the address manager has no address
-- (@GetReachableEmptyNetworks@, Bitcoin Core): the fixed seeds are added
-- for these.
reachableEmptyNetworks :: OutboundConfig -> AddrMan -> Set Net
reachableEmptyNetworks cfg m =
  Set.filter
    (\n -> n /= NetUnroutable && n /= NetInternal && fromMaybe (0, 0) (Map.lookup n m.netCounts) == (0, 0))
    cfg.reachable

-- | The fixed seeds as addresses for the address manager (@ConvertSeeds@ of
-- Bitcoin Core, @convertSeed6@ of Bitcoin Cash Node): each seen at a random
-- time one to two weeks ago, with the services that seeds are assumed to
-- have.
fixedSeedAddresses :: ChainFamily -> Int64 -> [Service] -> Gen -> ([Address], Gen)
fixedSeedAddresses fam now ss g0 =
  let (rev, g) = foldl step ([], g0) ss in (reverse rev, g)
  where
    week = 7 * 24 * 3600
    services = case fam of
      Bitcoin -> nodeNetwork .|. nodeWitness .|. nodeP2PV2
      BitcoinCash -> nodeNetwork
    step (acc, g) s =
      let (r, g') = randRange (fromIntegral week) g
       in (Address s (now - week - fromIntegral r) services : acc, g')

-- | One turn of @ThreadOpenConnections@: the fixed seeds if it is their
-- time, then the type of the next connection and its address. @now@ is the
-- time in microseconds. Returns the decision, the new state of the loop
-- and the address manager (which the turn changes: it draws random numbers,
-- resolves collisions, adds the fixed seeds, and may mark an address good).
nextConnection :: OutboundConfig -> Micros -> [Peer] -> OutboundState -> AddrMan -> (Decision, OutboundState, AddrMan)
nextConnection cfg now peers st0 m0 =
  let (st1, m1) = maybeAddFixedSeeds cfg now st0 m0
   in case cfg.family of
        Bitcoin -> chooseCore cfg now peers st1 m1
        BitcoinCash -> chooseBchn cfg now peers st1 m1

maybeAddFixedSeeds :: OutboundConfig -> Micros -> OutboundState -> AddrMan -> (OutboundState, AddrMan)
maybeAddFixedSeeds cfg now st m = case cfg.family of
  Bitcoin ->
    let empties = reachableEmptyNetworks cfg m
        due =
          now > st.start + 60 * 1000000
            || (not cfg.dnsSeed && not cfg.useSeedNodes && not cfg.haveAddedNodes)
     in if st.addFixedSeeds && cfg.fixedSeeds && not (Set.null empties) && due
          then
            let (as, g') = fixedSeedAddresses Bitcoin nowS cfg.seeds st.gen
                as' = [a | a <- as, getNetwork Bitcoin a.service.addr `Set.member` empties]
                (_, m') = addSeeds as' m
             in (st {addFixedSeeds = False, gen = g'}, m')
          else (st, m)
  BitcoinCash ->
    if st.addFixedSeeds && totalOf m == 0 && now - st.start > 60 * 1000000
      then
        let (as, g') = fixedSeedAddresses BitcoinCash nowS cfg.seeds st.gen
            (_, m') = addSeeds as m
         in (st {addFixedSeeds = False, gen = g'}, m')
      else (st, m)
  where
    nowS = now `div` 1000000
    -- 'internalAddr' refuses only the empty name, and this one is a literal
    source =
      fromMaybe (error "Haskoin.Network.AddrMan.Outbound: no internal address for \"fixedseeds\"") $
        internalAddr (C.pack "fixedseeds")
    addSeeds as = addAddresses nowS as source

addAddresses :: Int64 -> [Address] -> NetAddr -> AddrMan -> (Bool, AddrMan)
addAddresses now as src = add now as src 0

totalOf :: AddrMan -> Int
totalOf m = m.newCount + m.triedCount

-- | The type of the next connection, as the node decides it.
data Pick = Pick
  { connectionType :: !ConnectionType,
    anchor :: !Bool,
    feeler :: !Bool,
    preferred :: !(Maybe Net)
  }

chooseCore :: OutboundConfig -> Micros -> [Peer] -> OutboundState -> AddrMan -> (Decision, OutboundState, AddrMan)
chooseCore cfg now peers st m0 =
  case pick of
    (Nothing, st') -> (Wait, st', m0)
    (Just p, st') ->
      let m1 = resolveCollisions nowS m0
          (found, st'', m2) = searchCore cfg nowS peers groups p st' m1 0
       in case found of
            Nothing -> (Wait, st'', m2)
            Just a ->
              let (delay, g') =
                    if p.feeler
                      then let (r, g) = randRange (fromIntegral feelerSleepWindow) st''.gen in (fromIntegral r, g)
                      else (0, st''.gen)
                  countFailure = Set.size groups + privacy >= min (cfg.maxAutomaticConnections - 1) 2
               in ( Open
                      { address = a,
                        connectionType = p.connectionType,
                        countFailure,
                        delay,
                        isAnchor = p.anchor,
                        preferredNet = p.preferred
                      },
                    st'' {gen = g'},
                    m2
                  )
  where
    nowS = now `div` 1000000
    (full, block) = outboundCounts peers
    (groups, privacy) = outboundGroups cfg m0.params.asmap peers
    -- m_network_conn_counts: manual and full-relay connections by network
    netConns =
      Map.fromListWith
        (+)
        [ (getNetwork Bitcoin p.address.addr, 1 :: Int)
        | p <- peers,
          p.connectionType `elem` [Manual, OutboundFullRelay]
        ]
    plain ct = (Just (Pick ct False False Nothing), st)
    pick
      | not (null st.anchors) && block < cfg.maxOutboundBlockRelay = (Just (Pick BlockRelay True False Nothing), st)
      | full < cfg.maxOutboundFullRelay = plain OutboundFullRelay
      | block < cfg.maxOutboundBlockRelay = plain BlockRelay
      | st.tryNewOutboundPeer = plain OutboundFullRelay
      | now > st.nextExtraBlockRelay && st.startExtraBlockRelayPeers =
          let (d, g') = randExpDuration extraBlockRelayOnlyPeerInterval st.gen
           in (Just (Pick BlockRelay False False Nothing), st {nextExtraBlockRelay = now + d, gen = g'})
      | now > st.nextFeeler =
          let (d, g') = randExpDuration feelerInterval st.gen
           in (Just (Pick Feeler False True Nothing), st {nextFeeler = now + d, gen = g'})
      | full == cfg.maxOutboundFullRelay
          && cfg.maxOutboundFullRelay == maxOutboundFullRelayConnections
          && now > st.nextExtraNetworkPeer =
          -- MaybePickPreferredNetwork: the networks in a random order, the
          -- first reachable one with addresses and no connection
          let (nets, g1) = shuffle [NetIPv4, NetIPv6, NetOnion, NetI2P, NetCJDNS] st.gen
              ok n =
                n `Set.member` cfg.reachable
                  && Map.findWithDefault 0 n netConns == 0
                  && fromMaybe (0, 0) (Map.lookup n m0.netCounts) /= (0, 0)
           in case find ok nets of
                Just n ->
                  let (d, g2) = randExpDuration extraNetworkPeerInterval g1
                   in ( Just (Pick OutboundFullRelay False False (Just n)),
                        st {nextExtraNetworkPeer = now + d, gen = g2}
                      )
                Nothing -> (Nothing, st {gen = g1})
      | otherwise = (Nothing, st)

-- | @std::shuffle@ with a @FastRandomContext@ is not reproduced draw for
-- draw (the C++ library decides how it draws); this is a Fisher-Yates
-- shuffle with 'randRange', which gives every order the same chance, as
-- the node's does.
shuffle :: [a] -> Gen -> ([a], Gen)
shuffle xs0 g0 = go xs0 [] g0
  where
    go [] acc g = (acc, g)
    go xs acc g =
      let (r, g') = randRange (fromIntegral (length xs)) g
          (before, rest) = splitAt (fromIntegral r) xs
       in case rest of
            (x : after) -> go (before <> after) (x : acc) g'
            [] -> (acc <> xs, g')

-- | The inner loop of the node: up to 100 addresses from the manager.
searchCore ::
  OutboundConfig ->
  Int64 ->
  [Peer] ->
  Set ByteString ->
  Pick ->
  OutboundState ->
  AddrMan ->
  Int ->
  (Maybe Address, OutboundState, AddrMan)
searchCore cfg now peers groups p st m tries
  | p.anchor, (a : rest) <- reverse st.anchors =
      let st' = st {anchors = reverse rest}
       in if not (isValid Bitcoin a.service.addr)
            || a.service.addr `Set.member` cfg.localAddresses
            || not (reachableAddr a)
            || not (hasAllDesirableServiceFlags Bitcoin cfg.nearTip a.services)
            || getGroup Bitcoin m.params.asmap a.service.addr `Set.member` groups
            then searchCore cfg now peers groups p st' m tries
            else (Just a, st', m)
  | tries + 1 > 100 = (Nothing, st, m)
  | otherwise =
      let tries' = tries + 1
          (sel, m') =
            if p.feeler
              then case selectTriedCollision m of
                (Nothing, m1) -> select now True cfg.reachable m1
                (Just (a, lt), m1)
                  | any (\q -> q.address.addr == a.service.addr) peers ->
                      -- already connected: mark it good rather than test it
                      let m2 = snd (good now a.service m1)
                       in select now True cfg.reachable m2
                  | otherwise -> (Just (a, lt), m1)
              else select now False (maybe cfg.reachable Set.singleton p.preferred) m
          next = searchCore cfg now peers groups p st m' tries'
       in case sel of
            Nothing -> (Nothing, st, m')
            Just (a, lastTry)
              | not p.feeler && getGroup Bitcoin m'.params.asmap a.service.addr `Set.member` groups -> next
              | not (isValid Bitcoin a.service.addr) || a.service.addr `Set.member` cfg.localAddresses ->
                  (Nothing, st, m')
              | not (reachableAddr a) -> next
              | now - lastTry < 600 && tries' < 30 -> next
              | not p.feeler && not (hasAllDesirableServiceFlags Bitcoin cfg.nearTip a.services) -> next
              | p.feeler && not (mayHaveUsefulAddressDB a.services) -> next
              | tries' < 50 && (isIPv4 a.service.addr || isIPv6 a.service.addr) && isBadPort a.service.port -> next
              | a.service `Set.member` cfg.addedNodes -> next
              | otherwise -> (Just a, st, m')
  where
    reachableAddr :: Address -> Bool
    reachableAddr a = getNetwork Bitcoin a.service.addr `Set.member` cfg.reachable

chooseBchn :: OutboundConfig -> Micros -> [Peer] -> OutboundState -> AddrMan -> (Decision, OutboundState, AddrMan)
chooseBchn cfg now peers st m0 =
  let (full, _) = outboundCounts peers
      (groups, _) = outboundGroups cfg m0.params.asmap peers
      pick
        | full < cfg.maxOutboundFullRelay = Just (OutboundFullRelay, False, st)
        | st.tryNewOutboundPeer = Just (OutboundFullRelay, False, st)
        | now > st.nextFeeler =
            let (d, g') = randExpDuration feelerInterval st.gen
             in Just (Feeler, True, st {nextFeeler = now + d, gen = g'})
        | otherwise = Nothing
   in case pick of
        Nothing -> (Wait, st, m0)
        Just (ct, feeler, st') ->
          let m1 = resolveCollisions nowS m0
              (found, m2) = searchBchn cfg nowS groups feeler m1 0
           in case found of
                Nothing -> (Wait, st', m2)
                Just a ->
                  let (delay, g') =
                        if feeler
                          then let (r, g) = randRange 1000 st'.gen in (fromIntegral r * 1000, g)
                          else (0, st'.gen)
                      countFailure = Set.size groups >= min (cfg.maxAutomaticConnections - 1) 2
                   in ( Open
                          { address = a,
                            connectionType = ct,
                            countFailure,
                            delay,
                            isAnchor = False,
                            preferredNet = Nothing
                          },
                        st' {gen = g'},
                        m2
                      )
  where
    nowS = now `div` 1000000

searchBchn :: OutboundConfig -> Int64 -> Set ByteString -> Bool -> AddrMan -> Int -> (Maybe Address, AddrMan)
searchBchn cfg now groups feeler m tries =
  let (coll, m1) = selectTriedCollision m
      (sel, m2) = case coll of
        Just c | feeler -> (Just c, m1)
        _ -> select now feeler Set.empty m1
   in case sel of
        Nothing -> (Nothing, m2)
        Just (a, lastTry)
          | not feeler && getGroup BitcoinCash m2.params.asmap a.service.addr `Set.member` groups -> (Nothing, m2)
          | not (isValid BitcoinCash a.service.addr) || a.service.addr `Set.member` cfg.localAddresses -> (Nothing, m2)
          | tries + 1 > 100 -> (Nothing, m2)
          | otherwise ->
              let tries' = tries + 1
                  next = searchBchn cfg now groups feeler m2 tries'
               in if
                    | not (getNetwork BitcoinCash a.service.addr `Set.member` cfg.reachable) -> next
                    | now - lastTry < 600 && tries' < 30 -> next
                    | not feeler && not (hasAllDesirableServiceFlags BitcoinCash cfg.nearTip a.services) -> next
                    | feeler && not (mayHaveUsefulAddressDB a.services) -> next
                    | a.service.port /= cfg.defaultPort && tries' < 50 -> next
                    | otherwise -> (Just a, m2)

--------------------------------------------------------------------------------
-- The getaddr cache
--------------------------------------------------------------------------------

-- | The answers to @getaddr@ that the node keeps for each network a
-- requestor came from and each local address it came to
-- (@m_addr_response_caches@), with the time each expires. A node that
-- answered every request afresh would let a spy read its whole address
-- book, and see from the times which peers it is connected to; with the
-- cache, all requests from one place get the same answer for about a day.
type AddrResponseCache = Map Word64 (Micros, [Address])

-- | A cache with no answer yet.
emptyAddrResponseCache :: AddrResponseCache
emptyAddrResponseCache = Map.empty

-- | The answer to a @getaddr@ (@CConnman::GetAddresses@ of Bitcoin Core,
-- @GetAddressesUntrusted@ of Bitcoin Cash Node). @key@ is the identifier of
-- where the request came from (@m_network_key@ of the peer: a keyed hash of
-- its network and of the local address it connected to, which the caller
-- computes), @banned@ the addresses the caller would not give out. A new
-- answer is drawn from the manager ('getAddr' with the limits, and without
-- terrible addresses) when there is none or it has expired, and kept for
-- 21 to 27 hours: a random time, drawn in microseconds by Bitcoin Core and
-- in milliseconds by Bitcoin Cash Node, which also draws again when its
-- kept answer is empty, and cuts the answer to the limit.
getAddresses ::
  Micros ->
  Word64 ->
  Int ->
  Int ->
  (Address -> Bool) ->
  AddrResponseCache ->
  Gen ->
  AddrMan ->
  ([Address], AddrResponseCache, Gen, AddrMan)
getAddresses now key maxAddresses maxPct banned cache g m =
  let fam = m.params.family
      entry = Map.lookup key cache
      expired = case entry of
        Nothing -> True
        Just (expiry, as) -> expiry < now || (fam == BitcoinCash && null as)
   in if expired
        then
          let (as0, m') = getAddr (now `div` 1000000) maxAddresses maxPct Nothing True m
              as = filter (not . banned) as0
              hour = 3600 * 1000000
              (r, g') = case fam of
                Bitcoin -> let (x, g1) = randRange (fromIntegral (6 * hour)) g in (fromIntegral x, g1)
                BitcoinCash -> let (x, g1) = randRange (6 * 3600 * 1000) g in (fromIntegral x * 1000, g1)
              cache' = Map.insert key (now + 21 * hour + r, as) cache
           in (cut fam as, cache', g', m')
        else (cut fam (maybe [] snd entry), cache, g, m)
  where
    cut BitcoinCash as | maxAddresses > 0 = take maxAddresses as
    cut _ as = as

--------------------------------------------------------------------------------
-- DNS seeds
--------------------------------------------------------------------------------

-- | When to ask the DNS seeds (@ThreadDNSAddressSeed@).
data DnsSeedPlan = DnsSeedPlan
  { -- | ask this many seeds at once (all of them for Bitcoin Cash Node)
    batch :: !(Maybe Int),
    -- | ask every seed now, without waiting: the address manager is empty,
    -- or @-forcednsseed@
    queryAllNow :: !Bool,
    -- | otherwise, wait this long before each batch, in seconds, checking
    -- every 11 seconds
    waitSeconds :: !Int64,
    -- | and stop once this many full outbound peers are connected
    enoughPeers :: !Int
  }
  deriving (Eq, Show, Generic, NFData)

-- | The plan of the DNS seeds, from the size of the address manager and
-- @-forcednsseed@. Bitcoin Core asks three seeds at a time, after 11
-- seconds or, with 1000 addresses or more, 5 minutes; Bitcoin Cash Node
-- waits 11 seconds once and then asks them all.
dnsSeedPlan :: ChainFamily -> Bool -> Int -> DnsSeedPlan
dnsSeedPlan fam force size = case fam of
  Bitcoin ->
    DnsSeedPlan
      { batch = Just 3,
        queryAllNow = force || size == 0,
        waitSeconds = if size >= 1000 then 300 else 11,
        enoughPeers = seedOutboundConnectionThreshold
      }
  BitcoinCash ->
    DnsSeedPlan
      { batch = Nothing,
        queryAllNow = force || size == 0,
        waitSeconds = 11,
        enoughPeers = 2
      }

-- | The internal address that stands for a DNS seed as the source of its
-- addresses (@x%x.seed@ with the services asked for, then
-- 'internalAddr').
dnsSeedSource :: ChainFamily -> String -> Maybe NetAddr
dnsSeedSource fam seed =
  let flags = case fam of
        Bitcoin -> nodeNetwork .|. nodeWitness
        BitcoinCash -> nodeNetwork
   in internalAddr (C.pack ("x" <> showHex flags "" <> "." <> seed))

-- | The addresses that a DNS seed gave, for the address manager: at most 32
-- (Bitcoin Core) or 256 (Bitcoin Cash Node), on the port of the network,
-- seen three to seven days ago at random, with the services of seeds.
dnsSeedAddresses :: ChainFamily -> Int64 -> Word16 -> [NetAddr] -> Gen -> ([Address], Gen)
dnsSeedAddresses fam now port ips g0 = foldl step ([], g0) (take limit ips)
  where
    day = 24 * 3600
    limit = if fam == Bitcoin then 32 else 256
    services = case fam of
      Bitcoin -> nodeNetwork .|. nodeWitness .|. nodeP2PV2
      BitcoinCash -> nodeNetwork
    step :: ([Address], Gen) -> NetAddr -> ([Address], Gen)
    step (acc, g) a =
      let (r, g') = randRange (fromIntegral (4 * day)) g
       in (acc <> [Address (Service a port) (now - 3 * day - fromIntegral r) services], g')
