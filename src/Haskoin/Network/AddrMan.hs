-- |
-- Module      : Haskoin.Network.AddrMan
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The address manager of a node: the addresses of peers it has heard of,
-- and the choice of which to connect to. A port of @addrman.cpp@ of Bitcoin
-- Core 32.1 and of @addrman.h@ and @addrman.cpp@ of Bitcoin Cash Node
-- 29.2.0, chosen by the t'Haskoin.Network.Data.ChainFamily' of the t'Params'.
--
-- = Why it is built this way
--
-- A node learns addresses from its peers, and some of those peers may be
-- an attacker's. An eclipse attack fills the address book of a node with
-- the attacker's addresses, so that every connection the node makes goes to
-- the attacker, who can then hide blocks and transactions from it, or feed
-- it a chain of its own. The address manager is designed to make that hard
-- for an attacker who controls a few ranges of addresses, however many
-- addresses he announces.
--
-- It keeps two tables of buckets of 64 places each. The /new/ table (1024
-- buckets) holds addresses that the node has heard of; the /tried/ table
-- (256 buckets) holds addresses it has connected to. An address goes into
-- one place only, chosen by a keyed hash: in the new table the hash reads
-- the group of the peer that announced it (the @\/16@ of IPv4, or its
-- autonomous system with an asmap) and picks one of 64 buckets for that
-- source group, then a place from the address itself; in the tried table
-- it reads the group of the address and picks one of 8 buckets. So the
-- addresses that one source group announces can fill 64 buckets of 1024 at
-- most, and the tried addresses of one group 8 buckets of 256, whatever
-- their number. When a place is taken, the address in it stays unless it
-- is terrible ('isTerrible'), or is also in other buckets; a tried address
-- that would push out another goes first to a list of collisions, and the
-- node tests the old one with a short /feeler/ connection before giving its
-- place away (test before evict). 'select' picks the table at random and
-- then a random place, so the share of the attacker's addresses in the
-- choice is at most the share of buckets he can reach.
--
-- The hash is keyed with a secret of 32 bytes. An attacker who knows it can
-- compute addresses that land in buckets of his choice, so the key must stay
-- secret: it is part of t'AddrMan' and of @peers.dat@
-- ("Haskoin.Network.AddrMan.PeersDat"), and neither must leave the machine.
--
-- = What the caller must do
--
-- * Keep the state. The manager is a value: every operation takes it and
--   returns the new one. Write it to disk ('Haskoin.Network.AddrMan.PeersDat.encodePeersDat')
--   now and then and on exit, and read it back on start, or the node
--   forgets its tried peers, which are its best defence.
--
-- * Feed real entropy. The manager draws random numbers where the nodes do,
--   from the generator in its state ("Haskoin.Network.AddrMan.Random"). Make
--   the manager with 'newAddrMan' and a generator from 32 bytes of real
--   entropy ('Haskoin.Network.AddrMan.Random.genFromSeed'); the key is
--   drawn from it, as the nodes draw
--   theirs. 'newDeterministic' is for tests only.
--
-- * Give the time. Each operation takes the current time, in seconds since
--   1970, where the nodes read the clock.
--
-- * Keep the key secret.
--
-- = The two nodes
--
-- Bitcoin Cash Node branched from Bitcoin Core years ago, and the two
-- managers differ; every difference below is a branch on the family:
--
-- * Bitcoin Core 32.1 keeps one entry for each address and port; Bitcoin
--   Cash Node 29.2.0 one for each address, whatever the port, and ignores
--   'good', 'attempt', 'connected' and 'setServices' for a port other than
--   the one it keeps.
-- * 'add' returns, in Bitcoin Core, whether an address got a new place;
--   in Bitcoin Cash Node, whether it was not known before.
-- * In 'good', Bitcoin Cash Node draws a random bucket to start its search
--   of the new table; 'makeTried' searches every bucket. Bitcoin Core starts
--   at the bucket of the address and stops when it has found all its places.
-- * 'select' of Bitcoin Core takes a list of networks and draws a bucket and
--   a starting place for each try, and walks the bucket; Bitcoin Cash Node
--   takes no networks, and walks from place to place by random steps.
-- * 'getAddr' of Bitcoin Core can be limited to one network and asked not
--   to drop terrible addresses.
-- * 'isTerrible' and the chance of 'select' read the last try differently
--   when it is zero or in the future, and Bitcoin Cash Node holds an address
--   with a time of zero terrible.
-- * 'resolveCollisions' of Bitcoin Cash Node moves an address at once when
--   its place in the tried table has become free.
-- * Bitcoin Core runs a consistency check before and after one operation in
--   'checkRatio' (@-checkaddrman@), which draws a random number each time;
--   Bitcoin Cash Node checks only in debug builds and draws nothing.
-- * The file formats, the random generators and the address rules differ
--   too: see the modules of each.
module Haskoin.Network.AddrMan
  ( -- * Parameters
    Params (..),
    defaultParams,

    -- * The manager
    AddrMan,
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
  )
where

import Haskoin.Network.AddrMan.Internal
