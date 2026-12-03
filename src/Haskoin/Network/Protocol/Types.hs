{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StandaloneDeriving #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Protocol.Types
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The vocabulary shared by the protocol machines of
-- "Haskoin.Network.Protocol.BitcoinCore" and
-- "Haskoin.Network.Protocol.BitcoinCashNode".
--
-- A machine is a translation of how one reference node treats one peer. The
-- node is the side being modelled, and the peer is the other end of the
-- connection: usually the program that uses this library. The machine is a
-- pure function from the state that the node keeps about the peer, the
-- environment of the node and one 'Input', to the next state and the
-- t'Effect's that the node produces. It opens no socket and reads no clock:
-- the caller brings the time, the randomness and the answers about the chain
-- and the mempool in an t'Env'.
--
-- Every t'Effect' carries a t'Cite': the place in the upstream source that
-- produces it, and a short reason. A caller can check what the node would do
-- and see where in the upstream code it is decided. The upstream versions that
-- were read are named by t'Upstream'.
--
-- The design keeps three things apart:
--
-- * the t'Setup' of a connection, fixed when it opens: who opened it, the
--   permissions of the peer, its address network;
-- * the t'Env', the answers about the rest of the node that a decision needs,
--   given again at each step because the chain and the mempool change between
--   messages;
-- * the state, private to each machine, which only the machine changes.
--
-- The alternatives were rejected for these reasons. A machine that ran in a
-- monad over the node's own chain store would tie the library to one store.
-- A machine that returned requests for the environment and waited for the
-- answers would turn each message into a dialogue and make the tests long.
-- A pure t'Env' of answers keeps each step one function call, and a test
-- states the chain it assumes in one record.
--
-- The two nodes share most of their vocabulary but not all of it: only
-- Bitcoin Core has private broadcast connections, a @download@ permission,
-- the encrypted transport and the low-work headers sync, and only Bitcoin
-- Cash Node has ban scores, reject codes and double-spend proofs. The types
-- that differ take the t'Node' as a parameter, and a constructor that only
-- one node has is typed for that node alone. A machine is typed for its node,
-- so it is never handed a constructor that its node has no counterpart of,
-- and never has to invent an answer to one; a caller that builds an t'Env'
-- for one node cannot give it the verdicts of the other. Separate types for
-- each node were rejected: the shared constructors, the t'Env' and its
-- 'defaultEnv' would have been written twice, and a constructor of one node
-- could still have been given the name of the other.
module Haskoin.Network.Protocol.Types
  ( -- * Upstream code
    Upstream (..),
    Cite (..),
    cite,

    -- * The nodes
    Node (..),

    -- * Connections
    ConnectionType (..),
    isOutbound,
    Permission (..),
    Permissions,
    TransportVersion (..),
    Setup (..),

    -- * Time
    Micros,
    seconds,
    millis,

    -- * Inputs
    Input (..),
    FrameError (..),
    Notification (..),

    -- * Outputs
    Effect (..),
    Action (..),
    Handoff (..),
    DisconnectReason (..),

    -- * The environment
    Env (..),
    BlockInfo (..),
    BlockStatus (..),
    HeadersVerdict (..),
    BlockVerdict (..),
    TxVerdict (..),
    defaultEnv,

    -- * Block locators
    locatorHeights,
    learnedLocators,
    parentHashOf,

    -- * Ancestry
    learnedAncestors,
    knownBlock,
    ancestorAt,
    lastCommonAncestor,

    -- * Randomness
    Rng (..),
    nextWord64,
    randomBelow,
    poissonDelay,

    -- * Verdicts of compact blocks and double-spend proofs
    CompactVerdict (..),
    DsProofVerdict (..),
  )
where

import Control.DeepSeq (NFData (..), rwhnf)
import Data.Bits (shiftR, xor, (.&.))
import Data.ByteString (ByteString)
import Data.Int (Int64)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set (Set)
import Data.Text (Text)
import Data.Word (Word32, Word64, Word8)
import GHC.Generics (Generic)
import Haskoin.Block.Common
  ( Block,
    BlockHash,
    BlockHeader (..),
    BlockHeight,
    BlockLocator,
    blockHashToHex,
  )
import Haskoin.Block.Merkle (MerkleBlock)
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Network.BlockFilter
  ( CFCheckpt,
    CFHeaders,
    CFilter,
    GetCFCheckpt,
    GetCFHeaders,
    GetCFilters,
  )
import Haskoin.Network.Bloom (BloomFilter)
import Haskoin.Network.Common (AddressNetwork (..), NetworkAddressV2)
import Haskoin.Network.CompactBlock (CompactBlock, CompactVerdict (..))
import Haskoin.Network.Message (Message)
import Haskoin.Transaction.Common (Tx, TxHash)

-- | A release of a reference node whose source a machine translates.
data Upstream = Upstream
  { -- | name of the project, such as @Bitcoin Core@
    project :: !Text,
    -- | release, such as @32.1@
    release :: !Text,
    -- | Git tag of the release
    tag :: !Text,
    -- | commit that the tag names, whose source was read
    commit :: !Text,
    -- | where the source is published
    repository :: !Text
  }
  deriving (Eq, Show, Read, Generic, NFData)

-- | Where in the upstream source a decision is made, and why. The file is a
-- path from the root of the repository of the t'Upstream' release, and the line
-- is the line of that file at its commit.
data Cite = Cite
  { file :: !FilePath,
    line :: !Int,
    -- | the reason in a few words, often the string that the node logs
    reason :: !Text
  }
  deriving (Eq, Ord, Show, Read, Generic, NFData)

-- | Build a t'Cite'.
cite :: FilePath -> Int -> Text -> Cite
cite = Cite

-- | The reference node that a machine translates, used only as a type: it is
-- the parameter of the types whose constructors differ between the nodes.
data Node
  = -- | Bitcoin Core, for the Bitcoin networks
    Core
  | -- | Bitcoin Cash Node, for the Bitcoin Cash networks
    Bchn
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | Who opened a connection and why, as the node sees it
-- (@ConnectionType@ in both nodes). A program that connects to a node is an
-- 'Inbound' peer of that node. The node opens the other types itself.
data ConnectionType (n :: Node) where
  -- | the peer connected to the node
  Inbound :: ConnectionType n
  -- | the node connected to relay blocks, transactions and addresses
  OutboundFullRelay :: ConnectionType n
  -- | the node connected because of @-addnode@ or @-connect@, or an RPC
  Manual :: ConnectionType n
  -- | a short connection to test that an address is reachable
  Feeler :: ConnectionType n
  -- | an outbound connection that relays blocks only
  BlockRelayOnly :: ConnectionType n
  -- | a short connection to ask for addresses (@-seednode@)
  AddrFetch :: ConnectionType n
  -- | Bitcoin Core only: a short connection to send one of the node's own
  -- transactions privately
  PrivateBroadcast :: ConnectionType 'Core

deriving instance Eq (ConnectionType n)

deriving instance Ord (ConnectionType n)

deriving instance Show (ConnectionType n)

instance NFData (ConnectionType n) where
  rnf = rwhnf

-- | Whether the node opened the connection.
isOutbound :: ConnectionType n -> Bool
isOutbound Inbound = False
isOutbound _ = True

-- | Permissions that the node grants a peer because of @-whitelist@ or
-- @-whitebind@ (@NetPermissionFlags@). A peer that matches neither has none.
-- The implications between them differ: on Bitcoin Core 'PermNoBan' brings
-- 'PermDownload', and Bitcoin Cash Node has no 'PermDownload'. Each machine
-- expands a set of permissions as its node does; see its documentation.
data Permission (n :: Node) where
  -- | may load a Bloom filter even if the node does not offer them
  PermBloomFilter :: Permission n
  -- | transactions are taken from it even in blocks-only mode
  PermRelay :: Permission n
  -- | its transactions are relayed even when the node already has them
  PermForceRelay :: Permission n
  -- | Bitcoin Core only: may download blocks during initial block download
  -- and past the upload target
  PermDownload :: Permission 'Core
  -- | is never discouraged, banned or disconnected for misbehaviour
  PermNoBan :: Permission n
  -- | may send a @mempool@ message
  PermMempool :: Permission n
  -- | gets addresses without the address cache, and sends any number
  PermAddr :: Permission n
  -- | the permissions come from a bare @-whitelist@ or @-whitebind@ with no
  -- list of flags, so that options such as @-whitelistrelay@ apply
  PermImplicit :: Permission n

deriving instance Eq (Permission n)

deriving instance Ord (Permission n)

deriving instance Show (Permission n)

instance NFData (Permission n) where
  rnf = rwhnf

-- | A set of permissions.
type Permissions n = Set (Permission n)

-- | Transport of a connection. Bitcoin Core speaks the encrypted transport of
-- BIP 324 when both sides offer it. Bitcoin Cash Node speaks the first one
-- only. The machine sees messages, not bytes: the transport changes only how
-- a framing error is handled.
data TransportVersion (n :: Node) where
  -- | the original framing: magic, command, length and checksum
  TransportV1 :: TransportVersion n
  -- | Bitcoin Core only: the encrypted transport of BIP 324
  TransportV2 :: TransportVersion 'Core

deriving instance Eq (TransportVersion n)

deriving instance Ord (TransportVersion n)

deriving instance Show (TransportVersion n)

instance NFData (TransportVersion n) where
  rnf = rwhnf

-- | What the node knows about a connection when it opens.
data Setup (n :: Node) = Setup
  { connectionType :: !(ConnectionType n),
    -- | permissions as configured, before the machine expands them
    permissions :: !(Permissions n),
    -- | address network of the peer
    peerNetwork :: !AddressNetwork,
    -- | the peer's address is a local one, such as 127.0.0.1
    peerIsLocal :: !Bool,
    transport :: !(TransportVersion n),
    -- | time when the connection opened
    openedAt :: !Micros,
    -- | seed of the randomness of the node for this connection
    seed :: !Word64
  }
  deriving (Eq, Show, Generic, NFData)

-- | Time in microseconds since the Unix epoch, or a length of time in
-- microseconds. Both nodes keep time in microseconds where it matters to the
-- protocol, and in seconds elsewhere.
type Micros = Int64

-- | Microseconds in a number of seconds.
seconds :: Int64 -> Micros
seconds = (* 1000000)

-- | Microseconds in a number of milliseconds.
millis :: Int64 -> Micros
millis = (* 1000)

-- | Something that happens to a connection.
data Input (n :: Node)
  = -- | a message from the peer, whole and with a good checksum
    Receive !Message
  | -- | bytes from the peer that are not a message the node accepts
    BadFrame !FrameError
  | -- | time has passed: the node runs its timers and its sending loop for this
    -- peer (@SendMessages@), which both nodes run about every 100 ms
    Tick
  | -- | something happened in the rest of the node that this peer may hear of
    Notify !(Notification n)
  deriving (Eq, Show, Generic)

-- | Ways that bytes from a peer can fail to be a message.
data FrameError
  = -- | the header starts with the magic of another network
    WrongMagic !Word32
  | -- | the command is not printable ASCII padded with zeros
    BadCommand !ByteString
  | -- | the payload is larger than the node accepts for this command
    Oversized !ByteString !Word32
  | -- | the checksum does not match the payload
    BadChecksum !ByteString
  | -- | the command is known but its payload does not parse: the command,
    -- then the bytes of the payload. A node reads some payloads that the
    -- parser of the library refuses, and with the bytes a machine can read
    -- them as its node does. The Bitcoin Core machine does so for a
    -- @sendcmpct@ with an announce byte above 1.
    BadPayload !ByteString !ByteString
  deriving (Eq, Show, Read, Generic, NFData)

-- | News from the rest of the node.
data Notification (n :: Node) where
  -- | the active chain has a new tip; the blocks are the new ones, oldest
  -- first, so that the node can announce them
  NewTip :: ![BlockHeader] -> Notification n
  -- | a transaction entered the mempool and may be announced
  TxAccepted :: !Tx -> Notification n
  -- | an address that the node relays to some of its peers
  RelayAddress :: !NetworkAddressV2 -> Notification n
  -- | the node chose this peer for high-bandwidth compact blocks, or stopped
  -- choosing it
  HighBandwidth :: !Bool -> Notification n
  -- | the node wants this block from this peer
  RequestBlock :: !BlockHash -> Notification n
  -- | the node wants this transaction from this peer
  RequestTx :: !TxHash -> Notification n
  -- | an operator asked to disconnect the peer
  OperatorDisconnect :: Notification n
  -- | the download of blocks waits on this peer: it holds the first block
  -- of the download window and other peers have nothing left to fetch
  -- (@m_stalling_since@ of Bitcoin Core, @nStallingSince@ of Bitcoin Cash
  -- Node, set by another peer's download pass)
  MarkStalling :: Notification n
  -- | an operator asked for a ping to this peer (RPC @ping@,
  -- @m_ping_queued@ of Bitcoin Core, @fPingQueued@ of Bitcoin Cash Node)
  PingRequested :: Notification n
  -- | a block passed its proof of work and merkle checks and extends the
  -- tip, before full validation (@NewPoWValidBlock@), so that it can be
  -- announced at once to high-bandwidth compact block peers
  NewPoWValidBlock :: !BlockHeader -> Notification n
  -- | Bitcoin Cash Node only: misbehaviour charged to this peer from outside
  -- its own messages, with the score and the reason: an orphan transaction it
  -- sent turned out invalid, an orphan double-spend proof it sent turned out
  -- invalid or expired (@Misbehaving@ called from the rest of the node)
  Penalty :: !Int -> !Text -> Notification 'Bchn
  -- | Bitcoin Cash Node only: a double-spend proof with this id was accepted
  -- for this transaction and may be announced (@TransactionDoubleSpent@)
  NewDoubleSpendProof :: !Hash256 -> !Tx -> Notification 'Bchn
  -- | the node chose this peer to make room: inbound eviction, an extra
  -- outbound peer, or a tx-relaying inbound peer over the limit
  Evict :: Notification n

deriving instance Eq (Notification n)

deriving instance Show (Notification n)

-- | Something that the node does, with the place in the source that does it.
data Effect (n :: Node) = Effect
  { action :: !(Action n),
    because :: !Cite
  }
  deriving (Eq, Show, Generic)

-- | The things a node can do to a peer.
data Action (n :: Node) where
  -- | send this message to the peer
  Send :: !Message -> Action n
  -- | drop the message without an answer, which is what the peer observes;
  -- the connection stays (a payload that does not parse is dropped so too)
  Ignore :: Action n
  -- | Bitcoin Cash Node only: add to the ban score of the peer
  Misbehave :: !Int -> Action 'Bchn
  -- | mark the peer to be discouraged and disconnected; a discouraged
  -- address is the first to be evicted when inbound slots run out, and the
  -- node does not connect to it again
  Discourage :: Action n
  -- | ban the address of the peer, for the given number of seconds
  Ban :: !Int64 -> Action n
  -- | close the connection
  Disconnect :: !DisconnectReason -> Action n
  -- | hand a block, header or transaction to validation, or another effect
  -- on the node outside this connection; the peer does not see it
  Process :: !Text -> Action n
  -- | tell the parts of the node that span peers what this peer did, in a
  -- form a program can act on: see t'Handoff'
  Hand :: !Handoff -> Action n

deriving instance Eq (Action n)

deriving instance Show (Action n)

-- | What one connection passes to the parts of the node that span peers.
-- The machines model one peer; the node also keeps state across peers
-- that decides what this peer is asked for and what other peers hear:
-- the transaction download (Bitcoin Core's @TxRequestTracker@ and
-- @TxDownloadManager@, "Haskoin.Validation.BitcoinCore.Mempool.TxRequest"
-- and "Haskoin.Validation.BitcoinCore.Mempool.TxDownload"; Bitcoin Cash
-- Node's @Haskoin.Validation.BitcoinCashNode.Mempool.TxRequest@) and the
-- relay of addresses. A program that runs the machines feeds each
-- t'Handoff' to those, and brings their decisions back as notifications:
-- 'RequestTx' to the peer chosen for a transaction, 'RelayAddress' to the
-- peers chosen for an address.
data Handoff
  = -- | the peer announced a transaction; the flag says the hash is a
    -- wtxid (@AddTxAnnouncement@)
    AnnouncedTx !Bool !TxHash
  | -- | the peer sent a transaction (@ReceivedResponse@ of the tracker),
    -- by its txid and its wtxid
    ReceivedTx !TxHash !TxHash
  | -- | the peer does not have these transactions (@ReceivedNotFound@)
    TxsNotFound ![TxHash]
  | -- | addresses from a small @addr@ to relay to one or two other peers
    -- (@RelayAddress@)
    RelayAddresses ![NetworkAddressV2]
  deriving (Eq, Show, Read, Generic, NFData)

-- | Why the node closed a connection.
data DisconnectReason
  = -- | the peer broke a rule of the protocol
    ProtocolViolation
  | -- | the peer misbehaved and has no permission that protects it
    Misbehaviour
  | -- | a timer ran out
    Timeout
  | -- | the connection was short-lived by design: a feeler, an address fetch
    Done
  | -- | the peer lacks what this kind of connection needs
    Unsuitable
  | -- | the operator or the node's own resource limits
    Resources
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | What the node knows about one block.
data BlockInfo = BlockInfo
  { hash :: !BlockHash,
    height :: !BlockHeight,
    status :: !BlockStatus,
    -- | the block is on the active chain
    inActiveChain :: !Bool,
    -- | total work of the chain up to this block, @nChainWork@
    work :: !Integer,
    -- | time in the header, in seconds
    time :: !Word32
  }
  deriving (Eq, Show, Read, Generic, NFData)

-- | How far the node has got with a block it knows.
data BlockStatus
  = -- | the node has the header only
    HeaderOnly
  | -- | the node has the whole block
    HaveData
  | -- | the block or one of its ancestors is invalid
    Invalid
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | What validation says of a @headers@ message. Bitcoin Core's validation
-- reports the kind of failure (@BlockValidationResult@), and Bitcoin Cash
-- Node's a misbehaviour score and a reason (@CValidationState@): each node
-- has the constructors of its own report, and the shared ones are those that
-- both machines can act on as their node does.
data HeadersVerdict (n :: Node) where
  -- | they connect and are valid; the last one is now known at this height
  HeadersAccepted :: !BlockHeight -> HeadersVerdict n
  -- | the first one does not connect to a header the node knows
  HeadersUnconnected :: HeadersVerdict n
  -- | they do not follow one another
  HeadersNonContinuous :: HeadersVerdict n
  -- | one is invalid, with the reason that validation gives; Bitcoin Cash
  -- Node charges a score of 100 for it
  HeadersInvalid :: !Text -> HeadersVerdict n
  -- | Bitcoin Core only: they connect but carry too little work to be kept,
  -- which starts the low-work headers sync (@HeadersSyncState@)
  HeadersLowWork :: HeadersVerdict 'Core
  -- | Bitcoin Core only: a header fails its own proof of work
  -- (@CheckHeadersPoW@)
  HeadersBadPoW :: HeadersVerdict 'Core
  -- | Bitcoin Core only: a header was already known to be invalid
  -- (@BLOCK_CACHED_INVALID@)
  HeadersCachedInvalid :: HeadersVerdict 'Core
  -- | Bitcoin Core only: a header has a time too far in the future
  -- (@BLOCK_TIME_FUTURE@), which may become valid later
  HeadersTimeFuture :: HeadersVerdict 'Core
  -- | Bitcoin Cash Node only: one is invalid, with the misbehaviour score and
  -- the reason that validation gives (@CValidationState::IsInvalid(nDoS)@)
  HeadersRejected :: !Int -> !Text -> HeadersVerdict 'Bchn

deriving instance Eq (HeadersVerdict n)

deriving instance Show (HeadersVerdict n)

instance NFData (HeadersVerdict n) where
  rnf = \case
    HeadersAccepted h -> rnf h
    HeadersInvalid r -> rnf r
    HeadersRejected d r -> rnf d `seq` rnf r
    v -> rwhnf v

-- | What validation says of a @block@.
data BlockVerdict (n :: Node) where
  -- | valid, and stored
  BlockAccepted :: BlockVerdict n
  -- | the node already had it
  BlockDuplicate :: BlockVerdict n
  -- | invalid by consensus; the flag is true when a peer can be blamed
  -- for it, false for errors such as a mutated block
  BlockInvalid :: !Bool -> !Text -> BlockVerdict n
  -- | does not connect to a known header
  BlockMissingParent :: BlockVerdict n
  -- | Bitcoin Core only: its merkle root or witness commitment does not
  -- match its transactions (@IsBlockMutated@), which may be the fault of the
  -- relay and not of the block
  BlockMutated :: BlockVerdict 'Core
  -- | Bitcoin Core only: the block was already known to be invalid
  -- (@BLOCK_CACHED_INVALID@)
  BlockCachedInvalid :: BlockVerdict 'Core
  -- | Bitcoin Cash Node only: invalid, with the reject code, the misbehaviour
  -- score and the reason that validation gives
  BlockRejected :: !Word8 -> !Int -> !Text -> BlockVerdict 'Bchn

deriving instance Eq (BlockVerdict n)

deriving instance Show (BlockVerdict n)

instance NFData (BlockVerdict n) where
  rnf = \case
    BlockInvalid b r -> rnf b `seq` rnf r
    BlockRejected c d r -> rnf c `seq` rnf d `seq` rnf r
    v -> rwhnf v

-- | What the mempool says of a @tx@.
data TxVerdict (n :: Node) where
  -- | valid, and now in the mempool
  TxAcceptedToMempool :: TxVerdict n
  -- | already in the mempool or confirmed
  TxAlreadyKnown :: TxVerdict n
  -- | a parent is missing: an orphan
  TxOrphan :: TxVerdict n
  -- | refused by policy, not consensus
  TxPolicyReject :: !Text -> TxVerdict n
  -- | invalid by consensus
  TxConsensusInvalid :: !Text -> TxVerdict n
  -- | Bitcoin Cash Node only: refused, with the reject code, the
  -- misbehaviour score and the reason that @AcceptToMemoryPool@ gives
  TxRejected :: !Word8 -> !Int -> !Text -> TxVerdict 'Bchn

deriving instance Eq (TxVerdict n)

deriving instance Show (TxVerdict n)

instance NFData (TxVerdict n) where
  rnf = \case
    TxPolicyReject r -> rnf r
    TxConsensusInvalid r -> rnf r
    TxRejected c d r -> rnf c `seq` rnf d `seq` rnf r
    v -> rwhnf v

-- | Answers about the rest of the node that a decision needs. The caller
-- builds one before each step from its model of the node.
data Env (n :: Node) = Env
  { -- | the current time
    now :: !Micros,
    -- | the tip of the active chain
    tip :: !BlockInfo,
    -- | the node is in initial block download
    initialBlockDownload :: !Bool,
    -- | a block the node knows, by its hash
    lookupBlock :: BlockHash -> Maybe BlockInfo,
    -- | the block of the active chain at a height
    blockAtHeight :: BlockHeight -> Maybe BlockInfo,
    -- | a block's header
    headerOf :: BlockHash -> Maybe BlockHeader,
    -- | a block's data, if the node has it and has not pruned it
    blockData :: BlockHash -> Maybe Block,
    -- | validation of a @headers@ message
    checkHeaders :: [BlockHeader] -> HeadersVerdict n,
    -- | validation of a @block@ message
    checkBlock :: Block -> BlockVerdict n,
    -- | the mempool's verdict on a @tx@ message
    checkTx :: Tx -> TxVerdict n,
    -- | a transaction from the mempool, by txid or wtxid
    mempoolTx :: TxHash -> Maybe Tx,
    -- | every transaction in the mempool, for the @mempool@ message
    mempoolTxs :: [Tx],
    -- | minimum fee rate of the mempool, in satoshi per 1000 bytes
    mempoolMinFee :: !Word64,
    -- | the node is reindexing or importing blocks (@LoadingBlocks@)
    loadingBlocks :: !Bool,
    -- | the best header the node knows, which may be ahead of the tip
    -- (@m_best_header@)
    bestHeader :: !BlockInfo,
    -- | the whole block locator of a block that the node knows
    -- (@GetLocator@ of Bitcoin Core, @CChain::GetLocator@ of Bitcoin Cash
    -- Node): the block, ten blocks one apart below it, then steps that double,
    -- and the genesis block ('locatorHeights'). The machines never build a
    -- locator by walking 'blockAtHeight', which may hold only some heights:
    -- they ask for the locator of the best header, of the tip, of the parent
    -- of either, of the parent of the first header of a @headers@ message, of
    -- the parent of the chain-sync header and of the start of a low-work
    -- headers sync. A caller that cannot give the whole locator of a block
    -- must fail loudly: a shorter list looks valid, and a peer on another
    -- branch answers it from the genesis block.
    locatorFrom :: BlockHash -> BlockLocator,
    -- | @locatorBelow b n@: the entries of the locator of a block at height
    -- @n@ that descends from the block @b@, from the first one at or below
    -- @b@ down to the genesis block: the hashes of the ancestors of @b@ at
    -- the heights of @'locatorHeights' n@ that are not above it. A header
    -- that a @headers@ message brings is not in the node's index when the
    -- step starts, so the t'Env' cannot give its locator: the machine takes
    -- its entries above @b@, the parent of the first header, from the
    -- message, and the rest from here ('learnedLocators'). The machines ask
    -- only for the parent of the first header of a @headers@ message that
    -- validation accepted, and the height of one of its headers.
    locatorBelow :: BlockHash -> BlockHeight -> BlockLocator,
    -- | @ancestorOf b n@: the ancestor at height @n@ of a block @b@ that the
    -- node knows, with @n@ at most the height of @b@, which is @b@ itself at
    -- its own height (@CBlockIndex::GetAncestor@). The machines find every
    -- ancestor through it, off the active chain as on it; they never walk
    -- 'headerOf' or 'blockAtHeight', which may hold only some blocks, since
    -- a walk that ends early gives an answer that looks right (no block to
    -- fetch, a peer that lacks a header). They ask about the tip, the best
    -- block that the peer has (@pindexBestKnownBlock@), the last block in
    -- common with it (@pindexLastCommonBlock@), the best header sent to it,
    -- the blocks queued for announcement, and the parent of the first header
    -- of a @headers@ message that validation accepted ('learnedAncestors'
    -- answers for the headers themselves), at any height: the block download
    -- reads up to 1025 heights above the last block in common, and the fork
    -- with the tip is found by bisection. A caller that cannot answer must
    -- fail loudly.
    ancestorOf :: BlockHash -> BlockHeight -> BlockInfo,
    -- | the nonce is that of one of the node's own outbound connections
    -- still in its handshake, so the peer is the node itself
    -- (@CheckIncomingNonce@ fails)
    ownNonce :: Word64 -> Bool,
    -- | too many inbound peers relay transactions and none of the others
    -- can be evicted (@EvictTxPeerIfFull@ fails)
    txRelayInboundFull :: !Bool,
    -- | @-maxuploadtarget@ is reached for any block
    -- (@OutboundTargetReached(false)@)
    uploadTargetReached :: !Bool,
    -- | @-maxuploadtarget@ is reached for historical blocks
    -- (@OutboundTargetReached(true)@)
    historicalUploadTargetReached :: !Bool,
    -- | number of other peers that a block is being downloaded from
    inFlightElsewhere :: BlockHash -> Int,
    -- | number of blocks in flight from all the other peers
    -- (@mapBlocksInFlight@ less this peer)
    otherBlocksInFlight :: !Int,
    -- | number of other peers with blocks in flight
    -- (@m_peers_downloading_from@ less this peer)
    otherPeersDownloading :: !Int,
    -- | number of other peers with headers sync started (@nSyncStarted@
    -- less this peer)
    otherSyncStarted :: !Int,
    -- | number of other preferred download peers
    -- (@m_num_preferred_download_peers@)
    otherPreferredDownload :: !Int,
    -- | number of other outbound peers protected from chain sync eviction
    -- (@m_outbound_peers_with_protect_from_disconnect@)
    otherProtectedOutbound :: !Int,
    -- | the addresses that answer a @getaddr@; the flag asks for a fresh
    -- answer instead of the cached one (@GetAddresses@)
    addressesForPeer :: Bool -> [NetworkAddressV2],
    -- | the address of the node that it advertises to this peer
    -- (@GetLocalAddrForPeer@)
    localAddress :: !(Maybe NetworkAddressV2),
    -- | the transaction to send on a private broadcast connection
    -- (@PickTxForSend@)
    privateBroadcastTx :: !(Maybe Tx),
    -- | a compact block for a block the node has (@CBlockHeaderAndShortTxIDs@),
    -- such as the one it keeps of its most recent block; 'Nothing' lets the
    -- machine make one from @blockData@ or @recentBlock@ with
    -- 'Haskoin.Network.CompactBlock.compactBlock'
    compactBlockOf :: BlockHash -> Maybe CompactBlock,
    -- | reconstruction of a compact block from the mempool
    -- (@PartiallyDownloadedBlock::InitData@)
    initCompact :: CompactBlock -> CompactVerdict,
    -- | completion of a compact block with the transactions of a @blocktxn@
    -- (@PartiallyDownloadedBlock::FillBlock@)
    fillCompact :: CompactBlock -> [Tx] -> CompactVerdict,
    -- | a filtered block for a Bloom filter: the @merkleblock@, the matching
    -- transactions and the filter as the matches updated it
    -- ('Haskoin.Network.Bloom.bloomRelevantBlock' gives the matches and the
    -- filter)
    filteredBlock :: BloomFilter -> BlockHash -> Maybe (MerkleBlock, [Tx], BloomFilter),
    -- | fee rate of a transaction of the mempool, in satoshi per 1000 bytes
    txFeeRate :: TxHash -> Maybe Word64,
    -- | the filters of a @getcfilters@, if the filter index has them
    blockFilters :: GetCFilters -> Maybe [CFilter],
    -- | the answer to a @getcfheaders@, if the filter index has it
    blockFilterHeaders :: GetCFHeaders -> Maybe CFHeaders,
    -- | the answer to a @getcfcheckpt@, if the filter index has it
    blockFilterCheckpoint :: GetCFCheckpt -> Maybe CFCheckpt,
    -- | how many other peers have blocks in flight with known headers,
    -- @nPeersWithValidatedDownloads@ without this peer
    otherValidatedDownloads :: !Int,
    -- | the size limit of the next block, when it differs from the default
    -- of the chain (ABLA, @GetNextBlockSizeLimit@)
    nextBlockSizeLimit :: !(Maybe Word64),
    -- | the node already has the transaction: mempool, orphan pool, recent
    -- rejects or the coins of the tip (@AlreadyHave@ for @MSG_TX@)
    knownTx :: TxHash -> Bool,
    -- | the transaction is in the filter of recent rejects
    recentlyRejected :: TxHash -> Bool,
    -- | a transaction that the node announced to some peer in the last 15
    -- minutes (@mapRelay@)
    relayedTx :: TxHash -> Maybe Tx,
    -- | when a transaction entered the mempool, in seconds
    mempoolTime :: TxHash -> Maybe Int64,
    -- | the node has this double-spend proof, or rejected it
    knownDsProof :: Hash256 -> Bool,
    -- | the payload of a stored double-spend proof, orphans included
    dsProof :: Hash256 -> Maybe ByteString,
    -- | validation of the payload of a @dsproof-beta@ message
    checkDsProof :: ByteString -> DsProofVerdict,
    -- | the most recent block that the node validated, @m_most_recent_block@
    recentBlock :: !(Maybe Block)
  }
  deriving (Generic)

-- | An environment of a node that has only the genesis block and an empty
-- mempool, at the given time, to change with record updates.
--
-- Its locators are those of the genesis block, the only block it knows. The
-- locator of any other block is an error: an environment that knows more
-- blocks must give their locators too, and a locator of the block alone would
-- be a wrong answer that looks right.
defaultEnv :: BlockInfo -> Block -> Micros -> Env n
defaultEnv genesis block t =
  Env
    { now = t,
      tip = genesis,
      initialBlockDownload = True,
      lookupBlock = \h -> if h == genesis.hash then Just genesis else Nothing,
      blockAtHeight = \n -> if n == 0 then Just genesis else Nothing,
      headerOf = const Nothing,
      blockData = \h -> if h == genesis.hash then Just block else Nothing,
      checkHeaders = const HeadersUnconnected,
      checkBlock = const BlockMissingParent,
      checkTx = const TxOrphan,
      mempoolTx = const Nothing,
      mempoolTxs = [],
      mempoolMinFee = 1000,
      loadingBlocks = False,
      bestHeader = genesis,
      locatorFrom = \h ->
        if h == genesis.hash
          then [h]
          else error ("defaultEnv: locatorFrom: no locator of block " <> show (blockHashToHex h)),
      -- every locator ends with the genesis block, the only entry at or
      -- below it
      locatorBelow = \h _ ->
        if h == genesis.hash
          then [h]
          else error ("defaultEnv: locatorBelow: no locator below block " <> show (blockHashToHex h)),
      ancestorOf = \h n ->
        if h == genesis.hash && n == 0
          then genesis
          else error ("defaultEnv: ancestorOf: no ancestor at " <> show n <> " of " <> show (blockHashToHex h)),
      ownNonce = const False,
      txRelayInboundFull = False,
      uploadTargetReached = False,
      historicalUploadTargetReached = False,
      inFlightElsewhere = const 0,
      otherBlocksInFlight = 0,
      otherPeersDownloading = 0,
      otherSyncStarted = 0,
      otherPreferredDownload = 0,
      otherProtectedOutbound = 0,
      addressesForPeer = const [],
      localAddress = Nothing,
      privateBroadcastTx = Nothing,
      compactBlockOf = const Nothing,
      initCompact = const CompactFailed,
      fillCompact = \_ _ -> CompactInvalid,
      filteredBlock = \_ _ -> Nothing,
      txFeeRate = const Nothing,
      blockFilters = const Nothing,
      blockFilterHeaders = const Nothing,
      blockFilterCheckpoint = const Nothing,
      otherValidatedDownloads = 0,
      nextBlockSizeLimit = Nothing,
      knownTx = const False,
      recentlyRejected = const False,
      relayedTx = const Nothing,
      mempoolTime = const Nothing,
      knownDsProof = const False,
      dsProof = const Nothing,
      checkDsProof = const (DsProofInvalid "no validation"),
      recentBlock = Nothing
    }

-- | The heights of the block locator of a block at a height
-- (@LocatorEntries@ of Bitcoin Core 32.1, @src\/chain.cpp:26-43@, and
-- @CChain::GetLocator@ of Bitcoin Cash Node 29.2.0, @src\/chain.cpp:25-54@):
-- the height itself and ten more one apart, then steps that double, each
-- taken before it doubles, and the genesis block. Both nodes build the same
-- list; a caller of the machines uses it to answer 'locatorFrom' and
-- 'locatorBelow'.
locatorHeights :: BlockHeight -> [BlockHeight]
locatorHeights = go 1 (0 :: Int)
  where
    go stride count h
      | h == 0 = [0]
      | otherwise =
          let next = if stride >= h then 0 else h - stride
              stride' = if count + 1 > 10 then stride * 2 else stride
           in h : go stride' (count + 1) next

-- | The locators of headers that validation has just accepted, which the
-- node has added to its index before it sends a @getheaders@ from the last
-- of them (@GetLocator(pindexLast)@): given the parent of the first header
-- and its height, and the hashes of the headers, oldest first, the locator
-- of each header. The entries above the parent are the headers themselves;
-- the others come from 'locatorBelow' of the t'Env', which knows the
-- parent. Walking the t'Env' instead would end where it stops knowing
-- blocks, and give a locator cut short.
learnedLocators :: Env n -> BlockHash -> BlockHeight -> [BlockHash] -> Map BlockHash BlockLocator
learnedLocators e parent parentHeight hashes =
  Map.fromList (go (reverse hashes) (parentHeight + fromIntegral (length hashes)))
  where
    -- the headers from one down to the first, newest first, and the height
    -- of the newest
    go [] _ = []
    go xs@(x : older) top = (x, walk top 1 (0 :: Int) xs) : go older (top - 1)
    -- each entry is the head of the list of the headers from it down; a
    -- step past the first header leaves the message
    walk top _ _ [] = e.locatorBelow parent top
    walk top stride count ys@(y : _) =
      let stride' = if count + 1 > 10 then stride * 2 else stride
       in y : walk top stride' (count + 1) (drop stride ys)

-- | The parent of a block (@pprev@): 'Nothing' for the genesis block. The
-- header of any other block must be in the t'Env' ('headerOf'); this is an
-- error otherwise, since the parent of a block that the node knows always
-- exists, and no other answer would be right.
parentHashOf :: Env n -> BlockInfo -> Maybe BlockHash
parentHashOf e b
  | b.height == 0 = Nothing
  | otherwise = case e.headerOf b.hash of
      Just h -> Just h.prev
      Nothing -> error ("parentHashOf: the environment has no header of block " <> show (blockHashToHex b.hash))

-- | 'ancestorOf' of a t'Env' to which a step adds headers that validation
-- has just accepted, which the t'Env' cannot know: given the parent of the
-- first header and its height, and the headers' blocks, oldest first, each
-- the child of the one before, the ancestors of a header above the parent
-- are headers of the message, as the t'Env' knows them ('lookupBlock') or
-- else as given, and the others are asked of the t'Env' from the parent.
-- Any other block is asked of the t'Env'.
learnedAncestors :: Env n -> BlockHash -> BlockHeight -> [BlockInfo] -> BlockHash -> BlockHeight -> BlockInfo
learnedAncestors e parent parentHeight infos = ancestor
  where
    byHash = Map.fromList [(i.hash, i) | i <- infos]
    byHeight = Map.fromList [(i.height, i) | i <- infos]
    ancestor h n = case Map.lookup h byHash of
      Nothing -> e.ancestorOf h n
      Just i
        | n > i.height ->
            error ("ancestorOf: height " <> show n <> " above block " <> show (blockHashToHex h))
        | n <= parentHeight -> e.ancestorOf parent n
        | otherwise -> case Map.lookup n byHeight of
            Just x -> asKnown x
            -- the headers are one per height from the parent up to i
            Nothing -> error ("learnedAncestors: the headers have no height " <> show n)
    asKnown x = case e.lookupBlock x.hash of
      Just known -> known
      Nothing -> x

-- | A block that the machine holds in its state, such as the best block of
-- the peer, as the t'Env' knows it now: a block once in the index stays
-- there, so a t'Env' that lacks it is an error, named with what the machine
-- looked for.
knownBlock :: Env n -> String -> BlockHash -> BlockInfo
knownBlock e what h = case e.lookupBlock h of
  Just b -> b
  Nothing -> error (what <> ": the environment does not know block " <> show (blockHashToHex h))

-- | The ancestor of a block at a height (@CBlockIndex::GetAncestor@),
-- 'Nothing' above the block.
ancestorAt :: Env n -> BlockHeight -> BlockInfo -> Maybe BlockInfo
ancestorAt e n b
  | n > b.height = Nothing
  | n == b.height = Just b
  | otherwise = Just (e.ancestorOf b.hash n)

-- | The last block that two blocks have in common (@LastCommonAncestor@,
-- @src\/chain.cpp@ of both nodes): the ancestor of either at the lower of
-- their heights when it is the same block, else the highest height below at
-- which their ancestors are the same block, found by bisection with
-- 'ancestorOf', as the ancestors of two blocks are the same at every height
-- below one where they are. Upstream walks the skip pointers back instead;
-- the block is the same. Both chains start at the genesis block.
lastCommonAncestor :: Env n -> BlockInfo -> BlockInfo -> BlockInfo
lastCommonAncestor e a b
  | same top = at a top
  | otherwise = go 0 top
  where
    top = min a.height b.height
    at x n = if n == x.height then x else e.ancestorOf x.hash n
    same n = (at a n).hash == (at b n).hash
    -- the ancestors are the same at lo and differ at hi
    go lo hi
      | hi - lo <= 1 = at a lo
      | same mid = go mid hi
      | otherwise = go lo mid
      where
        mid = lo + (hi - lo) `div` 2

-- | What the mempool says of a double-spend proof
-- (@DoubleSpendProof::validate@ and the checks before it).
data DsProofVerdict
  = -- | valid, and the first proof for its transaction: stored and announced
    DsProofValid
  | -- | the transaction that spends the outpoint already has a proof
    DsProofDuplicate
  | -- | the coin or the transaction that spends it is missing: kept as an
    -- orphan proof
    DsProofOrphan
  | -- | invalid, or the payload does not parse, with the reason
    DsProofInvalid !Text
  deriving (Eq, Show, Read, Generic, NFData)

-- | The randomness of a machine: a SplitMix64 generator, which is small and
-- fast and good enough for timers and nonces. The upstream nodes use their own
-- random sources, so the values never match theirs; the distributions do.
newtype Rng = Rng Word64
  deriving (Eq, Show, Read, Generic, NFData)

-- | The next 64 random bits.
nextWord64 :: Rng -> (Word64, Rng)
nextWord64 (Rng s) =
  let s' = s + 0x9e3779b97f4a7c15
      z1 = (s' `xor` (s' `shiftR` 30)) * 0xbf58476d1ce4e5b9
      z2 = (z1 `xor` (z1 `shiftR` 27)) * 0x94d049bb133111eb
   in (z2 `xor` (z2 `shiftR` 31), Rng s')

-- | A random number from zero to one less than the bound, which must be more
-- than zero.
randomBelow :: Word64 -> Rng -> (Word64, Rng)
randomBelow n g =
  let (w, g') = nextWord64 g
   in (w `mod` n, g')

-- | A delay drawn from an exponential distribution of the given mean, as
-- @rand_exp_duration@ of Bitcoin Core and @PoissonNextSend@ of Bitcoin Cash
-- Node, which both nodes use to time the announcements of transactions and
-- addresses.
poissonDelay :: Micros -> Rng -> (Micros, Rng)
poissonDelay mean g =
  let (w, g') = nextWord64 g
      -- 48 bits of the word make a number in (0, 1], as upstream does.
      u = (fromIntegral (w .&. 0xffffffffffff) + 1) / 281474976710656 :: Double
   in (round (negate (log u) * fromIntegral mean), g')


