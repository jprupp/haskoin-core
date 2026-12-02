{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Data
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The t'Network' record: what sets one chain apart from another, such as the
-- prefixes of its addresses and keys, the magic bytes of its messages, its
-- genesis block and the rules of its difficulty. The functions of the
-- library that depend on the chain take a t'Network' as an argument, rather
-- than a type for each chain, so that one program can serve several chains
-- and choose one at run time.
--
-- "Haskoin.Network.Constants" defines the networks that the library knows.
-- A program that needs other settings, such as a regtest with another
-- activation height, takes one of them and changes its fields with a record
-- update. Such a copy keeps the field @anchor@, which the header chain holds
-- as a checkpoint: a network with a chain of its own sets it to its genesis
-- block.
module Haskoin.Network.Data
  ( Network (..),
    ChainFamily (..),
    LateRules (..),
    UtxoCommitment (..),
    commitmentToHex,
    hexToCommitment,
    getNetworkTx,
  )
where

import Control.DeepSeq
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Bytes.Get (runGetS)
import Data.Bytes.Get (MonadGet)
import Data.Bytes.Serial (deserialize)
import Data.Maybe (fromMaybe)
import Data.String (IsString (..))
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64, Word8)
import GHC.Generics (Generic)
import Haskoin.Block.Common
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Transaction.Common (Tx, parseLegacyTx)
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Text.Read qualified as R

-- | The chain that a network belongs to, and so the reference node whose
-- rules it follows: Bitcoin Core for 'Bitcoin', Bitcoin Cash Node for
-- 'BitcoinCash'. Code that has to choose between the rules of the two chains
-- asks 'chain' of the t'Network'. Before this field it guessed from
-- 'sigHashForkId', which a network made by hand could set either way.
--
-- The name says a family of networks (a main network and its test
-- networks), and leaves @Chain@ to the programs that build on this
-- library, where it names a chain of headers or of blocks (haskoin-node,
-- haskoin-store): they import "Haskoin" whole without hiding anything.
data ChainFamily
  = -- | Bitcoin (BTC) and its test networks
    Bitcoin
  | -- | Bitcoin Cash (BCH) and its test networks
    BitcoinCash
  deriving (Eq, Ord, Show, Read, Enum, Bounded, Generic, NFData)

-- | The heights at which the reference node of a network starts rules of
-- today that it does not apply from the anchor. Validation applies only
-- the rules of today, from the anchor up (@doc\/validation\/README.md@);
-- this record is the one exception, and it exists because the node makes
-- one: Bitcoin Cash Node 29.2.0 keeps on its regtest the heights of
-- @CRegTestParams@ in @chainparams.cpp@ (@CSVHeight@ 576, @BIP65Height@
-- 1351, @BIP66Height@ 1251, @BIP34Height@ 100,000,000), so a regtest node
-- takes at low heights blocks that the rules of today refuse. A test that
-- hands such a node blocks, or that compares its verdicts with those of
-- the library, needs the library to do the same.
--
-- On the public networks those heights are far below the anchor, where no
-- rule is checked, and the field is 'Nothing'. Bitcoin Core 32.1 starts
-- every rule at height 0 or 1 on its regtest, so the networks of Bitcoin
-- have none either, and the rules of Bitcoin do not read the field. The
-- header rule of the block version reads 'bip34Height', 'bip65Height' and
-- 'bip66Height' of the t'Network' instead, on every network, as the node
-- does.
--
-- A field here does not name an old rule: it names the height from which
-- a rule of today applies. Below it the block is held to what the node
-- holds it to there, which is never stricter than the rule of today.
data LateRules = LateRules
  { -- | @CSVHeight@: from this height a block is held to the relative lock
    -- times of BIP 68, compares absolute lock times with the median time
    -- past of its parent (BIP 113; below, with its own timestamp), and runs
    -- @OP_CHECKSEQUENCEVERIFY@ (BIP 112; below, a no-op).
    csvHeight :: !BlockHeight,
    -- | @BIP65Height@: from this height a block runs
    -- @OP_CHECKLOCKTIMEVERIFY@; below, it is a no-op.
    cltvHeight :: !BlockHeight,
    -- | @BIP66Height@: from this height a block has the script flag of
    -- strict DER signatures. On Bitcoin Cash the flag changes no verdict,
    -- since the flags of strict encoding and of low S, on from block 1,
    -- ask for the same encoding; it is kept so that the flags are the
    -- node's.
    derSigHeight :: !BlockHeight,
    -- | @BIP34Height@: from this height the coinbase of a block must start
    -- with its height (BIP 34).
    coinbaseHeight :: !BlockHeight,
    -- | whether a block is refused when it makes an output that is already
    -- an unspent coin (BIP 30, @bad-txns-BIP30@). The node checks it on
    -- every block of its regtest: @ConnectBlock@ skips the check only
    -- above the BIP 34 block, when that block has the hash @BIP34Hash@,
    -- which is zero on regtest. Without the height in the coinbase two
    -- blocks can have the same coinbase, which is what the check refuses
    -- while the first one is unspent.
    bip30 :: !Bool
  }
  deriving (Eq, Show, Read, Generic, NFData)

-- | Network definition.
data Network = Network
  { -- | lowercase alphanumeric and dashes
    name :: !String,
    -- | the chain of the network, whose rules it follows
    chain :: !ChainFamily,
    -- | prefix for Base58 P2PKH addresses
    addrPrefix :: !Word8,
    -- | prefix for Base58 P2SH addresses
    scriptPrefix :: !Word8,
    -- | prefix for WIF private key
    secretPrefix :: !Word8,
    -- | prefix for extended public key
    xPubPrefix :: !Word32,
    -- | prefix for extended private key
    xPrvPrefix :: !Word32,
    -- | network magic
    magic :: !Word32,
    -- | genesis block header
    genesisHeader :: !BlockHeader,
    -- | coinbase transaction of the genesis block
    genesisTx :: !Tx,
    -- | maximum block size in bytes
    maxBlockSize :: !Int,
    -- | largest P2P message of any kind, in bytes. A message that carries
    -- block content (@block@, @cmpctblock@ or @blocktxn@) may be this large.
    -- Bitcoin Core refuses any message over 4,000,000 bytes
    -- (@MAX_PROTOCOL_MESSAGE_LENGTH@). Bitcoin Cash Node refuses those three
    -- messages over twice the block size. Use
    -- 'Haskoin.Network.Message.maxPayloadSize' for the limit of one command.
    --
    -- On Bitcoin Cash this is a fixed number, twice a block size of 32 MB,
    -- where the node works the limit out from a block size limit that
    -- grows when blocks fill up (the adaptive limit, active since 2024). The
    -- library does not follow that growth: it would need the sizes of the
    -- blocks of the chain, which a reader of messages does not have. No block
    -- is near the limit today. When the limit of the chain rises, a caller
    -- sets a larger number in its copy of the network, and 'maxBlockSize'
    -- with it.
    maxMessageSize :: !Word32,
    -- | largest P2P message that carries no block content, in bytes. This is
    -- @MAX_PROTOCOL_MESSAGE_LENGTH@ of the reference node: 4,000,000 on
    -- Bitcoin, where it is the limit of every message, and 2 MiB on Bitcoin
    -- Cash, where @CMessageHeader::IsOversized@ applies it to every message
    -- but @block@, @cmpctblock@ and @blocktxn@.
    maxProtocolMessageSize :: !Word32,
    -- | largest transaction position that a compact block message may name.
    -- BIP 152 and Bitcoin Core use 16 bits (65535). Bitcoin Cash Node uses 32.
    maxCompactBlockIndex :: !Word32,
    -- | maximum amount of satoshi
    maxSatoshi :: !Word64,
    -- | user agent string
    userAgent :: !ByteString,
    -- | default port for P2P connections
    defaultPort :: !Int,
    -- | allow min difficulty blocks (testnet)
    minDiffBlocks :: !Bool,
    -- | do not retarget difficulty (regtest)
    powNoRetarget :: !Bool,
    -- | enforce BIP94 block storm and time warp rules (testnet4)
    bip94 :: !Bool,
    -- | proof-of-work target higest possible value
    powLimit :: !Integer,
    -- | height at which BIP34 activates
    bip34Height :: !BlockHeight,
    -- | hash of the block at 'bip34Height', when the chain pins one. Bitcoin
    -- Core pins none on regtest.
    bip34Hash :: !(Maybe BlockHash),
    -- | block at which BIP65 activates
    bip65Height :: !BlockHeight,
    -- | block at which BIP66 activates
    bip66Height :: !BlockHeight,
    -- | time between difficulty retargets
    targetTimespan :: !Word32,
    -- | time between blocks
    targetSpacing :: !Word32,
    -- | blocks that the chain must hold at these heights, as the reference
    -- node pins them. 'Haskoin.Block.Headers.connectBlocks' refuses a header
    -- at such a height with another hash, and a fork below the last
    -- checkpoint the chain has reached. Bitcoin Core 32.1 has none, so the
    -- Bitcoin networks have none either; Bitcoin Cash Node keeps them.
    checkpoints :: ![(BlockHeight, BlockHash)],
    -- | height and hash of the anchor of validation: the first block mined
    -- under the rules that "Haskoin.Validation" implements (see
    -- @doc\/validation\/README.md@). A block below it is applied to the
    -- coins without its rules; the anchor and every block above it are
    -- validated in full. Like a checkpoint, the chain must hold it:
    -- 'Haskoin.Block.Headers.connectBlocks' refuses a header at its height
    -- with another hash, and a fork below it once the best chain has
    -- reached it. Height 0, the genesis block, where the rules of today
    -- apply from the first block (testnet4 of Bitcoin and both regtests;
    -- on the regtest of Bitcoin Cash, but those of 'lateRules').
    --
    -- On Bitcoin this departs from Bitcoin Core 32.1 on purpose: Core has
    -- no checkpoints, and a chain that left the anchor would be followed
    -- there and refused here. The library chooses to refuse a chain early
    -- rather than apply its old blocks without the rules that would judge
    -- them. A network made by a record update of 'Haskoin.Network.Constants.btc'
    -- or 'Haskoin.Network.Constants.btcTest' keeps their anchor, and refuses a
    -- chain of its own at that height: set it to the genesis block of the
    -- new chain, as the regtests do.
    --
    -- Not to be confused with 'asertAnchorBlock', the block from which the
    -- difficulty rule aserti3-2d of Bitcoin Cash counts.
    anchor :: !(BlockHeight, BlockHash),
    -- | the rules of today that the reference node starts above the anchor,
    -- at heights of its own, or 'Nothing' where every rule of today applies
    -- from the anchor. Only the regtest of Bitcoin Cash has them: see
    -- t'LateRules'. Read by the rules of Bitcoin Cash only.
    lateRules :: !(Maybe LateRules),
    -- | commitments to the set of unspent outputs that the library pins:
    -- for each entry, a height, the hash of the block at that height, and
    -- the commitment to the set after connecting that block, as the node of
    -- the chain prints it (@gettxoutsetinfo muhash@ of Bitcoin Core on
    -- Bitcoin, @gettxoutsetinfo ecmh@ of Bitcoin Cash Node on Bitcoin Cash).
    -- One entry at a height at most, in ascending order of height.
    --
    -- The entry at the parent of the anchor (height of the anchor less one)
    -- is the one that lets a caller start validation at the anchor from a
    -- snapshot of the coins: "Haskoin.Validation" checks a snapshot against
    -- it, and a caller that connects blocks while carrying a running hash
    -- of its coins is refused at any pinned height where its set differs.
    -- The other entries are sparse later heights (see
    -- @doc\/validation\/README.md@, which also says how to produce and
    -- check a value with @scripts\/utxo-commitments.sh@). Not a checkpoint:
    -- 'Haskoin.Block.Headers.connectBlocks' does not read it.
    --
    -- A network made by hand sets its own list; an empty list pins nothing.
    utxoCommitments :: ![(BlockHeight, BlockHash, UtxoCommitment)],
    -- | work that the best chain is known to have, @nMinimumChainWork@ of the
    -- reference node. Once the best block has this much work,
    -- 'Haskoin.Block.Headers.connectBlocks' refuses a new header with less,
    -- which can only be a fork from far below the tip. Zero on regtest.
    minimumChainWork :: !Integer,
    -- | BIP44 derivation path root
    bip44Coin :: !Word32,
    -- | DNS seeds of the network, as the reference node lists them. On
    -- regtest they are a placeholder that does not resolve (Bitcoin Core) or
    -- none (Bitcoin Cash Node).
    seeds :: ![String],
    -- | fork id for replay protection
    sigHashForkId :: !(Maybe Word32),
    -- | height of the first block that uses the EDA, the emergency difficulty
    -- rule of Bitcoin Cash (one above @uahfHeight@ in Bitcoin Cash Node).
    --
    -- Below this height the retarget rule of Bitcoin applies. The UAHF
    -- specification makes the EDA a rule of the fork block and of the blocks
    -- after it, and the blocks below were mined under the rule of Bitcoin.
    -- Bitcoin Cash Node has no such height: it applies the EDA to every
    -- block below the DAA. Both accept the real chains. They differ only on
    -- a made-up chain that leaves the real one below this height. There the
    -- library is the stricter side: the EDA only ever asks for less work.
    -- Set this field to @Just 1@ on a network of your own to get the rule of
    -- the node at every height.
    edaHeight :: !(Maybe Word32),
    -- | height of the first block that uses the DAA
    -- (one above @daaHeight@ in Bitcoin Cash Node)
    daaHeight :: !(Maybe Word32),
    -- | asert3-2d algorithm activation time
    -- TODO: Replace with block height after fork
    asertActivationTime :: !(Maybe Word32),
    -- | asert3-2d algorithm halflife (not used for non-BCH networks)
    asertHalfLife :: !Integer,
    -- | height and hash of the aserti3-2d anchor block, where it is known.
    -- The anchor is the first block whose median time past reached the
    -- activation time, and every later difficulty depends on it. Without this
    -- constant 'Haskoin.Block.Headers.asertAnchor' finds the anchor with a
    -- binary search down the chain, about 1,500 reads of the store at height
    -- 100,000. With it, one walk to the ancestor at that height is enough,
    -- about 80 reads, and the search is still used for a chain that does not
    -- hold this block.
    --
    -- The block must be the first whose median time past reaches the
    -- activation time. When the chain holds it, it is taken as the anchor
    -- without looking at its median time past, so a wrong block gives every
    -- block above it another difficulty, with no error. Set it only from a
    -- trusted source, such as the constants of the reference node.
    -- Bitcoin Cash Node keeps the same constant (@asertAnchorParams@). It is
    -- 'Nothing' on regtest, where every chain has its own anchor, and on
    -- testnet3, whose anchor block could not be checked against a second
    -- source when it was added.
    asertAnchorBlock :: !(Maybe (BlockHeight, BlockHash)),
    -- | segregated witness active
    segWit :: !Bool,
    -- | CashAddr prefix (for Bitcoin Cash)
    cashAddrPrefix :: !(Maybe Text),
    -- | Bech32 prefix (for SegWit network)
    bech32Prefix :: !(Maybe Text),
    -- | Subsidy halving interval
    halvingInterval :: !Word32
  }
  deriving (Eq, Show, Read, Generic, NFData)

-- | The 32 bytes that sum up a set of unspent outputs: the digest of a
-- multiset hash of its coins (see "Haskoin.Validation.UtxoHash", which
-- computes it). It is defined here, with the networks, so that a t'Network'
-- can pin values of it ('utxoCommitments').
--
-- 'Show', 'Read', 'IsString', 'commitmentToHex' and 'hexToCommitment' write
-- it as the node prints it: the bytes of the digest reversed, in
-- hexadecimal, as block hashes are printed. The field holds the digest in
-- its own order.
newtype UtxoCommitment = UtxoCommitment {get :: Hash256}
  deriving (Eq, Ord, Generic)

instance NFData UtxoCommitment where
  rnf (UtxoCommitment h) = rnf h

instance Show UtxoCommitment where
  showsPrec _ = shows . commitmentToHex

instance Read UtxoCommitment where
  readPrec = do
    R.String str <- R.lexP
    maybe R.pfail return (hexToCommitment (T.pack str))

-- | For the literals of 'utxoCommitments'. Hex that is not 32 bytes is a
-- mistake of the program, and an error when the value is used.
instance IsString UtxoCommitment where
  fromString s = fromMaybe (error ("Not a commitment to a coin set: " <> s)) (hexToCommitment (T.pack s))

-- | The commitment as @gettxoutsetinfo@ prints it (@muhash@, @ecmh@,
-- @muhash_testing@).
commitmentToHex :: UtxoCommitment -> Text
commitmentToHex (UtxoCommitment h) = encodeHex (B.reverse (fromShort h.get))

-- | Read the hex of 'commitmentToHex': 64 hexadecimal digits.
hexToCommitment :: Text -> Maybe UtxoCommitment
hexToCommitment t = do
  bytes <- decodeHex t
  if B.length bytes == 32
    then either (const Nothing) (Just . UtxoCommitment) (runGetS deserialize (B.reverse bytes))
    else Nothing

-- | Read a transaction as the reference node of the network reads one that
-- a peer sends. On a network with SegWit this is the extended format of BIP
-- 144, with its marker, flag and witness. On a network without SegWit it is
-- the old format only: Bitcoin Cash Node has no witness format, so it reads
-- the marker byte as an input count of zero. Reading the old format there
-- also means that a peer cannot make a Bitcoin Cash node build witness
-- stacks.
getNetworkTx :: (MonadGet m) => Network -> m Tx
getNetworkTx net
  | net.segWit = deserialize
  | otherwise = parseLegacyTx
{-# INLINE getNetworkTx #-}
