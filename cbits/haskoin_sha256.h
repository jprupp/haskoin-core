/*
 * The SHA-256 kernel of haskoin-core: SHA-256 and the double SHA-256 of
 * Bitcoin, with the SHA instructions of x86-64 processors when the
 * processor has them.
 *
 * Why: Bitcoin hashes everything with SHA-256, most of it twice: the id
 * of every transaction and block, every node of a merkle tree, every
 * signature hash. The crypton library, which haskoin-core uses for its
 * other hashes, has no code for the SHA instructions, which make SHA-256
 * several times faster.
 *
 * There are two implementations of the compression function of SHA-256
 * for one message: one with the SHA instructions, and a portable one in
 * plain C. The first is compiled with a function attribute, not with a
 * compiler flag, so the program still runs on a processor without the
 * instructions, and on any other architecture only the portable one is
 * compiled. The processor is asked once (cpuid) which one it can run. A
 * context can also be made with a given implementation, so that a test
 * checks each of them on the same machine. A third one, with AVX2, hashes
 * eight messages at once, for the batch functions at the end.
 *
 * Several threads can hash at once, each with contexts of its own: the
 * only state shared between calls is the answer of the processor, which is
 * the same for every thread. No function allocates memory.
 *
 * Haskoin.Crypto.Hash.Kernel is the Haskell binding, and Haskoin.Crypto.Hash
 * hashes with it. haskoin-core installs this header and its library holds
 * the symbols, so that the C code of another package can include
 * "haskoin_sha256.h" and call these functions directly.
 */

#ifndef HASKOIN_SHA256_H
#define HASKOIN_SHA256_H

#include <stddef.h>
#include <stdint.h>

/* Bytes of a digest. */
#define HASKOIN_SHA256_SIZE 32

/* Bytes of a block, the unit of the compression function. */
#define HASKOIN_SHA256_BLOCK 64

/* The implementations of the compression function. */
enum haskoin_sha256_impl {
    /* plain C, on every processor */
    HASKOIN_SHA256_PORTABLE = 0,
    /* the SHA instructions of x86-64, with SSSE3 and SSE4.1 */
    HASKOIN_SHA256_SHANI = 1,
    /* Eight messages at once, one in each 32-bit lane of the 256-bit
     * registers of AVX2: for the batch functions only. A context made
     * with it hashes its one message with the portable function. */
    HASKOIN_SHA256_AVX2 = 2,
};

/* A compression function: hashes "count" blocks of 64 bytes into
 * "state". */
typedef void (*haskoin_sha256_compress)(uint32_t state[8],
                                        const uint8_t *blocks,
                                        size_t count);

/*
 * The state of a hash that is given its message in parts. The fields are
 * private to haskoin_sha256.c: use the functions below. A context
 * holds no pointer to memory, so it can be copied with memcpy, for
 * example to hash two messages that start with the same bytes.
 */
typedef struct haskoin_sha256_ctx {
    uint32_t state[8];
    /* bytes of the message given so far */
    uint64_t size;
    /* the last bytes of the message, size % 64 of them, that do not make
     * a whole block yet */
    uint8_t pending[HASKOIN_SHA256_BLOCK];
    haskoin_sha256_compress compress;
} haskoin_sha256_ctx;

/* A range of memory, one part of a message. "data" may be NULL when
 * "size" is 0. */
struct haskoin_sha256_range {
    const void *data;
    size_t size;
};

/* 1 when this processor can run the implementation "impl", else 0. */
int haskoin_sha256_available(int impl);

/* The fastest implementation of one message that this processor can run:
 * the SHA instructions, else plain C. */
int haskoin_sha256_best(void);

/*
 * The fastest implementation of many messages that this processor can
 * run: the SHA instructions, else AVX2, else plain C.
 *
 * Nothing changes either choice: a program always hashes with the fastest
 * code its processor runs. A test or a measure of a slower implementation
 * names it to the "_impl" functions below, for its own calls only.
 */
int haskoin_sha256_best_batch(void);

/* sizeof(haskoin_sha256_ctx), for a caller that cannot read this
 * file, such as Haskell. Its alignment is at most 16. */
size_t haskoin_sha256_ctx_size(void);

/* Starts a hash with the fastest implementation. */
void haskoin_sha256_init(haskoin_sha256_ctx *ctx);

/* Starts a hash with the implementation "impl". Returns 1, or 0 when this
 * processor cannot run it, and then leaves "ctx" as it was. */
int haskoin_sha256_init_impl(haskoin_sha256_ctx *ctx,
                             int impl);

/* Adds "size" bytes at "data" to the message. */
void haskoin_sha256_update(haskoin_sha256_ctx *ctx,
                           const void *data, size_t size);

/* Writes the SHA-256 of the message to "out". The context is then spent:
 * start it again before another hash. */
void haskoin_sha256_final(haskoin_sha256_ctx *ctx,
                          uint8_t out[HASKOIN_SHA256_SIZE]);

/* Writes the SHA-256 of the SHA-256 of the message to "out", as Bitcoin
 * hashes. The context is then spent. */
void haskoin_sha256d_final(haskoin_sha256_ctx *ctx,
                           uint8_t out[HASKOIN_SHA256_SIZE]);

/*
 * One call for a whole message, with the fastest implementation. The
 * "_ranges" functions hash "count" ranges of memory as one message, in
 * their order, without copying them together: the id of a SegWit
 * transaction is the double hash of its version, its inputs and outputs,
 * and its lock time, which are three ranges of the block. "out" may be
 * one of the inputs.
 */
void haskoin_sha256(uint8_t out[HASKOIN_SHA256_SIZE],
                    const void *data, size_t size);
void haskoin_sha256d(uint8_t out[HASKOIN_SHA256_SIZE],
                     const void *data, size_t size);
void haskoin_sha256_ranges(
    uint8_t out[HASKOIN_SHA256_SIZE],
    const struct haskoin_sha256_range *ranges, size_t count);
void haskoin_sha256d_ranges(
    uint8_t out[HASKOIN_SHA256_SIZE],
    const struct haskoin_sha256_range *ranges, size_t count);

/*
 * ---- Many messages at once ----
 *
 * Why: a processor without the SHA instructions hashes one message at
 * about 300 MB a second, and the scan of a chain is then mostly SHA-256:
 * the id of each transaction, each node of each merkle tree, the address
 * key of each output. These are many short messages that do not depend
 * on each other, so eight of them can go through the compression function
 * together, one in each lane of a register of AVX2, at three to four
 * times the rate. With the SHA instructions, one message at a time is
 * faster still, and these functions then hash each message in turn.
 *
 * Each function gives the same digests whatever the implementation. The
 * "_impl" functions take the implementation, for a test of each on one
 * machine, and return 0 and write nothing when the processor cannot run
 * it. The others use haskoin_sha256_best_batch().
 */

/* A message in at most three parts, as the id of a SegWit transaction
 * needs. */
struct haskoin_sha256_message {
    struct haskoin_sha256_range ranges[3];
    /* how many of the ranges are used */
    size_t count;
};

/* The double SHA-256 of each of "count" messages, of any sizes. */
void haskoin_sha256d_many(
    uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const struct haskoin_sha256_message *messages, size_t count);
int haskoin_sha256d_many_impl(
    int impl, uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const struct haskoin_sha256_message *messages, size_t count);

/* The double SHA-256 of each of "count" messages of 64 bytes, one after
 * the other at "in": the parents of the pairs of nodes of a level of a
 * merkle tree. "out" must not overlap "in". */
void haskoin_sha256d_pairs(uint8_t (*out)[HASKOIN_SHA256_SIZE],
                           const uint8_t *in, size_t count);
int haskoin_sha256d_pairs_impl(
    int impl, uint8_t (*out)[HASKOIN_SHA256_SIZE], const uint8_t *in,
    size_t count);

/* The SHA-256 of each of "count" messages of at most 55 bytes, each given
 * as its one block of 64 bytes with the padding written:
 * haskoin_sha256_pad writes it. */
void haskoin_sha256_padded(
    uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const uint8_t (*blocks)[HASKOIN_SHA256_BLOCK], size_t count);
int haskoin_sha256_padded_impl(
    int impl, uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const uint8_t (*blocks)[HASKOIN_SHA256_BLOCK], size_t count);

/* The largest message that is one block with its padding. */
#define HASKOIN_SHA256_ONE_BLOCK 55

/* Writes to "block" a message of "size" bytes, 55 at most, with its
 * padding. */
void haskoin_sha256_pad(uint8_t block[HASKOIN_SHA256_BLOCK],
                        const void *data, size_t size);

#endif
