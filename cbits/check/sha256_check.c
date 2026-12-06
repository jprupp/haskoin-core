/*
 * A check of the SHA-256 kernel, for run.sh, which compiles it with the
 * address and undefined-behaviour sanitizers. It hashes every length from
 * 0 to MAX_SIZE bytes at every alignment, in one piece and in several, with
 * each implementation the processor can run. Each message lies at the very
 * end of its own allocation, so that a read past its end is caught.
 *
 * The digests of the standard messages are written out, from FIPS 180-4
 * and from coreutils' sha256sum. For the other messages the
 * implementations must agree with each other, and every way of giving a
 * message must give the digest of the message in one piece.
 *
 * The batch functions are checked against the hash of each message alone.
 *
 * Prints what failed and exits with 1, or exits with 0. With the argument
 * "bench" it prints the rate of each implementation instead.
 */

/* for clock_gettime of the bench */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "haskoin_sha256.h"

#define MAX_SIZE 300
#define MAX_OFFSET 16
#define DIGEST HASKOIN_SHA256_SIZE

static int failures = 0;

static void fail(const char *what, int impl, size_t size, size_t offset)
{
    if (failures++ < 20)
        printf("FAIL %s: implementation %d, %zu bytes at offset %zu\n", what,
               impl, size, offset);
}

static void to_hex(const uint8_t digest[DIGEST], char hex[2 * DIGEST + 1])
{
    for (int i = 0; i < DIGEST; i++)
        sprintf(hex + 2 * i, "%02x", digest[i]);
}

/* A fixed message of "size" bytes, at the end of an allocation of
 * "offset" + "size" bytes. Free it with free(message - offset). */
static uint8_t *message(size_t size, size_t offset)
{
    uint8_t *start = malloc(offset + size + (offset + size == 0));
    uint8_t *m = start + offset;
    uint32_t x = 0x9e3779b9u ^ (uint32_t)size;
    for (size_t i = 0; i < size; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        m[i] = (uint8_t)x;
    }
    return m;
}

static void hash_with(int impl, int twice, const uint8_t *data, size_t size,
                      uint8_t out[DIGEST])
{
    haskoin_sha256_ctx ctx;
    haskoin_sha256_init_impl(&ctx, impl);
    haskoin_sha256_update(&ctx, data, size);
    if (twice)
        haskoin_sha256d_final(&ctx, out);
    else
        haskoin_sha256_final(&ctx, out);
}

/* The standard messages, each repeated "times" times */
struct vector {
    const char *text;
    size_t times;
    const char *digest;
};

static const struct vector vectors[] = {
    {"", 1, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"abc", 1, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
    {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 1,
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
    {"a", 1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"},
    {"a", 55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"},
    {"a", 56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"},
    {"a", 64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"},
    {"a", 120, "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"},
};

static void check_vectors(int impl)
{
    for (size_t v = 0; v < sizeof vectors / sizeof vectors[0]; v++) {
        haskoin_sha256_ctx ctx;
        size_t len = strlen(vectors[v].text);
        haskoin_sha256_init_impl(&ctx, impl);
        for (size_t i = 0; i < vectors[v].times; i++)
            haskoin_sha256_update(&ctx, vectors[v].text, len);
        uint8_t out[DIGEST];
        char hex[2 * DIGEST + 1];
        haskoin_sha256_final(&ctx, out);
        to_hex(out, hex);
        if (strcmp(hex, vectors[v].digest) != 0)
            fail("standard vector", impl, len * vectors[v].times, 0);
    }
}

/* The message in pieces of "step" bytes, the last one shorter */
static void check_steps(int impl, const uint8_t *m, size_t size,
                        const uint8_t want[DIGEST], size_t offset)
{
    for (size_t step = 1; step <= 130; step += step < 8 ? 1 : 61) {
        haskoin_sha256_ctx ctx;
        haskoin_sha256_init_impl(&ctx, impl);
        for (size_t at = 0; at < size; at += step)
            haskoin_sha256_update(
                &ctx, m + at, size - at < step ? size - at : step);
        uint8_t out[DIGEST];
        haskoin_sha256_final(&ctx, out);
        if (memcmp(out, want, DIGEST) != 0)
            fail("pieces of the same size", impl, size, offset);
    }
}

/* The one-call functions, which use the fastest implementation, on the
 * message in three ranges, as the id of a SegWit transaction is, and in
 * one range, with an empty range around it */
static void check_ranges(const uint8_t *m, size_t size,
                         const uint8_t single[DIGEST],
                         const uint8_t twice[DIGEST], size_t offset)
{
    int best = haskoin_sha256_best();
    size_t a = size / 3, b = size - size / 5;
    struct haskoin_sha256_range three[] = {
        {m, a}, {m + a, b - a}, {m + b, size - b}};
    struct haskoin_sha256_range padded[] = {
        {NULL, 0}, {m, size}, {NULL, 0}};
    uint8_t out[DIGEST];

    haskoin_sha256_ranges(out, three, 3);
    if (memcmp(out, single, DIGEST) != 0)
        fail("sha256_ranges in three", best, size, offset);
    haskoin_sha256d_ranges(out, three, 3);
    if (memcmp(out, twice, DIGEST) != 0)
        fail("sha256d_ranges in three", best, size, offset);
    haskoin_sha256_ranges(out, padded, 3);
    if (memcmp(out, single, DIGEST) != 0)
        fail("sha256_ranges with empty ranges", best, size, offset);
    haskoin_sha256(out, m, size);
    if (memcmp(out, single, DIGEST) != 0)
        fail("sha256", best, size, offset);
    haskoin_sha256d(out, m, size);
    if (memcmp(out, twice, DIGEST) != 0)
        fail("sha256d", best, size, offset);
}

/* Every implementation gives the digest of the portable one, and the
 * double hash is the hash of the hash */
static void check_message(size_t size, size_t offset)
{
    uint8_t *m = message(size, offset);
    uint8_t single[DIGEST], twice[DIGEST], again[DIGEST];
    hash_with(HASKOIN_SHA256_PORTABLE, 0, m, size, single);
    hash_with(HASKOIN_SHA256_PORTABLE, 1, m, size, twice);
    hash_with(HASKOIN_SHA256_PORTABLE, 0, single, DIGEST, again);
    if (memcmp(twice, again, DIGEST) != 0)
        fail("double hash", HASKOIN_SHA256_PORTABLE, size, offset);

    for (int impl = 0; impl <= HASKOIN_SHA256_AVX2; impl++) {
        if (!haskoin_sha256_available(impl))
            continue;
        uint8_t out[DIGEST];
        hash_with(impl, 0, m, size, out);
        if (memcmp(out, single, DIGEST) != 0)
            fail("one piece", impl, size, offset);
        hash_with(impl, 1, m, size, out);
        if (memcmp(out, twice, DIGEST) != 0)
            fail("double hash in one piece", impl, size, offset);
        check_steps(impl, m, size, single, offset);
    }
    check_ranges(m, size, single, twice, offset);
    free(m - offset);
}

/*
 * The batch functions, with each implementation: batches of every count
 * from 0 to 40 of messages of sizes that differ much, each in one, two or
 * three ranges, against the double hash of each message alone; then the
 * pairs of a level of a merkle tree and the padded blocks.
 */
static void check_batches(int impl)
{
    enum { MOST = 40 };
    static const size_t sizes[] = {0,  1,   31,  32,  55,  56,   63,  64,
                                   65, 119, 120, 127, 128, 129,  250, 300,
                                   64, 64,  700, 9,   33,  5000, 100, 191};
    for (size_t count = 0; count <= MOST; count++) {
        uint8_t *data[MOST];
        struct haskoin_sha256_message messages[MOST];
        uint8_t want[MOST][DIGEST], got[MOST + 1][DIGEST];
        memset(messages, 0, sizeof messages);
        for (size_t i = 0; i < count; i++) {
            size_t size = sizes[(i * 7 + count) % (sizeof sizes / sizeof sizes[0])];
            size_t a = size / 3, b = size - size / 5;
            data[i] = message(size, i % 5);
            hash_with(HASKOIN_SHA256_PORTABLE, 1, data[i], size, want[i]);
            switch ((i + count) % 3) {
            case 0:
                messages[i] = (struct haskoin_sha256_message){
                    {{data[i], size}}, 1};
                break;
            case 1:
                messages[i] = (struct haskoin_sha256_message){
                    {{data[i], a}, {data[i] + a, size - a}}, 2};
                break;
            default:
                messages[i] = (struct haskoin_sha256_message){
                    {{data[i], a}, {data[i] + a, b - a}, {data[i] + b, size - b}},
                    3};
            }
        }
        memset(got, 0xee, sizeof got);
        if (!haskoin_sha256d_many_impl(impl, got, messages, count))
            fail("sha256d_many refused", impl, count, 0);
        for (size_t i = 0; i < count; i++)
            if (memcmp(got[i], want[i], DIGEST) != 0)
                fail("sha256d_many", impl, count, i);
        for (size_t i = 0; i < DIGEST; i++)
            if (got[count][i] != 0xee)
                fail("sha256d_many wrote past its digests", impl, count, i);
        for (size_t i = 0; i < count; i++)
            free(data[i] - i % 5);

        /* pairs: "count" messages of 64 bytes, end to end */
        uint8_t *nodes = message(64 * count, 3);
        memset(got, 0xee, sizeof got);
        if (!haskoin_sha256d_pairs_impl(impl, got, nodes, count))
            fail("sha256d_pairs refused", impl, count, 0);
        for (size_t i = 0; i < count; i++) {
            uint8_t parent[DIGEST];
            hash_with(HASKOIN_SHA256_PORTABLE, 1, nodes + 64 * i, 64, parent);
            if (memcmp(got[i], parent, DIGEST) != 0)
                fail("sha256d_pairs", impl, count, i);
        }
        if (got[count][0] != 0xee)
            fail("sha256d_pairs wrote past its digests", impl, count, 0);

        /* padded blocks: messages of 0 to 55 bytes */
        uint8_t blocks[MOST][HASKOIN_SHA256_BLOCK];
        for (size_t i = 0; i < count; i++)
            haskoin_sha256_pad(blocks[i], nodes + i, (i * 11 + count) % 56);
        memset(got, 0xee, sizeof got);
        if (!haskoin_sha256_padded_impl(
                impl, got, (const uint8_t (*)[HASKOIN_SHA256_BLOCK])blocks,
                count))
            fail("sha256_padded refused", impl, count, 0);
        for (size_t i = 0; i < count; i++) {
            uint8_t single[DIGEST];
            hash_with(HASKOIN_SHA256_PORTABLE, 0, nodes + i,
                      (i * 11 + count) % 56, single);
            if (memcmp(got[i], single, DIGEST) != 0)
                fail("sha256_padded", impl, count, i);
        }
        if (got[count][0] != 0xee)
            fail("sha256_padded wrote past its digests", impl, count, 0);
        free(nodes - 3);
    }
}

/* With "bench" as argument: the bytes a second of each implementation,
 * on messages of 64 bytes (the nodes of a merkle tree) and of 500 (a
 * transaction), in batches of 64. Not a check. */
#include <time.h>
static double seconds_now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void bench(void)
{
    enum { BATCH = 64, ROUNDS = 20000 };
    static const size_t sizes[] = {64, 500};
    uint8_t *data = message(BATCH * 500, 0);
    for (int impl = 0; impl <= HASKOIN_SHA256_AVX2; impl++) {
        if (!haskoin_sha256_available(impl))
            continue;
        for (size_t s = 0; s < 2; s++) {
            struct haskoin_sha256_message messages[BATCH];
            uint8_t out[BATCH][DIGEST];
            for (size_t i = 0; i < BATCH; i++)
                messages[i] = (struct haskoin_sha256_message){
                    {{data + i * sizes[s], sizes[s]}}, 1};
            double start = seconds_now();
            for (int round = 0; round < ROUNDS; round++)
                haskoin_sha256d_many_impl(impl, out, messages, BATCH);
            double took = seconds_now() - start;
            printf("implementation %d, double hash of %zu bytes: %.0f MB/s, %.0f ns a message (%02x)\n",
                   impl, sizes[s], (double)(BATCH * ROUNDS) * (double)sizes[s] / took / 1e6,
                   took / (BATCH * ROUNDS) * 1e9, out[0][0]);
        }
    }
    free(data);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "bench") == 0) {
        bench();
        return 0;
    }
    haskoin_sha256_ctx ctx;
    if (haskoin_sha256_init_impl(&ctx, 99) != 0)
        fail("an unknown implementation is refused", 99, 0, 0);

    for (int impl = 0; impl <= HASKOIN_SHA256_AVX2; impl++) {
        if (haskoin_sha256_available(impl)) {
            printf("implementation %d: checked\n", impl);
            check_vectors(impl);
            check_batches(impl);
        } else {
            printf("implementation %d: this processor cannot run it\n", impl);
        }
    }
    for (size_t size = 0; size <= MAX_SIZE; size++)
        for (size_t offset = 0; offset < MAX_OFFSET; offset++)
            check_message(size, offset);

    printf("sha256: %d failures\n", failures);
    return failures > 0;
}
