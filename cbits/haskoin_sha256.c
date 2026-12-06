/*
 * SHA-256 as FIPS 180-4 defines it, with two implementations of its
 * compression function: the SHA instructions of x86-64 and plain C.
 * haskoin_sha256.h says why and how to use it.
 *
 * The padding, the contexts and the double hash are written once, over a
 * pointer to the compression function that the context holds. The choice
 * of implementation is then made once for each hash, when the context
 * starts, and costs one indirect call for each run of blocks.
 */

#include <stdatomic.h>
#include <string.h>

#include "haskoin_sha256.h"

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define HAVE_SHANI 1
#include <cpuid.h>
#include <immintrin.h>
#endif

_Static_assert(_Alignof(haskoin_sha256_ctx) <= 16,
               "the Haskell binding allocates contexts aligned to 16");

/* The first 32 bits of the fractional parts of the square roots of the
 * first 8 primes (FIPS 180-4, 5.3.3). */
static const uint32_t initial_state[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

/* The first 32 bits of the fractional parts of the cube roots of the
 * first 64 primes (FIPS 180-4, 4.2.2). Aligned so that the SHA
 * instructions load four of them at once. */
static _Alignas(16) const uint32_t round_constants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static uint32_t load_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 |
           (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static void store_be64(uint8_t *p, uint64_t x)
{
    store_be32(p, (uint32_t)(x >> 32));
    store_be32(p + 4, (uint32_t)x);
}

/* ---- The portable implementation (FIPS 180-4, 6.2.2) ---- */

static uint32_t rotr(uint32_t x, int n) { return x >> n | x << (32 - n); }
static uint32_t big_sigma0(uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
static uint32_t big_sigma1(uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }
static uint32_t small_sigma0(uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ x >> 3; }
static uint32_t small_sigma1(uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ x >> 10; }
/* Ch and Maj of the standard, (x & y) ^ (~x & z) and
 * (x & y) ^ (x & z) ^ (y & z), in forms with fewer operations that give the
 * same bits: with the rounds below they make the portable implementation
 * as fast as that of crypton, which the forms of the standard left 10%
 * behind on long messages. */
static uint32_t choose(uint32_t x, uint32_t y, uint32_t z) { return z ^ (x & (y ^ z)); }
static uint32_t majority(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (z & (x | y)); }

static void compress_portable(uint32_t state[8], const uint8_t *blocks,
                              size_t count)
{
    for (; count > 0; count--, blocks += HASKOIN_SHA256_BLOCK) {
        uint32_t w[64];
        for (int t = 0; t < 16; t++)
            w[t] = load_be32(blocks + 4 * t);
        for (int t = 16; t < 64; t++)
            w[t] = small_sigma1(w[t - 2]) + w[t - 7] + small_sigma0(w[t - 15]) +
                   w[t - 16];

        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        /* Eight rounds at a time, each with the names of the words moved
         * one place: a round changes only d and h, and the next one reads
         * the old a as b and so on, so that no round copies the words to
         * their next names. */
#define ROUND(a, b, c, d, e, f, g, h, t)                                     \
    do {                                                                     \
        uint32_t t1 = h + big_sigma1(e) + choose(e, f, g) +                  \
                      round_constants[t] + w[t];                             \
        d += t1;                                                             \
        h = t1 + big_sigma0(a) + majority(a, b, c);                          \
    } while (0)
        for (int t = 0; t < 64; t += 8) {
            ROUND(a, b, c, d, e, f, g, h, t);
            ROUND(h, a, b, c, d, e, f, g, t + 1);
            ROUND(g, h, a, b, c, d, e, f, t + 2);
            ROUND(f, g, h, a, b, c, d, e, t + 3);
            ROUND(e, f, g, h, a, b, c, d, t + 4);
            ROUND(d, e, f, g, h, a, b, c, t + 5);
            ROUND(c, d, e, f, g, h, a, b, t + 6);
            ROUND(b, c, d, e, f, g, h, a, t + 7);
        }
#undef ROUND
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }
}

/* ---- The implementation with the SHA instructions of x86-64 ----
 *
 * The sequence of instructions is the one of the white paper of Intel,
 * "Intel SHA Extensions: New Instructions Supporting the Secure Hash
 * Algorithm on Intel Architecture Processors" (Gulley et al., 2013), as
 * the public-domain code of Jeffrey Walton (github.com/noloader/
 * SHA-Intrinsics, sha256-x86.c) writes it with intrinsics. This code was
 * written from that description, with a loop where that code repeats
 * itself.
 *
 * The instructions keep the eight words of the state in two registers,
 * named by their words from the highest to the lowest: ABEF and CDGH.
 * Each sha256rnds2 makes two rounds and turns (CDGH, ABEF) into the new
 * ABEF, while the old ABEF becomes the new CDGH.
 */
#ifdef HAVE_SHANI

#define SHANI_TARGET __attribute__((target("sha,sse4.1,ssse3")))

/* Four rounds from four words of the message schedule, from the "group"
 * of four rounds that it is, 0 to 15. */
SHANI_TARGET static inline void four_rounds(__m128i *abef, __m128i *cdgh,
                                            __m128i words, int group)
{
    __m128i k = _mm_load_si128((const __m128i *)&round_constants[4 * group]);
    __m128i wk = _mm_add_epi32(words, k);
    *cdgh = _mm_sha256rnds2_epu32(*cdgh, *abef, wk);
    /* the two higher words, for the next two rounds */
    *abef = _mm_sha256rnds2_epu32(*abef, *cdgh, _mm_shuffle_epi32(wk, 0x0E));
}

/* The next four words of the message schedule, from the last sixteen:
 * w0 holds the oldest four and w3 the newest. */
SHANI_TARGET static inline __m128i next_words(__m128i w0, __m128i w1,
                                              __m128i w2, __m128i w3)
{
    __m128i partial = _mm_sha256msg1_epu32(w0, w1);
    /* the words 7 back from each new one */
    partial = _mm_add_epi32(partial, _mm_alignr_epi8(w3, w2, 4));
    return _mm_sha256msg2_epu32(partial, w3);
}

SHANI_TARGET static void compress_shani(uint32_t state[8],
                                        const uint8_t *blocks, size_t count)
{
    /* Reverses the bytes of each 32-bit word: the message is big-endian */
    const __m128i byteswap =
        _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);

    __m128i dcba = _mm_loadu_si128((const __m128i *)&state[0]);
    __m128i hgfe = _mm_loadu_si128((const __m128i *)&state[4]);
    __m128i cdab = _mm_shuffle_epi32(dcba, 0xB1);
    __m128i efgh = _mm_shuffle_epi32(hgfe, 0x1B);
    __m128i abef = _mm_alignr_epi8(cdab, efgh, 8);
    __m128i cdgh = _mm_blend_epi16(efgh, cdab, 0xF0);

    for (; count > 0; count--, blocks += HASKOIN_SHA256_BLOCK) {
        __m128i abef_start = abef, cdgh_start = cdgh;
        /* the last sixteen words of the schedule, four in each register;
         * group g of rounds uses w[g % 4] */
        __m128i w[4];
        for (int i = 0; i < 4; i++)
            w[i] = _mm_shuffle_epi8(
                _mm_loadu_si128((const __m128i *)(blocks + 16 * i)), byteswap);
        /* unrolled, so that w stays in registers */
#pragma GCC unroll 16
        for (int g = 0; g < 16; g++) {
            if (g >= 4)
                w[g % 4] = next_words(w[g % 4], w[(g + 1) % 4],
                                      w[(g + 2) % 4], w[(g + 3) % 4]);
            four_rounds(&abef, &cdgh, w[g % 4], g);
        }
        abef = _mm_add_epi32(abef, abef_start);
        cdgh = _mm_add_epi32(cdgh, cdgh_start);
    }

    __m128i feba = _mm_shuffle_epi32(abef, 0x1B);
    __m128i dchg = _mm_shuffle_epi32(cdgh, 0xB1);
    _mm_storeu_si128((__m128i *)&state[0], _mm_blend_epi16(feba, dchg, 0xF0));
    _mm_storeu_si128((__m128i *)&state[4], _mm_alignr_epi8(dchg, feba, 8));
}

/* Whether the processor has the SHA instructions and the SSSE3 and
 * SSE4.1 instructions that go with them. */
static int ask_processor(void)
{
    unsigned int eax, ebx, ecx, edx;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx))
        return 0;
    if (!(ecx & bit_SSSE3) || !(ecx & bit_SSE4_1))
        return 0;
    if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx))
        return 0;
    return (ebx & bit_SHA) != 0;
}

/* The answer of the processor, asked once: cpuid is slow, and much slower
 * in a virtual machine. -1 until asked. Two threads that ask at once
 * store the same answer. */
static atomic_int has_shani = -1;

static int processor_has_shani(void)
{
    int known = atomic_load_explicit(&has_shani, memory_order_relaxed);
    if (known < 0) {
        known = ask_processor();
        atomic_store_explicit(&has_shani, known, memory_order_relaxed);
    }
    return known;
}

/* ---- Eight messages at once, with AVX2 ---- */

#define AVX2_TARGET __attribute__((target("avx2")))

/* The answer of the processor and of the system about AVX2, asked once:
 * -1 until asked. */
static atomic_int has_avx2 = -1;

static int processor_has_avx2(void)
{
    int known = atomic_load_explicit(&has_avx2, memory_order_relaxed);
    if (known < 0) {
        /* also asks whether the system keeps the 256-bit registers */
        known = __builtin_cpu_supports("avx2") ? 1 : 0;
        atomic_store_explicit(&has_avx2, known, memory_order_relaxed);
    }
    return known;
}

AVX2_TARGET static inline __m256i rotr8(__m256i x, int n)
{
    return _mm256_or_si256(_mm256_srli_epi32(x, n), _mm256_slli_epi32(x, 32 - n));
}

AVX2_TARGET static inline __m256i add8(__m256i a, __m256i b)
{
    return _mm256_add_epi32(a, b);
}

AVX2_TARGET static inline __m256i xor3(__m256i a, __m256i b, __m256i c)
{
    return _mm256_xor_si256(_mm256_xor_si256(a, b), c);
}

/*
 * Eight words of each of eight blocks, from word "first" on, as eight
 * registers: register i holds word first + i of every block, lane L that
 * of block L, with the bytes of each word reversed. One load of 32 bytes
 * for each block, and a transposition of the 8 x 8 words in registers:
 * loading the words one at a time and gathering them through memory cost
 * a fifth of the compression.
 */
AVX2_TARGET static inline void load_words(const uint8_t *const blocks[8],
                                          int first, __m256i words[8])
{
    /* Reverses the bytes of each 32-bit word: the message is big-endian */
    const __m256i byteswap =
        _mm256_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL,
                          0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
    __m256i r[8], t[8], u[8];
    for (int lane = 0; lane < 8; lane++)
        r[lane] = _mm256_shuffle_epi8(
            _mm256_loadu_si256((const __m256i *)(blocks[lane] + 4 * first)),
            byteswap);
    /* pairs of lanes, word by word: t[2k] has words 0, 1 and 4, 5 of
     * lanes 2k and 2k + 1, t[2k + 1] words 2, 3 and 6, 7 */
    for (int k = 0; k < 4; k++) {
        t[2 * k] = _mm256_unpacklo_epi32(r[2 * k], r[2 * k + 1]);
        t[2 * k + 1] = _mm256_unpackhi_epi32(r[2 * k], r[2 * k + 1]);
    }
    /* four lanes: u[4h + j] has word j and word j + 4 of lanes 4h to
     * 4h + 3, in its two halves */
    for (int h = 0; h < 2; h++) {
        u[4 * h + 0] = _mm256_unpacklo_epi64(t[4 * h], t[4 * h + 2]);
        u[4 * h + 1] = _mm256_unpackhi_epi64(t[4 * h], t[4 * h + 2]);
        u[4 * h + 2] = _mm256_unpacklo_epi64(t[4 * h + 1], t[4 * h + 3]);
        u[4 * h + 3] = _mm256_unpackhi_epi64(t[4 * h + 1], t[4 * h + 3]);
    }
    for (int j = 0; j < 4; j++) {
        words[j] = _mm256_permute2x128_si256(u[j], u[4 + j], 0x20);
        words[j + 4] = _mm256_permute2x128_si256(u[j], u[4 + j], 0x31);
    }
}

/* The round constants, each in the eight lanes of a register: a round
 * adds its constant from memory, with no instruction to broadcast it. */
#define K8(k) {k, k, k, k, k, k, k, k}
static _Alignas(32) const uint32_t round_constants8[64][8] = {
    K8(0x428a2f98), K8(0x71374491),
    K8(0xb5c0fbcf), K8(0xe9b5dba5),
    K8(0x3956c25b), K8(0x59f111f1),
    K8(0x923f82a4), K8(0xab1c5ed5),
    K8(0xd807aa98), K8(0x12835b01),
    K8(0x243185be), K8(0x550c7dc3),
    K8(0x72be5d74), K8(0x80deb1fe),
    K8(0x9bdc06a7), K8(0xc19bf174),
    K8(0xe49b69c1), K8(0xefbe4786),
    K8(0x0fc19dc6), K8(0x240ca1cc),
    K8(0x2de92c6f), K8(0x4a7484aa),
    K8(0x5cb0a9dc), K8(0x76f988da),
    K8(0x983e5152), K8(0xa831c66d),
    K8(0xb00327c8), K8(0xbf597fc7),
    K8(0xc6e00bf3), K8(0xd5a79147),
    K8(0x06ca6351), K8(0x14292967),
    K8(0x27b70a85), K8(0x2e1b2138),
    K8(0x4d2c6dfc), K8(0x53380d13),
    K8(0x650a7354), K8(0x766a0abb),
    K8(0x81c2c92e), K8(0x92722c85),
    K8(0xa2bfe8a1), K8(0xa81a664b),
    K8(0xc24b8b70), K8(0xc76c51a3),
    K8(0xd192e819), K8(0xd6990624),
    K8(0xf40e3585), K8(0x106aa070),
    K8(0x19a4c116), K8(0x1e376c08),
    K8(0x2748774c), K8(0x34b0bcb5),
    K8(0x391c0cb3), K8(0x4ed8aa4a),
    K8(0x5b9cca4f), K8(0x682e6ff3),
    K8(0x748f82ee), K8(0x78a5636f),
    K8(0x84c87814), K8(0x8cc70208),
    K8(0x90befffa), K8(0xa4506ceb),
    K8(0xbef9a3f7), K8(0xc67178f2),
};
#undef K8

/*
 * The compression function on eight states at once, each with a block of
 * its own. state[w][lane] is word w of the state of a lane: the eight
 * lanes of a word lie together, as a register loads them.
 */
AVX2_TARGET static void compress8(uint32_t state[8][8],
                                  const uint8_t *const blocks[8])
{
    __m256i w[16];
    load_words(blocks, 0, w);
    load_words(blocks, 8, w + 8);

    __m256i a = _mm256_loadu_si256((const __m256i *)state[0]);
    __m256i b = _mm256_loadu_si256((const __m256i *)state[1]);
    __m256i c = _mm256_loadu_si256((const __m256i *)state[2]);
    __m256i d = _mm256_loadu_si256((const __m256i *)state[3]);
    __m256i e = _mm256_loadu_si256((const __m256i *)state[4]);
    __m256i f = _mm256_loadu_si256((const __m256i *)state[5]);
    __m256i g = _mm256_loadu_si256((const __m256i *)state[6]);
    __m256i h = _mm256_loadu_si256((const __m256i *)state[7]);
    __m256i bc = _mm256_xor_si256(b, c);
    /* The compiler would build each constant in a register from its
     * number, with two instructions of the vector port: hidden behind
     * this empty statement, the table is read from memory instead. */
    const uint32_t (*constants)[8] = round_constants8;
    __asm__("" : "+r"(constants));

#pragma GCC unroll 64
    for (int t = 0; t < 64; t++) {
        __m256i word;
        if (t < 16) {
            word = w[t];
        } else {
            __m256i w15 = w[(t + 1) & 15], w2 = w[(t + 14) & 15];
            __m256i s0 = xor3(rotr8(w15, 7), rotr8(w15, 18),
                              _mm256_srli_epi32(w15, 3));
            __m256i s1 = xor3(rotr8(w2, 17), rotr8(w2, 19),
                              _mm256_srli_epi32(w2, 10));
            word = add8(add8(w[t & 15], s0), add8(w[(t + 9) & 15], s1));
            w[t & 15] = word;
        }
        __m256i sigma1 = xor3(rotr8(e, 6), rotr8(e, 11), rotr8(e, 25));
        /* choose: (e & f) ^ (~e & g) */
        __m256i ch = _mm256_xor_si256(_mm256_and_si256(e, f),
                                      _mm256_andnot_si256(e, g));
        __m256i t1 = add8(add8(add8(h, sigma1), add8(ch, word)),
                          _mm256_load_si256((const __m256i *)constants[t]));
        __m256i sigma0 = xor3(rotr8(a, 2), rotr8(a, 13), rotr8(a, 22));
        /* majority: ((a ^ b) & (b ^ c)) ^ b, where b ^ c is the a ^ b
         * of the round before */
        __m256i ab = _mm256_xor_si256(a, b);
        __m256i maj = _mm256_xor_si256(_mm256_and_si256(ab, bc), b);
        bc = ab;
        __m256i t2 = add8(sigma0, maj);
        h = g;
        g = f;
        f = e;
        e = add8(d, t1);
        d = c;
        c = b;
        b = a;
        a = add8(t1, t2);
    }

    _mm256_storeu_si256((__m256i *)state[0], add8(a, _mm256_loadu_si256((const __m256i *)state[0])));
    _mm256_storeu_si256((__m256i *)state[1], add8(b, _mm256_loadu_si256((const __m256i *)state[1])));
    _mm256_storeu_si256((__m256i *)state[2], add8(c, _mm256_loadu_si256((const __m256i *)state[2])));
    _mm256_storeu_si256((__m256i *)state[3], add8(d, _mm256_loadu_si256((const __m256i *)state[3])));
    _mm256_storeu_si256((__m256i *)state[4], add8(e, _mm256_loadu_si256((const __m256i *)state[4])));
    _mm256_storeu_si256((__m256i *)state[5], add8(f, _mm256_loadu_si256((const __m256i *)state[5])));
    _mm256_storeu_si256((__m256i *)state[6], add8(g, _mm256_loadu_si256((const __m256i *)state[6])));
    _mm256_storeu_si256((__m256i *)state[7], add8(h, _mm256_loadu_si256((const __m256i *)state[7])));
}

#endif /* HAVE_SHANI */

/* An implementation with the SHA-256 instructions of 64-bit ARM
 * (vsha256hq_u32 and the others of arm_neon.h), asked for with
 * getauxval(AT_HWCAP) & HWCAP_SHA2, would go here and in compressor(). */

/* ---- The choice of implementation ---- */

/* The compression function of "impl", or NULL when this processor cannot
 * run it. */
static haskoin_sha256_compress compressor(int impl)
{
    switch (impl) {
    case HASKOIN_SHA256_PORTABLE:
        return compress_portable;
#ifdef HAVE_SHANI
    case HASKOIN_SHA256_SHANI:
        return processor_has_shani() ? compress_shani : NULL;
    case HASKOIN_SHA256_AVX2:
        /* one message at a time is the portable function: the eight
         * lanes are for the batch functions */
        return processor_has_avx2() ? compress_portable : NULL;
#endif
    default:
        return NULL;
    }
}

int haskoin_sha256_available(int impl)
{
    return compressor(impl) != NULL;
}

int haskoin_sha256_best(void)
{
    /* one message with AVX2 is one message with plain C */
    return haskoin_sha256_available(HASKOIN_SHA256_SHANI)
               ? HASKOIN_SHA256_SHANI
               : HASKOIN_SHA256_PORTABLE;
}

int haskoin_sha256_best_batch(void)
{
    if (haskoin_sha256_available(HASKOIN_SHA256_SHANI))
        return HASKOIN_SHA256_SHANI;
    return haskoin_sha256_available(HASKOIN_SHA256_AVX2)
               ? HASKOIN_SHA256_AVX2
               : HASKOIN_SHA256_PORTABLE;
}

/* ---- Contexts ---- */

size_t haskoin_sha256_ctx_size(void)
{
    return sizeof(haskoin_sha256_ctx);
}

int haskoin_sha256_init_impl(haskoin_sha256_ctx *ctx,
                             int impl)
{
    haskoin_sha256_compress compress = compressor(impl);
    if (compress == NULL)
        return 0;
    memcpy(ctx->state, initial_state, sizeof initial_state);
    ctx->size = 0;
    ctx->compress = compress;
    return 1;
}

void haskoin_sha256_init(haskoin_sha256_ctx *ctx)
{
    haskoin_sha256_init_impl(ctx, haskoin_sha256_best());
}

void haskoin_sha256_update(haskoin_sha256_ctx *ctx,
                           const void *data, size_t size)
{
    /* Also keeps NULL out of memcpy and of pointer arithmetic */
    if (size == 0)
        return;
    const uint8_t *p = data;
    size_t used = ctx->size % HASKOIN_SHA256_BLOCK;
    ctx->size += size;

    /* Completes the pending block first */
    if (used > 0) {
        size_t room = HASKOIN_SHA256_BLOCK - used;
        size_t take = size < room ? size : room;
        memcpy(ctx->pending + used, p, take);
        if (take < room)
            return;
        ctx->compress(ctx->state, ctx->pending, 1);
        p += take;
        size -= take;
    }

    /* Then the whole blocks, where they are */
    size_t whole = size / HASKOIN_SHA256_BLOCK;
    if (whole > 0)
        ctx->compress(ctx->state, p, whole);
    size_t rest = size % HASKOIN_SHA256_BLOCK;
    if (rest > 0)
        memcpy(ctx->pending, p + whole * HASKOIN_SHA256_BLOCK, rest);
}

static void store_state(const uint32_t state[8],
                        uint8_t out[HASKOIN_SHA256_SIZE])
{
    for (int i = 0; i < 8; i++)
        store_be32(out + 4 * i, state[i]);
}

void haskoin_sha256_final(haskoin_sha256_ctx *ctx,
                          uint8_t out[HASKOIN_SHA256_SIZE])
{
    /* The padding: the byte 0x80, zeros, and the size of the message in
     * bits on the last 8 bytes of a block. It takes a second block when
     * fewer than 9 bytes are left in the first. Messages of 2^61 bytes or
     * more, which SHA-256 does not define, are not checked. */
    size_t used = ctx->size % HASKOIN_SHA256_BLOCK;
    size_t blocks = used < HASKOIN_SHA256_BLOCK - 8 ? 1 : 2;
    uint8_t tail[2 * HASKOIN_SHA256_BLOCK] = {0};
    memcpy(tail, ctx->pending, used);
    tail[used] = 0x80;
    store_be64(tail + blocks * HASKOIN_SHA256_BLOCK - 8, ctx->size * 8);
    ctx->compress(ctx->state, tail, blocks);
    store_state(ctx->state, out);
}

void haskoin_sha256d_final(haskoin_sha256_ctx *ctx,
                           uint8_t out[HASKOIN_SHA256_SIZE])
{
    /* The second hash is of 32 bytes: one block with a padding that is
     * always the same, so it is written here at once. */
    uint8_t block[HASKOIN_SHA256_BLOCK] = {0};
    haskoin_sha256_final(ctx, block);
    block[HASKOIN_SHA256_SIZE] = 0x80;
    store_be64(block + HASKOIN_SHA256_BLOCK - 8,
               HASKOIN_SHA256_SIZE * 8);
    uint32_t state[8];
    memcpy(state, initial_state, sizeof initial_state);
    ctx->compress(state, block, 1);
    store_state(state, out);
}

/* ---- One call for a whole message ---- */

static void update_ranges(haskoin_sha256_ctx *ctx,
                          const struct haskoin_sha256_range *ranges,
                          size_t count)
{
    for (size_t i = 0; i < count; i++)
        haskoin_sha256_update(ctx, ranges[i].data, ranges[i].size);
}

void haskoin_sha256_ranges(
    uint8_t out[HASKOIN_SHA256_SIZE],
    const struct haskoin_sha256_range *ranges, size_t count)
{
    haskoin_sha256_ctx ctx;
    haskoin_sha256_init(&ctx);
    update_ranges(&ctx, ranges, count);
    haskoin_sha256_final(&ctx, out);
}

void haskoin_sha256d_ranges(
    uint8_t out[HASKOIN_SHA256_SIZE],
    const struct haskoin_sha256_range *ranges, size_t count)
{
    haskoin_sha256_ctx ctx;
    haskoin_sha256_init(&ctx);
    update_ranges(&ctx, ranges, count);
    haskoin_sha256d_final(&ctx, out);
}

void haskoin_sha256(uint8_t out[HASKOIN_SHA256_SIZE],
                    const void *data, size_t size)
{
    struct haskoin_sha256_range range = {data, size};
    haskoin_sha256_ranges(out, &range, 1);
}

void haskoin_sha256d(uint8_t out[HASKOIN_SHA256_SIZE],
                     const void *data, size_t size)
{
    struct haskoin_sha256_range range = {data, size};
    haskoin_sha256d_ranges(out, &range, 1);
}

/* ---- Many messages at once ---- */

void haskoin_sha256_pad(uint8_t block[HASKOIN_SHA256_BLOCK],
                        const void *data, size_t size)
{
    if (size > HASKOIN_SHA256_ONE_BLOCK)
        size = HASKOIN_SHA256_ONE_BLOCK;
    memset(block, 0, HASKOIN_SHA256_BLOCK);
    if (size > 0)
        memcpy(block, data, size);
    block[size] = 0x80;
    store_be64(block + HASKOIN_SHA256_BLOCK - 8, (uint64_t)size * 8);
}

/* One message at a time, with a compression function for one. */

static void many_one_by_one(haskoin_sha256_compress compress,
                            uint8_t (*out)[HASKOIN_SHA256_SIZE],
                            const struct haskoin_sha256_message *messages,
                            size_t count)
{
    for (size_t i = 0; i < count; i++) {
        haskoin_sha256_ctx ctx;
        memcpy(ctx.state, initial_state, sizeof initial_state);
        ctx.size = 0;
        ctx.compress = compress;
        update_ranges(&ctx, messages[i].ranges, messages[i].count);
        haskoin_sha256d_final(&ctx, out[i]);
    }
}

static void pairs_one_by_one(haskoin_sha256_compress compress,
                             uint8_t (*out)[HASKOIN_SHA256_SIZE],
                             const uint8_t *in, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        struct haskoin_sha256_message message = {
            {{in + i * HASKOIN_SHA256_BLOCK, HASKOIN_SHA256_BLOCK}},
            1};
        many_one_by_one(compress, out + i, &message, 1);
    }
}

static void padded_one_by_one(haskoin_sha256_compress compress,
                              uint8_t (*out)[HASKOIN_SHA256_SIZE],
                              const uint8_t (*blocks)[HASKOIN_SHA256_BLOCK],
                              size_t count)
{
    for (size_t i = 0; i < count; i++) {
        uint32_t state[8];
        memcpy(state, initial_state, sizeof initial_state);
        compress(state, blocks[i], 1);
        store_state(state, out[i]);
    }
}

#ifdef HAVE_SHANI

/* Only the eight lanes use these two: other architectures do not compile
 * them, so that the compiler has nothing unused to warn about. */

/* A block of zeros, for a lane with no message. */
static const uint8_t no_block[HASKOIN_SHA256_BLOCK];

/* The second block of a message of 64 bytes: its padding. */
static const uint8_t padding_of_64[HASKOIN_SHA256_BLOCK] = {
    [0] = 0x80, [62] = 0x02};

/* Sets every lane of eight states to the start of a hash. */
static void start_lanes(uint32_t state[8][8])
{
    for (int word = 0; word < 8; word++)
        for (int lane = 0; lane < 8; lane++)
            state[word][lane] = initial_state[word];
}

/* Writes the digest of one lane of eight states. */
static void store_lane(uint32_t state[8][8], int lane,
                       uint8_t out[HASKOIN_SHA256_SIZE])
{
    for (int word = 0; word < 8; word++)
        store_be32(out + 4 * word, state[word][lane]);
}

/* Replaces each of "count" digests, 8 at most, with its SHA-256: the
 * second hash of a double hash, one block for each. */
AVX2_TARGET static void hash_again8(uint8_t (*digests)[HASKOIN_SHA256_SIZE],
                                    size_t count)
{
    uint8_t staged[8][HASKOIN_SHA256_BLOCK];
    const uint8_t *blocks[8];
    _Alignas(32) uint32_t state[8][8];
    for (size_t lane = 0; lane < 8; lane++) {
        if (lane < count) {
            haskoin_sha256_pad(staged[lane], digests[lane],
                               HASKOIN_SHA256_SIZE);
            blocks[lane] = staged[lane];
        } else {
            blocks[lane] = no_block;
        }
    }
    start_lanes(state);
    compress8(state, blocks);
    for (size_t lane = 0; lane < count; lane++)
        store_lane(state, (int)lane, digests[lane]);
}

AVX2_TARGET static void padded_avx2(
    uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const uint8_t (*blocks)[HASKOIN_SHA256_BLOCK], size_t count)
{
    for (size_t done = 0; done < count; done += 8) {
        size_t now = count - done < 8 ? count - done : 8;
        const uint8_t *lanes[8];
        _Alignas(32) uint32_t state[8][8];
        for (size_t lane = 0; lane < 8; lane++)
            lanes[lane] = lane < now ? blocks[done + lane] : no_block;
        start_lanes(state);
        compress8(state, lanes);
        for (size_t lane = 0; lane < now; lane++)
            store_lane(state, (int)lane, out[done + lane]);
    }
}

AVX2_TARGET static void pairs_avx2(uint8_t (*out)[HASKOIN_SHA256_SIZE],
                                   const uint8_t *in, size_t count)
{
    for (size_t done = 0; done < count; done += 8) {
        size_t now = count - done < 8 ? count - done : 8;
        const uint8_t *lanes[8];
        _Alignas(32) uint32_t state[8][8];
        for (size_t lane = 0; lane < 8; lane++)
            lanes[lane] = lane < now
                              ? in + (done + lane) * HASKOIN_SHA256_BLOCK
                              : no_block;
        start_lanes(state);
        compress8(state, lanes);
        for (size_t lane = 0; lane < 8; lane++)
            lanes[lane] = padding_of_64;
        compress8(state, lanes);
        for (size_t lane = 0; lane < now; lane++)
            store_lane(state, (int)lane, out[done + lane]);
        hash_again8(out + done, now);
    }
}

/* A message that a lane hashes: where its next block is. */
struct lane {
    const struct haskoin_sha256_range *ranges;
    size_t range_count;
    /* the range that the next byte is in, and its place there */
    size_t range, offset;
    /* the bytes of the message, and those not given yet */
    uint64_t size, left;
    /* 1 when the last block of the padding waits in the second half of
     * "tail" */
    int second_tail;
    /* which message of the call */
    size_t message;
    /* a block that crosses two ranges, and the end of the message with
     * its padding, in one block or two */
    uint8_t tail[2 * HASKOIN_SHA256_BLOCK];
};

/* The next block of the message of a lane, where it is or in the tail of
 * the lane, and whether it is the last one. */
static const uint8_t *next_block(struct lane *l, int *last)
{
    *last = 0;
    if (l->second_tail) {
        l->second_tail = 0;
        *last = 1;
        return l->tail + HASKOIN_SHA256_BLOCK;
    }
    while (l->range < l->range_count && l->offset == l->ranges[l->range].size) {
        l->range++;
        l->offset = 0;
    }
    if (l->left >= HASKOIN_SHA256_BLOCK &&
        l->ranges[l->range].size - l->offset >= HASKOIN_SHA256_BLOCK) {
        const uint8_t *block = (const uint8_t *)l->ranges[l->range].data + l->offset;
        l->offset += HASKOIN_SHA256_BLOCK;
        l->left -= HASKOIN_SHA256_BLOCK;
        return block;
    }
    /* A block that crosses ranges, or the end of the message */
    size_t got = 0;
    while (got < HASKOIN_SHA256_BLOCK && l->left > 0) {
        while (l->offset == l->ranges[l->range].size) {
            l->range++;
            l->offset = 0;
        }
        size_t room = HASKOIN_SHA256_BLOCK - got;
        size_t there = l->ranges[l->range].size - l->offset;
        size_t take = there < room ? there : room;
        memcpy(l->tail + got, (const uint8_t *)l->ranges[l->range].data + l->offset, take);
        got += take;
        l->offset += take;
        l->left -= take;
    }
    if (got == HASKOIN_SHA256_BLOCK)
        return l->tail;
    memset(l->tail + got, 0, sizeof l->tail - got);
    l->tail[got] = 0x80;
    if (got < HASKOIN_SHA256_BLOCK - 8) {
        store_be64(l->tail + HASKOIN_SHA256_BLOCK - 8, l->size * 8);
        *last = 1;
    } else {
        store_be64(l->tail + 2 * HASKOIN_SHA256_BLOCK - 8, l->size * 8);
        l->second_tail = 1;
    }
    return l->tail;
}

/* Gives a lane a message, and its state the start of a hash. */
static void start_lane(struct lane *l, uint32_t state[8][8], int lane,
                       const struct haskoin_sha256_message *messages,
                       size_t message)
{
    l->ranges = messages[message].ranges;
    l->range_count = messages[message].count;
    l->range = 0;
    l->offset = 0;
    l->size = 0;
    for (size_t i = 0; i < l->range_count; i++)
        l->size += l->ranges[i].size;
    l->left = l->size;
    l->second_tail = 0;
    l->message = message;
    for (int word = 0; word < 8; word++)
        state[word][lane] = initial_state[word];
}

/*
 * The messages go through eight lanes: a lane that ends its message takes
 * the next one of the call. When one lane is left with a message, which
 * happens at the end of a call, and for long with a message far larger
 * than the others, it is completed with the function for one message:
 * eight lanes for one message cost more than one.
 */
AVX2_TARGET static void many_avx2(
    uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const struct haskoin_sha256_message *messages, size_t count)
{
    struct lane lanes[8];
    int busy[8] = {0};
    _Alignas(32) uint32_t state[8][8];
    size_t next = 0, active = 0;
    for (int lane = 0; lane < 8 && next < count; lane++) {
        start_lane(&lanes[lane], state, lane, messages, next++);
        busy[lane] = 1;
        active++;
    }
    while (active > 1) {
        const uint8_t *blocks[8];
        int last[8] = {0};
        for (int lane = 0; lane < 8; lane++)
            blocks[lane] = busy[lane] ? next_block(&lanes[lane], &last[lane]) : no_block;
        compress8(state, blocks);
        for (int lane = 0; lane < 8; lane++) {
            if (!last[lane])
                continue;
            store_lane(state, lane, out[lanes[lane].message]);
            if (next < count) {
                start_lane(&lanes[lane], state, lane, messages, next++);
            } else {
                busy[lane] = 0;
                active--;
            }
        }
    }
    for (int lane = 0; lane < 8; lane++) {
        if (!busy[lane])
            continue;
        uint32_t one[8];
        int last = 0;
        for (int word = 0; word < 8; word++)
            one[word] = state[word][lane];
        while (!last)
            compress_portable(one, next_block(&lanes[lane], &last), 1);
        store_state(one, out[lanes[lane].message]);
    }
    for (size_t done = 0; done < count; done += 8)
        hash_again8(out + done, count - done < 8 ? count - done : 8);
}

#endif /* HAVE_SHANI */

int haskoin_sha256d_many_impl(
    int impl, uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const struct haskoin_sha256_message *messages, size_t count)
{
    haskoin_sha256_compress compress = compressor(impl);
    if (compress == NULL)
        return 0;
#ifdef HAVE_SHANI
    if (impl == HASKOIN_SHA256_AVX2) {
        many_avx2(out, messages, count);
        return 1;
    }
#endif
    many_one_by_one(compress, out, messages, count);
    return 1;
}

int haskoin_sha256d_pairs_impl(
    int impl, uint8_t (*out)[HASKOIN_SHA256_SIZE], const uint8_t *in,
    size_t count)
{
    haskoin_sha256_compress compress = compressor(impl);
    if (compress == NULL)
        return 0;
#ifdef HAVE_SHANI
    if (impl == HASKOIN_SHA256_AVX2) {
        pairs_avx2(out, in, count);
        return 1;
    }
#endif
    pairs_one_by_one(compress, out, in, count);
    return 1;
}

int haskoin_sha256_padded_impl(
    int impl, uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const uint8_t (*blocks)[HASKOIN_SHA256_BLOCK], size_t count)
{
    haskoin_sha256_compress compress = compressor(impl);
    if (compress == NULL)
        return 0;
#ifdef HAVE_SHANI
    if (impl == HASKOIN_SHA256_AVX2) {
        padded_avx2(out, blocks, count);
        return 1;
    }
#endif
    padded_one_by_one(compress, out, blocks, count);
    return 1;
}

void haskoin_sha256d_many(
    uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const struct haskoin_sha256_message *messages, size_t count)
{
    haskoin_sha256d_many_impl(haskoin_sha256_best_batch(), out,
                              messages, count);
}

void haskoin_sha256d_pairs(uint8_t (*out)[HASKOIN_SHA256_SIZE],
                           const uint8_t *in, size_t count)
{
    haskoin_sha256d_pairs_impl(haskoin_sha256_best_batch(), out,
                               in, count);
}

void haskoin_sha256_padded(
    uint8_t (*out)[HASKOIN_SHA256_SIZE],
    const uint8_t (*blocks)[HASKOIN_SHA256_BLOCK], size_t count)
{
    haskoin_sha256_padded_impl(haskoin_sha256_best_batch(), out,
                               blocks, count);
}
