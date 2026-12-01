/*
 * The arithmetic of MuHash3072 (Haskoin.Crypto.MuHash): the number of an
 * item from its SHA-256 digest (the ChaCha20 keystream of 384 bytes), and
 * products of such numbers modulo the prime 2^3072 - 1103717.
 *
 * Numbers are 384 bytes, little-endian, read and written byte by byte so
 * that the code is the same on any machine. Nothing here is secret: the
 * items are public coins, and the code makes no attempt to run in constant
 * time.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define LIMBS 48
#define BYTES 384
/* the prime is 2^3072 less this (MAX_PRIME_DIFF of crypto/muhash.cpp) */
#define OFFSET 1103717u

typedef unsigned __int128 u128;

static uint64_t load64(const uint8_t *p)
{
    uint64_t x = 0;
    for (int i = 7; i >= 0; i--)
        x = (x << 8) | p[i];
    return x;
}

static void store64(uint8_t *p, uint64_t x)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(x >> (8 * i));
}

static uint32_t load32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void store32(uint8_t *p, uint32_t x)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(x >> (8 * i));
}

/* ---------------------------------------------------------------------- */
/* ChaCha20 as the node's ChaCha20Aligned uses it for ToNum3072: the       */
/* keystream of six blocks for a key, with a nonce and a block counter of  */
/* zero.                                                                   */

#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR(a, b, c, d)                                                    \
    do {                                                                  \
        a += b;                                                           \
        d ^= a;                                                           \
        d = ROTL(d, 16);                                                  \
        c += d;                                                           \
        b ^= c;                                                           \
        b = ROTL(b, 12);                                                  \
        a += b;                                                           \
        d ^= a;                                                           \
        d = ROTL(d, 8);                                                   \
        c += d;                                                           \
        b ^= c;                                                           \
        b = ROTL(b, 7);                                                   \
    } while (0)

static void chacha20_stream(const uint8_t key[32], uint8_t out[BYTES])
{
    uint32_t input[16];
    input[0] = 0x61707865;
    input[1] = 0x3320646e;
    input[2] = 0x79622d32;
    input[3] = 0x6b206574;
    for (int i = 0; i < 8; i++)
        input[4 + i] = load32(key + 4 * i);
    input[13] = 0;
    input[14] = 0;
    input[15] = 0;
    for (uint32_t block = 0; block < BYTES / 64; block++) {
        uint32_t x[16];
        input[12] = block;
        memcpy(x, input, sizeof x);
        for (int round = 0; round < 10; round++) {
            QR(x[0], x[4], x[8], x[12]);
            QR(x[1], x[5], x[9], x[13]);
            QR(x[2], x[6], x[10], x[14]);
            QR(x[3], x[7], x[11], x[15]);
            QR(x[0], x[5], x[10], x[15]);
            QR(x[1], x[6], x[11], x[12]);
            QR(x[2], x[7], x[8], x[13]);
            QR(x[3], x[4], x[9], x[14]);
        }
        for (int i = 0; i < 16; i++)
            store32(out + 64 * block + 4 * i, x[i] + input[i]);
    }
}

/* ---------------------------------------------------------------------- */
/* Products modulo the prime                                              */

static void load_num(uint64_t r[LIMBS], const uint8_t *p)
{
    for (int i = 0; i < LIMBS; i++)
        r[i] = load64(p + 8 * i);
}

static void store_num(uint8_t *p, const uint64_t r[LIMBS])
{
    for (int i = 0; i < LIMBS; i++)
        store64(p + 8 * i, r[i]);
}

/* r += k, from limb 0 up; gives the carry out of the top limb. */
static uint64_t add_small(uint64_t r[LIMBS], uint64_t k)
{
    for (int i = 0; i < LIMBS && k; i++) {
        uint64_t s = r[i] + k;
        k = s < k;
        r[i] = s;
    }
    return k;
}

#define HALF (LIMBS / 2)

/* t[0, 2 HALF) = a[0, HALF) * b[0, HALF), row by row */
static void mul_half(uint64_t *t, const uint64_t *a, const uint64_t *b)
{
    memset(t, 0, 2 * HALF * sizeof(uint64_t));
    for (int i = 0; i < HALF; i++) {
        uint64_t carry = 0;
        uint64_t ai = a[i];
        for (int j = 0; j < HALF; j++) {
            u128 x = (u128)ai * b[j] + t[i + j] + carry;
            t[i + j] = (uint64_t)x;
            carry = (uint64_t)(x >> 64);
        }
        t[i + HALF] = carry;
    }
}

/* r[0, n) = x[0, n) + y[0, n); gives the carry out */
static uint64_t add_n(uint64_t *r, const uint64_t *x, const uint64_t *y, int n)
{
    uint64_t c = 0;
    for (int i = 0; i < n; i++) {
        u128 s = (u128)x[i] + y[i] + c;
        r[i] = (uint64_t)s;
        c = (uint64_t)(s >> 64);
    }
    return c;
}

/* r[0, n) -= y[0, n); gives the borrow out */
static uint64_t sub_n(uint64_t *r, const uint64_t *y, int n)
{
    uint64_t b = 0;
    for (int i = 0; i < n; i++) {
        u128 d = (u128)r[i] - y[i] - b;
        r[i] = (uint64_t)d;
        b = (uint64_t)(d >> 64) & 1;
    }
    return b;
}

/*
 * t[0, 2 LIMBS) = a * b, by one step of Karatsuba over two halves of 24
 * limbs: z0 = a0 b0, z2 = a1 b1, and the middle (a0 + a1)(b0 + b1) less
 * both, which saves a quarter of the products of limbs. A second step
 * measured slower; the library of GMP, with its assembly, is still twice
 * as fast, but would need GHC's bignum backend in C.
 */
static void mul_full(uint64_t t[2 * LIMBS], const uint64_t a[LIMBS], const uint64_t b[LIMBS])
{
    uint64_t sa[HALF], sb[HALF], m[LIMBS + 1];
    mul_half(t, a, b);
    mul_half(t + LIMBS, a + HALF, b + HALF);
    uint64_t ca = add_n(sa, a, a + HALF, HALF);
    uint64_t cb = add_n(sb, b, b + HALF, HALF);
    mul_half(m, sa, sb);
    /* (sa + ca B)(sb + cb B) = sa sb + (ca sb + cb sa) B + ca cb B^2,
     * with B = 2^(64 HALF): the middle has LIMBS + 1 limbs */
    m[LIMBS] = ca & cb;
    if (ca)
        m[LIMBS] += add_n(m + HALF, m + HALF, sb, HALF);
    if (cb)
        m[LIMBS] += add_n(m + HALF, m + HALF, sa, HALF);
    m[LIMBS] -= sub_n(m, t, LIMBS);
    m[LIMBS] -= sub_n(m, t + LIMBS, LIMBS);
    /* t += m B; the sum is the product, so the carry stops inside t */
    uint64_t c = add_n(t + HALF, t + HALF, m, LIMBS + 1);
    for (int i = HALF + LIMBS + 1; i < 2 * LIMBS && c; i++) {
        t[i] += c;
        c = t[i] == 0;
    }
}

/*
 * r = a * b modulo the prime, for a and b below 2^3072 (not necessarily
 * below the prime); r is below the prime, and may be a or b.
 *
 * The product of 96 limbs is folded as Num3072::Multiply of the node folds
 * it: since 2^3072 = 1103717 modulo the prime, the high 48 limbs times
 * 1103717 are added to the low 48, the carry out (under 2^22) is folded
 * the same way until none is left, and the result, below 2^3072 and so
 * below twice the prime, is reduced by one subtraction.
 */
static void mulmod(uint64_t r[LIMBS], const uint64_t a[LIMBS], const uint64_t b[LIMBS])
{
    uint64_t t[2 * LIMBS];
    mul_full(t, a, b);
    uint64_t carry = 0;
    for (int i = 0; i < LIMBS; i++) {
        u128 x = (u128)t[LIMBS + i] * OFFSET + t[i] + carry;
        r[i] = (uint64_t)x;
        carry = (uint64_t)(x >> 64);
    }
    while (carry)
        carry = add_small(r, carry * OFFSET);
    /* subtract the prime if r is at least the prime: add OFFSET and drop
     * the carry of 2^3072 */
    int ge = r[0] >= (uint64_t)0 - OFFSET;
    for (int i = 1; i < LIMBS && ge; i++)
        ge = r[i] == UINT64_MAX;
    if (ge)
        add_small(r, OFFSET);
}

/* out = a * b modulo the prime, for a and b below 2^3072. */
void haskoin_muhash_mul(uint8_t *out, const uint8_t *a, const uint8_t *b)
{
    uint64_t x[LIMBS], y[LIMBS];
    load_num(x, a);
    load_num(y, b);
    mulmod(x, x, y);
    store_num(out, x);
}

/*
 * out = acc times the numbers of count items, modulo the prime, for acc
 * below 2^3072: keys holds the SHA-256 digests of the items, 32 bytes
 * each, one after the other. The accumulator stays in limbs for the whole
 * batch.
 */
void haskoin_muhash_mul_keys(uint8_t *out, const uint8_t *acc, const uint8_t *keys, size_t count)
{
    uint64_t x[LIMBS], y[LIMBS];
    uint8_t stream[BYTES];
    load_num(x, acc);
    for (size_t k = 0; k < count; k++) {
        chacha20_stream(keys + 32 * k, stream);
        load_num(y, stream);
        mulmod(x, x, y);
    }
    store_num(out, x);
}
