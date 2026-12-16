/*****************************************************************************/
/*                                                                           */
/* SPDX-License-Identifier: MIT                                              */
/* SPDX-FileCopyrightText: 2026 Nomadic Labs <contact@nomadic-labs.com>      */
/*                                                                           */
/*****************************************************************************/

/* Plain-C BLS48-581 signature core of gobls48, derived from Octez's
   src/lib_bls48_581_signature/bls48_581_stubs.c (gitlab.com/tezos/tezos,
   commit 2bf645d695eb6c3c63a3942d325d7dd942463003).

   The section between the BEGIN and END markers below is a verbatim copy of
   lines 50 to 341 of that file (constants, field elements, point
   compression, subgroup checks, scalars, hashing to G2, raw form of hashed
   messages): scripts/check-helpers-sync.sh checks it. The entry points after
   it follow Octez's OCaml stubs one for one, with the OCaml runtime replaced
   by (pointer, length) buffers owned by the caller:

   - no copy of the inputs: Go does not move memory during a call;
   - lengths and counts are checked against GOBLS48_MAX_LENGTH, failing
     closed, where Octez's stubs check OCaml lengths (checked_length,
     checked_size);
   - the multi-pairing accumulator is allocated with malloc;
   - the checks Octez's OCaml code makes before calling a stub (IKM length,
     key_info length) are repeated here.

   The encoding and hashing conventions are documented at the top of Octez's
   file and in this repository's README. */

#include "cflags.h"
#include "bls48_581_prefix.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "gobls48.h"

#include "../../miracl/ecp8_BLS48581.h"
#include "../../miracl/ecp_BLS48581.h"
#include "../../miracl/pair8_BLS48581.h"

/* BEGIN OCTEZ HELPERS (bls48_581_stubs.c:50-341) */
#define FP_BYTES MODBYTES_584_60       /* 73 */
#define G1_BYTES FP_BYTES              /* 73 */
#define G2_BYTES (8 * FP_BYTES)        /* 584 */
#define SCALAR_BYTES 65                /* r < 2^518 */
#define HASH_BYTES 64                  /* SHA-512 */
#define HTF_L 105                      /* ceil((581 + 256) / 8) */
#define HTF_FP8_COUNT 2                /* hash_to_curve, random oracle */
#define HTF_BYTES (HTF_FP8_COUNT * 8 * HTF_L)
#define KEYGEN_L 98                    /* ceil(3 * 518 / 16) */
#define MAX_KEY_INFO 512

#define FLAG_COMPRESSED 0x80
#define FLAG_INFINITY 0x40
#define FLAG_LARGER 0x20
#define FLAG_MASK 0xe0

/* Status codes, mirrored in bls48_581_signature.ml. */
#define OK 0
#define BAD_ENCODING 1
#define NOT_IN_SUBGROUP 2

/* --------------------------------------------------------------------- */
/* Field elements                                                         */
/* --------------------------------------------------------------------- */

/* [fp_of_bytes_canonical x b] reads 73 big-endian bytes into [x], failing if
   the integer is not smaller than p. */
static int fp_of_bytes_canonical(FP_BLS48581 *x, const unsigned char *b) {
  BIG_584_60 v, p;
  BIG_584_60_fromBytes(v, (char *)b);
  BIG_584_60_rcopy(p, Modulus_BLS48581);
  if (BIG_584_60_comp(v, p) >= 0) return 0;
  FP_BLS48581_nres(x, v);
  return 1;
}

static int fp8_of_bytes_canonical(FP8_BLS48581 *x, const unsigned char *b) {
  /* Same layout as FP8_BLS48581_fromBytes: b = (b.b.b, b.b.a, b.a.b, b.a.a,
     a.b.b, a.b.a, a.a.b, a.a.a), each 73 bytes. */
  FP_BLS48581 c[8];
  FP2_BLS48581 c2[4];
  FP4_BLS48581 c4[2];
  int i;
  for (i = 0; i < 8; i++)
    if (!fp_of_bytes_canonical(&c[i], b + i * FP_BYTES)) return 0;
  /* FP2 (a, b) has b first in the byte layout. */
  for (i = 0; i < 4; i++) FP2_BLS48581_from_FPs(&c2[i], &c[2 * i + 1], &c[2 * i]);
  for (i = 0; i < 2; i++)
    FP4_BLS48581_from_FP2s(&c4[i], &c2[2 * i + 1], &c2[2 * i]);
  FP8_BLS48581_from_FP4s(x, &c4[1], &c4[0]);
  return 1;
}

static int all_zero(const unsigned char *b, int len) {
  unsigned char acc = 0;
  int i;
  for (i = 0; i < len; i++) acc |= b[i];
  return acc == 0;
}

/* Buffers which held a secret (key, HKDF output) are cleared with [wipe]
   before they go out of scope. */
/* [wipe b len] clears [len] bytes at [b] in a way the compiler does not
   remove as a dead store. */
static void wipe(void *b, size_t len) {
  volatile unsigned char *p = (volatile unsigned char *)b;
  while (len--) *p++ = 0;
}

/* --------------------------------------------------------------------- */
/* Point (de)compression                                                  */
/* --------------------------------------------------------------------- */

static void g1_compress(unsigned char *out, ECP_BLS48581 *P) {
  BIG_584_60 x, y;
  if (ECP_BLS48581_isinf(P)) {
    memset(out, 0, G1_BYTES);
    out[0] = FLAG_COMPRESSED | FLAG_INFINITY;
    return;
  }
  ECP_BLS48581_affine(P);
  ECP_BLS48581_get(x, y, P);
  BIG_584_60_toBytes((char *)out, x);
  out[0] |= FLAG_COMPRESSED;
  if (FP_BLS48581_islarger(&(P->y)) == 1) out[0] |= FLAG_LARGER;
}

/* Decodes a G1 point, on the curve but not necessarily in the subgroup. */
static int g1_decompress(ECP_BLS48581 *P, const unsigned char *in) {
  unsigned char buf[G1_BYTES];
  unsigned char flags = in[0] & FLAG_MASK;
  BIG_584_60 x, p;
  if (!(flags & FLAG_COMPRESSED)) return 0;
  if (flags & FLAG_INFINITY) {
    if (flags != (FLAG_COMPRESSED | FLAG_INFINITY)) return 0;
    if ((in[0] & ~FLAG_MASK) != 0 || !all_zero(in + 1, G1_BYTES - 1)) return 0;
    ECP_BLS48581_inf(P);
    return 1;
  }
  memcpy(buf, in, G1_BYTES);
  buf[0] &= ~FLAG_MASK;
  BIG_584_60_fromBytes(x, (char *)buf);
  BIG_584_60_rcopy(p, Modulus_BLS48581);
  if (BIG_584_60_comp(x, p) >= 0) return 0;
  if (!ECP_BLS48581_setx(P, x, 0)) return 0;
  {
    int larger = (flags & FLAG_LARGER) ? 1 : 0;
    if ((FP_BLS48581_islarger(&(P->y)) == 1) != larger) ECP_BLS48581_neg(P);
  }
  /* Every point has one encoding: re-encode and compare, which rejects
     non-canonical flags. A point with y = 0, for which both values of the
     "larger" flag would give the same point, never gets here: the three
     such points (x a cube root of -1, since p = 1 mod 3) have order 2, and
     [ECP_setx] rejects them, as it takes y^2 = 0 for a non-residue. */
  {
    unsigned char check[G1_BYTES];
    g1_compress(check, P);
    if (memcmp(check, in, G1_BYTES) != 0) return 0;
  }
  return 1;
}

static void g2_compress(unsigned char *out, ECP8_BLS48581 *Q) {
  FP8_BLS48581 x, y;
  if (ECP8_BLS48581_isinf(Q)) {
    memset(out, 0, G2_BYTES);
    out[0] = FLAG_COMPRESSED | FLAG_INFINITY;
    return;
  }
  ECP8_BLS48581_get(&x, &y, Q);
  FP8_BLS48581_toBytes((char *)out, &x);
  out[0] |= FLAG_COMPRESSED;
  if (FP8_BLS48581_islarger(&y) == 1) out[0] |= FLAG_LARGER;
}

/* Decodes a G2 point, on the twist but not necessarily in the subgroup. */
static int g2_decompress(ECP8_BLS48581 *Q, const unsigned char *in) {
  unsigned char buf[G2_BYTES];
  unsigned char flags = in[0] & FLAG_MASK;
  FP8_BLS48581 x, qx, qy;
  if (!(flags & FLAG_COMPRESSED)) return 0;
  if (flags & FLAG_INFINITY) {
    if (flags != (FLAG_COMPRESSED | FLAG_INFINITY)) return 0;
    if ((in[0] & ~FLAG_MASK) != 0 || !all_zero(in + 1, G2_BYTES - 1)) return 0;
    ECP8_BLS48581_inf(Q);
    return 1;
  }
  memcpy(buf, in, G2_BYTES);
  buf[0] &= ~FLAG_MASK;
  if (!fp8_of_bytes_canonical(&x, buf)) return 0;
  if (!ECP8_BLS48581_setx(Q, &x, 0)) return 0;
  ECP8_BLS48581_get(&qx, &qy, Q);
  {
    int larger = (flags & FLAG_LARGER) ? 1 : 0;
    if ((FP8_BLS48581_islarger(&qy) == 1) != larger) ECP8_BLS48581_neg(Q);
  }
  {
    unsigned char check[G2_BYTES];
    g2_compress(check, Q);
    if (memcmp(check, in, G2_BYTES) != 0) return 0;
  }
  return 1;
}

/* The point at infinity is in every subgroup. MIRACL's member tests return 0
   for it, so it is handled here. */
static int g1_in_subgroup(ECP_BLS48581 *P) {
  return ECP_BLS48581_isinf(P) || PAIR_BLS48581_G1member(P);
}

static int g2_in_subgroup(ECP8_BLS48581 *Q) {
  return ECP8_BLS48581_isinf(Q) || PAIR_BLS48581_G2member(Q);
}

/* [g1_load P b subgroup_check] decodes the G1_BYTES bytes at [b]. */
static int g1_load(ECP_BLS48581 *P, const unsigned char *b, int subgroup_check) {
  if (!g1_decompress(P, b)) return BAD_ENCODING;
  if (subgroup_check && !g1_in_subgroup(P)) return NOT_IN_SUBGROUP;
  return OK;
}

/* [g2_load Q b subgroup_check] decodes the G2_BYTES bytes at [b]. */
static int g2_load(ECP8_BLS48581 *Q, const unsigned char *b, int subgroup_check) {
  if (!g2_decompress(Q, b)) return BAD_ENCODING;
  if (subgroup_check && !g2_in_subgroup(Q)) return NOT_IN_SUBGROUP;
  return OK;
}

/* --------------------------------------------------------------------- */
/* Scalars                                                                */
/* --------------------------------------------------------------------- */

/* [scalar_of_le s b] reads 65 little-endian bytes. The caller guarantees the
   value is reduced modulo r. */
static void scalar_of_le(BIG_584_60 s, const unsigned char *b) {
  char be[SCALAR_BYTES];
  int i;
  for (i = 0; i < SCALAR_BYTES; i++) be[i] = b[SCALAR_BYTES - 1 - i];
  BIG_584_60_fromBytesLen(s, be, SCALAR_BYTES);
  wipe(be, sizeof(be));
}

static void scalar_to_le(unsigned char *b, BIG_584_60 s) {
  char be[FP_BYTES];
  int i;
  /* BIG_toBytes writes MODBYTES (73) bytes; s < r < 2^518 so the 8 leading
     bytes are zero. */
  BIG_584_60_toBytes(be, s);
  for (i = 0; i < SCALAR_BYTES; i++) b[i] = be[FP_BYTES - 1 - i];
  wipe(be, sizeof(be));
}

/* --------------------------------------------------------------------- */
/* Hashing to G2                                                          */
/* --------------------------------------------------------------------- */

static void hash_to_g2(ECP8_BLS48581 *Q, const unsigned char *msg, int msg_len,
                       const unsigned char *dst, int dst_len) {
  char okm_buf[HTF_BYTES + HASH_BYTES];
  octet OKM = {0, sizeof(okm_buf), okm_buf};
  octet M = {msg_len, msg_len, (char *)msg};
  octet DST = {dst_len, dst_len, (char *)dst};
  BIG_584_60 q, w;
  DBIG_584_60 dx;
  FP_BLS48581 u[8];
  FP2_BLS48581 u2[4];
  FP4_BLS48581 u4[2];
  FP8_BLS48581 e[HTF_FP8_COUNT];
  ECP8_BLS48581 Q1;
  int i, j, nbq;

  BIG_584_60_rcopy(q, Modulus_BLS48581);
  nbq = BIG_584_60_nbits(q);
  XMD_Expand(MC_SHA2, HASH_BYTES, &OKM, HTF_BYTES, &DST, &M);

  /* RFC 9380, hash_to_field: element i, coefficient j is
     OS2IP(okm[L * (j + i * m) : L * (j + 1 + i * m)]) mod p, and the
     coefficient of index j multiplies the j-th element of the basis
     (1, i, v, iv, w, iw, vw, ivw) of Fp8 = Fp4[w] = Fp2[v][w] = Fp[i][v][w]. */
  for (i = 0; i < HTF_FP8_COUNT; i++) {
    for (j = 0; j < 8; j++) {
      BIG_584_60_dfromBytesLen(dx, &okm_buf[HTF_L * (j + 8 * i)], HTF_L);
      BIG_584_60_ctdmod(w, dx, q, 8 * HTF_L - nbq);
      FP_BLS48581_nres(&u[j], w);
    }
    for (j = 0; j < 4; j++) FP2_BLS48581_from_FPs(&u2[j], &u[2 * j], &u[2 * j + 1]);
    for (j = 0; j < 2; j++)
      FP4_BLS48581_from_FP2s(&u4[j], &u2[2 * j], &u2[2 * j + 1]);
    FP8_BLS48581_from_FP4s(&e[i], &u4[0], &u4[1]);
  }

  ECP8_BLS48581_map2point(Q, &e[0]);
  ECP8_BLS48581_map2point(&Q1, &e[1]);
  ECP8_BLS48581_add(Q, &Q1);
  ECP8_BLS48581_cfp(Q);
  ECP8_BLS48581_affine(Q);
}

/* A hashed message is kept in an uncompressed form internal to this library:
   one byte, 0, then the affine coordinates x and y in the layout of
   FP8_BLS48581_toBytes. Reloading it costs a curve equation check instead of
   the square root of decompression. The point comes from [hash_to_g2] and
   never leaves the library.

   The hash of a message is the identity only with negligible probability, and
   a signature or a check over it would be meaningless (the identity signature
   would verify under any key). The raw form of the identity is therefore a
   first byte 1, which [g2_of_raw] refuses: signing and verifying fail closed
   on it, and so they do on any corrupted raw form. */
#define G2_RAW_BYTES (1 + 2 * G2_BYTES)

static void g2_to_raw(unsigned char *out, ECP8_BLS48581 *Q) {
  FP8_BLS48581 x, y;
  memset(out, 0, G2_RAW_BYTES);
  if (ECP8_BLS48581_isinf(Q)) {
    out[0] = 1;
    return;
  }
  ECP8_BLS48581_get(&x, &y, Q);
  FP8_BLS48581_toBytes((char *)out + 1, &x);
  FP8_BLS48581_toBytes((char *)out + 1 + G2_BYTES, &y);
}

/* Fails if the G2_RAW_BYTES bytes at [in] are not the raw form of a point of
   the twist other than the identity. */
static int g2_of_raw(ECP8_BLS48581 *Q, const unsigned char *in) {
  FP8_BLS48581 x, y;
  if (in[0] != 0) return 0;
  if (!fp8_of_bytes_canonical(&x, in + 1)) return 0;
  if (!fp8_of_bytes_canonical(&y, in + 1 + G2_BYTES)) return 0;
  return ECP8_BLS48581_set(Q, &x, &y);
}
/* END OCTEZ HELPERS */

/* --------------------------------------------------------------------- */
/* Entry points                                                           */
/* --------------------------------------------------------------------- */

#if GOBLS48_G1_BYTES != G1_BYTES || GOBLS48_G2_BYTES != G2_BYTES || \
    GOBLS48_SCALAR_BYTES != SCALAR_BYTES ||                           \
    GOBLS48_G2_RAW_BYTES != G2_RAW_BYTES ||                           \
    GOBLS48_MAX_KEY_INFO != MAX_KEY_INFO
#error "gobls48.h and the Octez constants disagree"
#endif

/* MIRACL's octets want a non-null pointer, even for zero bytes. */
static const unsigned char empty_bytes[1] = {0};
#define NONNULL(p) ((const unsigned char *)((p) ? (p) : empty_bytes))

/* [count_ok n width] holds if n buffers of [width] bytes fit in
   GOBLS48_MAX_LENGTH. */
static int count_ok(size_t n, size_t width) {
  return n <= GOBLS48_MAX_LENGTH / width;
}

void gobls48_order(uint8_t *out) {
  BIG_584_60 r;
  BIG_584_60_rcopy(r, CURVE_Order_BLS48581);
  scalar_to_le(out, r);
}

int gobls48_g1_check(const uint8_t *in, int subgroup_check) {
  ECP_BLS48581 P;
  return g1_load(&P, in, subgroup_check);
}

int gobls48_g2_check(const uint8_t *in, int subgroup_check) {
  ECP8_BLS48581 Q;
  return g2_load(&Q, in, subgroup_check);
}

void gobls48_g1_generator(uint8_t *out) {
  ECP_BLS48581 G;
  ECP_BLS48581_generator(&G);
  g1_compress(out, &G);
}

void gobls48_g2_generator(uint8_t *out) {
  ECP8_BLS48581 G;
  ECP8_BLS48581_generator(&G);
  g2_compress(out, &G);
}

/* KeyGen of draft-irtf-cfrg-bls-signature-05, section 2.3, with SHA-512 as
   hash function and L = 98: Octez's caml_bls48_581_keygen_stubs, with the
   length checks of Octez's generate_sk. */
int gobls48_keygen(uint8_t *out, const uint8_t *ikm, size_t ikm_len,
                   const uint8_t *key_info, size_t key_info_len) {
  char salt_buf[HASH_BYTES];
  char prk_buf[HASH_BYTES];
  char okm_buf[KEYGEN_L];
  char info_buf[MAX_KEY_INFO + 2];
  char *ikm_buf;
  octet SALT = {0, sizeof(salt_buf), salt_buf};
  octet PRK = {0, sizeof(prk_buf), prk_buf};
  octet OKM = {0, sizeof(okm_buf), okm_buf};
  octet INFO = {0, sizeof(info_buf), info_buf};
  octet IKM;
  BIG_584_60 r, sk;
  DBIG_584_60 dx;
  int info_len;

  if (ikm_len < GOBLS48_MIN_IKM || ikm_len > GOBLS48_MAX_LENGTH ||
      key_info_len > MAX_KEY_INFO)
    return GOBLS48_INVALID;
  info_len = (int)key_info_len;
  ikm_buf = malloc(ikm_len + 1);
  if (ikm_buf == NULL) return GOBLS48_NOMEM;
  memcpy(ikm_buf, ikm, ikm_len);
  ikm_buf[ikm_len] = 0; /* IKM || I2OSP(0, 1) */
  IKM.len = (int)ikm_len + 1;
  IKM.max = (int)ikm_len + 1;
  IKM.val = ikm_buf;

  if (info_len > 0) memcpy(info_buf, key_info, info_len);
  info_buf[info_len] = (KEYGEN_L >> 8) & 0xff; /* key_info || I2OSP(L, 2) */
  info_buf[info_len + 1] = KEYGEN_L & 0xff;
  INFO.len = info_len + 2;

  BIG_584_60_rcopy(r, CURVE_Order_BLS48581);
  OCT_jstring(&SALT, (char *)"BLS-SIG-KEYGEN-SALT-");
  do {
    char h_buf[HASH_BYTES];
    octet H = {0, sizeof(h_buf), h_buf};
    SPhash(MC_SHA2, HASH_BYTES, &H, &SALT); /* salt = H(salt) */
    OCT_copy(&SALT, &H);
    HKDF_Extract(MC_SHA2, HASH_BYTES, &PRK, &SALT, &IKM);
    HKDF_Expand(MC_SHA2, HASH_BYTES, &OKM, KEYGEN_L, &PRK, &INFO);
    BIG_584_60_dfromBytesLen(dx, OKM.val, KEYGEN_L);
    BIG_584_60_ctdmod(sk, dx, r, 8 * KEYGEN_L - BIG_584_60_nbits(r));
  } while (BIG_584_60_iszilch(sk));

  scalar_to_le(out, sk);
  wipe(ikm_buf, ikm_len + 1);
  free(ikm_buf);
  wipe(prk_buf, sizeof(prk_buf));
  wipe(okm_buf, sizeof(okm_buf));
  wipe(dx, sizeof(dx));
  wipe(sk, sizeof(sk));
  return GOBLS48_OK;
}

/* Horner's rule: Octez's caml_bls48_581_poly_eval_stubs. */
int gobls48_poly_eval(uint8_t *out, const uint8_t *coefficients, size_t n,
                      uint32_t x) {
  BIG_584_60 r, acc, c, bx;
  size_t i;
  if (n == 0 || !count_ok(n, SCALAR_BYTES) || x == 0 || x > INT_MAX)
    return GOBLS48_INVALID;
  BIG_584_60_rcopy(r, CURVE_Order_BLS48581);
  BIG_584_60_zero(acc);
  BIG_584_60_zero(bx);
  BIG_584_60_inc(bx, (int)x);
  BIG_584_60_mod(bx, r);
  for (i = n; i-- > 0;) {
    BIG_584_60_modmul(acc, acc, bx, r);
    scalar_of_le(c, coefficients + i * SCALAR_BYTES);
    BIG_584_60_modadd(acc, acc, c, r);
  }
  scalar_to_le(out, acc);
  wipe(acc, sizeof(acc));
  wipe(c, sizeof(c));
  return GOBLS48_OK;
}

void gobls48_sk_to_pk(uint8_t *out, const uint8_t *sk) {
  ECP_BLS48581 G;
  BIG_584_60 s;
  ECP_BLS48581_generator(&G);
  scalar_of_le(s, sk);
  PAIR_BLS48581_G1mul(&G, s);
  g1_compress(out, &G);
  wipe(s, sizeof(s));
}

int gobls48_hash_to_g2(uint8_t *out, int raw, const uint8_t *msg,
                       size_t msg_len, const uint8_t *dst, size_t dst_len) {
  ECP8_BLS48581 Q;
  if (msg_len > GOBLS48_MAX_LENGTH || dst == NULL || dst_len == 0 ||
      dst_len > 255)
    return GOBLS48_INVALID;
  hash_to_g2(&Q, NONNULL(msg), (int)msg_len, dst, (int)dst_len);
  if (raw)
    g2_to_raw(out, &Q);
  else
    g2_compress(out, &Q);
  return GOBLS48_OK;
}

/* Octez's caml_bls48_581_sign_stubs. */
int gobls48_sign(uint8_t *out, const uint8_t *sk, const uint8_t *h) {
  unsigned char res[G2_BYTES];
  ECP8_BLS48581 Q;
  BIG_584_60 s;
  if (!g2_of_raw(&Q, h)) return GOBLS48_FAIL;
  scalar_of_le(s, sk);
  PAIR_BLS48581_G2mul(&Q, s);
  g2_compress(res, &Q);
  wipe(s, sizeof(s));
  memcpy(out, res, G2_BYTES);
  return GOBLS48_OK;
}

/* Octez's caml_bls48_581_core_aggregate_verify_stubs. */
int gobls48_core_aggregate_verify(const uint8_t *pks, const uint8_t *hs,
                                  size_t n, const uint8_t *sig) {
  size_t i;
  int ok = 1;
  ECP8_BLS48581 S, H;
  ECP_BLS48581 P, G;
  FP48_BLS48581 v;
  FP48_BLS48581 *acc;

  if (n == 0 || !count_ok(n, G2_RAW_BYTES)) return GOBLS48_INVALID;
  acc = malloc(ATE_BITS_BLS48581 * sizeof(FP48_BLS48581));
  if (acc == NULL) return GOBLS48_NOMEM;

  if (g2_load(&S, sig, 1) != OK) ok = 0;
  if (ok) {
    PAIR_BLS48581_initmp(acc);
    /* e(S, -G1): PAIR_another skips pairs whose G1 point is at infinity but
       not those whose G2 point is, hence the guard. */
    if (!ECP8_BLS48581_isinf(&S)) {
      ECP_BLS48581_generator(&G);
      ECP_BLS48581_neg(&G);
      PAIR_BLS48581_another(acc, &S, &G);
    }
  }
  for (i = 0; i < n && ok; i++) {
    if (g1_load(&P, pks + i * G1_BYTES, 1) != OK || ECP_BLS48581_isinf(&P) ||
        !g2_of_raw(&H, hs + i * G2_RAW_BYTES)) {
      ok = 0;
      break;
    }
    /* [g2_of_raw] never loads the identity. Checked again here, as the
       identity would make the check fail open. */
    if (ECP8_BLS48581_isinf(&H)) {
      ok = 0;
      break;
    }
    PAIR_BLS48581_another(acc, &H, &P);
  }
  if (ok) {
    PAIR_BLS48581_miller(&v, acc);
    PAIR_BLS48581_fexp(&v);
    ok = FP48_BLS48581_isunity(&v);
  }
  free(acc);
  return ok ? GOBLS48_OK : GOBLS48_FAIL;
}

/* Octez's caml_bls48_581_pairing_check_stubs. */
int gobls48_pairing_check(const uint8_t *g1s, const uint8_t *g2s, size_t n) {
  size_t i;
  int ok = 1;
  ECP_BLS48581 P;
  ECP8_BLS48581 Q;
  FP48_BLS48581 v;
  FP48_BLS48581 *acc;

  if (!count_ok(n, G2_BYTES)) return GOBLS48_INVALID;
  acc = malloc(ATE_BITS_BLS48581 * sizeof(FP48_BLS48581));
  if (acc == NULL) return GOBLS48_NOMEM;
  PAIR_BLS48581_initmp(acc);
  for (i = 0; i < n; i++) {
    if (g1_load(&P, g1s + i * G1_BYTES, 1) != OK ||
        g2_load(&Q, g2s + i * G2_BYTES, 1) != OK) {
      ok = 0;
      break;
    }
    if (!ECP_BLS48581_isinf(&P) && !ECP8_BLS48581_isinf(&Q))
      PAIR_BLS48581_another(acc, &Q, &P);
  }
  if (ok) {
    PAIR_BLS48581_miller(&v, acc);
    PAIR_BLS48581_fexp(&v);
    ok = FP48_BLS48581_isunity(&v);
  }
  free(acc);
  return ok ? GOBLS48_OK : GOBLS48_FAIL;
}

/* Octez's caml_bls48_581_g1_aggregate_stubs. */
int gobls48_g1_aggregate(uint8_t *out, const uint8_t *points, size_t n,
                         const uint8_t *scalars, int subgroup_check) {
  size_t i;
  int rc = OK;
  ECP_BLS48581 acc, P;
  BIG_584_60 s;
  if (!count_ok(n, G1_BYTES)) return GOBLS48_INVALID;
  ECP_BLS48581_inf(&acc);
  for (i = 0; i < n; i++) {
    rc = g1_load(&P, points + i * G1_BYTES, subgroup_check);
    if (rc != OK) break;
    if (scalars != NULL) {
      scalar_of_le(s, scalars + i * SCALAR_BYTES);
      if (subgroup_check)
        PAIR_BLS48581_G1mul(&P, s);
      else
        /* GLV assumes the point is in the subgroup. */
        ECP_BLS48581_mul(&P, s);
    }
    ECP_BLS48581_add(&acc, &P);
  }
  if (rc == OK) g1_compress(out, &acc);
  return rc;
}

/* Octez's caml_bls48_581_g2_aggregate_stubs. */
int gobls48_g2_aggregate(uint8_t *out, const uint8_t *points, size_t n,
                         const uint8_t *scalars, int subgroup_check) {
  size_t i;
  int rc = OK;
  ECP8_BLS48581 acc, Q;
  BIG_584_60 s;
  if (!count_ok(n, G2_BYTES)) return GOBLS48_INVALID;
  ECP8_BLS48581_inf(&acc);
  for (i = 0; i < n; i++) {
    rc = g2_load(&Q, points + i * G2_BYTES, subgroup_check);
    if (rc != OK) break;
    if (scalars != NULL) {
      scalar_of_le(s, scalars + i * SCALAR_BYTES);
      if (subgroup_check)
        PAIR_BLS48581_G2mul(&Q, s);
      else
        /* GLS assumes the point is in the subgroup. */
        ECP8_BLS48581_mul(&Q, s);
    }
    ECP8_BLS48581_add(&acc, &Q);
  }
  if (rc == OK) g2_compress(out, &acc);
  return rc;
}

/* Octez's caml_bls48_581_expand_message_xmd_stubs. */
int gobls48_expand_message_xmd(uint8_t *out, size_t len, const uint8_t *msg,
                               size_t msg_len, const uint8_t *dst,
                               size_t dst_len) {
  size_t cap;
  char *buf;
  octet OKM, M, DST;
  if (len == 0 || len > 255 * HASH_BYTES || msg_len > GOBLS48_MAX_LENGTH ||
      dst_len > 255)
    return GOBLS48_INVALID;
  /* XMD_Expand produces whole SHA-512 blocks before truncating. */
  cap = ((len + HASH_BYTES - 1) / HASH_BYTES) * HASH_BYTES;
  buf = malloc(cap);
  if (buf == NULL) return GOBLS48_NOMEM;
  OKM.len = 0;
  OKM.max = (int)cap;
  OKM.val = buf;
  M.len = (int)msg_len;
  M.max = (int)msg_len;
  M.val = (char *)NONNULL(msg);
  DST.len = (int)dst_len;
  DST.max = (int)dst_len;
  DST.val = (char *)NONNULL(dst);
  XMD_Expand(MC_SHA2, HASH_BYTES, &OKM, (int)len, &DST, &M);
  memcpy(out, buf, len);
  free(buf);
  return GOBLS48_OK;
}

/* [gobls48_wrapv] adds 1 to a signed maximum that the compiler cannot see.
   With wrapping arithmetic the sum is the minimum, below the operand. When
   signed overflow is undefined, an optimizing compiler folds the comparison
   to false. Unoptimized builds wrap in practice and pass.
   This is a heuristic, not a proof: a compiler that keeps signed overflow
   undefined but does not fold this comparison (optimization passes turned
   off) passes it. The requirement stays -fwrapv, or GCC's pragma in
   cflags.h; the probe catches the likely mistake, a clang build given
   GOBLS48_WRAPV without -fwrapv. */
int gobls48_wrapv(void) {
  volatile long long max = LLONG_MAX;
  long long x = max;
  return x + 1 < x;
}
