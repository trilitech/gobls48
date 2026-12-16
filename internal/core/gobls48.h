/* SPDX-License-Identifier: MIT
   Copyright 2026 Nomadic Labs */

/* Plain-C entry points of gobls48 over MIRACL Core BLS48-581. See gobls48.c.

   Buffers are (pointer, length) pairs of bytes owned by the caller for the
   duration of the call. Fixed-size buffers are documented with their size.
   No function keeps a pointer after it returns, and none has global state. */

#ifndef GOBLS48_H
#define GOBLS48_H

#include <stddef.h>
#include <stdint.h>

#define GOBLS48_G1_BYTES 73
#define GOBLS48_G2_BYTES 584
#define GOBLS48_SCALAR_BYTES 65
#define GOBLS48_G2_RAW_BYTES (1 + 2 * GOBLS48_G2_BYTES)
#define GOBLS48_MAX_KEY_INFO 512
#define GOBLS48_MIN_IKM 32

/* The largest length, in bytes, of any buffer passed to these functions:
   2^30 - 1025, the largest Octez's stubs accept (checked_length: INT_MAX / 2
   - 1024), so that every length MIRACL holds in an int, plus what is
   appended to it, fits. */
#define GOBLS48_MAX_LENGTH (((size_t)1 << 30) - 1025)

/* Status codes. The first three are those of Octez's stubs. */
#define GOBLS48_OK 0
#define GOBLS48_BAD_ENCODING 1
#define GOBLS48_NOT_IN_SUBGROUP 2
#define GOBLS48_INVALID 3 /* a length, size or count out of range */
#define GOBLS48_FAIL 4    /* verification failed, or a hash is unusable */
#define GOBLS48_NOMEM 5   /* an allocation failed */

/* out: 65 bytes, little-endian. */
void gobls48_order(uint8_t *out);

/* 1 if signed arithmetic wraps in this translation unit, as MIRACL Core
   needs (see cflags.h), 0 if the compiler treats signed overflow as
   undefined. */
int gobls48_wrapv(void);

/* in: 73 (G1) or 584 (G2) bytes. Returns OK, BAD_ENCODING or NOT_IN_SUBGROUP
   (only if subgroup_check is non-zero). */
int gobls48_g1_check(const uint8_t *in, int subgroup_check);
int gobls48_g2_check(const uint8_t *in, int subgroup_check);

/* out: 73 (G1) or 584 (G2) bytes. */
void gobls48_g1_generator(uint8_t *out);
void gobls48_g2_generator(uint8_t *out);

/* KeyGen. out: 65 bytes. Returns OK, INVALID (ikm shorter than 32 bytes or
   too long, key_info longer than 512 bytes) or NOMEM. */
int gobls48_keygen(uint8_t *out, const uint8_t *ikm, size_t ikm_len,
                   const uint8_t *key_info, size_t key_info_len);

/* out = sum_i coefficients[i] x^i mod r. coefficients: n scalars of 65 bytes,
   each reduced modulo r. Returns OK or INVALID (n = 0 or too large, x = 0). */
int gobls48_poly_eval(uint8_t *out, const uint8_t *coefficients, size_t n,
                      uint32_t x);

/* out: 73 bytes, the compressed sk * G1. sk: 65 bytes, reduced modulo r. */
void gobls48_sk_to_pk(uint8_t *out, const uint8_t *sk);

/* Hashes msg to G2 with the domain separation tag dst. out: 584 bytes
   (compressed) if raw is zero, else GOBLS48_G2_RAW_BYTES (internal raw form).
   Returns OK or INVALID (msg too long, dst empty or longer than 255 bytes). */
int gobls48_hash_to_g2(uint8_t *out, int raw, const uint8_t *msg,
                       size_t msg_len, const uint8_t *dst, size_t dst_len);

/* Signs a hashed message h (raw form). out: 584 bytes, written only on OK.
   Returns OK or FAIL (h does not decode, or is the identity). */
int gobls48_sign(uint8_t *out, const uint8_t *sk, const uint8_t *h);

/* CoreAggregateVerify: e(G1, sig) = prod_i e(pk_i, h_i). pks: n x 73 bytes,
   hs: n x GOBLS48_G2_RAW_BYTES, sig: 584 bytes. Returns OK, FAIL (any decoding
   or subgroup failure, an identity public key, a failed check), INVALID
   (n = 0 or too large) or NOMEM. */
int gobls48_core_aggregate_verify(const uint8_t *pks, const uint8_t *hs,
                                  size_t n, const uint8_t *sig);

/* prod_i e(g1s_i, g2s_i) = 1, every point subgroup-checked, pairs with an
   identity point skipped. g1s: n x 73, g2s: n x 584. Returns OK, FAIL,
   INVALID (n too large) or NOMEM. n = 0 gives OK (empty product). */
int gobls48_pairing_check(const uint8_t *g1s, const uint8_t *g2s, size_t n);

/* out = sum_i scalars_i * points_i, or sum_i points_i if scalars is NULL.
   points: n x 73 (G1) or 584 (G2); scalars: n x 65, reduced modulo r. out
   is written only on OK. Returns OK, the status of the first point that fails
   to load (BAD_ENCODING, NOT_IN_SUBGROUP), or INVALID (n too large). n = 0
   gives the identity. */
int gobls48_g1_aggregate(uint8_t *out, const uint8_t *points, size_t n,
                         const uint8_t *scalars, int subgroup_check);
int gobls48_g2_aggregate(uint8_t *out, const uint8_t *points, size_t n,
                         const uint8_t *scalars, int subgroup_check);

/* RFC 9380 expand_message_xmd with SHA-512. out: len bytes, 1 <= len <=
   255 * 64. Returns OK, INVALID or NOMEM. */
int gobls48_expand_message_xmd(uint8_t *out, size_t len, const uint8_t *msg,
                               size_t msg_len, const uint8_t *dst,
                               size_t dst_len);

#endif
