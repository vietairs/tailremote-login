#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The few crypto calls the login needs, on the library each host already links:
 * Mbed TLS on macOS and Windows, OpenSSL 3 (TAILRTC_CRYPTO_OPENSSL) on Linux.
 * Mbed TLS is built without RSA, so RS256 uses Security on macOS and BCrypt on Windows.
 * Every function is safe to call from any thread and returns false on any error. */

/* SHA-256 of `n` bytes. `data` may be NULL when `n` is 0. */
bool login_sha256(const void *data, size_t n, uint8_t out[32]);

/* True if `key` is exactly one uncompressed P-256 public key in DER
 * SubjectPublicKeyInfo form (91 bytes) and the crypto library can load it.
 * Other key types, points that are not on the curve and extra bytes fail. */
bool login_es256_key_ok(const uint8_t *key, size_t key_n);

/* True if `sig` is a valid ECDSA signature over SHA-256 of `msg`. `sig` is strict
 * DER with no extra bytes. The key follows the rules of login_es256_key_ok. */
bool login_es256_verify(const uint8_t *key, size_t key_n, const uint8_t *msg, size_t msg_n,
                        const uint8_t *sig, size_t sig_n);

/* The same for RS256: RSASSA-PKCS1-v1_5 with SHA-256. The key is one RSA key of exactly 2048
 * bits with exponent 65537, in the usual DER SubjectPublicKeyInfo form (294 bytes). The
 * signature is exactly 256 bytes. No key passes both this and login_es256_key_ok. */
bool login_rs256_key_ok(const uint8_t *key, size_t key_n);
bool login_rs256_verify(const uint8_t *key, size_t key_n, const uint8_t *msg, size_t msg_n,
                        const uint8_t *sig, size_t sig_n);

/* PBKDF2-HMAC-SHA256 of the UTF-8 bytes of a password. Slow by design: call it
 * outside the host's lock and off any thread that must stay responsive. */
bool login_pbkdf2(const char *password, size_t n, const uint8_t salt[16],
                  uint32_t rounds, uint8_t out[32]);

#ifdef __cplusplus
}
#endif
