#include "login_crypto.h"

#include <string.h>

#if defined(TAILRTC_CRYPTO_OPENSSL)
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#else
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#if defined(__APPLE__)
#include <CommonCrypto/CommonCryptoError.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <Security/Security.h>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#error "Build login_crypto.c with TAILRTC_CRYPTO_OPENSSL on this system."
#endif
#endif

/* SubjectPublicKeyInfo up to and including the 0x04 of an uncompressed P-256 point.
 * Matching it here makes every library refuse the same odd input. */
static const uint8_t P256_PREFIX[27] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06,
    0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04
};

static bool keyShapeOk(const uint8_t *key, size_t n) {
    return key && n == sizeof(P256_PREFIX) + 64 && !memcmp(key, P256_PREFIX, sizeof(P256_PREFIX));
}

/* Strict DER: SEQUENCE of two positive INTEGERs, shortest form, nothing after. */
static bool sigShapeOk(const uint8_t *sig, size_t n) {
    if (!sig || n < 8 || n > 72 || sig[0] != 0x30 || sig[1] != n - 2) return false;
    size_t at = 2;
    for (int i = 0; i < 2; i++) {
        if (n - at < 3 || sig[at] != 0x02) return false;
        const size_t len = sig[at + 1];
        at += 2;
        if (len < 1 || len > 33 || len > n - at || (sig[at] & 0x80)) return false;
        if (len > 1 && !sig[at] && !(sig[at + 1] & 0x80)) return false;
        at += len;
    }
    return at == n;
}

#define RSA_BYTES 256

/* The same for an RSA key: everything before the 2048 bits of the modulus, and the exponent
 * 65537 after them. The zero byte at the end of the start is the sign of the number. */
static const uint8_t RSA_PREFIX[33] = {
    0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
    0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00, 0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00
};
static const uint8_t RSA_SUFFIX[5] = { 0x02, 0x03, 0x01, 0x00, 0x01 };

static bool rsaShapeOk(const uint8_t *key, size_t n) {
    const size_t end = sizeof(RSA_PREFIX) + RSA_BYTES;
    return key && n == end + sizeof(RSA_SUFFIX) && !memcmp(key, RSA_PREFIX, sizeof(RSA_PREFIX))
        && !memcmp(key + end, RSA_SUFFIX, sizeof(RSA_SUFFIX))
        && (key[sizeof(RSA_PREFIX)] & 0x80) && (key[end - 1] & 1);
}

/* Loads a key that has the right shape. With `sig`, also raises it to the exponent: `out`
 * becomes the padded block that was signed. Each library does only this part, so that it
 * cannot matter which other paddings one of them would let pass. */
static bool rsaPublic(const uint8_t *key, size_t key_n, const uint8_t *sig, uint8_t out[RSA_BYTES]);

bool login_rs256_key_ok(const uint8_t *key, size_t key_n) {
    uint8_t unused[RSA_BYTES];
    return rsaShapeOk(key, key_n) && rsaPublic(key, key_n, NULL, unused);
}

/* RFC 8017, section 8.2.2: make the one right block and compare all of it. */
bool login_rs256_verify(const uint8_t *key, size_t key_n, const uint8_t *msg, size_t msg_n,
                        const uint8_t *sig, size_t sig_n) {
    static const uint8_t sha256_info[19] = {
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20
    };
    const size_t info_at = RSA_BYTES - 32 - sizeof(sha256_info);
    uint8_t want[RSA_BYTES], got[RSA_BYTES];
    /* The signature is a number below the modulus. Both are 256 bytes, the highest first. */
    if (!rsaShapeOk(key, key_n) || !sig || sig_n != RSA_BYTES
        || memcmp(sig, key + sizeof(RSA_PREFIX), RSA_BYTES) >= 0) return false;
    memset(want, 0xFF, sizeof(want));
    want[0] = 0;
    want[1] = 1;
    want[info_at - 1] = 0;
    memcpy(want + info_at, sha256_info, sizeof(sha256_info));
    return login_sha256(msg, msg_n, want + RSA_BYTES - 32)
        && rsaPublic(key, key_n, sig, got) && !memcmp(got, want, sizeof(want));
}

#if defined(TAILRTC_CRYPTO_OPENSSL)

static bool rsaPublic(const uint8_t *key, size_t key_n, const uint8_t *sig, uint8_t out[RSA_BYTES]) {
    EVP_PKEY *pkey = d2i_PUBKEY(NULL, &key, (long)key_n);
    EVP_PKEY_CTX *ctx = pkey ? EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL) : NULL;
    size_t n = RSA_BYTES;
    const bool ok = ctx && (!sig || (EVP_PKEY_encrypt_init(ctx) == 1
        && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) == 1
        && EVP_PKEY_encrypt(ctx, out, &n, sig, RSA_BYTES) == 1 && n == RSA_BYTES));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

bool login_sha256(const void *data, size_t n, uint8_t out[32]) {
    return EVP_Digest(n ? data : "", n, out, NULL, EVP_sha256(), NULL) == 1;
}

static EVP_PKEY *loadKey(const uint8_t *key, size_t n) {
    return keyShapeOk(key, n) ? d2i_PUBKEY(NULL, &key, (long)n) : NULL;
}

bool login_es256_key_ok(const uint8_t *key, size_t key_n) {
    EVP_PKEY *pkey = loadKey(key, key_n);
    EVP_PKEY_free(pkey);
    return pkey != NULL;
}

bool login_es256_verify(const uint8_t *key, size_t key_n, const uint8_t *msg, size_t msg_n,
                        const uint8_t *sig, size_t sig_n) {
    if (!sigShapeOk(sig, sig_n)) return false;
    EVP_PKEY *pkey = loadKey(key, key_n);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    const bool ok = pkey && ctx
        && EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, pkey) == 1
        && EVP_DigestVerify(ctx, sig, sig_n, msg_n ? msg : key, msg_n) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

bool login_pbkdf2(const char *password, size_t n, const uint8_t salt[16],
                  uint32_t rounds, uint8_t out[32]) {
    if (!rounds || rounds > INT32_MAX || n > INT32_MAX) return false;
    return PKCS5_PBKDF2_HMAC(n ? password : "", (int)n, salt, 16, (int)rounds,
                             EVP_sha256(), 32, out) == 1;
}

#else

#if defined(__APPLE__)

static bool rsaPublic(const uint8_t *key, size_t key_n, const uint8_t *sig, uint8_t out[RSA_BYTES]) {
    /* The system reads the two numbers without the frame around them. */
    const size_t frame = 24;
    const void *names[] = { kSecAttrKeyType, kSecAttrKeyClass };
    const void *values[] = { kSecAttrKeyTypeRSA, kSecAttrKeyClassPublic };
    bool ok = false;
    CFDictionaryRef kind = CFDictionaryCreate(NULL, names, values, 2, &kCFTypeDictionaryKeyCallBacks,
                                              &kCFTypeDictionaryValueCallBacks);
    CFDataRef numbers = CFDataCreate(NULL, key + frame, (CFIndex)(key_n - frame));
    SecKeyRef public_key = kind && numbers ? SecKeyCreateWithData(numbers, kind, NULL) : NULL;
    if (public_key && !sig) {
        ok = true;
    } else if (public_key) {
        CFDataRef in = CFDataCreate(NULL, sig, RSA_BYTES);
        CFDataRef block = in ? SecKeyCreateEncryptedData(public_key, kSecKeyAlgorithmRSAEncryptionRaw, in, NULL) : NULL;
        ok = block && CFDataGetLength(block) == RSA_BYTES;
        if (ok) memcpy(out, CFDataGetBytePtr(block), RSA_BYTES);
        if (block) CFRelease(block);
        if (in) CFRelease(in);
    }
    if (public_key) CFRelease(public_key);
    if (numbers) CFRelease(numbers);
    if (kind) CFRelease(kind);
    return ok;
}

#else

static bool rsaPublic(const uint8_t *key, size_t key_n, const uint8_t *sig, uint8_t out[RSA_BYTES]) {
    /* A header, then the exponent and the modulus, both with the highest byte first. */
    struct { BCRYPT_RSAKEY_BLOB head; uint8_t numbers[3 + RSA_BYTES]; } blob;
    BCRYPT_KEY_HANDLE handle = NULL;
    ULONG n = 0;
    memset(&blob, 0, sizeof(blob));
    blob.head.Magic = BCRYPT_RSAPUBLIC_MAGIC;
    blob.head.BitLength = RSA_BYTES * 8;
    blob.head.cbPublicExp = 3;
    blob.head.cbModulus = RSA_BYTES;
    memcpy(blob.numbers, key + key_n - 3, 3);
    memcpy(blob.numbers + 3, key + sizeof(RSA_PREFIX), RSA_BYTES);
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, NULL, BCRYPT_RSAPUBLIC_BLOB, &handle,
                                            (PUCHAR)&blob, (ULONG)(sizeof(blob.head) + sizeof(blob.numbers)), 0))) {
        return false;
    }
    const bool ok = !sig || (BCRYPT_SUCCESS(BCryptEncrypt(handle, (PUCHAR)sig, RSA_BYTES, NULL, NULL, 0, out,
                                                          RSA_BYTES, &n, BCRYPT_PAD_NONE)) && n == RSA_BYTES);
    BCryptDestroyKey(handle);
    return ok;
}

#endif

bool login_sha256(const void *data, size_t n, uint8_t out[32]) {
    return mbedtls_sha256(n ? data : (const void *)"", n, out, 0) == 0;
}

static bool withKey(const uint8_t *key, size_t key_n, const uint8_t *hash,
                    const uint8_t *sig, size_t sig_n) {
    if (!keyShapeOk(key, key_n)) return false;
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    const bool ok = mbedtls_pk_parse_public_key(&pk, key, key_n) == 0
        && (!hash || mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32, sig, sig_n) == 0);
    mbedtls_pk_free(&pk);
    return ok;
}

bool login_es256_key_ok(const uint8_t *key, size_t key_n) {
    return withKey(key, key_n, NULL, NULL, 0);
}

bool login_es256_verify(const uint8_t *key, size_t key_n, const uint8_t *msg, size_t msg_n,
                        const uint8_t *sig, size_t sig_n) {
    uint8_t hash[32];
    return sigShapeOk(sig, sig_n) && login_sha256(msg, msg_n, hash)
        && withKey(key, key_n, hash, sig, sig_n);
}

bool login_pbkdf2(const char *password, size_t n, const uint8_t salt[16],
                  uint32_t rounds, uint8_t out[32]) {
    if (!rounds || n > INT32_MAX) return false;
#if defined(__APPLE__)
    return CCKeyDerivationPBKDF(kCCPBKDF2, n ? password : "", n, salt, 16,
                                kCCPRFHmacAlgSHA256, rounds, out, 32) == kCCSuccess;
#else
    return BCRYPT_SUCCESS(BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA256_ALG_HANDLE,
        (PUCHAR)(n ? password : ""), (ULONG)n, (PUCHAR)salt, 16, rounds, out, 32, 0));
#endif
}

#endif
