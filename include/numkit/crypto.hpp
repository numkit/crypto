/// @file crypto.hpp
/// @defgroup group_crypto Cryptographic Hashing, MAC, KDF, and Byte Utilities
/// @brief Pure L1 cryptographic primitives backed by `keel::crypto` (zero STL, zero JVM/engine dependencies).
#pragma once

#include <keel/core.h>
#include <keel/memory.h>
#include <keel/ref.h>

#include <numkit/value/value.hpp>

#ifndef NUMKIT_CRYPTO_API
#  if defined(_WIN32) || defined(__CYGWIN__)
#    if defined(NUMKIT_CRYPTO_EXPORTS)
#      define NUMKIT_CRYPTO_API __declspec(dllexport)
#    elif defined(NUMKIT_CRYPTO_STATIC)
#      define NUMKIT_CRYPTO_API
#    else
#      define NUMKIT_CRYPTO_API __declspec(dllimport)
#    endif
#  else
#    if defined(__GNUC__) && __GNUC__ >= 4
#      define NUMKIT_CRYPTO_API __attribute__((visibility("default")))
#    else
#      define NUMKIT_CRYPTO_API
#    endif
#  endif
#endif

namespace numkit {
class PluginContext;
} // namespace numkit

namespace numkit::crypto {

/// @addtogroup group_crypto
/// @{

/// @brief Register all cryptographic functions and streaming handle classes into \p ctx.
/// @param ctx  Target plugin context receiving functions, classes, and help metadata.
NUMKIT_CRYPTO_API void install(PluginContext &ctx);

// ── One-Shot Hashing ──────────────────────────────────────────────────────────

/// @brief Compute MD5 digest of bytes or UTF-8 text (`md5(data[, format])`).
/// @param data    Byte vector (`uint8`/`int8`), text (`char`/`string`), or numeric byte array.
/// @param format  Optional output format: `'hex'` (default) or `'uint8'`/`'raw'`.
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x16 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value md5(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute SHA-1 digest of bytes or UTF-8 text (`sha1(data[, format])`).
/// @param data    Input bytes or text.
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x20 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value sha1(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute SHA-224 digest of bytes or UTF-8 text (`sha224(data[, format])`).
/// @param data    Input bytes or text.
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x28 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value sha224(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute SHA-256 digest of bytes or UTF-8 text (`sha256(data[, format])`).
/// @param data    Input bytes or text.
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x32 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value sha256(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute SHA-384 digest of bytes or UTF-8 text (`sha384(data[, format])`).
/// @param data    Input bytes or text.
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x48 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value sha384(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute SHA-512 digest of bytes or UTF-8 text (`sha512(data[, format])`).
/// @param data    Input bytes or text.
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x64 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value sha512(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute SHA3-224 digest of bytes or UTF-8 text (`sha3_224(data[, format])`).
/// @param data    Input bytes or text.
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x28 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value sha3_224(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute SHA3-256 digest of bytes or UTF-8 text (`sha3_256(data[, format])`).
/// @param data    Input bytes or text.
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x32 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value sha3_256(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute SHA3-384 digest of bytes or UTF-8 text (`sha3_384(data[, format])`).
/// @param data    Input bytes or text.
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x48 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value sha3_384(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute SHA3-512 digest of bytes or UTF-8 text (`sha3_512(data[, format])`).
/// @param data    Input bytes or text.
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1x64 uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value sha3_512(const Value &data, const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute BLAKE2b digest (`blake2b(data[, outLen[, format]])`).
/// @param data    Input bytes or text.
/// @param outLen  Output byte length in `[1, 64]` (empty defaults to `64`).
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1xN uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value blake2b(const Value &data, const Value &outLen = Value(),
                                              const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute BLAKE2s digest (`blake2s(data[, outLen[, format]])`).
/// @param data    Input bytes or text.
/// @param outLen  Output byte length in `[1, 32]` (empty defaults to `32`).
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1xN uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value blake2s(const Value &data, const Value &outLen = Value(),
                                              const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute BLAKE3 digest with optional XOF length (`blake3(data[, outLen[, format]])`).
/// @param data    Input bytes or text.
/// @param outLen  Output byte length `>= 1` (empty defaults to `32`).
/// @param format  Optional output format (`'hex'` or `'uint8'`).
/// @param mr      Memory resource for output allocation (`nullptr` for process default).
/// @return        Lowercase hex char vector or `1xN uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value blake3(const Value &data, const Value &outLen = Value(),
                                             const Value &format = Value(), keel::Allocator *mr = nullptr);

/// @brief Compute a cryptographic digest by algorithm name (`crypto_hash(data, alg[, format])`).
/// @param data       Input bytes or text.
/// @param algorithm  Algorithm name (`'MD5'`, `'SHA-256'`, `'SHA3-256'`, `'BLAKE2b'`, `'BLAKE2s'`, `'BLAKE3'`, ...).
/// @param format     Optional output format (`'hex'` or `'uint8'`).
/// @param mr         Memory resource for output allocation (`nullptr` for process default).
/// @return           Lowercase hex char vector or `1xN uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value cryptoHash(const Value &data, const Value &algorithm = Value(),
                                                 const Value &format = Value(), keel::Allocator *mr = nullptr);

// ── MAC & Key Derivation ──────────────────────────────────────────────────────

/// @brief Compute HMAC tag (`hmac(key, data[, algorithm[, format]])`).
/// @param key        Secret key bytes or text.
/// @param data       Message bytes or text.
/// @param algorithm  Underlying hash algorithm (default `'SHA-256'`).
/// @param format     Optional output format (`'hex'` or `'uint8'`).
/// @param mr         Memory resource for output allocation (`nullptr` for process default).
/// @return           MAC tag as lowercase hex char vector or `1xN uint8` byte vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value hmac(const Value &key, const Value &data,
                                           const Value &algorithm = Value(), const Value &format = Value(),
                                           keel::Allocator *mr = nullptr);

/// @brief Constant-time HMAC verification (`hmac_verify(key, data, tag[, algorithm])`).
/// @param key        Secret key bytes or text.
/// @param data       Message bytes or text.
/// @param tag        Expected tag (bytes `uint8`/`int8` or hex string if length matches `2*digestLen`).
/// @param algorithm  Underlying hash algorithm (default `'SHA-256'`).
/// @param mr         Memory resource for output allocation (`nullptr` for process default).
/// @return           Logical scalar indicating tag validity.
[[nodiscard]] NUMKIT_CRYPTO_API Value hmacVerify(const Value &key, const Value &data,
                                                 const Value &tag, const Value &algorithm = Value(),
                                                 keel::Allocator *mr = nullptr);

/// @brief Derive key material via PBKDF2-HMAC (`pbkdf2(password, salt, iterations, keyLen[, algorithm[, format]])`).
/// @param password    Password bytes or text.
/// @param salt        Salt bytes or text.
/// @param iterations  Iteration count (`>= 1`).
/// @param keyLen      Output key length in bytes (`>= 1`).
/// @param algorithm   Underlying hash algorithm (default `'SHA-256'`).
/// @param format      Optional output format (`'uint8'` default for keys, or `'hex'`).
/// @param mr          Memory resource for output allocation (`nullptr` for process default).
/// @return            Derived key as `1xN uint8` or hex char vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value pbkdf2(const Value &password, const Value &salt,
                                             keel::u32 iterations, keel::usize keyLen,
                                             const Value &algorithm = Value(), const Value &format = Value(),
                                             keel::Allocator *mr = nullptr);

/// @brief Derive key material via HKDF-Extract + HKDF-Expand (`hkdf(ikm, salt, info, keyLen[, algorithm[, format]])`).
/// @param ikm        Input keying material bytes or text.
/// @param salt       Salt bytes or text (empty uses all-zero salt per RFC 5869).
/// @param info       Application context/info bytes or text.
/// @param keyLen     Output key length in bytes (`[1, 255 * HashLen]`).
/// @param algorithm  Underlying hash algorithm (default `'SHA-256'`).
/// @param format     Optional output format (`'uint8'` default for keys, or `'hex'`).
/// @param mr         Memory resource for output allocation (`nullptr` for process default).
/// @return           Derived key as `1xN uint8` or hex char vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value hkdf(const Value &ikm, const Value &salt,
                                           const Value &info, keel::usize keyLen,
                                           const Value &algorithm = Value(), const Value &format = Value(),
                                           keel::Allocator *mr = nullptr);

// ── Utilities & Constant-Time Helpers ─────────────────────────────────────────

/// @brief Constant-time equality comparison over byte arrays or UTF-8 strings (`ct_equal(a, b)`).
/// @param a   First byte vector or text.
/// @param b   Second byte vector or text.
/// @param mr  Memory resource for output allocation (`nullptr` for process default).
/// @return    Logical scalar.
[[nodiscard]] NUMKIT_CRYPTO_API Value ctEqual(const Value &a, const Value &b, keel::Allocator *mr = nullptr);

/// @brief Encode bytes (`uint8`/`int8`) or text as a lowercase hexadecimal char vector (`bytes2hex(data)`).
/// @param data  Input bytes or text.
/// @param mr    Memory resource for output allocation (`nullptr` for process default).
/// @return      Lowercase hex char vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value bytes2hex(const Value &data, keel::Allocator *mr = nullptr);

/// @brief Decode a hexadecimal string into a `1xN uint8` byte row vector (`hex2bytes(hex)`).
/// @param hex  Even-length hexadecimal text.
/// @param mr   Memory resource for output allocation (`nullptr` for process default).
/// @return     `1xN uint8` byte row vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value hex2bytes(const Value &hex, keel::Allocator *mr = nullptr);

/// @brief Generate cryptographically secure random bytes from the OS CSPRNG (`crypto_random_bytes(n)`).
/// @param count  Number of bytes to generate.
/// @param mr     Memory resource for output allocation (`nullptr` for process default).
/// @return       `1xcount uint8` row vector.
[[nodiscard]] NUMKIT_CRYPTO_API Value cryptoRandomBytes(keel::usize count, keel::Allocator *mr = nullptr);

/// @}

} // namespace numkit::crypto
