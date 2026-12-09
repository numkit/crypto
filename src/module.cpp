// src/module.cpp
//
// Global registration table and help metadata for numkit_crypto.

#include "crypto_internal.hpp"

#include <keel/core.h>
#include <keel/ref.h>

#include <numkit/crypto.hpp>
#include <numkit/sys/bind.hpp>
#include <numkit/sys/plugin.hpp>
#include <numkit/value/argcheck.hpp>

namespace numkit::crypto {
namespace {

using sys::entry;

Value rt_pbkdf2(const Value &password, const Value &salt,
                keel::ArrayRef<Value> tail, keel::Allocator *mr)
{
    const keel::i32 iter = argcheck::expectedPositiveInteger(
        argcheck::expectedReal(tail[0], 3, "iterations", "pbkdf2"), 3, "iterations", "pbkdf2");
    const keel::i32 keyLen = argcheck::expectedPositiveInteger(
        argcheck::expectedReal(tail[1], 4, "keyLen", "pbkdf2"), 4, "keyLen", "pbkdf2");
    const Value alg = (tail.size() >= 3u) ? tail[2] : Value();
    const Value fmt = (tail.size() >= 4u) ? tail[3] : Value();
    return pbkdf2(password, salt, keel::as<keel::u32>(iter), keel::as<keel::usize>(keyLen), alg, fmt, mr);
}

Value rt_hkdf(const Value &ikm, const Value &salt, const Value &info,
              keel::ArrayRef<Value> tail, keel::Allocator *mr)
{
    const keel::i32 keyLen = argcheck::expectedPositiveInteger(
        argcheck::expectedReal(tail[0], 4, "keyLen", "hkdf"), 4, "keyLen", "hkdf");
    const Value alg = (tail.size() >= 2u) ? tail[1] : Value();
    const Value fmt = (tail.size() >= 3u) ? tail[2] : Value();
    return hkdf(ikm, salt, info, keel::as<keel::usize>(keyLen), alg, fmt, mr);
}

Value rt_randomBytes(const Value &nVal, keel::Allocator *mr)
{
    const keel::usize count = argcheck::arrayDim(nVal, "crypto_random_bytes");
    return cryptoRandomBytes(count, mr);
}

static constexpr BuiltinEntry kCryptoEntries[] = {
    entry<"md5", &md5, 1u>(),
    entry<"sha1", &sha1, 1u>(),
    entry<"sha224", &sha224, 1u>(),
    entry<"sha256", &sha256, 1u>(),
    entry<"sha384", &sha384, 1u>(),
    entry<"sha512", &sha512, 1u>(),
    entry<"sha3_224", &sha3_224, 1u>(),
    entry<"sha3_256", &sha3_256, 1u>(),
    entry<"sha3_384", &sha3_384, 1u>(),
    entry<"sha3_512", &sha3_512, 1u>(),
    entry<"blake2b", &blake2b, 1u>(),
    entry<"blake2s", &blake2s, 1u>(),
    entry<"blake3", &blake3, 1u>(),
    entry<"crypto_hash", &cryptoHash, 1u>(),
    entry<"hmac", &hmac, 2u>(),
    entry<"hmac_verify", &hmacVerify, 3u>(),
    entry<"pbkdf2", &rt_pbkdf2, 4u>(),
    entry<"hkdf", &rt_hkdf, 4u>(),
    entry<"ct_equal", &ctEqual>(),
    entry<"bytes2hex", &bytes2hex>(),
    entry<"hex2bytes", &hex2bytes>(),
    entry<"crypto_random_bytes", &rt_randomBytes>(),
};

static constexpr HelpItem kCryptoHelp[] = {
    {"md5", "md5(data, [format])", "MD5 cryptographic digest"},
    {"sha1", "sha1(data, [format])", "SHA-1 cryptographic digest"},
    {"sha256", "sha256(data, [format])", "SHA-256 cryptographic digest"},
    {"sha512", "sha512(data, [format])", "SHA-512 cryptographic digest"},
    {"sha3_256", "sha3_256(data, [format])", "SHA3-256 (Keccak) cryptographic digest"},
    {"blake2b", "blake2b(data, [outLen, format])", "BLAKE2b digest (1..64 bytes)"},
    {"blake2s", "blake2s(data, [outLen, format])", "BLAKE2s digest (1..32 bytes)"},
    {"blake3", "blake3(data, [outLen, format])", "BLAKE3 digest / XOF"},
    {"crypto_hash", "crypto_hash(data, [alg, format])", "Generic digest by algorithm name"},
    {"hmac", "hmac(key, data, [alg, format])", "Keyed-hash message authentication code"},
    {"hmac_verify", "hmac_verify(key, data, tag, [alg])", "Constant-time HMAC verification"},
    {"pbkdf2", "pbkdf2(password, salt, iter, keyLen, [alg])", "PBKDF2-HMAC key derivation"},
    {"hkdf", "hkdf(ikm, salt, info, keyLen, [alg])", "HKDF-Extract + Expand key derivation"},
    {"ct_equal", "ct_equal(a, b)", "Constant-time byte/text equality check"},
    {"bytes2hex", "bytes2hex(data)", "Encode bytes or UTF-8 text as lowercase hex"},
    {"hex2bytes", "hex2bytes(hex)", "Decode hex string into 1xN uint8 bytes"},
    {"crypto_random_bytes", "crypto_random_bytes(n)", "CSPRNG random bytes from OS entropy"},
};

} // namespace

void install(PluginContext &ctx)
{
    detail::registerCryptoClasses(ctx);
    const auto entries = keel::ArrayRef<BuiltinEntry>(kCryptoEntries);
    ctx.registerFunctions("crypto", entries);
    ctx.registerFunctions("", entries);
    ctx.registerHelpTopic("crypto", "Cryptographic Hashing, MAC & Key Derivation",
                          false, keel::ArrayRef<HelpItem>(kCryptoHelp));
}

} // namespace numkit::crypto
