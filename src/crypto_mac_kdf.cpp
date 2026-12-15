// src/crypto_mac_kdf.cpp
//
// HMAC, constant-time HMAC verification, PBKDF2-HMAC, and HKDF.

#include "crypto_internal.hpp"

#include <numkit/crypto.hpp>
#include <keel/arena.h>
#include <keel/array.h>

namespace numkit::crypto {

Value hmac(const Value &key, const Value &data, const Value &algorithm,
           const Value &format, keel::Allocator *mr)
{
    const detail::DigestFormat fmt = detail::parseFormat(format, detail::DigestFormat::Hex, "hmac");
    const auto alg = detail::parseAlgorithm(algorithm, "hmac");
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> keyBytes(scratch.allocator());
    keel::Array<keel::u8> msgBytes(scratch.allocator());
    detail::extractBytes(key, "hmac", "key", keyBytes);
    detail::extractBytes(data, "hmac", "data", msgBytes);
    const auto tag = keel::crypto::Hmac::compute(
        alg,
        keel::ByteRef(keyBytes.data(), keyBytes.size()),
        keel::ByteRef(msgBytes.data(), msgBytes.size()),
        scratch.allocator());
    return detail::formatBytesOut(keel::ByteRef(tag.data(), tag.size()), fmt, mr);
}

Value hmacVerify(const Value &key, const Value &data, const Value &tag,
                 const Value &algorithm, keel::Allocator *mr)
{
    const auto alg = detail::parseAlgorithm(algorithm, "hmac_verify");
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> keyBytes(scratch.allocator());
    keel::Array<keel::u8> msgBytes(scratch.allocator());
    keel::Array<keel::u8> tagBytes(scratch.allocator());
    detail::extractBytes(key, "hmac_verify", "key", keyBytes);
    detail::extractBytes(data, "hmac_verify", "data", msgBytes);

    const keel::usize expectedLen = keel::crypto::digest_output_size(alg);
    if (tag.isText()) {
        const keel::String s = tag.toString(scratch.allocator());
        if (s.size() == expectedLen * 2u) {
            auto dec = keel::crypto::from_hex(s.as_ref(), scratch.allocator());
            if (dec.is_ok()) {
                tagBytes = keel::move(*dec);
            } else {
                return Value::logicalScalar(false, alloc);
            }
        } else {
            detail::extractBytes(tag, "hmac_verify", "tag", tagBytes);
        }
    } else {
        detail::extractBytes(tag, "hmac_verify", "tag", tagBytes);
    }

    const keel::Error res = keel::crypto::Hmac::verify(
        alg,
        keel::ByteRef(keyBytes.data(), keyBytes.size()),
        keel::ByteRef(msgBytes.data(), msgBytes.size()),
        keel::ByteRef(tagBytes.data(), tagBytes.size()));
    return Value::logicalScalar(!res.is_err(), alloc);
}

Value pbkdf2(const Value &password, const Value &salt, keel::u32 iterations,
             keel::usize keyLen, const Value &algorithm, const Value &format,
             keel::Allocator *mr)
{
    if (iterations == 0u) {
        throw Error("pbkdf2: iteration count must be >= 1",
                    0, 0, "pbkdf2", "", "nk:crypto:invalidIterations");
    }
    if (keyLen == 0u) {
        throw Error("pbkdf2: derived key length must be >= 1",
                    0, 0, "pbkdf2", "", "nk:crypto:invalidLength");
    }
    const detail::DigestFormat fmt = detail::parseFormat(format, detail::DigestFormat::Uint8, "pbkdf2");
    const auto alg = detail::parseAlgorithm(algorithm, "pbkdf2");
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> passBytes(scratch.allocator());
    keel::Array<keel::u8> saltBytes(scratch.allocator());
    detail::extractBytes(password, "pbkdf2", "password", passBytes);
    detail::extractBytes(salt, "pbkdf2", "salt", saltBytes);
    auto derived = keel::crypto::pbkdf2_hmac(
        alg,
        keel::ByteRef(passBytes.data(), passBytes.size()),
        keel::ByteRef(saltBytes.data(), saltBytes.size()),
        iterations,
        keyLen,
        scratch.allocator());
    if (!derived.is_ok()) {
        throw Error("pbkdf2: key derivation failed",
                    0, 0, "pbkdf2", "", "nk:crypto:kdfFailed");
    }
    return detail::formatBytesOut(keel::ByteRef(derived->data(), derived->size()), fmt, mr);
}

Value hkdf(const Value &ikm, const Value &salt, const Value &info,
           keel::usize keyLen, const Value &algorithm, const Value &format,
           keel::Allocator *mr)
{
    if (keyLen == 0u) {
        throw Error("hkdf: derived key length must be >= 1",
                    0, 0, "hkdf", "", "nk:crypto:invalidLength");
    }
    const detail::DigestFormat fmt = detail::parseFormat(format, detail::DigestFormat::Uint8, "hkdf");
    const auto alg = detail::parseAlgorithm(algorithm, "hkdf");
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> ikmBytes(scratch.allocator());
    keel::Array<keel::u8> saltBytes(scratch.allocator());
    keel::Array<keel::u8> infoBytes(scratch.allocator());
    detail::extractBytes(ikm, "hkdf", "ikm", ikmBytes);
    if (!salt.isUnset() && !salt.isEmpty())
        detail::extractBytes(salt, "hkdf", "salt", saltBytes);
    if (!info.isUnset() && !info.isEmpty())
        detail::extractBytes(info, "hkdf", "info", infoBytes);

    auto derived = keel::crypto::hkdf(
        alg,
        keel::ByteRef(saltBytes.data(), saltBytes.size()),
        keel::ByteRef(ikmBytes.data(), ikmBytes.size()),
        keel::ByteRef(infoBytes.data(), infoBytes.size()),
        keyLen,
        scratch.allocator());
    if (!derived.is_ok()) {
        throw Error("hkdf: key derivation failed (check keyLen <= 255 * hashLen)",
                    0, 0, "hkdf", "", "nk:crypto:kdfFailed");
    }
    return detail::formatBytesOut(keel::ByteRef(derived->data(), derived->size()), fmt, mr);
}

} // namespace numkit::crypto
