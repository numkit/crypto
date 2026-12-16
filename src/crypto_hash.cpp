// src/crypto_hash.cpp
//
// One-shot cryptographic digest functions, hex codec, and constant-time equality.

#include "crypto_internal.hpp"

#include <numkit/crypto.hpp>
#include <keel/arena.h>
#include <keel/array.h>

namespace numkit::crypto {

namespace {

template <class Hasher>
Value runFixedDigest(const Value &data, const Value &formatVal,
                     keel::StringRef caller, keel::Allocator *mr)
{
    const detail::DigestFormat fmt = detail::parseFormat(formatVal, detail::DigestFormat::Hex, caller);
    keel::ArenaTemp scratch = keel::get_scratch(detail::effAlloc(mr));
    keel::Array<keel::u8> bytes(scratch.allocator());
    detail::extractBytes(data, caller, "data", bytes);
    const auto digest = Hasher::hash(keel::ByteRef(bytes.data(), bytes.size()));
    return detail::formatBytesOut(keel::ByteRef(digest.data(), digest.size()), fmt, mr);
}

} // namespace

Value md5(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Md5>(data, format, "md5", mr);
}

Value sha1(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Sha1>(data, format, "sha1", mr);
}

Value sha224(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Sha224>(data, format, "sha224", mr);
}

Value sha256(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Sha256>(data, format, "sha256", mr);
}

Value sha384(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Sha384>(data, format, "sha384", mr);
}

Value sha512(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Sha512>(data, format, "sha512", mr);
}

Value sha3_224(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Sha3_224>(data, format, "sha3_224", mr);
}

Value sha3_256(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Sha3_256>(data, format, "sha3_256", mr);
}

Value sha3_384(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Sha3_384>(data, format, "sha3_384", mr);
}

Value sha3_512(const Value &data, const Value &format, keel::Allocator *mr)
{
    return runFixedDigest<keel::crypto::Sha3_512>(data, format, "sha3_512", mr);
}

Value blake2b(const Value &data, const Value &outLenVal, const Value &format, keel::Allocator *mr)
{
    const detail::DigestFormat fmt = detail::parseFormat(format, detail::DigestFormat::Hex, "blake2b");
    const keel::usize outLen = detail::parsePositiveLength(
        outLenVal, keel::crypto::Blake2b::kMaxDigestSize,
        keel::crypto::Blake2b::kMaxDigestSize, "blake2b");
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> bytes(scratch.allocator());
    detail::extractBytes(data, "blake2b", "data", bytes);
    auto res = keel::crypto::Blake2b::hash(
        keel::ByteRef(bytes.data(), bytes.size()), outLen, {}, scratch.allocator());
    if (!res.is_ok()) {
        throw Error("blake2b: failed to compute digest",
                    0, 0, "blake2b", "", "nk:crypto:blake2bFailed");
    }
    return detail::formatBytesOut(keel::ByteRef(res->data(), res->size()), fmt, mr);
}

Value blake2s(const Value &data, const Value &outLenVal, const Value &format, keel::Allocator *mr)
{
    const detail::DigestFormat fmt = detail::parseFormat(format, detail::DigestFormat::Hex, "blake2s");
    const keel::usize outLen = detail::parsePositiveLength(
        outLenVal, keel::crypto::Blake2s::kMaxDigestSize,
        keel::crypto::Blake2s::kMaxDigestSize, "blake2s");
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> bytes(scratch.allocator());
    detail::extractBytes(data, "blake2s", "data", bytes);
    auto res = keel::crypto::Blake2s::hash(
        keel::ByteRef(bytes.data(), bytes.size()), outLen, {}, scratch.allocator());
    if (!res.is_ok()) {
        throw Error("blake2s: failed to compute digest",
                    0, 0, "blake2s", "", "nk:crypto:blake2sFailed");
    }
    return detail::formatBytesOut(keel::ByteRef(res->data(), res->size()), fmt, mr);
}

Value blake3(const Value &data, const Value &outLenVal, const Value &format, keel::Allocator *mr)
{
    const detail::DigestFormat fmt = detail::parseFormat(format, detail::DigestFormat::Hex, "blake3");
    const keel::usize outLen = detail::parsePositiveLength(
        outLenVal, keel::crypto::Blake3::kDefaultDigestSize, 1024u * 1024u, "blake3");
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> bytes(scratch.allocator());
    detail::extractBytes(data, "blake3", "data", bytes);
    keel::crypto::Blake3 hasher;
    hasher.update(keel::ByteRef(bytes.data(), bytes.size()));
    keel::Array<keel::u8> out(outLen, scratch.allocator());
    hasher.finalize_into(keel::MutByteRef(out.data(), out.size()));
    return detail::formatBytesOut(keel::ByteRef(out.data(), out.size()), fmt, mr);
}

Value cryptoHash(const Value &data, const Value &algorithm, const Value &format, keel::Allocator *mr)
{
    if (algorithm.isText()) {
        const keel::String algName = algorithm.toString();
        if (algName.equals_ignore_ascii_case("blake2b"))
            return blake2b(data, Value(), format, mr);
        if (algName.equals_ignore_ascii_case("blake2s"))
            return blake2s(data, Value(), format, mr);
        if (algName.equals_ignore_ascii_case("blake3"))
            return blake3(data, Value(), format, mr);
    }
    const detail::DigestFormat fmt = detail::parseFormat(format, detail::DigestFormat::Hex, "crypto_hash");
    const auto alg = detail::parseAlgorithm(algorithm, "crypto_hash");
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> bytes(scratch.allocator());
    detail::extractBytes(data, "crypto_hash", "data", bytes);
    const auto out = keel::crypto::Digest::hash(
        alg, keel::ByteRef(bytes.data(), bytes.size()), scratch.allocator());
    return detail::formatBytesOut(keel::ByteRef(out.data(), out.size()), fmt, mr);
}

Value ctEqual(const Value &a, const Value &b, keel::Allocator *mr)
{
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> ba(scratch.allocator());
    keel::Array<keel::u8> bb(scratch.allocator());
    detail::extractBytes(a, "ct_equal", "a", ba);
    detail::extractBytes(b, "ct_equal", "b", bb);
    const bool eq = keel::crypto::ct_equal(
        keel::ByteRef(ba.data(), ba.size()),
        keel::ByteRef(bb.data(), bb.size()));
    return Value::logicalScalar(eq, alloc);
}

Value bytes2hex(const Value &data, keel::Allocator *mr)
{
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    keel::Array<keel::u8> bytes(scratch.allocator());
    detail::extractBytes(data, "bytes2hex", "data", bytes);
    const keel::String hex = keel::crypto::to_hex(
        keel::ByteRef(bytes.data(), bytes.size()), false, alloc);
    return Value::fromString(hex.as_ref(), alloc);
}

Value hex2bytes(const Value &hexVal, keel::Allocator *mr)
{
    if (!hexVal.isText()) {
        throw Error("hex2bytes: input must be a hex char vector or string",
                    0, 0, "hex2bytes", "", "nk:crypto:invalidHex");
    }
    keel::Allocator *alloc = detail::effAlloc(mr);
    keel::ArenaTemp scratch = keel::get_scratch(alloc);
    const keel::String hex = hexVal.toString(scratch.allocator());
    auto decoded = keel::crypto::from_hex(hex.as_ref(), scratch.allocator());
    if (!decoded.is_ok()) {
        throw Error("hex2bytes: invalid or odd-length hexadecimal string",
                    0, 0, "hex2bytes", "", "nk:crypto:invalidHex");
    }
    Value out = Value::matrixUninit(1u, decoded->size(), ValueType::UINT8, alloc);
    if (!decoded->empty())
        keel::mem_copy(out.dataMut<keel::u8>(), decoded->data(), decoded->size());
    return out;
}

Value cryptoRandomBytes(keel::usize count, keel::Allocator *mr)
{
    keel::Allocator *alloc = detail::effAlloc(mr);
    Value out = Value::matrixUninit(1u, count, ValueType::UINT8, alloc);
    if (count > 0u) {
        const keel::Error err = keel::crypto::random_bytes(
            keel::MutByteRef(out.dataMut<keel::u8>(), count));
        if (err.is_err()) {
            throw Error("crypto_random_bytes: OS CSPRNG failed",
                        0, 0, "crypto_random_bytes", "", "nk:crypto:rngFailed");
        }
    }
    return out;
}

} // namespace numkit::crypto
