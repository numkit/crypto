#pragma once

#include <keel/array.h>
#include <keel/core.h>
#include <keel/crypto.h>
#include <keel/format.h>
#include <keel/math.h>
#include <keel/memory.h>
#include <keel/ref.h>
#include <keel/string.h>

#include <numkit/value/error.hpp>
#include <numkit/value/value.hpp>
#include <numkit/value/coercions.hpp>

namespace numkit::crypto::detail {

enum class DigestFormat : keel::u8 {
    Hex = 0,
    Uint8 = 1,
};

inline keel::Allocator *effAlloc(keel::Allocator *mr) noexcept
{
    return mr ? mr : keel::default_allocator();
}

inline void extractBytes(const Value &val, keel::StringRef caller, keel::StringRef argName,
                         keel::Array<keel::u8> &out)
{
    const ValueType vt = val.type();
    if (vt == ValueType::UINT8) {
        const keel::usize n = val.numel();
        const keel::u8 *src = val.data<keel::u8>();
        out.reserve(n);
        for (keel::usize i = 0u; i < n; ++i)
            out.push_back(src[i]);
        return;
    }
    if (vt == ValueType::INT8) {
        const keel::usize n = val.numel();
        const keel::i8 *src = val.data<keel::i8>();
        out.reserve(n);
        for (keel::usize i = 0u; i < n; ++i)
            out.push_back(keel::as<keel::u8>(src[i]));
        return;
    }
    if (val.isText()) {
        const keel::String s = val.toString();
        out.reserve(s.size());
        for (keel::usize i = 0u; i < s.size(); ++i)
            out.push_back(keel::as<keel::u8>(s[i]));
        return;
    }
    if (val.isNumeric() && !val.isComplex()) {
        const keel::usize n = val.numel();
        keel::ArenaTemp scratch = keel::get_scratch();
        const auto dv = coerce::viewDouble(val, scratch);
        out.reserve(n);
        for (keel::usize i = 0u; i < n; ++i) {
            const keel::f64 x = dv[i];
            if (!keel::is_finite(x) || x < 0.0 || x > 255.0 || keel::floor(x) != x) {
                const auto msg = keel::format(
                    "{}: numeric elements of '{}' must be integers in [0, 255]", caller, argName);
                throw Error(msg.as_ref(), 0, 0, caller, "", "nk:crypto:byteRange");
            }
            out.push_back(keel::as<keel::u8>(x));
        }
        return;
    }
    const auto msg = keel::format(
        "{}: '{}' must be uint8, int8, char/string, or integer byte vector in [0, 255]",
        caller, argName);
    throw Error(msg.as_ref(), 0, 0, caller, "", "nk:crypto:invalidBytes");
}

inline DigestFormat parseFormat(const Value &formatVal, DigestFormat defaultFmt, keel::StringRef caller)
{
    if (formatVal.isUnset() || formatVal.isEmpty())
        return defaultFmt;
    if (!formatVal.isText()) {
        const auto msg = keel::format("{}: format must be 'hex' or 'uint8'", caller);
        throw Error(msg.as_ref(), 0, 0, caller, "", "nk:crypto:invalidFormat");
    }
    const keel::String s = formatVal.toString();
    if (s.equals_ignore_ascii_case("hex"))
        return DigestFormat::Hex;
    if (s.equals_ignore_ascii_case("uint8") || s.equals_ignore_ascii_case("raw")
        || s.equals_ignore_ascii_case("bytes"))
        return DigestFormat::Uint8;
    const auto msg = keel::format(
        "{}: unsupported output format '{}' (expected 'hex' or 'uint8')", caller, s);
    throw Error(msg.as_ref(), 0, 0, caller, "", "nk:crypto:invalidFormat");
}

inline keel::crypto::DigestAlgorithm parseAlgorithm(const Value &algVal, keel::StringRef caller)
{
    if (algVal.isUnset() || algVal.isEmpty())
        return keel::crypto::DigestAlgorithm::Sha256;
    if (!algVal.isText()) {
        const auto msg = keel::format("{}: algorithm must be a text name", caller);
        throw Error(msg.as_ref(), 0, 0, caller, "", "nk:crypto:invalidAlgorithmType");
    }
    const keel::String s = algVal.toString();
    const auto parsed = keel::crypto::parse_digest_algorithm(s.as_ref());
    if (!parsed.is_ok()) {
        const auto msg = keel::format(
            "{}: unsupported digest algorithm '{}'", caller, s);
        throw Error(msg.as_ref(), 0, 0, caller, "", "nk:crypto:unsupportedAlgorithm");
    }
    return *parsed;
}

inline Value formatBytesOut(keel::ByteRef bytes, DigestFormat fmt, keel::Allocator *mr)
{
    keel::Allocator *alloc = effAlloc(mr);
    if (fmt == DigestFormat::Hex) {
        const keel::String hex = keel::crypto::to_hex(bytes, false, alloc);
        return Value::fromString(hex.as_ref(), alloc);
    }
    Value out = Value::matrixUninit(1u, bytes.size(), ValueType::UINT8, alloc);
    if (!bytes.empty())
        keel::mem_copy(out.dataMut<keel::u8>(), bytes.data(), bytes.size());
    return out;
}

inline keel::usize parsePositiveLength(const Value &v, keel::usize defaultVal,
                                       keel::usize maxVal, keel::StringRef caller)
{
    if (v.isUnset() || v.isEmpty())
        return defaultVal;
    if (!v.isNumeric() || v.isComplex() || v.numel() != 1u) {
        const auto msg = keel::format("{}: output length must be a positive integer scalar", caller);
        throw Error(msg.as_ref(), 0, 0, caller, "", "nk:crypto:invalidLength");
    }
    const keel::f64 x = v.toScalar();
    if (!keel::is_finite(x) || x < 1.0 || keel::floor(x) != x || x > keel::as<keel::f64>(maxVal)) {
        const auto msg = keel::format("{}: output length out of valid range [1, {}]", caller, maxVal);
        throw Error(msg.as_ref(), 0, 0, caller, "", "nk:crypto:invalidLength");
    }
    return keel::as<keel::usize>(x);
}

} // namespace numkit::crypto::detail

namespace numkit { class PluginContext; }
namespace numkit::crypto::detail {
void registerCryptoClasses(PluginContext &ctx);
} // namespace numkit::crypto::detail
