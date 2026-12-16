// src/crypto_classes.cpp
//
// Native streaming handle classes: crypto.Digest and crypto.Hmac.

#include "crypto_internal.hpp"

#include <numkit/sys/plugin.hpp>
#include <numkit/value/argcheck.hpp>
#include <numkit/value/object.hpp>
#include <keel/arena.h>
#include <keel/array.h>

namespace numkit::crypto::detail {

namespace {

inline constexpr keel::StringRef kDigestClass = "crypto.Digest";
inline constexpr keel::StringRef kHmacClass = "crypto.Hmac";

struct DigestPayload final : NativePayload {
    keel::crypto::Digest digest;

    explicit DigestPayload(keel::crypto::Digest d) noexcept : digest(d) {}

    keel::Arc<NativePayload> clone(keel::Allocator *alloc = nullptr) const override
    {
        return keel::make_arc_in<DigestPayload>(alloc, digest);
    }

    keel::StringRef concreteClassName() const noexcept override { return kDigestClass; }
};

struct HmacPayload final : NativePayload {
    keel::crypto::Hmac hmac;

    explicit HmacPayload(keel::crypto::Hmac h) noexcept : hmac(keel::move(h)) {}

    keel::Arc<NativePayload> clone(keel::Allocator *alloc = nullptr) const override
    {
        return keel::make_arc_in<HmacPayload>(alloc, hmac.clone());
    }

    keel::StringRef concreteClassName() const noexcept override { return kHmacClass; }
};

template <class PayloadT>
PayloadT &requireNative(Value &self, keel::StringRef clsName, keel::StringRef method)
{
    if (auto *st = numkit::objects::stateMut(self); st && st->native
        && st->native->concreteClassName() == clsName) {
        return *static_cast<PayloadT *>(st->native.get());
    }
    const auto msg = keel::format("{}: invalid {} handle", method, clsName);
    throw Error(msg.as_ref(), 0, 0, method, "", "nk:crypto:invalidHandle");
}

template <class PayloadT>
const PayloadT &requireNativeConst(const Value &self, keel::StringRef clsName, keel::StringRef method)
{
    if (const auto *st = numkit::objects::stateConst(self); st && st->native
        && st->native->concreteClassName() == clsName) {
        return *static_cast<const PayloadT *>(st->native.get());
    }
    const auto msg = keel::format("{}: invalid {} handle", method, clsName);
    throw Error(msg.as_ref(), 0, 0, method, "", "nk:crypto:invalidHandle");
}

Value makeDigestValue(keel::crypto::Digest d, keel::Allocator *mr)
{
    auto st = keel::make_arc_in<ObjectState>(mr);
    st->native = keel::make_arc_in<DigestPayload>(mr, d);
    return numkit::objects::create(kDigestClass, keel::move(st), true, mr);
}

Value makeHmacValue(keel::crypto::Hmac h, keel::Allocator *mr)
{
    auto st = keel::make_arc_in<ObjectState>(mr);
    st->native = keel::make_arc_in<HmacPayload>(mr, keel::move(h));
    return numkit::objects::create(kHmacClass, keel::move(st), true, mr);
}

keel::Allocator *ctxAlloc(CallContext &ctx) noexcept
{
    return ctx.engine ? ctx.engine->allocator() : keel::default_allocator();
}

void registerDigestClass(PluginContext &ctx)
{
    if (ctx.findClass(kDigestClass))
        return;

    keel::Allocator *alloc = ctx.allocator();
    BuiltinClass cls;
    cls.name = keel::String::from(kDigestClass, alloc);
    cls.isHandle = true;

    cls.construct = [](keel::ArrayRef<Value> args, CallContext &cctx) -> Value {
        argcheck::checkNargin(args.size(), 0u, 1u, "crypto.Digest");
        const keel::crypto::DigestAlgorithm alg =
            args.empty() ? keel::crypto::DigestAlgorithm::Sha256
                         : parseAlgorithm(args[0], "crypto.Digest");
        return makeDigestValue(keel::crypto::Digest(alg), ctxAlloc(cctx));
    };

    cls.dispText = [](const Value &obj) -> keel::String {
        if (const auto *st = numkit::objects::stateConst(obj); st && st->native
            && st->native->concreteClassName() == kDigestClass) {
            const auto *p = static_cast<const DigestPayload *>(st->native.get());
            return keel::format("  {} streaming digest ({} bytes)\n",
                                p->digest.algorithm_name(), p->digest.output_size());
        }
        return keel::String::from("  crypto.Digest\n");
    };

    auto put = [alloc](BuiltinClass &c, keel::StringRef name, ObjectMethod fn) {
        c.methods.put(keel::String::from(name, alloc), keel::move(fn));
    };

    put(cls, "update", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                          keel::MutArrayRef<Value>, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 1u, 1u, "crypto.Digest.update");
        auto &p = requireNative<DigestPayload>(self, kDigestClass, "crypto.Digest.update");
        keel::ArenaTemp scratch = keel::get_scratch(ctxAlloc(cctx));
        keel::Array<keel::u8> bytes(scratch.allocator());
        extractBytes(args[0], "crypto.Digest.update", "data", bytes);
        p.digest.update(keel::ByteRef(bytes.data(), bytes.size()));
    });

    put(cls, "digest", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                          keel::MutArrayRef<Value> outs, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 0u, 1u, "crypto.Digest.digest");
        auto &p = requireNative<DigestPayload>(self, kDigestClass, "crypto.Digest.digest");
        keel::Allocator *mr = ctxAlloc(cctx);
        keel::ArenaTemp scratch = keel::get_scratch(mr);
        if (!args.empty()) {
            keel::Array<keel::u8> bytes(scratch.allocator());
            extractBytes(args[0], "crypto.Digest.digest", "data", bytes);
            p.digest.update(keel::ByteRef(bytes.data(), bytes.size()));
        }
        const auto out = p.digest.finalize(scratch.allocator());
        outs[0] = formatBytesOut(keel::ByteRef(out.data(), out.size()), DigestFormat::Uint8, mr);
    });

    put(cls, "hexdigest", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                             keel::MutArrayRef<Value> outs, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 0u, 1u, "crypto.Digest.hexdigest");
        auto &p = requireNative<DigestPayload>(self, kDigestClass, "crypto.Digest.hexdigest");
        keel::Allocator *mr = ctxAlloc(cctx);
        keel::ArenaTemp scratch = keel::get_scratch(mr);
        if (!args.empty()) {
            keel::Array<keel::u8> bytes(scratch.allocator());
            extractBytes(args[0], "crypto.Digest.hexdigest", "data", bytes);
            p.digest.update(keel::ByteRef(bytes.data(), bytes.size()));
        }
        const auto out = p.digest.finalize(scratch.allocator());
        outs[0] = formatBytesOut(keel::ByteRef(out.data(), out.size()), DigestFormat::Hex, mr);
    });

    put(cls, "reset", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                         keel::MutArrayRef<Value>, CallContext &) {
        argcheck::checkNargin(args.size(), 0u, 0u, "crypto.Digest.reset");
        auto &p = requireNative<DigestPayload>(self, kDigestClass, "crypto.Digest.reset");
        p.digest.reset();
    });

    put(cls, "clone", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                         keel::MutArrayRef<Value> outs, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 0u, 0u, "crypto.Digest.clone");
        const auto &p = requireNativeConst<DigestPayload>(self, kDigestClass, "crypto.Digest.clone");
        outs[0] = makeDigestValue(p.digest, ctxAlloc(cctx));
    });

    put(cls, "algorithm", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                             keel::MutArrayRef<Value> outs, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 0u, 0u, "crypto.Digest.algorithm");
        const auto &p = requireNativeConst<DigestPayload>(self, kDigestClass, "crypto.Digest.algorithm");
        outs[0] = Value::fromString(p.digest.algorithm_name(), ctxAlloc(cctx));
    });

    put(cls, "digestLength", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                                keel::MutArrayRef<Value> outs, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 0u, 0u, "crypto.Digest.digestLength");
        const auto &p = requireNativeConst<DigestPayload>(self, kDigestClass, "crypto.Digest.digestLength");
        outs[0] = Value::scalar(keel::as<keel::f64>(p.digest.output_size()), ctxAlloc(cctx));
    });

    ctx.registerClass(keel::move(cls));
}

void registerHmacClass(PluginContext &ctx)
{
    if (ctx.findClass(kHmacClass))
        return;

    keel::Allocator *alloc = ctx.allocator();
    BuiltinClass cls;
    cls.name = keel::String::from(kHmacClass, alloc);
    cls.isHandle = true;

    cls.construct = [](keel::ArrayRef<Value> args, CallContext &cctx) -> Value {
        argcheck::checkNargin(args.size(), 1u, 2u, "crypto.Hmac");
        keel::Allocator *mr = ctxAlloc(cctx);
        keel::ArenaTemp scratch = keel::get_scratch(mr);
        keel::Array<keel::u8> keyBytes(scratch.allocator());
        const Value &keyVal = (args.size() == 1u) ? args[0] : args[1];
        const keel::crypto::DigestAlgorithm alg =
            (args.size() == 1u) ? keel::crypto::DigestAlgorithm::Sha256
                                : parseAlgorithm(args[0], "crypto.Hmac");
        extractBytes(keyVal, "crypto.Hmac", "key", keyBytes);
        return makeHmacValue(
            keel::crypto::Hmac(alg, keel::ByteRef(keyBytes.data(), keyBytes.size())), mr);
    };

    cls.dispText = [](const Value &obj) -> keel::String {
        if (const auto *st = numkit::objects::stateConst(obj); st && st->native
            && st->native->concreteClassName() == kHmacClass) {
            const auto *p = static_cast<const HmacPayload *>(st->native.get());
            return keel::format("  HMAC-{} streaming state ({} bytes)\n",
                                keel::crypto::digest_algorithm_name(p->hmac.algorithm()),
                                p->hmac.output_size());
        }
        return keel::String::from("  crypto.Hmac\n");
    };

    auto put = [alloc](BuiltinClass &c, keel::StringRef name, ObjectMethod fn) {
        c.methods.put(keel::String::from(name, alloc), keel::move(fn));
    };

    put(cls, "update", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                          keel::MutArrayRef<Value>, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 1u, 1u, "crypto.Hmac.update");
        auto &p = requireNative<HmacPayload>(self, kHmacClass, "crypto.Hmac.update");
        keel::ArenaTemp scratch = keel::get_scratch(ctxAlloc(cctx));
        keel::Array<keel::u8> bytes(scratch.allocator());
        extractBytes(args[0], "crypto.Hmac.update", "data", bytes);
        p.hmac.update(keel::ByteRef(bytes.data(), bytes.size()));
    });

    put(cls, "finalize", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                            keel::MutArrayRef<Value> outs, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 0u, 1u, "crypto.Hmac.finalize");
        auto &p = requireNative<HmacPayload>(self, kHmacClass, "crypto.Hmac.finalize");
        keel::Allocator *mr = ctxAlloc(cctx);
        keel::ArenaTemp scratch = keel::get_scratch(mr);
        if (!args.empty()) {
            keel::Array<keel::u8> bytes(scratch.allocator());
            extractBytes(args[0], "crypto.Hmac.finalize", "data", bytes);
            p.hmac.update(keel::ByteRef(bytes.data(), bytes.size()));
        }
        const auto out = p.hmac.finalize(scratch.allocator());
        outs[0] = formatBytesOut(keel::ByteRef(out.data(), out.size()), DigestFormat::Uint8, mr);
    });

    put(cls, "hexdigest", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                             keel::MutArrayRef<Value> outs, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 0u, 1u, "crypto.Hmac.hexdigest");
        auto &p = requireNative<HmacPayload>(self, kHmacClass, "crypto.Hmac.hexdigest");
        keel::Allocator *mr = ctxAlloc(cctx);
        keel::ArenaTemp scratch = keel::get_scratch(mr);
        if (!args.empty()) {
            keel::Array<keel::u8> bytes(scratch.allocator());
            extractBytes(args[0], "crypto.Hmac.hexdigest", "data", bytes);
            p.hmac.update(keel::ByteRef(bytes.data(), bytes.size()));
        }
        const auto out = p.hmac.finalize(scratch.allocator());
        outs[0] = formatBytesOut(keel::ByteRef(out.data(), out.size()), DigestFormat::Hex, mr);
    });

    put(cls, "reset", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                         keel::MutArrayRef<Value>, CallContext &) {
        argcheck::checkNargin(args.size(), 0u, 0u, "crypto.Hmac.reset");
        auto &p = requireNative<HmacPayload>(self, kHmacClass, "crypto.Hmac.reset");
        p.hmac.reset();
    });

    put(cls, "clone", [](Value &self, keel::ArrayRef<Value> args, keel::usize,
                         keel::MutArrayRef<Value> outs, CallContext &cctx) {
        argcheck::checkNargin(args.size(), 0u, 0u, "crypto.Hmac.clone");
        const auto &p = requireNativeConst<HmacPayload>(self, kHmacClass, "crypto.Hmac.clone");
        outs[0] = makeHmacValue(p.hmac.clone(), ctxAlloc(cctx));
    });

    ctx.registerClass(keel::move(cls));
}

} // namespace

void registerCryptoClasses(PluginContext &ctx)
{
    registerDigestClass(ctx);
    registerHmacClass(ctx);
}

} // namespace numkit::crypto::detail
