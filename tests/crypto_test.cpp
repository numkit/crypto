#include <gtest/gtest.h>
#include <keel/memory.h>
#include <numkit/crypto.hpp>
#include <numkit/sys/lite_context.hpp>
#include <numkit/sys/rng_context.hpp>
#include <numkit/value/value.hpp>

namespace {

TEST(CryptoModuleTest, FormatUint8AndHexRoundTrip)
{
    keel::Allocator *mr = keel::default_allocator();
    const numkit::Value msg = numkit::Value::fromString("abc", mr);
    const numkit::Value raw = numkit::crypto::sha256(msg, numkit::Value::fromString("uint8", mr), mr);
    EXPECT_EQ(raw.type(), numkit::ValueType::UINT8);
    EXPECT_EQ(raw.dims().rows(), 1u);
    EXPECT_EQ(raw.dims().cols(), 32u);
    EXPECT_EQ(raw.data<keel::u8>()[0], 0xba);
    EXPECT_EQ(raw.data<keel::u8>()[31], 0xad);

    const numkit::Value hex = numkit::crypto::bytes2hex(raw, mr);
    EXPECT_EQ(hex.toString(),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    const numkit::Value back = numkit::crypto::hex2bytes(hex, mr);
    EXPECT_TRUE(numkit::crypto::ctEqual(raw, back, mr).toBool());
}

TEST(CryptoModuleTest, HmacPbkdf2HkdfAndRandom)
{
    keel::Allocator *mr = keel::default_allocator();
    // RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
    const numkit::Value key = numkit::Value::fromString("Jefe", mr);
    const numkit::Value data = numkit::Value::fromString("what do ya want for nothing?", mr);
    const numkit::Value tagHex = numkit::crypto::hmac(
        key, data, numkit::Value::fromString("SHA-256", mr),
        numkit::Value::fromString("hex", mr), mr);
    EXPECT_EQ(tagHex.toString(),
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    EXPECT_TRUE(numkit::crypto::hmacVerify(key, data, tagHex, numkit::Value(), mr).toBool());
    EXPECT_FALSE(numkit::crypto::hmacVerify(
        key, numkit::Value::fromString("tampered", mr), tagHex, numkit::Value(), mr).toBool());

    // RFC 6070 PBKDF2-HMAC-SHA1 Test Case 1 ("password", "salt", 1, 20)
    const numkit::Value dk = numkit::crypto::pbkdf2(
        numkit::Value::fromString("password", mr),
        numkit::Value::fromString("salt", mr),
        1u, 20u,
        numkit::Value::fromString("SHA-1", mr),
        numkit::Value::fromString("hex", mr), mr);
    EXPECT_EQ(dk.toString(), "0c60c80f961f0e71f3a9b524af6012062fe037a6");

    // HKDF-SHA256
    const numkit::Value okm = numkit::crypto::hkdf(
        numkit::crypto::hex2bytes(numkit::Value::fromString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", mr), mr),
        numkit::Value(),
        numkit::Value::fromString("ctx", mr),
        32u, numkit::Value::fromString("SHA-256", mr),
        numkit::Value::fromString("uint8", mr), mr);
    EXPECT_EQ(okm.type(), numkit::ValueType::UINT8);
    EXPECT_EQ(okm.numel(), 32u);

    const numkit::Value rnd = numkit::crypto::cryptoRandomBytes(24u, mr);
    EXPECT_EQ(rnd.type(), numkit::ValueType::UINT8);
    EXPECT_EQ(rnd.numel(), 24u);
}

TEST(CryptoModuleTest, StreamingDigestAndHmacClassesViaLiteContext)
{
    numkit::sys::RngContext rng;
    numkit::sys::LitePluginContext ctx(&rng);
    numkit::crypto::install(ctx);
    keel::Allocator *mr = ctx.allocator();
    numkit::CallContext cctx{&ctx, nullptr};

    const auto *dCls = ctx.findClass("crypto.Digest");
    ASSERT_NE(dCls, nullptr);
    numkit::Value algArg = numkit::Value::fromString("SHA-256", mr);
    numkit::Value md = dCls->construct(keel::ArrayRef<numkit::Value>(&algArg, 1u), cctx);

    const numkit::BuiltinClass *clsPtr = ctx.findClass("crypto.Digest");
    ASSERT_NE(clsPtr, nullptr);
    const auto *upd = clsPtr->methods.get("update");
    const auto *cln = clsPtr->methods.get("clone");
    const auto *hex = clsPtr->methods.get("hexdigest");
    ASSERT_NE(upd, nullptr);
    ASSERT_NE(cln, nullptr);
    ASSERT_NE(hex, nullptr);

    numkit::Value part1 = numkit::Value::fromString("a", mr);
    numkit::Value part2 = numkit::Value::fromString("bc", mr);
    (*upd)(md, keel::ArrayRef<numkit::Value>(&part1, 1u), 0u, {}, cctx);

    numkit::Value mdClone;
    (*cln)(md, {}, 1u, keel::MutArrayRef<numkit::Value>(&mdClone, 1u), cctx);

    (*upd)(md, keel::ArrayRef<numkit::Value>(&part2, 1u), 0u, {}, cctx);
    numkit::Value outAbc;
    (*hex)(md, {}, 1u, keel::MutArrayRef<numkit::Value>(&outAbc, 1u), cctx);
    EXPECT_EQ(outAbc.toString(),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    numkit::Value outA;
    (*hex)(mdClone, {}, 1u, keel::MutArrayRef<numkit::Value>(&outA, 1u), cctx);
    EXPECT_EQ(outA.toString(),
              "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb");
}

} // namespace
