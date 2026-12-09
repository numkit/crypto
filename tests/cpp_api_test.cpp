#include <gtest/gtest.h>
#include <keel/memory.h>
#include <numkit/crypto.hpp>
#include <numkit/sys/lite_context.hpp>
#include <numkit/sys/rng_context.hpp>
#include <numkit/value/value.hpp>

namespace {

TEST(CryptoCppApiTest, DirectFunctionsAndVectors)
{
    keel::Allocator *mr = keel::default_allocator();
    const numkit::Value emptyStr = numkit::Value::fromString("", mr);
    const numkit::Value abc = numkit::Value::fromString("abc", mr);

    EXPECT_EQ(numkit::crypto::md5(abc, numkit::Value(), mr).toString(),
              "900150983cd24fb0d6963f7d28e17f72");
    EXPECT_EQ(numkit::crypto::sha1(abc, numkit::Value(), mr).toString(),
              "a9993e364706816aba3e25717850c26c9cd0d89d");
    EXPECT_EQ(numkit::crypto::sha256(emptyStr, numkit::Value(), mr).toString(),
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(numkit::crypto::sha256(abc, numkit::Value(), mr).toString(),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(numkit::crypto::sha3_256(abc, numkit::Value(), mr).toString(),
              "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    EXPECT_EQ(numkit::crypto::blake3(emptyStr, numkit::Value(), numkit::Value(), mr).toString(),
              "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
}

TEST(CryptoCppApiTest, InstallIntoLiteContext)
{
    numkit::sys::RngContext rng;
    numkit::sys::LitePluginContext ctx(&rng);
    numkit::crypto::install(ctx);

    EXPECT_TRUE(ctx.hasFunction("", "sha256"));
    EXPECT_TRUE(ctx.hasFunction("crypto", "sha256"));
    EXPECT_NE(ctx.findClass("crypto.Digest"), nullptr);
    EXPECT_NE(ctx.findClass("crypto.Hmac"), nullptr);
}

} // namespace
