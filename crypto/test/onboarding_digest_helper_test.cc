#include "onboarding_digest_helper.h"

#include <gtest/gtest.h>

#include <openssl/digest.h>
#include <openssl/span.h>

#include <vector>

#include "test_util.h"

TEST(OnboardingDigestHelperTest, Sha256Empty) {
  static const uint8_t kExpected[] = {
      0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
      0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
      0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
      0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
  };
  std::vector<uint8_t> out;

  ASSERT_TRUE(OnboardingDigestChunks(EVP_sha256(), {}, &out));
  EXPECT_EQ(Bytes(kExpected, sizeof(kExpected)), Bytes(out));
}

TEST(OnboardingDigestHelperTest, Sha256SingleChunk) {
  static const uint8_t kInput[] = "abc";
  static const uint8_t kExpected[] = {
      0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
      0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
      0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
      0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
  };
  const std::vector<bssl::Span<const uint8_t>> chunks = {
      bssl::MakeConstSpan(kInput).first(sizeof(kInput) - 1),
  };
  std::vector<uint8_t> out;

  ASSERT_TRUE(OnboardingDigestChunks(EVP_sha256(), chunks, &out));
  EXPECT_EQ(Bytes(kExpected, sizeof(kExpected)), Bytes(out));
}

TEST(OnboardingDigestHelperTest, Sha256MultipleChunks) {
  static const uint8_t kFirst[] = "hello ";
  static const uint8_t kSecond[] = "world";
  static const uint8_t kExpected[] = {
      0xb9, 0x4d, 0x27, 0xb9, 0x93, 0x4d, 0x3e, 0x08,
      0xa5, 0x2e, 0x52, 0xd7, 0xda, 0x7d, 0xab, 0xfa,
      0xc4, 0x84, 0xef, 0xe3, 0x7a, 0x53, 0x80, 0xee,
      0x90, 0x88, 0xf7, 0xac, 0xe2, 0xef, 0xcd, 0xe9,
  };
  const std::vector<bssl::Span<const uint8_t>> chunks = {
      bssl::MakeConstSpan(kFirst).first(sizeof(kFirst) - 1),
      {},
      bssl::MakeConstSpan(kSecond).first(sizeof(kSecond) - 1),
  };
  std::vector<uint8_t> out;

  ASSERT_TRUE(OnboardingDigestChunks(EVP_sha256(), chunks, &out));
  EXPECT_EQ(Bytes(kExpected, sizeof(kExpected)), Bytes(out));
}

TEST(OnboardingDigestHelperTest, Sha512SingleChunk) {
  static const uint8_t kInput[] = "abc";
  static const uint8_t kExpected[] = {
      0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba,
      0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
      0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2,
      0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
      0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
      0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
      0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
      0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
  };
  const std::vector<bssl::Span<const uint8_t>> chunks = {
      bssl::MakeConstSpan(kInput).first(sizeof(kInput) - 1),
  };
  std::vector<uint8_t> out;

  ASSERT_TRUE(OnboardingDigestChunks(EVP_sha512(), chunks, &out));
  EXPECT_EQ(Bytes(kExpected, sizeof(kExpected)), Bytes(out));
}

TEST(OnboardingDigestHelperTest, RejectsMissingDigest) {
  std::vector<uint8_t> out = {1, 2, 3};
  const std::vector<uint8_t> original = out;

  EXPECT_FALSE(OnboardingDigestChunks(nullptr, {}, &out));
  EXPECT_EQ(original, out);
}

TEST(OnboardingDigestHelperTest, RejectsXof) {
  std::vector<uint8_t> out = {1, 2, 3};
  const std::vector<uint8_t> original = out;

  EXPECT_FALSE(OnboardingDigestChunks(EVP_shake128(), {}, &out));
  EXPECT_EQ(original, out);
}

TEST(OnboardingDigestHelperTest, RejectsMissingOutput) {
  EXPECT_FALSE(OnboardingDigestChunks(EVP_sha256(), {}, nullptr));
}
