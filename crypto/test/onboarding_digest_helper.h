#ifndef OPENSSL_HEADER_CRYPTO_TEST_ONBOARDING_DIGEST_HELPER_H
#define OPENSSL_HEADER_CRYPTO_TEST_ONBOARDING_DIGEST_HELPER_H

#include <openssl/digest.h>
#include <openssl/span.h>

#include <vector>

bool OnboardingDigestChunks(
    const EVP_MD *md,
    const std::vector<bssl::Span<const uint8_t>> &chunks,
    std::vector<uint8_t> *out);

#endif
