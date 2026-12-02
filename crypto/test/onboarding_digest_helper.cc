#include "onboarding_digest_helper.h"

bool OnboardingDigestChunks(
    const EVP_MD *md,
    const std::vector<bssl::Span<const uint8_t>> &chunks,
    std::vector<uint8_t> *out) {
  (void)md;
  (void)chunks;
  (void)out;
  return false;
}
