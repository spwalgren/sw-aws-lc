#include "digest_consumer.h"

int onboarding_compute_digest(const EVP_MD *md, const digest_chunk *chunks,
                              size_t chunk_count, uint8_t *out,
                              size_t out_capacity, size_t *out_len) {
  (void)md;
  (void)chunks;
  (void)chunk_count;
  (void)out;
  (void)out_capacity;

  if (out_len != NULL) {
    *out_len = 0;
  }
  return 0;
}
