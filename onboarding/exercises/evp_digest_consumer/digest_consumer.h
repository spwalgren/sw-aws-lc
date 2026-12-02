#ifndef AWS_LC_ONBOARDING_DIGEST_CONSUMER_H
#define AWS_LC_ONBOARDING_DIGEST_CONSUMER_H

#include <openssl/evp.h>

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct {
  const uint8_t *data;
  size_t len;
} digest_chunk;

int onboarding_compute_digest(const EVP_MD *md, const digest_chunk *chunks,
                              size_t chunk_count, uint8_t *out,
                              size_t out_capacity, size_t *out_len);

#if defined(__cplusplus)
}
#endif

#endif
