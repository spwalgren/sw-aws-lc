#ifndef AWS_LC_ONBOARDING_AEAD_CONSUMER_H
#define AWS_LC_ONBOARDING_AEAD_CONSUMER_H

#include <stddef.h>
#include <stdint.h>

int onboarding_aead_seal(const uint8_t *key, size_t key_len,
                         const uint8_t *nonce, size_t nonce_len,
                         const uint8_t *plaintext, size_t plaintext_len,
                         const uint8_t *ad, size_t ad_len, uint8_t *out,
                         size_t out_capacity, size_t *out_len);

int onboarding_aead_open(const uint8_t *key, size_t key_len,
                         const uint8_t *nonce, size_t nonce_len,
                         const uint8_t *ciphertext, size_t ciphertext_len,
                         const uint8_t *ad, size_t ad_len, uint8_t *out,
                         size_t out_capacity, size_t *out_len);

#endif
