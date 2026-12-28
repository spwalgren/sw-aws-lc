#include "aead_consumer.h"

int onboarding_aead_seal(const uint8_t *key, size_t key_len,
                         const uint8_t *nonce, size_t nonce_len,
                         const uint8_t *plaintext, size_t plaintext_len,
                         const uint8_t *ad, size_t ad_len, uint8_t *out,
                         size_t out_capacity, size_t *out_len) {
  (void)key;
  (void)key_len;
  (void)nonce;
  (void)nonce_len;
  (void)plaintext;
  (void)plaintext_len;
  (void)ad;
  (void)ad_len;
  (void)out;
  (void)out_capacity;
  if (out_len != NULL) {
    *out_len = 0;
  }
  return 0;
}

int onboarding_aead_open(const uint8_t *key, size_t key_len,
                         const uint8_t *nonce, size_t nonce_len,
                         const uint8_t *ciphertext, size_t ciphertext_len,
                         const uint8_t *ad, size_t ad_len, uint8_t *out,
                         size_t out_capacity, size_t *out_len) {
  (void)key;
  (void)key_len;
  (void)nonce;
  (void)nonce_len;
  (void)ciphertext;
  (void)ciphertext_len;
  (void)ad;
  (void)ad_len;
  (void)out;
  (void)out_capacity;
  if (out_len != NULL) {
    *out_len = 0;
  }
  return 0;
}
