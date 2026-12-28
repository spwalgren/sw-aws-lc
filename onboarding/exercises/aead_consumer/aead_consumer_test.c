#include "aead_consumer.h"

#include <openssl/aead.h>
#include <openssl/crypto.h>

#include <stdio.h>
#include <string.h>

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__,       \
              #condition);                                                     \
      return 0;                                                                \
    }                                                                          \
  } while (0)

static const uint8_t kKey[32] = {0};
static const uint8_t kNonce[12] = {0};
static const uint8_t kPlaintext[16] = {0};
static const uint8_t kCiphertextAndTag[32] = {
    0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
    0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
    0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
    0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19,
};

static int test_uses_aws_lc(void) {
  CHECK(strncmp(OpenSSL_version(OPENSSL_VERSION), "AWS-LC", 6) == 0);
  return 1;
}

static int test_seals_known_vector(void) {
  uint8_t out[sizeof(kCiphertextAndTag)];
  size_t out_len = 0;

  CHECK(onboarding_aead_seal(kKey, sizeof(kKey), kNonce, sizeof(kNonce),
                             kPlaintext, sizeof(kPlaintext), NULL, 0, out,
                             sizeof(out), &out_len));
  CHECK(out_len == sizeof(kCiphertextAndTag));
  CHECK(memcmp(out, kCiphertextAndTag, sizeof(out)) == 0);
  return 1;
}

static int test_opens_known_vector(void) {
  uint8_t out[sizeof(kPlaintext)];
  size_t out_len = 0;

  CHECK(onboarding_aead_open(kKey, sizeof(kKey), kNonce, sizeof(kNonce),
                             kCiphertextAndTag, sizeof(kCiphertextAndTag), NULL,
                             0, out, sizeof(out), &out_len));
  CHECK(out_len == sizeof(kPlaintext));
  CHECK(memcmp(out, kPlaintext, sizeof(out)) == 0);
  return 1;
}

static int test_round_trip_with_associated_data(void) {
  static const uint8_t plaintext[] = "hello world";
  static const uint8_t ad[] = "message header";
  uint8_t sealed[sizeof(plaintext) - 1 + EVP_AEAD_MAX_OVERHEAD];
  uint8_t opened[sizeof(plaintext) - 1];
  size_t sealed_len = 0;
  size_t opened_len = 0;

  CHECK(onboarding_aead_seal(kKey, sizeof(kKey), kNonce, sizeof(kNonce),
                             plaintext, sizeof(plaintext) - 1, ad,
                             sizeof(ad) - 1, sealed, sizeof(sealed),
                             &sealed_len));
  CHECK(onboarding_aead_open(kKey, sizeof(kKey), kNonce, sizeof(kNonce), sealed,
                             sealed_len, ad, sizeof(ad) - 1, opened,
                             sizeof(opened), &opened_len));
  CHECK(opened_len == sizeof(plaintext) - 1);
  CHECK(memcmp(opened, plaintext, opened_len) == 0);
  return 1;
}

static int test_rejects_tampered_ciphertext(void) {
  uint8_t tampered[sizeof(kCiphertextAndTag)];
  uint8_t out[sizeof(kPlaintext)];
  size_t out_len = 123;

  memcpy(tampered, kCiphertextAndTag, sizeof(tampered));
  tampered[0] ^= 1;
  CHECK(!onboarding_aead_open(kKey, sizeof(kKey), kNonce, sizeof(kNonce),
                              tampered, sizeof(tampered), NULL, 0, out,
                              sizeof(out), &out_len));
  CHECK(out_len == 0);
  return 1;
}

static int test_rejects_wrong_associated_data(void) {
  static const uint8_t ad[] = "wrong";
  uint8_t out[sizeof(kPlaintext)];
  size_t out_len = 123;

  CHECK(!onboarding_aead_open(kKey, sizeof(kKey), kNonce, sizeof(kNonce),
                              kCiphertextAndTag, sizeof(kCiphertextAndTag), ad,
                              sizeof(ad) - 1, out, sizeof(out), &out_len));
  CHECK(out_len == 0);
  return 1;
}

static int test_rejects_small_seal_output(void) {
  uint8_t out[sizeof(kCiphertextAndTag) - 1];
  size_t out_len = 123;

  CHECK(!onboarding_aead_seal(kKey, sizeof(kKey), kNonce, sizeof(kNonce),
                              kPlaintext, sizeof(kPlaintext), NULL, 0, out,
                              sizeof(out), &out_len));
  CHECK(out_len == 0);
  return 1;
}

static int test_rejects_wrong_key_length(void) {
  uint8_t out[sizeof(kCiphertextAndTag)];
  size_t out_len = 123;

  CHECK(!onboarding_aead_seal(kKey, sizeof(kKey) - 1, kNonce, sizeof(kNonce),
                              kPlaintext, sizeof(kPlaintext), NULL, 0, out,
                              sizeof(out), &out_len));
  CHECK(out_len == 0);
  return 1;
}

typedef int (*test_function)(void);

typedef struct {
  const char *name;
  test_function function;
} test_case;

static const test_case kTests[] = {
    {"uses_aws_lc", test_uses_aws_lc},
    {"seals_known_vector", test_seals_known_vector},
    {"opens_known_vector", test_opens_known_vector},
    {"round_trip_with_associated_data", test_round_trip_with_associated_data},
    {"rejects_tampered_ciphertext", test_rejects_tampered_ciphertext},
    {"rejects_wrong_associated_data", test_rejects_wrong_associated_data},
    {"rejects_small_seal_output", test_rejects_small_seal_output},
    {"rejects_wrong_key_length", test_rejects_wrong_key_length},
};

int main(int argc, char **argv) {
  size_t i;

  if (argc != 2) {
    fprintf(stderr, "usage: %s TEST_NAME\n", argv[0]);
    return 2;
  }

  for (i = 0; i < sizeof(kTests) / sizeof(kTests[0]); i++) {
    if (strcmp(argv[1], kTests[i].name) == 0) {
      return kTests[i].function() ? 0 : 1;
    }
  }

  fprintf(stderr, "unknown test: %s\n", argv[1]);
  return 2;
}
