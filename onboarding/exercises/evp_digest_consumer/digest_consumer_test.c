#include "digest_consumer.h"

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

static int expect_digest(const EVP_MD *md, const digest_chunk *chunks,
                         size_t chunk_count, const uint8_t *expected,
                         size_t expected_len) {
  uint8_t out[EVP_MAX_MD_SIZE];
  size_t out_len = 0;

  memset(out, 0xa5, sizeof(out));
  CHECK(onboarding_compute_digest(md, chunks, chunk_count, out, sizeof(out),
                                  &out_len));
  CHECK(out_len == expected_len);
  CHECK(memcmp(out, expected, expected_len) == 0);
  return 1;
}

static int test_uses_aws_lc(void) {
  CHECK(strncmp(OpenSSL_version(OPENSSL_VERSION), "AWS-LC", 6) == 0);
  return 1;
}

static int test_sha256_empty(void) {
  static const uint8_t expected[] = {
      0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
      0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
      0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
      0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
  };

  return expect_digest(EVP_sha256(), NULL, 0, expected, sizeof(expected));
}

static int test_sha256_single_chunk(void) {
  static const uint8_t input[] = "abc";
  static const uint8_t expected[] = {
      0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
      0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
      0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
      0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
  };
  const digest_chunk chunks[] = {{input, sizeof(input) - 1}};

  return expect_digest(EVP_sha256(), chunks, 1, expected, sizeof(expected));
}

static int test_sha256_multiple_chunks(void) {
  static const uint8_t first[] = "hello ";
  static const uint8_t second[] = "world";
  static const uint8_t expected[] = {
      0xb9, 0x4d, 0x27, 0xb9, 0x93, 0x4d, 0x3e, 0x08,
      0xa5, 0x2e, 0x52, 0xd7, 0xda, 0x7d, 0xab, 0xfa,
      0xc4, 0x84, 0xef, 0xe3, 0x7a, 0x53, 0x80, 0xee,
      0x90, 0x88, 0xf7, 0xac, 0xe2, 0xef, 0xcd, 0xe9,
  };
  const digest_chunk chunks[] = {
      {first, sizeof(first) - 1},
      {NULL, 0},
      {second, sizeof(second) - 1},
  };

  return expect_digest(EVP_sha256(), chunks, 3, expected, sizeof(expected));
}

static int test_sha512_single_chunk(void) {
  static const uint8_t input[] = "abc";
  static const uint8_t expected[] = {
      0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba,
      0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
      0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2,
      0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
      0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
      0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
      0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
      0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
  };
  const digest_chunk chunks[] = {{input, sizeof(input) - 1}};

  return expect_digest(EVP_sha512(), chunks, 1, expected, sizeof(expected));
}

static int expect_failure(const EVP_MD *md, const digest_chunk *chunks,
                          size_t chunk_count, size_t out_capacity) {
  uint8_t out[EVP_MAX_MD_SIZE];
  uint8_t original[EVP_MAX_MD_SIZE];
  size_t out_len = 123;

  memset(out, 0xa5, sizeof(out));
  memcpy(original, out, sizeof(out));
  CHECK(!onboarding_compute_digest(md, chunks, chunk_count, out, out_capacity,
                                   &out_len));
  CHECK(out_len == 0);
  CHECK(memcmp(out, original, sizeof(out)) == 0);
  return 1;
}

static int test_rejects_missing_digest(void) {
  return expect_failure(NULL, NULL, 0, EVP_MAX_MD_SIZE);
}

static int test_rejects_missing_chunks(void) {
  return expect_failure(EVP_sha256(), NULL, 1, EVP_MAX_MD_SIZE);
}

static int test_rejects_small_output(void) {
  static const uint8_t input[] = "abc";
  const digest_chunk chunks[] = {{input, sizeof(input) - 1}};

  return expect_failure(EVP_sha256(), chunks, 1, 31);
}

static int test_rejects_missing_chunk_data(void) {
  const digest_chunk chunks[] = {{NULL, 1}};

  return expect_failure(EVP_sha256(), chunks, 1, EVP_MAX_MD_SIZE);
}

static int test_rejects_missing_output(void) {
  size_t out_len = 123;

  CHECK(!onboarding_compute_digest(EVP_sha256(), NULL, 0, NULL,
                                   EVP_MAX_MD_SIZE, &out_len));
  CHECK(out_len == 0);
  return 1;
}

static int test_rejects_missing_output_length(void) {
  uint8_t out[EVP_MAX_MD_SIZE];

  memset(out, 0xa5, sizeof(out));
  CHECK(!onboarding_compute_digest(EVP_sha256(), NULL, 0, out, sizeof(out),
                                   NULL));
  return 1;
}

typedef int (*test_function)(void);

typedef struct {
  const char *name;
  test_function function;
} test_case;

static const test_case kTests[] = {
    {"uses_aws_lc", test_uses_aws_lc},
    {"sha256_empty", test_sha256_empty},
    {"sha256_single_chunk", test_sha256_single_chunk},
    {"sha256_multiple_chunks", test_sha256_multiple_chunks},
    {"sha512_single_chunk", test_sha512_single_chunk},
    {"rejects_missing_digest", test_rejects_missing_digest},
    {"rejects_missing_chunks", test_rejects_missing_chunks},
    {"rejects_small_output", test_rejects_small_output},
    {"rejects_missing_chunk_data", test_rejects_missing_chunk_data},
    {"rejects_missing_output", test_rejects_missing_output},
    {"rejects_missing_output_length", test_rejects_missing_output_length},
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
