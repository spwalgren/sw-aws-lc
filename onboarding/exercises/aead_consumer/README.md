# Use an AEAD to Protect an In-Memory Message

## Objective

Complete a standalone C consumer that seals and opens messages with AWS-LC's `EVP_AEAD` interface using AES-256-GCM. The exercise builds only against AWS-LC's installed public headers and `libcrypto`.

The starter branch is based on [`005590e8497ebea163d5d8fd2d6dbcc60469858f`](https://github.com/aws/aws-lc/commit/005590e8497ebea163d5d8fd2d6dbcc60469858f).

## Prerequisites

- [AEAD Primer](https://chorus.aws.dev/doc/vZfIWDLSdi57)
- [Use EVP to Calculate Digests](https://github.com/spwalgren/sw-aws-lc/blob/onboarding/evp-digest-consumer-start/onboarding/exercises/evp_digest_consumer/README.md)

## Create your working branch

```bash
git remote add training https://github.com/spwalgren/sw-aws-lc.git
git fetch training onboarding/aead-consumer-start
git switch --create onboarding/aead-consumer \
  training/onboarding/aead-consumer-start
git remote get-url origin
git remote get-url training
git push --set-upstream origin HEAD
```

If the `training` remote already exists, verify its URL instead of adding it again. Confirm that `origin` is your personal fork and `training` is `spwalgren/sw-aws-lc`. Push exercise work only to `origin`.

## Files and contract

Modify only `aead_consumer.c`. Do not change the header, tests, or CMake configuration to make the exercise pass.

Implement `onboarding_aead_seal` and `onboarding_aead_open` with this contract:

- use `EVP_aead_aes_256_gcm()`;
- return one on success and zero on failure;
- require a 32-byte key and the algorithm's documented nonce length;
- allow a `NULL` plaintext, ciphertext, or associated-data pointer only when its corresponding length is zero;
- reject a missing output buffer or output-length pointer;
- set `*out_len` to zero on failure when the pointer is present;
- use the default authentication-tag length;
- respect the caller's output capacity; and
- free the `EVP_AEAD_CTX` on every path.

Do not implement AES-GCM yourself. Use the public AEAD context APIs.

## One-time AWS-LC build and install

If you already have an AWS-LC install built from the reviewed revision, you may point `OPENSSL_ROOT_DIR` to it. Otherwise run from this repository root:

```bash
cmake -GNinja -B build-onboarding/aws-lc \
  -DBUILD_TESTING=OFF \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_INSTALL_PREFIX="$PWD/build-onboarding/aws-lc-install"

cmake --build build-onboarding/aws-lc --target install
```

## Configure the consumer

```bash
cmake -GNinja \
  -S onboarding/exercises/aead_consumer \
  -B build-onboarding/aead-consumer \
  -DOPENSSL_ROOT_DIR="$PWD/build-onboarding/aws-lc-install" \
  -DOPENSSL_USE_STATIC_LIBS=TRUE
```

Confirm that CMake reports AWS-LC's installed `libcrypto`, not a system OpenSSL path.

## Observe the starter behavior

```bash
cmake --build build-onboarding/aead-consumer \
  --target aead_consumer_test

ctest --test-dir build-onboarding/aead-consumer \
  --output-on-failure \
  -R '^aead_consumer\.'
```

The AWS-LC identity and rejection tests should pass. The known-vector and successful round-trip cases should fail because the implementation is incomplete.

## Fast edit loop

```bash
cmake --build build-onboarding/aead-consumer \
  --target aead_consumer_test

ctest --test-dir build-onboarding/aead-consumer \
  --output-on-failure \
  -R '^aead_consumer\.'
```

To run one case:

```bash
ctest --test-dir build-onboarding/aead-consumer \
  --output-on-failure \
  -R 'seals_known_vector'
```

A full AWS-LC build or `run_tests` execution is not required because this is an isolated consumer.

## Completion criteria

- all `aead_consumer.*` tests pass;
- the build is warning-free;
- only `aead_consumer.c` differs from the starter branch;
- both contexts are released on every path;
- no custom encryption or protocol code is added; and
- the completed branch is pushed only to your personal fork.

## Completion artifact

Record:

- branch or commit URL;
- focused command and result;
- how key and nonce lengths are validated;
- how authentication failure is handled;
- how output capacity is checked; and
- how the context is released.

## Reflection questions

1. What does associated data protect, and why is it not encrypted?
2. Why must the nonce satisfy the algorithm's requirement for each key?
3. What should a caller do when open fails authentication?
4. Why is the known-answer vector useful in addition to the round-trip test?
5. Which protocol and key-management responsibilities remain outside this helper?
