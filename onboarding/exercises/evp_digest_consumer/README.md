# Use EVP to Calculate Digests

## Objective

Complete a standalone C consumer that calculates fixed-length digests through AWS-LC's EVP API. The exercise builds only against AWS-LC's installed public headers and `libcrypto` library.

The starter branch is based on [`005590e8497ebea163d5d8fd2d6dbcc60469858f`](https://github.com/aws/aws-lc/commit/005590e8497ebea163d5d8fd2d6dbcc60469858f).

Expected time: 60–90 minutes after AWS-LC has been built once.

## Learning outcomes

After completing the exercise, you should be able to:

- build a consumer against an installed AWS-LC prefix;
- verify that the consumer linked to AWS-LC rather than system OpenSSL;
- initialize, update, finalize, and release an `EVP_MD_CTX`;
- process empty, single-chunk, and multi-chunk input;
- validate inputs and output capacity before writing caller-owned memory; and
- run only the focused consumer tests during the edit loop.

## Create your working branch

The starter branch lives in the training fork. Add it as a remote if needed, fetch the branch, and create a branch in your fork:

```bash
git remote add training https://github.com/spwalgren/sw-aws-lc.git
git fetch training onboarding/evp-digest-consumer-start
git switch --create onboarding/evp-digest-consumer \
  training/onboarding/evp-digest-consumer-start
git remote get-url origin
git remote get-url training
git push --set-upstream origin HEAD
```

If the `training` remote already exists, verify its URL instead of adding it again. Before pushing, confirm that `origin` is your personal fork and `training` is `spwalgren/sw-aws-lc`. Push exercise work only to `origin`. Do not open an upstream AWS-LC pull request for exercise-only code.

## Read before coding

Read the digest-operation and context-lifecycle documentation in:

- [`include/openssl/digest.h`](../../../include/openssl/digest.h)
- [`API-CONVENTIONS.md`](../../../API-CONVENTIONS.md)

The implementation file is intentionally incomplete. Modify only `digest_consumer.c`. Do not change the header, tests, or CMake configuration to make the exercise pass.

## Required behavior

Implement `onboarding_compute_digest` with this contract:

- Return one on success and zero on failure.
- Support fixed-length digest algorithms such as SHA-256 and SHA-512.
- Treat zero chunks as an empty message. In that case, `chunks` may be `NULL`.
- Accept a chunk with `data == NULL` only when its length is zero.
- Reject a missing digest, output buffer, or output-length pointer.
- Reject an output buffer smaller than `EVP_MD_size(md)`.
- On success, write the digest and its length.
- On failure, leave the output buffer unchanged and set `*out_len` to zero when `out_len` is not `NULL`.
- Release all allocated resources on every path.

Do not use the one-shot `EVP_Digest` function. This exercise is intended to practice the incremental context lifecycle.

## One-time AWS-LC build and install

Run these commands from the AWS-LC repository root:

```bash
cmake -GNinja -B build-onboarding/aws-lc \
  -DBUILD_TESTING=OFF \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_INSTALL_PREFIX="$PWD/build-onboarding/aws-lc-install"

cmake --build build-onboarding/aws-lc --target install
```

Everything is written under the ignored `build-onboarding` directory. This build is reused during the exercise.

## Configure the consumer

```bash
cmake -GNinja \
  -S onboarding/exercises/evp_digest_consumer \
  -B build-onboarding/evp-digest-consumer \
  -DOPENSSL_ROOT_DIR="$PWD/build-onboarding/aws-lc-install" \
  -DOPENSSL_USE_STATIC_LIBS=TRUE
```

Confirm that CMake reports AWS-LC's installed `libcrypto`, not a system OpenSSL path.

## Observe the starter behavior

```bash
cmake --build build-onboarding/evp-digest-consumer \
  --target evp_digest_consumer_test

ctest --test-dir build-onboarding/evp-digest-consumer \
  --output-on-failure \
  -R '^evp_digest_consumer\.'
```

The `uses_aws_lc` and input-validation tests should pass. The four successful-digest cases should fail because the implementation is incomplete. Investigate unexpected build or test results before changing source.

## Fast edit loop

After editing `digest_consumer.c`, run:

```bash
cmake --build build-onboarding/evp-digest-consumer \
  --target evp_digest_consumer_test

ctest --test-dir build-onboarding/evp-digest-consumer \
  --output-on-failure \
  -R '^evp_digest_consumer\.'
```

This recompiles the small consumer target, not AWS-LC or its full test suite. To run one case while debugging, narrow the regular expression:

```bash
ctest --test-dir build-onboarding/evp-digest-consumer \
  --output-on-failure \
  -R 'sha256_multiple_chunks'
```

## Completion criteria

The exercise is complete when:

- all `evp_digest_consumer.*` tests pass;
- the build is warning-free;
- only `digest_consumer.c` differs from the starter branch;
- the implementation does not use `EVP_Digest`; and
- the branch is pushed to your personal fork.

A full AWS-LC build or `run_tests` execution is not required. The exercise is an isolated consumer and does not change AWS-LC.

## Completion artifact

Record:

- your branch or commit URL;
- the focused build and test commands;
- the final test result;
- why the output remains unchanged on failure; and
- how the context is released on every path.

## Reflection questions

1. Why does the function calculate into temporary storage before copying to the caller's output?
2. Why is `EVP_MD_size` checked before `EVP_DigestFinal_ex`?
3. Which resource-lifetime rule would be easiest to violate with early returns?
4. What does the `uses_aws_lc` test prove, and what does it not prove?
5. Why would passing these tests be insufficient evidence for changing AWS-LC's digest implementation itself?
