# Complete an EVP-Based Helper

## Objective

Complete an AWS-LC test helper that calculates fixed-length digests over multiple input spans. This exercise moves from a standalone consumer into AWS-LC's C++ test infrastructure and repository conventions.

The starter branch is based on [`005590e8497ebea163d5d8fd2d6dbcc60469858f`](https://github.com/aws/aws-lc/commit/005590e8497ebea163d5d8fd2d6dbcc60469858f).

Expected time: 60–90 minutes after the `crypto_test` target has been built once.

## Prerequisites

Complete:

- [Trace an EVP Digest API](https://chorus.aws.dev/doc/ihoSREGl0SiO)
- [Use EVP to Calculate Digests](https://github.com/spwalgren/sw-aws-lc/blob/onboarding/evp-digest-consumer-start/onboarding/exercises/evp_digest_consumer/README.md)

## Learning outcomes

After completing the exercise, you should be able to:

- add source and test files to AWS-LC's `crypto_test` target;
- use `bssl::Span`, `bssl::ScopedEVP_MD_CTX`, and `std::vector` with AWS-LC APIs;
- preserve caller-owned output when an operation fails;
- run one GoogleTest suite without running the complete test binary; and
- distinguish a test-only helper from a public or internal library API.

## Create your working branch

```bash
git remote add training https://github.com/spwalgren/sw-aws-lc.git
git fetch training onboarding/evp-helper-start
git switch --create onboarding/evp-helper \
  training/onboarding/evp-helper-start
git remote get-url origin
git remote get-url training
git push --set-upstream origin HEAD
```

If the `training` remote already exists, verify its URL instead of adding it again. Before pushing, confirm that `origin` is your personal fork and `training` is `spwalgren/sw-aws-lc`. Push exercise work only to `origin`. Do not open an upstream AWS-LC pull request for exercise-only code.

## Files

The starter branch adds:

- `crypto/test/onboarding_digest_helper.h`
- `crypto/test/onboarding_digest_helper.cc`
- `crypto/test/onboarding_digest_helper_test.cc`
- the two implementation files to the `crypto_test` source list

Modify only `crypto/test/onboarding_digest_helper.cc`. Do not weaken the tests or change the function's interface.

## Required behavior

Implement `OnboardingDigestChunks` with this contract:

- Return true on success and false on failure.
- Support fixed-length digest algorithms such as SHA-256 and SHA-512.
- Reject a missing digest or output vector.
- Reject extensible-output functions such as SHAKE128.
- Treat an empty chunk list as an empty message.
- Process every chunk in order, including empty chunks.
- Leave the caller's output vector unchanged on failure.
- Replace the caller's output vector with the digest on success.
- Release the digest context on every return path.

Use `bssl::ScopedEVP_MD_CTX` for the context. Calculate into temporary storage and publish the result only after finalization succeeds. Do not use the one-shot `EVP_Digest` function.

## Configure and build

Run from the repository root:

```bash
cmake -GNinja -B build-onboarding/evp-helper
cmake --build build-onboarding/evp-helper --target crypto_test
```

The first `crypto_test` build compiles the AWS-LC libraries and the monolithic cryptographic test executable. Later edits to the helper rebuild only the affected source and relink the executable.

## Observe the starter behavior

```bash
./build-onboarding/evp-helper/crypto/crypto_test \
  --gtest_filter='OnboardingDigestHelperTest.*'
```

The input-validation tests should pass. The four successful-digest tests should fail because the implementation is incomplete.

## Fast edit loop

```bash
cmake --build build-onboarding/evp-helper --target crypto_test

./build-onboarding/evp-helper/crypto/crypto_test \
  --gtest_filter='OnboardingDigestHelperTest.*'
```

To run one case while debugging:

```bash
./build-onboarding/evp-helper/crypto/crypto_test \
  --gtest_filter='OnboardingDigestHelperTest.Sha256MultipleChunks'
```

Do not run all of `crypto_test` or `run_tests` during the edit loop.

## Completion criteria

The exercise is complete when:

- all `OnboardingDigestHelperTest.*` tests pass;
- the focused build is warning-free;
- only `crypto/test/onboarding_digest_helper.cc` differs from the starter branch;
- the function uses `bssl::ScopedEVP_MD_CTX` rather than manual context ownership;
- the function does not use `EVP_Digest`; and
- the completed branch is pushed only to your personal fork.

A complete AWS-LC test run is not required because the new helper is exercise-only and is reached only by its focused suite.

## Completion artifact

Record:

- your branch or commit URL;
- the focused command and result;
- how output publication is delayed until success;
- how the context is released on every path; and
- one difference between the standalone C consumer and this AWS-LC C++ helper.

## Reflection questions

1. What does `bssl::ScopedEVP_MD_CTX` prevent compared with manual allocation and cleanup?
2. Why should the function avoid resizing the caller's output before every operation succeeds?
3. Which details are public EVP contracts and which are AWS-LC C++ conventions?
4. Why is the focused suite sufficient for the normal edit loop?
5. When would a change this small require broader testing?
