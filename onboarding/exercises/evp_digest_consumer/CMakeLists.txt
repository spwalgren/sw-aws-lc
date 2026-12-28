cmake_minimum_required(VERSION 3.12)
project(aws_lc_evp_digest_consumer C)

include(CTest)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_library(evp_digest_consumer digest_consumer.c)
target_include_directories(evp_digest_consumer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(evp_digest_consumer PUBLIC OpenSSL::Crypto)
set_target_properties(evp_digest_consumer PROPERTIES C_STANDARD 11
                                                     C_STANDARD_REQUIRED YES
                                                     C_EXTENSIONS NO)

add_executable(evp_digest_consumer_test digest_consumer_test.c)
target_link_libraries(evp_digest_consumer_test PRIVATE evp_digest_consumer)
set_target_properties(evp_digest_consumer_test PROPERTIES C_STANDARD 11
                                                          C_STANDARD_REQUIRED YES
                                                          C_EXTENSIONS NO)

if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(evp_digest_consumer PRIVATE -Wall -Wextra -Werror)
  target_compile_options(evp_digest_consumer_test PRIVATE -Wall -Wextra -Werror)
endif()

set(EXERCISE_TESTS
    uses_aws_lc
    sha256_empty
    sha256_single_chunk
    sha256_multiple_chunks
    sha512_single_chunk
    rejects_missing_digest
    rejects_missing_chunks
    rejects_small_output
    rejects_missing_chunk_data
    rejects_missing_output
    rejects_missing_output_length)

foreach(TEST_NAME IN LISTS EXERCISE_TESTS)
  add_test(NAME evp_digest_consumer.${TEST_NAME}
           COMMAND evp_digest_consumer_test ${TEST_NAME})
endforeach()
