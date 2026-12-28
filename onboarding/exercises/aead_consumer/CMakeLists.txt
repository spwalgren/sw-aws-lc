cmake_minimum_required(VERSION 3.12)
project(aws_lc_aead_consumer C)

include(CTest)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_library(aead_consumer aead_consumer.c)
target_include_directories(aead_consumer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(aead_consumer PUBLIC OpenSSL::Crypto)
set_target_properties(aead_consumer PROPERTIES C_STANDARD 11
                                               C_STANDARD_REQUIRED YES
                                               C_EXTENSIONS NO)

add_executable(aead_consumer_test aead_consumer_test.c)
target_link_libraries(aead_consumer_test PRIVATE aead_consumer)
set_target_properties(aead_consumer_test PROPERTIES C_STANDARD 11
                                                    C_STANDARD_REQUIRED YES
                                                    C_EXTENSIONS NO)

if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(aead_consumer PRIVATE -Wall -Wextra -Werror)
  target_compile_options(aead_consumer_test PRIVATE -Wall -Wextra -Werror)
endif()

set(EXERCISE_TESTS
    uses_aws_lc
    seals_known_vector
    opens_known_vector
    round_trip_with_associated_data
    rejects_tampered_ciphertext
    rejects_wrong_associated_data
    rejects_small_seal_output
    rejects_wrong_key_length
    seals_null_empty_input
    rejects_wrong_nonce_length
    rejects_missing_nonce
    rejects_missing_plaintext
    rejects_missing_ciphertext
    rejects_missing_associated_data
    rejects_missing_output
    rejects_missing_output_length
    rejects_small_open_output
    rejects_wrong_open_key_length)

foreach(TEST_NAME IN LISTS EXERCISE_TESTS)
  add_test(NAME aead_consumer.${TEST_NAME}
           COMMAND aead_consumer_test ${TEST_NAME})
endforeach()
