# Build wrapper for vendored pq-code-package/mldsa-native (v2.0.0, FIPS 204 ML-DSA-65).
# Upstream files in upstream/ are untouched and hash-checked by tools/vendor.py.

if(ESP_PLATFORM)
    idf_component_register(SRCS upstream/mldsa/mldsa_native.c
                           INCLUDE_DIRS . upstream/mldsa
                           REQUIRES hw)
    target_compile_definitions(${COMPONENT_LIB} PUBLIC MLD_CONFIG_FILE="mldsa_ironbond_config.h")
    target_compile_options(${COMPONENT_LIB} PRIVATE -O2 -Wno-error -Wno-unused-function -Wno-unused-parameter -Wno-sign-compare)
    return()
endif()

add_library(mldsa_native STATIC upstream/mldsa/mldsa_native.c)
target_include_directories(mldsa_native PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/upstream/mldsa)
target_compile_definitions(mldsa_native PUBLIC
    MLD_CONFIG_FILE="mldsa_ironbond_config.h")
target_link_libraries(mldsa_native PUBLIC hw)
target_compile_options(mldsa_native PRIVATE
    -O2
    -Wno-error
    -Wno-unused-function
    -Wno-unused-parameter
    -Wno-sign-compare)
