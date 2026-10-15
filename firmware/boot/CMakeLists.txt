# Firmware image verification (used by the bootloader; host-tested).
if(ESP_PLATFORM)
    idf_component_register(SRCS fwimage.c INCLUDE_DIRS include REQUIRES secp256k1 trezor_crypto)
    return()
endif()
add_library(boot STATIC fwimage.c)
target_include_directories(boot PUBLIC include)
target_link_libraries(boot PUBLIC secp256k1 trezor_crypto)
