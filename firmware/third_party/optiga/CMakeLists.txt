# Wrapper for the vendored OPTIGA Trust M host library (upstream/ is untouched; see
# MANIFEST.sha256). Our config: ironbond_optiga_config.h. The library needs a PAL
# (I2C, timer, events, memory, datastore, crypto): firmware/se/optiga_pal.c, built
# on our hw_ layer and trezor-crypto.
set(U ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
file(GLOB srcs ${U}/src/cmd/*.c ${U}/src/common/*.c ${U}/src/comms/*.c ${U}/src/comms/ifx_i2c/*.c
               ${U}/src/crypt/*.c ${U}/src/util/*.c)
add_library(optiga STATIC ${srcs})
target_include_directories(optiga PUBLIC ${CMAKE_CURRENT_SOURCE_DIR} ${U}/include ${U}/include/cmd
                           ${U}/include/common ${U}/include/comms ${U}/include/ifx_i2c ${U}/include/pal)
target_compile_definitions(optiga PUBLIC OPTIGA_LIB_EXTERNAL="ironbond_optiga_config.h")
# Reviewed: an intentional fall-through (upstream's lint comment), partial struct
# initializers, and callback casts. Keep -fno-builtin-memset so -Os cannot
# dead-store-eliminate the secret_input wipe in ifx_i2c_presentation_layer.c.
target_compile_options(optiga PRIVATE -Wno-error -Wno-implicit-fallthrough -Wno-missing-field-initializers
                       -Wno-cast-function-type -fno-builtin-memset)
