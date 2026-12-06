# Portable: builds as an ESP-IDF component or as a plain CMake library (host).
if(ESP_PLATFORM)
    idf_component_register(SRCS zeroize.c flashstore.c fwupdate_stub.c INCLUDE_DIRS include)
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wundef)
    return()
endif()
add_library(hw STATIC zeroize.c flashstore.c fwupdate_stub.c)
target_include_directories(hw PUBLIC include)
