# Host simulator: runs the portable code against a framebuffer. `sim` writes a
# screenshot per step; `sim-window` runs it live (needs SDL3). Also proves
# lcd/, ui/, wallet/ build without ESP-IDF.
cmake_minimum_required(VERSION 3.22)
project(clearsign-sim C)
set(CMAKE_C_STANDARD 11)
add_compile_options(-Wall -Wextra -Werror -Wno-unused-parameter)
add_subdirectory(../../hw hw)
add_subdirectory(../../lcd lcd)
add_subdirectory(../../wallet wallet)
add_subdirectory(../../ui ui)

add_executable(sim sim_headless.c sim_hw.c)
target_link_libraries(sim ui lcd wallet hw)

find_package(SDL3 CONFIG)
if(SDL3_FOUND)
    add_executable(sim-window sim_window.c sim_hw.c)
    target_link_libraries(sim-window ui lcd wallet hw SDL3::SDL3)
else()
    message(STATUS "SDL3 not found: building headless sim only")
endif()
