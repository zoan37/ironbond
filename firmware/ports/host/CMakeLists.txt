# Host simulator: runs the portable code against a framebuffer and writes a
# screenshot per step. Also proves lcd/, ui/, wallet/ build without ESP-IDF.
cmake_minimum_required(VERSION 3.22)
project(clearsign-sim C)
set(CMAKE_C_STANDARD 11)
add_compile_options(-Wall -Wextra -Werror -Wno-unused-parameter)
add_subdirectory(../../hw hw)
add_subdirectory(../../lcd lcd)
add_subdirectory(../../wallet wallet)
add_subdirectory(../../ui ui)
add_executable(sim sim.c)
target_link_libraries(sim ui lcd wallet hw)
