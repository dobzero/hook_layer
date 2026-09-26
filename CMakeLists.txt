cmake_minimum_required(VERSION 4.0)
project(hook_layer)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer")
add_library(hook_layer STATIC decoder_impl.cpp hook_impl.cpp types.h relocator_impl.cpp encoder.h base_library.cpp base_library.h)

add_subdirectory(tests)
