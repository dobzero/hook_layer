cmake_minimum_required(VERSION 4.0)

enable_testing()
add_executable(simple_fibo_test simple_fibo_test.cpp)
add_test(simple_fibo_test "A simple Fibo test")
target_link_libraries(simple_fibo_test PRIVATE hook_layer)