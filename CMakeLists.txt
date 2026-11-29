cmake_minimum_required(VERSION 3.20)
project(dwm_radius VERSION 0.1.0 LANGUAGES C RC)

add_executable(dwm_radius src/dwm_radius.c src/dwm_radius.rc)
target_compile_features(dwm_radius PRIVATE c_std_11)
target_compile_definitions(dwm_radius PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN)
target_link_libraries(dwm_radius PRIVATE advapi32)

if(MSVC)
    target_compile_options(dwm_radius PRIVATE /W4 /permissive- /wd5105)
    set_property(TARGET dwm_radius PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
else()
    target_compile_options(dwm_radius PRIVATE -Wall -Wextra)
endif()
