# SPDX-License-Identifier: Apache-2.0
# Out-of-tree native_sim libFuzzer app for the Mayhem integration (mayhem/build.sh builds it).
cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tftp_client_fuzz)
target_sources(app PRIVATE src/main.c)
# UBSan reports and continues by default; make it halt so libFuzzer records it.
zephyr_compile_options(-fno-sanitize-recover=all)
target_include_directories(app PRIVATE "${ZEPHYR_BASE}/subsys/net/ip")
