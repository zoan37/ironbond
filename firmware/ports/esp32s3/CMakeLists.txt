# ESP32-S3 development stand-in. DEV ONLY: the S3 has radios on-die and a
# history of secure-boot fault-injection bypasses. Throwaway seeds only.
cmake_minimum_required(VERSION 3.22)
set(EXTRA_COMPONENT_DIRS ../../hw ../../lcd ../../ui ../../wallet
    ../../third_party/secp256k1 ../../third_party/trezor_crypto)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(clearsign-dev)
