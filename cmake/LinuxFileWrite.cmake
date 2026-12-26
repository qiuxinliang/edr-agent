# Independent read-only kernel producer; its failure cannot disable core sensors.
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT EDR_WITH_LINUX_COLLECTOR)
  message(FATAL_ERROR "EDR_WITH_LINUX_FILE_WRITE requires the Linux collector")
endif()
find_package(PkgConfig REQUIRED)
pkg_check_modules(EDR_FILE_BPF REQUIRED libbpf>=1.3)
find_file(EDR_FILE_BPF_STATIC NAMES libbpf.a HINTS ${EDR_FILE_BPF_LIBRARY_DIRS} NO_DEFAULT_PATH)
if(NOT EDR_FILE_BPF_STATIC)
  message(FATAL_ERROR "Linux file writer requires the static libbpf archive from the configured pkg-config prefix")
endif()
find_program(EDR_FILE_CLANG NAMES clang-21 clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14 clang REQUIRED)
execute_process(COMMAND "${EDR_FILE_CLANG}" -dumpversion OUTPUT_VARIABLE file_clang_version OUTPUT_STRIP_TRAILING_WHITESPACE)
execute_process(COMMAND "${EDR_FILE_CLANG}" -print-targets OUTPUT_VARIABLE file_clang_targets RESULT_VARIABLE file_clang_result)
if(NOT file_clang_result EQUAL 0 OR NOT file_clang_targets MATCHES "bpf" OR file_clang_version VERSION_LESS 14)
  message(FATAL_ERROR "Linux file writer requires Clang 14 or newer with a BPF target")
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
  set(file_bpf_arch arm64)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
  set(file_bpf_arch x86)
else()
  message(FATAL_ERROR "Linux file writer has not been validated for ${CMAKE_SYSTEM_PROCESSOR}")
endif()
set(file_bpf_source "${CMAKE_CURRENT_SOURCE_DIR}/src/collector/linux_file_write.bpf.c")
set(file_bpf_shared "${CMAKE_CURRENT_SOURCE_DIR}/src/collector/linux_file_write_shared.h")
set(file_bpf_object "${CMAKE_CURRENT_BINARY_DIR}/edr-linux-file-write.bpf.o")
set(file_bpf_digest "${CMAKE_CURRENT_BINARY_DIR}/linux_file_write_object_sha.h")
set(file_bpf_includes "-I${CMAKE_CURRENT_SOURCE_DIR}/src/collector")
foreach(directory IN LISTS EDR_FILE_BPF_INCLUDE_DIRS)
  list(APPEND file_bpf_includes "-I${directory}")
endforeach()
if(CMAKE_LIBRARY_ARCHITECTURE)
  list(APPEND file_bpf_includes "-I${CMAKE_SYSROOT}/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}")
endif()
add_custom_command(OUTPUT "${file_bpf_object}"
  COMMAND "${EDR_FILE_CLANG}" -target bpf -mcpu=v3 "-D__TARGET_ARCH_${file_bpf_arch}" -O2 -g
    ${file_bpf_includes} -c "${file_bpf_source}" -o "${file_bpf_object}"
  DEPENDS "${file_bpf_source}" "${file_bpf_shared}" VERBATIM)
add_custom_command(OUTPUT "${file_bpf_digest}"
  COMMAND "${CMAKE_COMMAND}" "-DOBJECT=${file_bpf_object}" "-DOUTPUT=${file_bpf_digest}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/WriteLinuxFileWriteDigest.cmake"
  DEPENDS "${file_bpf_object}" VERBATIM)
add_custom_target(edr_linux_file_write_bpf DEPENDS "${file_bpf_object}" "${file_bpf_digest}")
add_executable(edr_linux_file_write src/collector/linux_file_write.c src/collector/linux_btf_resolver.c src/command/sha256.c "${file_bpf_digest}")
add_dependencies(edr_linux_file_write edr_linux_file_write_bpf)
target_include_directories(edr_linux_file_write PRIVATE include src/collector "${CMAKE_CURRENT_BINARY_DIR}" ${EDR_FILE_BPF_INCLUDE_DIRS})
# Only the locked libbpf archive is static. Its existing distro dependencies
# deliberately stay shared and cannot resolve through the vcpkg search prefix.
set(file_system_library_paths "/usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}" "/lib/${CMAKE_LIBRARY_ARCHITECTURE}" /usr/lib64 /lib64 /usr/lib /lib)
find_file(EDR_FILE_SYSTEM_ELF NAMES libelf.so libelf.so.1 PATHS ${file_system_library_paths} NO_DEFAULT_PATH REQUIRED)
find_file(EDR_FILE_SYSTEM_Z NAMES libz.so libz.so.1 PATHS ${file_system_library_paths} NO_DEFAULT_PATH REQUIRED)
target_link_libraries(edr_linux_file_write PRIVATE "${EDR_FILE_BPF_STATIC}" "${EDR_FILE_SYSTEM_ELF}" "${EDR_FILE_SYSTEM_Z}")
edr_apply_common_warnings(edr_linux_file_write)
add_dependencies(edr_agent edr_linux_file_write edr_linux_file_write_bpf)
install(TARGETS edr_linux_file_write RUNTIME DESTINATION lib/edr-agent)
install(FILES "${file_bpf_object}" DESTINATION lib/edr-agent)

# Native libbpf CO-RE core telemetry probe replacing runtime bpftrace.
set(core_bpf_source "${CMAKE_CURRENT_SOURCE_DIR}/src/collector/linux_ebpf_probe.bpf.c")
set(core_bpf_shared "${CMAKE_CURRENT_SOURCE_DIR}/src/collector/linux_ebpf_probe_shared.h")
set(core_bpf_format "${CMAKE_CURRENT_SOURCE_DIR}/src/collector/linux_ebpf_probe_format.h")
set(core_bpf_object "${CMAKE_CURRENT_BINARY_DIR}/edr-linux-ebpf-probe.bpf.o")
set(core_bpf_digest "${CMAKE_CURRENT_BINARY_DIR}/linux_ebpf_probe_object_sha.h")
add_custom_command(OUTPUT "${core_bpf_object}"
  COMMAND "${EDR_FILE_CLANG}" -target bpf -mcpu=v3 "-D__TARGET_ARCH_${file_bpf_arch}" -O2 -g
    ${file_bpf_includes} -c "${core_bpf_source}" -o "${core_bpf_object}"
  DEPENDS "${core_bpf_source}" "${core_bpf_shared}" VERBATIM)
add_custom_command(OUTPUT "${core_bpf_digest}"
  COMMAND "${CMAKE_COMMAND}" "-DOBJECT=${core_bpf_object}" "-DOUTPUT=${core_bpf_digest}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/WriteLinuxEbpfProbeDigest.cmake"
  DEPENDS "${core_bpf_object}" VERBATIM)
add_custom_target(edr_linux_ebpf_probe_bpf DEPENDS "${core_bpf_object}" "${core_bpf_digest}")
add_executable(edr_linux_ebpf_probe src/collector/linux_ebpf_probe.c src/collector/linux_btf_resolver.c src/command/sha256.c "${core_bpf_digest}")
add_dependencies(edr_linux_ebpf_probe edr_linux_ebpf_probe_bpf)
target_include_directories(edr_linux_ebpf_probe PRIVATE include src/collector "${CMAKE_CURRENT_BINARY_DIR}" ${EDR_FILE_BPF_INCLUDE_DIRS})
target_link_libraries(edr_linux_ebpf_probe PRIVATE "${EDR_FILE_BPF_STATIC}" "${EDR_FILE_SYSTEM_ELF}" "${EDR_FILE_SYSTEM_Z}")
edr_apply_common_warnings(edr_linux_ebpf_probe)
add_dependencies(edr_agent edr_linux_ebpf_probe edr_linux_ebpf_probe_bpf)
install(TARGETS edr_linux_ebpf_probe RUNTIME DESTINATION lib/edr-agent)
install(FILES "${core_bpf_object}" DESTINATION lib/edr-agent)
