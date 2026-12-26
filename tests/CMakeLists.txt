# Canonical P0 rules are test inputs supplied explicitly outside the Agent tree.
# They are never consumed by production targets or copied to release artifacts.
set(EDR_P0_TEST_CONFIG_DIR "" CACHE PATH "External canonical backend P0 config for integration tests only")
set(EDR_P0_TEST_MATRIX_SHA256 "" CACHE STRING "Verified SHA-256 of optional external P0 replay matrix")
set(EDR_P0_TEST_CONFIG_AVAILABLE FALSE)
option(EDR_TEST_HISTORY_SEGMENTS "Build isolated POSIX SQLCipher history trials in a separate test build" OFF)
if(EDR_TEST_HISTORY_SEGMENTS AND (WIN32 OR NOT SQLite3_FOUND OR NOT OpenSSL_FOUND OR NOT EDR_WITH_ZSTD))
  message(FATAL_ERROR "The history segment trial needs POSIX, SQLCipher as SQLite3, OpenSSL and Zstd")
endif()
if(EDR_P0_TEST_CONFIG_DIR)
  foreach(_p0_input p0_rule_bundle_ir_v1.json p0_rule_bundle_ir_v1.json.enc sensor_interest_manifest.json)
    if(NOT EXISTS "${EDR_P0_TEST_CONFIG_DIR}/${_p0_input}")
      message(FATAL_ERROR "Missing canonical test input: ${EDR_P0_TEST_CONFIG_DIR}/${_p0_input}")
    endif()
  endforeach()
  set(EDR_P0_TEST_CONFIG_AVAILABLE TRUE)
else()
  message(STATUS "Canonical P0 integration tests unavailable: set EDR_P0_TEST_CONFIG_DIR to external backend config")
endif()

add_test(NAME edr_agent_help COMMAND edr_agent --help)

add_executable(test_registry_producer_observation test_registry_producer_observation.c)
target_include_directories(test_registry_producer_observation PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_registry_producer_observation)
add_test(NAME registry_producer_observation COMMAND test_registry_producer_observation)

find_package(Python3 REQUIRED COMPONENTS Interpreter)
if(UNIX)
  add_test(NAME linux_isolation_nft_recovery_adapter
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_isolation_recovery.py)
  add_test(NAME linux_isolation_iptables_recovery_adapter
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_isolation_iptables.py)
  set_tests_properties(linux_isolation_nft_recovery_adapter linux_isolation_iptables_recovery_adapter
    PROPERTIES TIMEOUT 30)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_test(NAME linux_isolation_readonly_observation
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_isolation_observation.py)
  set_tests_properties(linux_isolation_readonly_observation PROPERTIES TIMEOUT 60)
endif()

add_test(NAME evidence_storage_inventory
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/test_evidence_storage_inventory.py)
set_tests_properties(evidence_storage_inventory PROPERTIES TIMEOUT 30)
if(APPLE OR WIN32)
  # The frozen-copy tool requires macOS descriptor paths or Windows pinned
  # handles. Other SQLite VFS implementations fail closed until validated.
  add_test(NAME evidence_legacy_archive
    COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/test_evidence_legacy_archive.py)
  set_tests_properties(evidence_legacy_archive PROPERTIES TIMEOUT 30)
endif()
add_test(NAME evidence_ownership_contract
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/test_evidence_ownership_contract.py)
set_tests_properties(evidence_ownership_contract PROPERTIES TIMEOUT 30 LABELS telemetry-minimization)
add_test(NAME evidence_startup_index_manifest
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/test_evidence_startup_index_manifest.py)
add_test(NAME tdh_property_alias_order_contract
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/test_tdh_property_try_order.py)
add_custom_target(test_python_installer_config_contract DEPENDS edr_agent)
add_test(NAME python_installer_config_contract
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/test_python_installer_config_contract.py
    --agent $<TARGET_FILE:edr_agent>)
set_tests_properties(python_installer_config_contract PROPERTIES TIMEOUT 120)

if(OpenSSL_FOUND)
  add_executable(test_openssl_tls_handshake ${CMAKE_CURRENT_SOURCE_DIR}/test_openssl_tls_handshake.c)
  edr_apply_test_warnings(test_openssl_tls_handshake)
  target_link_libraries(test_openssl_tls_handshake PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  add_test(NAME openssl_tls_handshake COMMAND test_openssl_tls_handshake)
  set_tests_properties(openssl_tls_handshake PROPERTIES TIMEOUT 30)
  add_executable(test_command_signature_cross_language
    ${CMAKE_CURRENT_SOURCE_DIR}/test_command_signature_cross_language.c
    ${CMAKE_SOURCE_DIR}/src/command/command_signature.c
    ${CMAKE_SOURCE_DIR}/src/command/command_signature_helpers.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/testdata/command_sigv2_fixture.json
    ${CMAKE_CURRENT_BINARY_DIR}/command_sigv2_fixture.json
    COPYONLY)
  target_include_directories(test_command_signature_cross_language PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  edr_apply_test_warnings(test_command_signature_cross_language)
  target_compile_definitions(test_command_signature_cross_language PRIVATE EDR_HAVE_OPENSSL_HTTP=1)
  target_link_libraries(test_command_signature_cross_language PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  add_test(NAME command_signature_cross_language COMMAND test_command_signature_cross_language
    ${CMAKE_CURRENT_BINARY_DIR}/command_sigv2_fixture.json
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
else()
  message(STATUS "Command signature cross-language test unavailable: OpenSSL was not found")
endif()

add_executable(test_response_capability_manifest
  ${CMAKE_CURRENT_SOURCE_DIR}/test_response_capability_manifest.c
  ${CMAKE_SOURCE_DIR}/src/core/response_capability_manifest.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_response_capability_manifest PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_response_capability_manifest)
add_test(NAME response_capability_manifest_contract COMMAND test_response_capability_manifest
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_executable(test_shell_policy ${CMAKE_CURRENT_SOURCE_DIR}/test_shell_policy.c
  ${CMAKE_SOURCE_DIR}/src/command/shell_exec.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_shell_policy PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/cjson)
if(WIN32)
  target_sources(test_shell_policy PRIVATE
    ${CMAKE_SOURCE_DIR}/src/platform/windows_spawn_lock.c)
endif()
edr_apply_test_warnings(test_shell_policy)
add_test(NAME shell_policy_and_json_parser COMMAND test_shell_policy WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_command_inbox ${CMAKE_CURRENT_SOURCE_DIR}/test_command_inbox.c
  ${CMAKE_SOURCE_DIR}/src/command/command_state.c
  ${CMAKE_SOURCE_DIR}/src/command/command_cancel.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_command_inbox PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(test_command_inbox PRIVATE Threads::Threads edr_egress_policy)
edr_apply_test_warnings(test_command_inbox)
add_test(NAME command_inbox_persistence COMMAND test_command_inbox WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
if(WIN32)
  target_link_libraries(test_command_inbox PRIVATE advapi32 ws2_32)
endif()

# Embed the production I/O boundary for bounded CRT failure injection.
add_executable(test_command_upload_outbox
  ${CMAKE_CURRENT_SOURCE_DIR}/test_command_upload_outbox.c
  ${CMAKE_SOURCE_DIR}/src/command/command_cancel.c
  ${CMAKE_SOURCE_DIR}/src/forensic/forensic_worker.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/response/response_utils.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_command_upload_outbox PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(test_command_upload_outbox PRIVATE Threads::Threads edr_egress_policy)
if(WIN32)
  target_link_libraries(test_command_upload_outbox PRIVATE advapi32 ws2_32)
endif()
edr_apply_test_warnings(test_command_upload_outbox)
add_test(NAME command_upload_outbox_recovery COMMAND test_command_upload_outbox
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_forensic_io_timeout
  ${CMAKE_CURRENT_SOURCE_DIR}/test_forensic_io_timeout.c
  ${CMAKE_SOURCE_DIR}/src/forensic/forensic_worker.c
  ${CMAKE_SOURCE_DIR}/src/forensic/forensic_path.c
  ${CMAKE_SOURCE_DIR}/src/response/response_utils.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_forensic_io_timeout PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(test_forensic_io_timeout PRIVATE Threads::Threads)
target_compile_definitions(test_forensic_io_timeout PRIVATE EDR_FORENSIC_IO_TESTING=1)
edr_apply_test_warnings(test_forensic_io_timeout)
if(WIN32)
  target_sources(test_forensic_io_timeout PRIVATE ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c)
  target_link_libraries(test_forensic_io_timeout PRIVATE advapi32)
endif()
add_test(NAME forensic_io_hard_timeout COMMAND test_forensic_io_timeout)
set_tests_properties(forensic_io_hard_timeout PROPERTIES TIMEOUT 30)

add_executable(test_forensic_path_lifecycle
  ${CMAKE_CURRENT_SOURCE_DIR}/test_forensic_path_lifecycle.c
  ${CMAKE_SOURCE_DIR}/src/forensic/forensic_path.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_forensic_path_lifecycle PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_forensic_path_lifecycle)
add_test(NAME forensic_path_lifecycle COMMAND test_forensic_path_lifecycle)

add_executable(test_managed_ransom_bait
  ${CMAKE_CURRENT_SOURCE_DIR}/test_managed_ransom_bait.c
  ${CMAKE_SOURCE_DIR}/src/detection/managed_ransom_bait.c
  ${CMAKE_SOURCE_DIR}/src/forensic/forensic_path.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_managed_ransom_bait PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_managed_ransom_bait PRIVATE Threads::Threads)
edr_apply_test_warnings(test_managed_ransom_bait)
add_test(NAME managed_ransom_bait COMMAND test_managed_ransom_bait)

add_executable(test_loldrivers_db
  ${CMAKE_CURRENT_SOURCE_DIR}/test_loldrivers_db.c
  ${CMAKE_SOURCE_DIR}/src/detection/loldrivers_db.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_loldrivers_db PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(test_loldrivers_db PRIVATE Threads::Threads)
edr_apply_test_warnings(test_loldrivers_db)
add_test(NAME loldrivers_db COMMAND test_loldrivers_db)

add_executable(test_wfp_self_check
  ${CMAKE_CURRENT_SOURCE_DIR}/test_wfp_self_check.c
  ${CMAKE_SOURCE_DIR}/src/detection/wfp_self_check.c)
target_include_directories(test_wfp_self_check PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_wfp_self_check)
add_test(NAME wfp_self_check COMMAND test_wfp_self_check)

add_executable(test_smb_containment
  ${CMAKE_CURRENT_SOURCE_DIR}/test_smb_containment.c
  ${CMAKE_SOURCE_DIR}/src/response/smb_containment.c)
target_include_directories(test_smb_containment PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_smb_containment)
add_test(NAME smb_containment COMMAND test_smb_containment)

add_executable(test_outbound_exfil_tracker
  ${CMAKE_CURRENT_SOURCE_DIR}/test_outbound_exfil_tracker.c
  ${CMAKE_SOURCE_DIR}/src/detection/outbound_exfil_tracker.c)
target_include_directories(test_outbound_exfil_tracker PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_outbound_exfil_tracker)
add_test(NAME outbound_exfil_tracker COMMAND test_outbound_exfil_tracker)

add_executable(test_policy_enforcement_linux
  ${CMAKE_CURRENT_SOURCE_DIR}/test_policy_enforcement_linux.c)
target_include_directories(test_policy_enforcement_linux PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_policy_enforcement_linux)
add_test(NAME policy_enforcement_linux COMMAND test_policy_enforcement_linux)

add_executable(test_response_forensic_paths
  ${CMAKE_CURRENT_SOURCE_DIR}/test_response_forensic_paths.c
  ${CMAKE_SOURCE_DIR}/src/response/response_utils.c
  ${CMAKE_SOURCE_DIR}/src/forensic/forensic_path.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_sources(test_response_forensic_paths PRIVATE ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_response_forensic_paths PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_compile_definitions(test_response_forensic_paths PRIVATE EDR_RESPONSE_COPY_TESTING=1)
edr_apply_test_warnings(test_response_forensic_paths)
add_test(NAME response_forensic_path_contract COMMAND test_response_forensic_paths
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_forensic_tar_timeout test_forensic_tar_timeout.c
  ${CMAKE_SOURCE_DIR}/src/response/response_utils.c
  ${CMAKE_SOURCE_DIR}/src/forensic/forensic_path.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_sources(test_forensic_tar_timeout PRIVATE ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_forensic_tar_timeout PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_compile_definitions(test_forensic_tar_timeout PRIVATE EDR_RESPONSE_TAR_TESTING=1)
edr_apply_test_warnings(test_forensic_tar_timeout)
add_test(NAME forensic_tar_timeout COMMAND test_forensic_tar_timeout)
set_tests_properties(forensic_tar_timeout PROPERTIES TIMEOUT 20)
if(WIN32)
  foreach(_response_io_test test_command_upload_outbox test_response_forensic_paths test_forensic_tar_timeout)
    target_sources(${_response_io_test} PRIVATE ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c)
  endforeach()
  target_compile_definitions(test_response_forensic_paths PRIVATE EDR_WINDOWS_FILE_IDENTITY_TESTING=1)
endif()

# The test embeds the implementation for Win32 error/readback injection.
add_executable(test_response_file_security
  ${CMAKE_CURRENT_SOURCE_DIR}/test_response_file_security.c)
target_include_directories(test_response_file_security PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_response_file_security)
if(WIN32)
  target_link_libraries(test_response_file_security PRIVATE advapi32)
  add_test(NAME windows_isolation_mock_behavior
    COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass -File ${CMAKE_SOURCE_DIR}/scripts/test_windows_isolation_behavior.ps1)
endif()
add_test(NAME response_file_security_behavior COMMAND test_response_file_security)

add_executable(test_shell_session_stream
  ${CMAKE_CURRENT_SOURCE_DIR}/test_shell_session_stream.c
  ${CMAKE_SOURCE_DIR}/src/shell/shell_session.c)
target_include_directories(test_shell_session_stream PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_shell_session_stream PRIVATE Threads::Threads)
if(WIN32)
  target_sources(test_shell_session_stream PRIVATE
    ${CMAKE_SOURCE_DIR}/src/platform/windows_spawn_lock.c)
endif()
edr_apply_test_warnings(test_shell_session_stream)
add_test(NAME shell_session_stream_completeness COMMAND test_shell_session_stream
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(shell_session_stream_completeness PROPERTIES TIMEOUT 45)

add_executable(test_command_contract ${CMAKE_CURRENT_SOURCE_DIR}/test_command_contract.c
  ${CMAKE_SOURCE_DIR}/src/command/command_contract.c
  ${CMAKE_SOURCE_DIR}/src/command/command_registry.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_command_contract PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_command_contract)
add_test(NAME command_registry_and_payload_contract COMMAND test_command_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_rtq_collectors ${CMAKE_CURRENT_SOURCE_DIR}/test_rtq_collectors.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_rtq_collectors PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
if(WIN32)
  target_link_libraries(test_rtq_collectors PRIVATE ws2_32 iphlpapi advapi32 wevtapi psapi)
endif()
edr_apply_test_warnings(test_rtq_collectors)
add_test(NAME rtq_collector_behavior COMMAND test_rtq_collectors)
set_tests_properties(rtq_collector_behavior PROPERTIES TIMEOUT 60)

add_executable(test_rtq_guardrails ${CMAKE_CURRENT_SOURCE_DIR}/test_rtq_guardrails.c)
target_include_directories(test_rtq_guardrails PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_rtq_guardrails)
add_test(NAME rtq_guardrails_contract COMMAND test_rtq_guardrails)

add_executable(test_command_process ${CMAKE_CURRENT_SOURCE_DIR}/test_command_process.c
  ${CMAKE_SOURCE_DIR}/src/command/command_process.c
  ${CMAKE_SOURCE_DIR}/src/command/command_util.c
  ${CMAKE_SOURCE_DIR}/src/command/command_state.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_command_process PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(test_command_process PRIVATE Threads::Threads edr_egress_policy)
if(WIN32)
  # Both fixtures own their termination stub. Link the real identity query
  # without replacing that stub or changing the Agent's production object.
  add_library(edr_test_generation_query OBJECT ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c)
  target_include_directories(edr_test_generation_query PRIVATE ${CMAKE_SOURCE_DIR}/include)
  target_compile_definitions(edr_test_generation_query PRIVATE
    edr_process_terminate_checked=edr_test_unused_terminate_checked)
  target_link_libraries(test_command_process PRIVATE edr_test_generation_query)
  target_link_libraries(test_command_process PRIVATE advapi32 ws2_32)
endif()
edr_apply_test_warnings(test_command_process)
add_test(NAME command_process_identity_and_receipts COMMAND test_command_process)

add_executable(test_agent_update_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_agent_update_contract.c
  ${CMAKE_SOURCE_DIR}/src/command/agent_update_command.c
  ${CMAKE_SOURCE_DIR}/src/command/agent_update_event.c
  ${CMAKE_SOURCE_DIR}/src/command/full_installer_readiness.c
  ${CMAKE_SOURCE_DIR}/src/command/full_installer_windows_identity.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/command/command_contract.c
  ${CMAKE_SOURCE_DIR}/src/command/command_registry.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_agent_update_contract PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_compile_definitions(test_agent_update_contract PRIVATE EDR_AGENT_UPDATE_TESTING=1)
if(NOT WIN32)
  target_compile_definitions(test_agent_update_contract PRIVATE EDR_OS_POSIX=1)
else()
  target_link_libraries(test_agent_update_contract PRIVATE
    advapi32 shell32 ole32 oleaut32 uuid taskschd)
endif()
target_link_libraries(test_agent_update_contract PRIVATE edr_egress_policy)
edr_apply_test_warnings(test_agent_update_contract)
add_test(NAME agent_update_command_contract COMMAND test_agent_update_contract)

if(NOT WIN32)
  add_executable(test_agent_update_event
    ${CMAKE_CURRENT_SOURCE_DIR}/test_agent_update_event.c
    ${CMAKE_SOURCE_DIR}/src/command/agent_update_event.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_agent_update_event PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_link_libraries(test_agent_update_event PRIVATE edr_egress_policy)
  edr_apply_test_warnings(test_agent_update_event)
  add_test(NAME agent_update_event_outbox COMMAND test_agent_update_event)
endif()

if(NOT WIN32)
  add_executable(test_attack_surface_policy test_attack_surface_policy.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_report.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_linux.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/host_profile_collect.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/credential_exposure_collect.c)
  target_link_libraries(test_attack_surface_policy PRIVATE edr_egress_policy Threads::Threads)
  edr_apply_test_warnings(test_attack_surface_policy)
  add_test(NAME attack_surface_policy_preflight COMMAND test_attack_surface_policy)
  add_executable(test_attack_surface_task test_attack_surface_task.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_report.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_linux.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_inventory.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_egress.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/security_policy_collect.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/host_profile_collect.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/credential_exposure_collect.c
    ${CMAKE_SOURCE_DIR}/src/collector/linux_btf_resolver.c
    ${CMAKE_SOURCE_DIR}/src/collector/linux_host_capabilities.c)
  target_link_libraries(test_attack_surface_task PRIVATE edr_egress_policy Threads::Threads)
  edr_apply_test_warnings(test_attack_surface_task)
  add_test(NAME attack_surface_signed_task COMMAND test_attack_surface_task)
  set_tests_properties(attack_surface_signed_task PROPERTIES TIMEOUT 30)
endif()

add_executable(test_agent_update_assets ${CMAKE_CURRENT_SOURCE_DIR}/test_agent_update_assets.c)
edr_apply_test_warnings(test_agent_update_assets)
add_test(NAME agent_update_packaging_contract COMMAND test_agent_update_assets)
set_tests_properties(agent_update_packaging_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

if(WIN32)
  add_executable(test_agent_update_embedded_resource
    ${CMAKE_CURRENT_SOURCE_DIR}/test_agent_update_embedded_resource.c
    ${CMAKE_SOURCE_DIR}/resources/FDSensor.rc)
  target_include_directories(test_agent_update_embedded_resource PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_agent_update_embedded_resource)
  add_test(NAME agent_update_embedded_resource COMMAND test_agent_update_embedded_resource)
  set_tests_properties(agent_update_embedded_resource PROPERTIES
    ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")
  # CTest inherits PSModulePath from CI's pwsh host. Windows PowerShell must
  # rebuild its own module path before startup (not import PowerShell 7 modules).
  add_test(NAME windows_updater_publisher
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_windows_updater_publisher.ps1' -Raw -Encoding UTF8))) -UpdaterPath '${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1'")
  set_tests_properties(windows_updater_publisher PROPERTIES TIMEOUT 60)
  add_test(NAME windows_release_collector_pe_closure
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_windows_release_collector_pe_closure.ps1' -Raw -Encoding UTF8))) -RepoRoot '${CMAKE_SOURCE_DIR}'")
  add_test(NAME windows_inplace_collector_transaction
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_windows_inplace_collector_transaction.ps1' -Raw -Encoding UTF8))) -RepoRoot '${CMAKE_SOURCE_DIR}'")
  add_test(NAME windows_installer_log_redaction
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_installer_log_redaction.ps1' -Raw -Encoding UTF8))) -RepoRoot '${CMAKE_SOURCE_DIR}'")
  add_test(NAME windows_update_physical_guard
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_update_physical_guard.ps1' -Raw -Encoding UTF8))) -UpdaterPath '${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1'")
  add_test(NAME windows_inno_evidence_space
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_inno_evidence_space.ps1' -Raw -Encoding UTF8))) -RepoRoot '${CMAKE_SOURCE_DIR}' -PreflightExe '$<TARGET_FILE:edr_agent>'")
  set_tests_properties(windows_inno_evidence_space PROPERTIES TIMEOUT 360)
  add_test(NAME windows_storage_space_preflight
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_storage_space_preflight.ps1' -Raw -Encoding UTF8))) -PreflightExe '$<TARGET_FILE:edr_agent>'")
  set_tests_properties(windows_storage_space_preflight PROPERTIES TIMEOUT 90)
  # Exercise isolation in the native gate itself, without rerunning these
  # packaging fixtures inside the build-dependency probe.
  set_tests_properties(
    windows_release_collector_pe_closure
    windows_inplace_collector_transaction
    windows_installer_log_redaction
    windows_update_physical_guard
    PROPERTIES TIMEOUT 60
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
  # Pin the actual checkout bytes at configure time; no private/source hash is embedded.
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1")
  file(SHA256 "${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1"
    _edr_updater_health_source_sha256)
  add_test(NAME windows_updater_health_clock
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_windows_updater_health_clock.ps1' -Raw -Encoding UTF8))) -UpdaterPath '${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1' -UpdaterSha256 '${_edr_updater_health_source_sha256}'")
  set_tests_properties(windows_updater_health_clock PROPERTIES TIMEOUT 30
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
  add_test(NAME windows_updater_storage_start
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_windows_updater_storage_start.ps1' -Raw -Encoding UTF8))) -UpdaterPath '${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1'")
  set_tests_properties(windows_updater_storage_start PROPERTIES TIMEOUT 60
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
  add_test(NAME windows_updater_stop
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_windows_updater_stop.ps1' -Raw -Encoding UTF8))) -UpdaterPath '${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1' -UpdaterSha256 '${_edr_updater_health_source_sha256}'")
  # Three negative cases exercise the production 30-second stop deadline.
  set_tests_properties(windows_updater_stop PROPERTIES TIMEOUT 120
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
  add_test(NAME windows_updater_task_recovery
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -File
      "${CMAKE_CURRENT_SOURCE_DIR}/test_windows_updater_task_recovery.ps1"
      -UpdaterPath "${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1")
  add_test(NAME windows_updater_atomic_json
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -File
      "${CMAKE_CURRENT_SOURCE_DIR}/test_windows_updater_atomic_json.ps1"
      -UpdaterPath "${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1")
  set_tests_properties(windows_updater_atomic_json PROPERTIES TIMEOUT 30
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
  add_test(NAME windows_updater_admission
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -File
      "${CMAKE_CURRENT_SOURCE_DIR}/test_windows_updater_admission.ps1"
      -UpdaterPath "${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1")
  set_tests_properties(windows_updater_admission PROPERTIES TIMEOUT 30
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
  add_test(NAME windows_updater_installer_job
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -File
      "${CMAKE_CURRENT_SOURCE_DIR}/test_windows_updater_installer_job.ps1"
      -UpdaterPath "${CMAKE_SOURCE_DIR}/scripts/edr_agent_inplace_update.ps1")
  set_tests_properties(windows_updater_installer_job PROPERTIES TIMEOUT 120
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
  add_test(NAME windows_autorun_acl
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -File
      "${CMAKE_CURRENT_SOURCE_DIR}/test_windows_autorun_acl.ps1"
      -AutorunPath "${CMAKE_SOURCE_DIR}/install/windows-inno/edr_windows_autorun.ps1"
      -ProgressPath "${CMAKE_CURRENT_BINARY_DIR}/autorun-acl-progress.json")
  add_test(NAME windows_autorun_task
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -File
      "${CMAKE_CURRENT_SOURCE_DIR}/test_windows_autorun_task.ps1"
      -AutorunPath "${CMAKE_SOURCE_DIR}/install/windows-inno/edr_windows_autorun.ps1")
  set_tests_properties(windows_updater_task_recovery windows_autorun_task PROPERTIES TIMEOUT 60
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
  # Includes fixture creation, two ACL rounds and every file's byte/ACL check.
  # Each ACL round independently retains the installer's 120-second bound.
  set_tests_properties(windows_autorun_acl PROPERTIES TIMEOUT 180
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
  add_test(NAME windows_installer_acl_behavior
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_windows_installer_acl.ps1' -Raw -Encoding UTF8))) -InstallerWorker '$<TARGET_FILE:fd_installer_worker>'")
  set_tests_properties(windows_installer_acl_behavior PROPERTIES TIMEOUT 120)
  add_test(NAME windows_installer_health_behavior
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_windows_installer_health.ps1' -Raw -Encoding UTF8))) -InstallerWorker '$<TARGET_FILE:fd_installer_worker>' -RepoRoot '${CMAKE_SOURCE_DIR}'")
  set_tests_properties(windows_installer_health_behavior PROPERTIES TIMEOUT 120)
  # Run the actual C-generated caller and the pinned recovery caller on public scripts.
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/cache-recovery/windows_cache_recovery_ci.ps1")
  file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/cache-recovery/windows_cache_recovery_ci.ps1"
    _edr_update_invocation_driver_sha256)
  add_test(NAME windows_agent_update_invocation
    COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath powershell.exe -NoProfile -NonInteractive -Command
      "& ([scriptblock]::Create((Get-Content -LiteralPath '${CMAKE_CURRENT_SOURCE_DIR}/test_windows_agent_update_invocation.ps1' -Raw -Encoding UTF8))) -ContractExe '$<TARGET_FILE:test_agent_update_contract>' -DriverSource '${CMAKE_CURRENT_SOURCE_DIR}/cache-recovery/windows_cache_recovery_ci.ps1' -DriverSha256 '${_edr_update_invocation_driver_sha256}'")
  set_tests_properties(windows_agent_update_invocation PROPERTIES TIMEOUT 90
    ENVIRONMENT "PSModulePath=${CMAKE_CURRENT_BINARY_DIR}/foreign-powershell-modules")
endif()

add_executable(test_command_executor ${CMAKE_CURRENT_SOURCE_DIR}/test_command_executor.c
  ${CMAKE_SOURCE_DIR}/src/command/command_executor.c
  ${CMAKE_SOURCE_DIR}/src/command/command_cancel.c)
target_include_directories(test_command_executor PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_command_executor PRIVATE Threads::Threads)
edr_apply_test_warnings(test_command_executor)
add_test(NAME command_executor_thread_isolation COMMAND test_command_executor
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_command_active_type_tls
  ${CMAKE_CURRENT_SOURCE_DIR}/test_command_active_type_tls.c
  ${CMAKE_SOURCE_DIR}/src/command/command_util.c)
target_include_directories(test_command_active_type_tls PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_command_active_type_tls PRIVATE Threads::Threads)
edr_apply_test_warnings(test_command_active_type_tls)
add_test(NAME command_active_type_thread_isolation COMMAND test_command_active_type_tls
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_command_cancel ${CMAKE_CURRENT_SOURCE_DIR}/test_command_cancel.c
  ${CMAKE_SOURCE_DIR}/src/command/command_cancel.c)
target_include_directories(test_command_cancel PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_command_cancel PRIVATE Threads::Threads)
edr_apply_test_warnings(test_command_cancel)
add_test(NAME command_cancellation_registry COMMAND test_command_cancel
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_request_signing ${CMAKE_CURRENT_SOURCE_DIR}/test_request_signing.c
  ${CMAKE_SOURCE_DIR}/src/transport/request_signing.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_request_signing PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(WIN32)
  target_link_libraries(test_request_signing PRIVATE advapi32)
endif()
edr_apply_test_warnings(test_request_signing)
add_test(NAME request_signing COMMAND test_request_signing WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_http_retry
  ${CMAKE_CURRENT_SOURCE_DIR}/test_http_retry.c
  ${CMAKE_SOURCE_DIR}/src/transport/http_retry.c
  ${CMAKE_SOURCE_DIR}/src/transport/request_signing.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_http_retry PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(WIN32)
  target_link_libraries(test_http_retry PRIVATE advapi32)
endif()
edr_apply_test_warnings(test_http_retry)
add_test(NAME http_retry_contract COMMAND test_http_retry)

add_executable(test_transport_v2_status
  ${CMAKE_CURRENT_SOURCE_DIR}/test_transport_v2_status.c
  ${CMAKE_SOURCE_DIR}/src/transport/transport_v2.c)
target_include_directories(test_transport_v2_status PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_transport_v2_status PRIVATE Threads::Threads)
edr_apply_test_warnings(test_transport_v2_status)
add_test(NAME transport_v2_status_capacity COMMAND test_transport_v2_status)

add_executable(test_transport_durable_owner
  ${CMAKE_CURRENT_SOURCE_DIR}/test_transport_durable_owner.c
  ${CMAKE_SOURCE_DIR}/src/transport/transport_stub.c
  ${CMAKE_SOURCE_DIR}/src/core/time_util.c)
target_include_directories(test_transport_durable_owner PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(test_transport_durable_owner PRIVATE EDR_TRANSPORT_STOP_TIMEOUT_MS=25)
target_link_libraries(test_transport_durable_owner PRIVATE Threads::Threads)
edr_apply_test_warnings(test_transport_durable_owner)
add_test(NAME transport_durable_owner COMMAND test_transport_durable_owner)

add_executable(test_process_evidence_pending
  ${CMAKE_CURRENT_SOURCE_DIR}/test_process_evidence_pending.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/process_evidence_pending.c)
target_include_directories(test_process_evidence_pending PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_process_evidence_pending)
add_test(NAME process_evidence_pending COMMAND test_process_evidence_pending)

add_executable(test_telemetry_admission
  ${CMAKE_CURRENT_SOURCE_DIR}/test_telemetry_admission.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/telemetry_admission.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_telemetry_admission PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_telemetry_admission)
add_test(NAME telemetry_admission COMMAND test_telemetry_admission)

add_executable(test_pid_history_pmfe
  ${CMAKE_CURRENT_SOURCE_DIR}/test_pid_history_pmfe.c
  ${CMAKE_SOURCE_DIR}/src/pmfe/pid_history_pmfe.c)
target_include_directories(test_pid_history_pmfe PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_pid_history_pmfe PRIVATE Threads::Threads)
edr_apply_test_warnings(test_pid_history_pmfe)
add_test(NAME pid_history_pmfe_generation COMMAND test_pid_history_pmfe)

add_executable(test_command_result_json ${CMAKE_CURRENT_SOURCE_DIR}/test_command_result_json.c
  ${CMAKE_SOURCE_DIR}/src/transport/command_result_json.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_command_result_json PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(test_command_result_json PRIVATE edr_egress_policy)
edr_apply_test_warnings(test_command_result_json)
add_test(NAME command_result_json_contract COMMAND test_command_result_json
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_attack_surface_contract ${CMAKE_CURRENT_SOURCE_DIR}/test_attack_surface_contract.c)
edr_apply_test_warnings(test_attack_surface_contract)
add_test(NAME attack_surface_command_ingest_contract COMMAND test_attack_surface_contract WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(attack_surface_command_ingest_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

add_executable(test_process_sid_account
  ${CMAKE_CURRENT_SOURCE_DIR}/test_process_sid_account.c)
target_include_directories(test_process_sid_account PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_process_sid_account)
add_test(NAME saved_process_sid_account_name COMMAND test_process_sid_account)

add_executable(test_process_identity_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_process_identity_contract.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_process_identity_contract PRIVATE
  ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_process_identity_contract)
add_test(NAME process_identity_lifecycle_contract COMMAND test_process_identity_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(process_identity_lifecycle_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

add_executable(test_windows_file_identity_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_file_identity_contract.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c)
target_include_directories(test_windows_file_identity_contract PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_windows_file_identity_contract)
add_test(NAME windows_file_identity_contract COMMAND test_windows_file_identity_contract)

add_executable(test_windows_unicode_path_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_unicode_path_contract.c)
edr_apply_test_warnings(test_windows_unicode_path_contract)
add_test(NAME windows_unicode_path_source_contract COMMAND test_windows_unicode_path_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(windows_unicode_path_source_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

if(WIN32)
  add_executable(test_rtq_long_command_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/test_rtq_long_command_windows.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c)
  target_include_directories(test_rtq_long_command_windows PRIVATE
    ${CMAKE_SOURCE_DIR}/include)
  target_link_libraries(test_rtq_long_command_windows PRIVATE advapi32)
  edr_apply_test_warnings(test_rtq_long_command_windows)
  add_test(NAME rtq_long_command_windows
    COMMAND test_rtq_long_command_windows)
endif()

if(WIN32)
  add_executable(test_windows_unicode_path_native
    ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_unicode_path_native.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c)
  target_include_directories(test_windows_unicode_path_native PRIVATE
    ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_windows_unicode_path_native)
  add_test(NAME windows_unicode_path_native_contract
    COMMAND test_windows_unicode_path_native)

  add_executable(test_process_evidence_worker_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/test_process_evidence_worker_windows.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_evidence_worker.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/src/core/time_util.c)
  target_include_directories(test_process_evidence_worker_windows PRIVATE
    ${CMAKE_SOURCE_DIR}/include)
  target_compile_definitions(test_process_evidence_worker_windows PRIVATE
    EDR_PROCESS_EVIDENCE_TESTING=1
    EDR_WINDOWS_FILE_IDENTITY_TESTING=1)
  target_link_libraries(test_process_evidence_worker_windows PRIVATE wintrust crypt32)
  edr_apply_test_warnings(test_process_evidence_worker_windows)
  add_test(NAME process_evidence_worker_windows_toctou
    COMMAND test_process_evidence_worker_windows)

  add_executable(test_process_generation_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/test_process_generation_windows.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c)
  target_include_directories(test_process_generation_windows PRIVATE
    ${CMAKE_SOURCE_DIR}/include)
  target_link_libraries(test_process_generation_windows PRIVATE advapi32)
  edr_apply_test_warnings(test_process_generation_windows)
  add_test(NAME process_generation_same_handle_command_line
    COMMAND test_process_generation_windows)

  add_executable(test_kernel_file_io_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/test_kernel_file_io_windows.c
    ${CMAKE_CURRENT_SOURCE_DIR}/test_file_object_binding.c
    ${CMAKE_SOURCE_DIR}/src/collector/etw_tdh_win.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
  target_include_directories(test_kernel_file_io_windows PRIVATE ${CMAKE_SOURCE_DIR}/include)
  target_link_libraries(test_kernel_file_io_windows PRIVATE tdh)
  target_compile_definitions(test_kernel_file_io_windows PRIVATE EDR_FILE_OBJECT_BINDING_NO_MAIN=1)
  if(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
    target_compile_definitions(test_kernel_file_io_windows PRIVATE EDR_TDH_WRITE_SCHEMA_TESTING=1)
  endif()
  edr_apply_test_warnings(test_kernel_file_io_windows)
  add_test(NAME kernel_file_io_identity COMMAND test_kernel_file_io_windows)

  add_executable(test_etw_process_payload_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/test_etw_process_payload_windows.c
    ${CMAKE_SOURCE_DIR}/src/collector/etw_tdh_win.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
    ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
  target_include_directories(test_etw_process_payload_windows PRIVATE ${CMAKE_SOURCE_DIR}/include)
  target_compile_definitions(test_etw_process_payload_windows PRIVATE EDR_TDH_TESTING=1)
  target_link_libraries(test_etw_process_payload_windows PRIVATE tdh)
  edr_apply_test_warnings(test_etw_process_payload_windows)
  add_test(NAME etw_process_payload_identity_native COMMAND test_etw_process_payload_windows)

  # Keep the real collector decoder and discard unrelated service entry points.
  # MSVC needs packaged functions and non-incremental REF even in Debug builds.
  add_executable(test_collector_file_read_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/test_collector_file_read_windows.c
    ${CMAKE_CURRENT_SOURCE_DIR}/collector_file_read_stubs.c
    ${CMAKE_SOURCE_DIR}/src/collector/collector_win.c
    ${CMAKE_SOURCE_DIR}/src/collector/network_admission_trace_win.c
    ${CMAKE_SOURCE_DIR}/src/collector/etw_tdh_win.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c
    ${CMAKE_SOURCE_DIR}/src/core/time_util.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_collector_file_read_windows PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_collector_file_read_windows PRIVATE
    EDR_COLLECTOR_FILE_IO_TESTING=1)
  if(MSVC)
    target_compile_options(test_collector_file_read_windows PRIVATE /Gy /Gw)
    target_link_options(test_collector_file_read_windows PRIVATE /OPT:REF /INCREMENTAL:NO)
  else()
    target_compile_options(test_collector_file_read_windows PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(test_collector_file_read_windows PRIVATE -Wl,--gc-sections)
  endif()
  target_link_libraries(test_collector_file_read_windows PRIVATE edr_validation_trace tdh advapi32 wevtapi)
  edr_apply_test_warnings(test_collector_file_read_windows)
  add_test(NAME collector_file_read_windows COMMAND test_collector_file_read_windows)

  if(NOT OpenSSL_FOUND)
    message(FATAL_ERROR "Native ETW admission tests require OpenSSL for authenticated P0 rule fixtures")
  endif()
  # Exercise production EDR1 admission. Keep the durable purpose archive in
  # this fixture's build directory, never beside checked-in release inputs.
  set(_etw_network_rule_fixture "${CMAKE_CURRENT_BINARY_DIR}/etw-network-rules")
  if(EDR_P0_TEST_CONFIG_AVAILABLE)
    configure_file(${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc
      ${_etw_network_rule_fixture}/p0_rule_bundle_ir_v1.json.enc COPYONLY)
    configure_file(${EDR_P0_TEST_CONFIG_DIR}/sensor_interest_manifest.json
      ${_etw_network_rule_fixture}/sensor_interest_manifest.json COPYONLY)
  endif()
  add_executable(test_etw_network_decode_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/test_etw_network_decode_windows.c
    ${CMAKE_CURRENT_SOURCE_DIR}/collector_network_stubs.c
    ${CMAKE_SOURCE_DIR}/src/collector/collector_win.c
    ${CMAKE_SOURCE_DIR}/src/collector/network_admission_trace_win.c
    ${CMAKE_SOURCE_DIR}/src/collector/etw_tdh_win.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/adaptive_collection.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/sensor_interest.c
    ${EDR_P0_RULE_IR_IMPLEMENTATION_SOURCE}
    ${CMAKE_SOURCE_DIR}/src/preprocess/encrypt_p0_rules.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c
    ${CMAKE_SOURCE_DIR}/src/core/time_util.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_etw_network_decode_windows PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_etw_network_decode_windows PRIVATE
    EDR_TDH_TESTING=1 EDR_COLLECTOR_NETWORK_TESTING=1 EDR_HAVE_OPENSSL_FL=1)
  if(MSVC)
    target_compile_options(test_etw_network_decode_windows PRIVATE /Gy /Gw)
    target_link_options(test_etw_network_decode_windows PRIVATE /OPT:REF /INCREMENTAL:NO)
  else()
    target_compile_options(test_etw_network_decode_windows PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(test_etw_network_decode_windows PRIVATE -Wl,--gc-sections)
  endif()
  target_link_libraries(test_etw_network_decode_windows PRIVATE edr_validation_trace tdh advapi32 wevtapi)
  if(EDR_PCRE2_TARGET)
    target_link_libraries(test_etw_network_decode_windows PRIVATE ${EDR_PCRE2_TARGET})
  else()
    target_include_directories(test_etw_network_decode_windows PRIVATE ${EDR_PCRE2_INCLUDE_DIR})
    target_link_libraries(test_etw_network_decode_windows PRIVATE ${EDR_PCRE2_LIBRARY})
  endif()
  # Keep the verified static PCRE2 headers before OpenSSL's shared vcpkg
  # include directory, whose pcre2.h would otherwise declare DLL imports.
  target_link_libraries(test_etw_network_decode_windows PRIVATE OpenSSL::Crypto)
  edr_apply_test_warnings(test_etw_network_decode_windows)
  add_test(NAME etw_network_decode_native COMMAND test_etw_network_decode_windows)
  set_tests_properties(etw_network_decode_native PROPERTIES
    ENVIRONMENT "EDR_P0_IR_PATH=${_etw_network_rule_fixture}/p0_rule_bundle_ir_v1.json.enc;EDR_SENSOR_INTEREST_PATH=${_etw_network_rule_fixture}/sensor_interest_manifest.json")

  add_executable(test_wfas_provider_windows test_wfas_provider_windows.c)
  target_include_directories(test_wfas_provider_windows PRIVATE ${CMAKE_SOURCE_DIR}/include)
  target_link_libraries(test_wfas_provider_windows PRIVATE wevtapi)
  edr_apply_test_warnings(test_wfas_provider_windows)
  add_test(NAME wfas_provider_native COMMAND test_wfas_provider_windows)
  set_tests_properties(wfas_provider_native PROPERTIES TIMEOUT 30)

  add_executable(test_security_event_time_windows test_security_event_time_windows.c)
  target_link_libraries(test_security_event_time_windows PRIVATE wevtapi)
  edr_apply_test_warnings(test_security_event_time_windows)
  add_test(NAME security_event_time_native COMMAND test_security_event_time_windows)
  add_executable(test_security_event_time_failures_windows test_security_event_time_failures_windows.c)
  edr_apply_test_warnings(test_security_event_time_failures_windows)
  add_test(NAME security_event_time_failures COMMAND test_security_event_time_failures_windows)
endif()

add_executable(test_process_create_coalescer
  ${CMAKE_CURRENT_SOURCE_DIR}/test_process_create_coalescer.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/process_create_coalescer.c)
target_include_directories(test_process_create_coalescer PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_process_create_coalescer)
if(NOT WIN32)
  target_link_libraries(test_process_create_coalescer PRIVATE Threads::Threads)
endif()
add_test(NAME process_create_coalescer_state_machine COMMAND test_process_create_coalescer)

add_executable(test_security_event_xml
  ${CMAKE_CURRENT_SOURCE_DIR}/test_security_event_xml.c)
target_include_directories(test_security_event_xml PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_security_event_xml)
add_test(NAME security_event_xml_bounded_command_line COMMAND test_security_event_xml)

add_executable(test_cmd_actor_artifact
  ${CMAKE_CURRENT_SOURCE_DIR}/test_cmd_actor_artifact.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c)
target_include_directories(test_cmd_actor_artifact PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_cmd_actor_artifact)
if(NOT MSVC)
  target_link_libraries(test_cmd_actor_artifact PRIVATE m)
endif()
add_test(NAME cmd_actor_and_script_artifact COMMAND test_cmd_actor_artifact)

add_executable(test_file_key_lifetime ${CMAKE_CURRENT_SOURCE_DIR}/test_file_key_lifetime.c)
target_include_directories(test_file_key_lifetime PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_file_key_lifetime)
add_test(NAME file_key_lifetime COMMAND test_file_key_lifetime)

add_executable(test_file_object_binding ${CMAKE_CURRENT_SOURCE_DIR}/test_file_object_binding.c)
target_include_directories(test_file_object_binding PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_file_object_binding)
add_test(NAME file_object_binding COMMAND test_file_object_binding)

add_executable(test_kernel_file_semantics
  ${CMAKE_CURRENT_SOURCE_DIR}/test_kernel_file_semantics.c)
target_include_directories(test_kernel_file_semantics PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_kernel_file_semantics)
add_test(NAME kernel_file_semantics COMMAND test_kernel_file_semantics)

add_executable(test_windows_a44_collector_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_a44_collector_contract.c)
edr_apply_test_warnings(test_windows_a44_collector_contract)
add_test(NAME windows_a44_collector_contract COMMAND test_windows_a44_collector_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(windows_a44_collector_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

add_executable(test_attack_surface_inventory_policy
  ${CMAKE_CURRENT_SOURCE_DIR}/test_attack_surface_inventory_policy.c
  ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_inventory.c
  ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_linux.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_attack_surface_inventory_policy PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
if(WIN32)
  target_sources(test_attack_surface_inventory_policy PRIVATE
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_win_util.c)
  target_link_libraries(test_attack_surface_inventory_policy PRIVATE netapi32 advapi32 ws2_32)
endif()
edr_apply_test_warnings(test_attack_surface_inventory_policy)
add_test(NAME attack_surface_inventory_policy COMMAND test_attack_surface_inventory_policy)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(test_attack_surface_collection
    test_attack_surface_collection.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_inventory.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_linux.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_egress.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_attack_surface_collection PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  edr_apply_test_warnings(test_attack_surface_collection)
  add_test(NAME attack_surface_collection_status COMMAND test_attack_surface_collection)
  set_tests_properties(attack_surface_collection_status PROPERTIES TIMEOUT 15)
endif()

if(UNIX)
  add_executable(test_security_policy_linux
    ${CMAKE_CURRENT_SOURCE_DIR}/test_security_policy_linux.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_linux.c
    ${CMAKE_SOURCE_DIR}/src/collector/linux_btf_resolver.c
    ${CMAKE_SOURCE_DIR}/src/collector/linux_host_capabilities.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_security_policy_linux PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  edr_apply_test_warnings(test_security_policy_linux)
  add_test(NAME security_policy_linux COMMAND test_security_policy_linux)

  add_executable(test_host_profile_collect
    ${CMAKE_CURRENT_SOURCE_DIR}/test_host_profile_collect.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/host_profile_collect.c)
  target_include_directories(test_host_profile_collect PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_host_profile_collect)
  add_test(NAME host_profile_collect COMMAND test_host_profile_collect)

  add_executable(test_linux_ebpf_probe_format
    ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_ebpf_probe_format.c)
  target_include_directories(test_linux_ebpf_probe_format PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_linux_ebpf_probe_format)
  add_test(NAME linux_ebpf_probe_format COMMAND test_linux_ebpf_probe_format)

  add_executable(test_linux_host_capabilities
    ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_host_capabilities.c
    ${CMAKE_SOURCE_DIR}/src/collector/linux_btf_resolver.c
    ${CMAKE_SOURCE_DIR}/src/collector/linux_host_capabilities.c)
  target_include_directories(test_linux_host_capabilities PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_linux_host_capabilities)
  add_test(NAME linux_host_capabilities COMMAND test_linux_host_capabilities)

  add_executable(test_linux_btf_resolver
    ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_btf_resolver.c
    ${CMAKE_SOURCE_DIR}/src/collector/linux_btf_resolver.c)
  target_include_directories(test_linux_btf_resolver PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_linux_btf_resolver)
  add_test(NAME linux_btf_resolver COMMAND test_linux_btf_resolver)

  add_executable(test_linux_fanotify_writer_format
    ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_fanotify_writer_format.c)
  target_include_directories(test_linux_fanotify_writer_format PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_linux_fanotify_writer_format)
  add_test(NAME linux_fanotify_writer_format COMMAND test_linux_fanotify_writer_format)

  add_executable(test_linux_proc_net_parse
    ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_proc_net_parse.c)
  target_include_directories(test_linux_proc_net_parse PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_linux_proc_net_parse)
  add_test(NAME linux_proc_net_parse COMMAND test_linux_proc_net_parse)

  add_executable(test_credential_exposure_collect
    ${CMAKE_CURRENT_SOURCE_DIR}/test_credential_exposure_collect.c
    ${CMAKE_SOURCE_DIR}/src/attack_surface/credential_exposure_collect.c)
  target_include_directories(test_credential_exposure_collect PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_credential_exposure_collect)
  add_test(NAME credential_exposure_collect COMMAND test_credential_exposure_collect)

  add_executable(test_linux_auth_parse
    ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_auth_parse.c)
  target_include_directories(test_linux_auth_parse PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_linux_auth_parse)
  add_test(NAME linux_auth_parse COMMAND test_linux_auth_parse)
endif()

add_executable(test_control_stream_lease_contract ${CMAKE_CURRENT_SOURCE_DIR}/test_control_stream_lease_contract.c)
edr_apply_test_warnings(test_control_stream_lease_contract)
add_test(NAME control_stream_lease_contract COMMAND test_control_stream_lease_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(control_stream_lease_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

add_executable(test_mtls_upload_contract ${CMAKE_CURRENT_SOURCE_DIR}/test_mtls_upload_contract.c)
edr_apply_test_warnings(test_mtls_upload_contract)
add_test(NAME mtls_upload_transport_contract COMMAND test_mtls_upload_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(mtls_upload_transport_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

add_executable(test_http_budget ${CMAKE_CURRENT_SOURCE_DIR}/test_http_budget.c)
target_include_directories(test_http_budget PRIVATE ${CMAKE_SOURCE_DIR}/src/transport)
edr_apply_test_warnings(test_http_budget)
add_test(NAME http_telemetry_budget COMMAND test_http_budget)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(test_http_recovery_clock test_http_recovery_clock.c)
  target_include_directories(test_http_recovery_clock PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_options(test_http_recovery_clock PRIVATE -ffunction-sections -fdata-sections)
  target_link_options(test_http_recovery_clock PRIVATE -Wl,--gc-sections)
  target_link_libraries(test_http_recovery_clock PRIVATE Threads::Threads)
  edr_apply_test_warnings(test_http_recovery_clock)
  add_test(NAME http_recovery_clock COMMAND test_http_recovery_clock)
endif()

add_executable(test_socket_connect ${CMAKE_CURRENT_SOURCE_DIR}/test_socket_connect.c)
target_include_directories(test_socket_connect PRIVATE ${CMAKE_SOURCE_DIR}/src/transport)
if(WIN32)
  target_link_libraries(test_socket_connect PRIVATE ws2_32)
endif()
edr_apply_test_warnings(test_socket_connect)
add_test(NAME socket_connect_timeout_contract COMMAND test_socket_connect)
set_tests_properties(socket_connect_timeout_contract PROPERTIES TIMEOUT 20)

add_executable(test_yara_delivery_contract ${CMAKE_CURRENT_SOURCE_DIR}/test_yara_delivery_contract.c)
edr_apply_test_warnings(test_yara_delivery_contract)
add_test(NAME yara_delivery_contract COMMAND test_yara_delivery_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(yara_delivery_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

add_executable(test_windows_headless_runtime_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_headless_runtime_contract.c)
edr_apply_test_warnings(test_windows_headless_runtime_contract)
add_test(NAME windows_headless_runtime_contract COMMAND test_windows_headless_runtime_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(windows_headless_runtime_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

if(WIN32)
  add_test(NAME windows_install_compatibility_behavior
    COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass -File
      ${CMAKE_SOURCE_DIR}/tests/test_windows_install_compatibility.ps1
      -RepositoryRoot ${CMAKE_SOURCE_DIR}
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  # Four bounded TLS clients/servers plus real RSA CSR/certreq and rollback.
  set_tests_properties(windows_install_compatibility_behavior PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE)
  add_executable(test_windows_task_exit_fixture ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_task_exit_fixture.c)
  add_test(NAME windows_task_exit_behavior
    COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass -File
      ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_task_exit.ps1
      -RepositoryRoot ${CMAKE_SOURCE_DIR} -Fixture $<TARGET_FILE:test_windows_task_exit_fixture>)
  set_tests_properties(windows_task_exit_behavior PROPERTIES TIMEOUT 60)
  add_test(NAME windows_task_trace_environment
    COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass -File
      ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_task_trace_environment.ps1
      -RepositoryRoot ${CMAKE_SOURCE_DIR})
  set_tests_properties(windows_task_trace_environment PROPERTIES TIMEOUT 30)
endif()

if(WIN32)
  add_executable(test_windows_native_manifest
    ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_native_manifest.c
    ${CMAKE_SOURCE_DIR}/src/platform/windows_native_manifest.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_windows_native_manifest PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_link_libraries(test_windows_native_manifest PRIVATE advapi32)
  edr_apply_test_warnings(test_windows_native_manifest)
  add_test(NAME windows_native_manifest_behavior COMMAND test_windows_native_manifest
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  set_tests_properties(windows_native_manifest_behavior PROPERTIES TIMEOUT 60)

  # The production uninstall.exe has no test-only command-line modes. This
  # executable includes the same native implementation and owns the Windows
  # handoff, inheritance, safe-delete, and self-unlink behavior checks.
  add_executable(test_windows_native_uninstall
    ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_native_uninstall.c
    ${CMAKE_CURRENT_SOURCE_DIR}/test_native_service_remove.c
    ${CMAKE_SOURCE_DIR}/src/platform/windows_spawn_lock.c
    ${CMAKE_SOURCE_DIR}/src/platform/windows_handoff.c
    ${CMAKE_SOURCE_DIR}/src/platform/windows_spawn.c
    ${CMAKE_SOURCE_DIR}/src/platform/windows_native_manifest.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_compile_definitions(test_windows_native_uninstall PRIVATE UNICODE _UNICODE _CRT_SECURE_NO_WARNINGS)
  target_include_directories(test_windows_native_uninstall PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_link_libraries(test_windows_native_uninstall PRIVATE
    edr_egress_policy shell32 user32 advapi32 rpcrt4 crypt32 ncrypt winhttp ole32 oleaut32 taskschd onecore)
  edr_apply_test_warnings(test_windows_native_uninstall)
  add_test(NAME windows_native_uninstall_behavior COMMAND test_windows_native_uninstall
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  set_tests_properties(windows_native_uninstall_behavior PROPERTIES TIMEOUT 120)
endif()

add_executable(test_remote_config_status_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_remote_config_status_contract.c)
edr_apply_test_warnings(test_remote_config_status_contract)
add_test(NAME remote_config_status_contract COMMAND test_remote_config_status_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(remote_config_status_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

add_executable(test_event_bus_mpmc_stress
  ${CMAKE_CURRENT_SOURCE_DIR}/test_event_bus_mpmc_stress.c
  ${CMAKE_SOURCE_DIR}/src/core/event_bus.c)
target_include_directories(test_event_bus_mpmc_stress PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(test_event_bus_mpmc_stress PRIVATE EDR_EVENT_BUS_TESTING=1)
if(UNIX AND NOT WIN32)
  target_link_libraries(test_event_bus_mpmc_stress PRIVATE Threads::Threads)
endif()
edr_apply_test_warnings(test_event_bus_mpmc_stress)
add_test(NAME event_bus_wait_and_mpmc COMMAND test_event_bus_mpmc_stress 100 4 128
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(event_bus_wait_and_mpmc PROPERTIES TIMEOUT 90)

function(edr_absolutize_sources output_var)
  set(_edr_abs_sources)
  foreach(_edr_source ${ARGN})
    if(IS_ABSOLUTE "${_edr_source}")
      list(APPEND _edr_abs_sources "${_edr_source}")
    else()
      list(APPEND _edr_abs_sources "${CMAKE_SOURCE_DIR}/${_edr_source}")
    endif()
  endforeach()
  set(${output_var} "${_edr_abs_sources}" PARENT_SCOPE)
endfunction()

add_executable(test_ave_fp ${CMAKE_CURRENT_SOURCE_DIR}/test_ave_fp.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_engine.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_ave_fp PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/ave)
set(_edr_test_ave_sdk_sources
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_sdk.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_suppression.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_rules_meta.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_behavior_pipeline.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_behavior_features.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_cross_engine_parse.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_cross_engine_feed.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_lf_mpmc.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_db_update.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_engine.c
  ${CMAKE_SOURCE_DIR}/src/core/edr_log.c
  ${CMAKE_SOURCE_DIR}/src/config/config.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/tomlc99/toml.c
)

add_executable(test_full_installer_readiness
  ${CMAKE_CURRENT_SOURCE_DIR}/test_full_installer_readiness.c
  ${CMAKE_SOURCE_DIR}/src/command/full_installer_readiness.c
  ${CMAKE_SOURCE_DIR}/src/command/agent_update_manifest.c
)
target_include_directories(test_full_installer_readiness PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME full_installer_readiness_core COMMAND test_full_installer_readiness)

add_executable(generate_agent_update_manifest
  ${CMAKE_CURRENT_SOURCE_DIR}/generate_agent_update_manifest.c
  ${CMAKE_SOURCE_DIR}/src/command/agent_update_command.c
  ${CMAKE_SOURCE_DIR}/src/command/agent_update_event.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/command/command_contract.c
  ${CMAKE_SOURCE_DIR}/src/command/command_registry.c
  ${CMAKE_SOURCE_DIR}/src/command/agent_update_manifest.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(generate_agent_update_manifest PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(generate_agent_update_manifest PRIVATE edr_egress_policy)
if(NOT WIN32)
  target_compile_definitions(generate_agent_update_manifest PRIVATE EDR_OS_POSIX=1)
endif()
edr_apply_test_warnings(generate_agent_update_manifest)
add_test(NAME agent_update_manifest_fixture_check COMMAND generate_agent_update_manifest
  --check ${CMAKE_SOURCE_DIR}/tests/testdata/agent_update_v1_manifest_fixture.json)

add_executable(test_full_installer_windows_identity
  ${CMAKE_CURRENT_SOURCE_DIR}/test_full_installer_windows_identity.c
  ${CMAKE_SOURCE_DIR}/src/command/full_installer_windows_identity.c
)
target_include_directories(test_full_installer_windows_identity PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME full_installer_windows_identity_contract COMMAND test_full_installer_windows_identity)

add_executable(test_full_installer_windows_adapter
  ${CMAKE_CURRENT_SOURCE_DIR}/test_full_installer_windows_adapter.c
  ${CMAKE_SOURCE_DIR}/src/command/full_installer_readiness.c
  ${CMAKE_SOURCE_DIR}/src/command/full_installer_windows_identity.c)
target_include_directories(test_full_installer_windows_adapter PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_full_installer_windows_adapter)
if(WIN32)
  add_test(NAME full_installer_windows_adapter_snapshot COMMAND test_full_installer_windows_adapter)
else()
  set_target_properties(test_full_installer_windows_adapter PROPERTIES EXCLUDE_FROM_ALL TRUE)
endif()
# 与 `edr_agent` 一致：`ave_behavior_pipeline` → `edr_behavior_alert_emit_to_batch` 的依赖链
set(_edr_test_behavior_emit_sources
  ${CMAKE_CURRENT_SOURCE_DIR}/stub_command_fact_resolver.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_source_only_contract.c
  ${CMAKE_SOURCE_DIR}/src/serialize/alert_governor.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_alert_emit.c
  ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/proto/edr/v1/event.pb.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_common.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_decode.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c
  ${CMAKE_SOURCE_DIR}/src/transport/event_batch.c
  ${CMAKE_SOURCE_DIR}/src/transport/report_events_ack.c
  ${CMAKE_SOURCE_DIR}/src/transport/health_upload.c
  ${CMAKE_SOURCE_DIR}/src/transport/ingest_http.c
  ${CMAKE_SOURCE_DIR}/src/transport/command_result_json.c
  ${CMAKE_SOURCE_DIR}/src/transport/request_signing.c
  ${CMAKE_SOURCE_DIR}/src/transport/http_retry.c
  ${CMAKE_SOURCE_DIR}/src/transport/http_backoff.c
  ${CMAKE_SOURCE_DIR}/src/transport/tuf_verify.c
  ${CMAKE_SOURCE_DIR}/src/transport/spki_pinning.c
  ${CMAKE_SOURCE_DIR}/src/transport/proxy_discovery.c
  ${CMAKE_SOURCE_DIR}/src/transport/transport_v2.c
  ${CMAKE_SOURCE_DIR}/src/transport/transport_stub.c
  ${CMAKE_SOURCE_DIR}/src/core/time_util.c
  ${CMAKE_SOURCE_DIR}/src/storage/queue_sqlite.c
  ${CMAKE_CURRENT_SOURCE_DIR}/stub_agent_runtime_hooks.c
  ${CMAKE_CURRENT_SOURCE_DIR}/stub_preprocess_agent_ids.c
)
add_library(edr_ave_test_common INTERFACE)
target_link_libraries(edr_ave_test_common INTERFACE edr_egress_policy edr_validation_trace)
target_include_directories(edr_ave_test_common INTERFACE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src/ave
  ${CMAKE_SOURCE_DIR}/third_party/tomlc99
  ${CMAKE_SOURCE_DIR}/third_party/nanopb
  ${CMAKE_SOURCE_DIR}/third_party/cjson
  ${CMAKE_SOURCE_DIR}/src/proto
)
target_compile_definitions(edr_ave_test_common INTERFACE EDR_HAVE_NANOPB=1 PB_FIELD_32BIT=1)
target_link_libraries(edr_ave_test_common INTERFACE Threads::Threads)
if(SQLite3_FOUND)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(edr_ave_test_common INTERFACE SQLite3::SQLite3)
  else()
    target_link_libraries(edr_ave_test_common INTERFACE SQLite::SQLite3)
  endif()
  target_compile_definitions(edr_ave_test_common INTERFACE EDR_HAVE_SQLITE=1)
endif()
if(WIN32)
  target_compile_definitions(edr_ave_test_common INTERFACE EDR_OS_WINDOWS=1)
  target_link_libraries(edr_ave_test_common INTERFACE advapi32 ws2_32 crypt32 wintrust winhttp ncrypt secur32)
else()
  target_compile_definitions(edr_ave_test_common INTERFACE EDR_OS_POSIX=1)
  if(UNIX)
    target_link_libraries(edr_ave_test_common INTERFACE m)
  endif()
endif()

target_link_libraries(test_ave_fp PRIVATE edr_ave_test_common)

add_executable(test_behavior_record_alert_proto
  ${CMAKE_CURRENT_SOURCE_DIR}/test_behavior_record_alert_proto.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto_c.c
  ${CMAKE_SOURCE_DIR}/src/proto/edr/v1/event.pb.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_common.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_decode.c)
target_link_libraries(test_behavior_record_alert_proto PRIVATE edr_ave_test_common)
edr_apply_test_warnings(test_behavior_record_alert_proto)
add_test(NAME behavior_record_alert_proto_contract COMMAND test_behavior_record_alert_proto)

add_executable(test_behavior_record_alert_emit
  ${CMAKE_CURRENT_SOURCE_DIR}/stub_command_fact_resolver.c
  ${CMAKE_CURRENT_SOURCE_DIR}/test_behavior_record_alert_emit.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_source_only_contract.c
  ${CMAKE_SOURCE_DIR}/src/serialize/alert_governor.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_alert_emit.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/proto/edr/v1/event.pb.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_common.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_decode.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_behavior_record_alert_emit PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(test_behavior_record_alert_emit PRIVATE edr_ave_test_common)
edr_apply_test_warnings(test_behavior_record_alert_emit)
add_test(NAME behavior_record_alert_emit_contract COMMAND test_behavior_record_alert_emit)

# Real exact-cache enrichment, codec/gate and private queue. External policy,
# batch and storage ports are isolated in the fixture; it sends no HTTP.
set(_edr_ave_parent_sources
  test_ave_parent_integrity.c stub_command_fact_resolver.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_lf_mpmc.c
  ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_source_only_contract.c
  ${CMAKE_SOURCE_DIR}/src/serialize/alert_governor.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/proto/edr/v1/event.pb.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_common.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_decode.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
add_executable(test_ave_parent_integrity ${_edr_ave_parent_sources})
target_link_libraries(test_ave_parent_integrity PRIVATE edr_ave_test_common)
edr_apply_test_warnings(test_ave_parent_integrity)
add_test(NAME ave_parent_integrity COMMAND test_ave_parent_integrity)
if(NOT WIN32)
  add_executable(test_ave_parent_integrity_mutex ${_edr_ave_parent_sources})
  target_compile_definitions(test_ave_parent_integrity_mutex PRIVATE __STDC_NO_ATOMICS__=1)
  target_link_libraries(test_ave_parent_integrity_mutex PRIVATE edr_ave_test_common)
  edr_apply_test_warnings(test_ave_parent_integrity_mutex)
  add_test(NAME ave_parent_integrity_mutex COMMAND test_ave_parent_integrity_mutex)
endif()

if(EDR_PCRE2_AVAILABLE)
  # This test emits durable wire bytes carrying the authenticated published IR
  # binding.  The explicit Debug stub has no matcher and cannot prove that
  # authority; registering a guaranteed-red test would falsely imply that the
  # stub can exercise a production P0 contract.
  # These two tests use the same authenticated direct-emission variant.
  # Keep the assertion-enabled objects separate from the production Agent.
  add_library(edr_test_p0_direct_common OBJECT
    ${CMAKE_CURRENT_SOURCE_DIR}/stub_command_fact_resolver.c
    ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_source_only_contract.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_direct_emit.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_deferred_snapshot.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c
    ${EDR_P0_RULE_IR_IMPLEMENTATION_SOURCE}
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_match.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/encrypt_p0_rules.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c
    ${CMAKE_SOURCE_DIR}/src/detection/policy_enforcement.c
    ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
    ${CMAKE_SOURCE_DIR}/src/serialize/alert_governor.c
    ${CMAKE_SOURCE_DIR}/src/serialize/behavior_alert_emit.c
    ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/src/proto/edr/v1/event.pb.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c
    ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_common.c
    ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
    ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_decode.c)
  target_include_directories(edr_test_p0_direct_common PUBLIC
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(edr_test_p0_direct_common PUBLIC EDR_P0_DIRECT_EMIT_TESTING=1)
  # Select the verified static header before SQLite's shared vcpkg include
  # directory. vcpkg's dynamic pcre2.h hardcodes the static check to 0, so
  # PCRE2_STATIC alone cannot prevent dllimport declarations from that header.
  target_link_libraries(edr_test_p0_direct_common PUBLIC
    ${EDR_PCRE2_TARGET} edr_ave_test_common Threads::Threads)
  edr_apply_test_warnings(edr_test_p0_direct_common)
  add_executable(test_p0_source_only_durable_contract
    ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_source_only_durable_contract.c)
  target_link_libraries(test_p0_source_only_durable_contract PRIVATE edr_test_p0_direct_common)
  edr_apply_test_warnings(test_p0_source_only_durable_contract)
  add_test(NAME p0_source_only_durable_contract COMMAND test_p0_source_only_durable_contract)
  set_tests_properties(p0_source_only_durable_contract PROPERTIES
    ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc")
  add_executable(test_p0_observation_semantics
    ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_observation_semantics.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/telemetry_admission.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c)
  target_link_libraries(test_p0_observation_semantics PRIVATE edr_test_p0_direct_common)
  edr_apply_test_warnings(test_p0_observation_semantics)
  add_test(NAME p0_observation_semantics COMMAND test_p0_observation_semantics)
  set_tests_properties(p0_observation_semantics PROPERTIES
    ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc")
else()
  message(STATUS
    "P0 source-only durable fixture: not registered because the non-production "
    "PCRE2 stub cannot verify published IR authority")
endif()

if(SQLite3_FOUND)
  add_executable(test_storage_queue_sqlite
    ${CMAKE_CURRENT_SOURCE_DIR}/test_storage_queue_sqlite.c
    ${CMAKE_SOURCE_DIR}/src/storage/queue_sqlite.c
    ${CMAKE_SOURCE_DIR}/src/storage/storage_reservation.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/src/core/time_util.c)
  target_sources(test_storage_queue_sqlite PRIVATE
    ${CMAKE_SOURCE_DIR}/src/transport/report_events_ack.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_storage_queue_sqlite PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_storage_queue_sqlite PRIVATE EDR_HAVE_SQLITE=1 EDR_STORAGE_QUEUE_TESTING=1)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(test_storage_queue_sqlite PRIVATE SQLite3::SQLite3 Threads::Threads)
  else()
    target_link_libraries(test_storage_queue_sqlite PRIVATE SQLite::SQLite3 Threads::Threads)
  endif()
  edr_apply_test_warnings(test_storage_queue_sqlite)
  add_test(NAME storage_queue_sqlite_contract COMMAND test_storage_queue_sqlite)
  # Relative per-process database files work on Windows too; /tmp is POSIX-only.
  set_tests_properties(storage_queue_sqlite_contract PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
endif()

add_executable(test_ave_sdk ${CMAKE_CURRENT_SOURCE_DIR}/test_ave_sdk.c ${_edr_test_ave_sdk_sources} ${_edr_test_behavior_emit_sources})
target_link_libraries(test_ave_sdk PRIVATE edr_ave_test_common)
edr_apply_test_warnings(test_ave_sdk)
if(WIN32)
  target_sources(test_ave_sdk PRIVATE ${CMAKE_SOURCE_DIR}/src/attack_surface/listen_table_win.c)
  target_sources(test_ave_sdk PRIVATE ${CMAKE_SOURCE_DIR}/src/ave/ave_sign_whitelist_win.c)
else()
  target_sources(test_ave_sdk PRIVATE ${CMAKE_SOURCE_DIR}/src/ave/ave_sign_whitelist_stub.c)
endif()

add_executable(test_ave_suppression ${CMAKE_CURRENT_SOURCE_DIR}/test_ave_suppression.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_suppression.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_rules_meta.c
)
target_link_libraries(test_ave_suppression PRIVATE edr_ave_test_common)

add_executable(test_detection_decision ${CMAKE_CURRENT_SOURCE_DIR}/test_detection_decision.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c)
target_include_directories(test_detection_decision PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_detection_decision)
add_test(NAME detection_decision_combo COMMAND test_detection_decision WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_detection_regression ${CMAKE_CURRENT_SOURCE_DIR}/test_detection_regression.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c)
target_include_directories(test_detection_regression PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_detection_regression)
add_test(NAME detection_regression_scenarios COMMAND test_detection_regression WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_detection_profile_trigger
  ${CMAKE_CURRENT_SOURCE_DIR}/test_detection_profile_trigger.c
  ${CMAKE_SOURCE_DIR}/src/detection/detection_profile.c
  ${CMAKE_SOURCE_DIR}/src/detection/detection_trigger.c)
target_include_directories(test_detection_profile_trigger PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_detection_profile_trigger)
add_test(NAME detection_profile_and_trigger_modes COMMAND test_detection_profile_trigger
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_webshell_semantic ${CMAKE_CURRENT_SOURCE_DIR}/test_webshell_semantic.c ${CMAKE_SOURCE_DIR}/src/webshell_detector/webshell_semantic.c)
target_include_directories(test_webshell_semantic PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_webshell_semantic)
add_test(NAME webshell_semantic_rules COMMAND test_webshell_semantic WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_detection_sensor_bridge ${CMAKE_CURRENT_SOURCE_DIR}/test_detection_sensor_bridge.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c)
target_include_directories(test_detection_sensor_bridge PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_detection_sensor_bridge)
if(NOT MSVC)
  target_link_libraries(test_detection_sensor_bridge PRIVATE m)
endif()
add_test(NAME detection_sensor_bridge COMMAND test_detection_sensor_bridge WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND EDR_WITH_LINUX_COLLECTOR)
  add_executable(test_linux_syscall_evidence
    ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_syscall_evidence.c
    ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
    ${CMAKE_SOURCE_DIR}/src/collector/linux_audit_process.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
    ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_linux_syscall_evidence PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_options(test_linux_syscall_evidence PRIVATE -ffunction-sections -fdata-sections)
  target_link_options(test_linux_syscall_evidence PRIVATE -Wl,--gc-sections)
  target_include_directories(test_linux_syscall_evidence PRIVATE ${EDR_AUPARSE_INCLUDE})
  target_compile_definitions(test_linux_syscall_evidence PRIVATE EDR_HAVE_NANOPB=1)
  target_link_libraries(test_linux_syscall_evidence PRIVATE Threads::Threads m
    edr_egress_policy edr_validation_trace
    ${EDR_AUPARSE_ARCHIVE} ${EDR_AUDIT_ARCHIVE} ${EDR_CAPNG_ARCHIVE})
  edr_apply_test_warnings(test_linux_syscall_evidence)
  add_test(NAME linux_syscall_evidence COMMAND test_linux_syscall_evidence)
endif()

foreach(target test_detection_decision test_detection_regression test_detection_sensor_bridge)
  target_sources(${target} PRIVATE
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c
    ${CMAKE_SOURCE_DIR}/src/detection/loldrivers_db.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
  target_include_directories(${target} PRIVATE ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_link_libraries(${target} PRIVATE Threads::Threads)
endforeach()
target_sources(test_detection_sensor_bridge PRIVATE
  ${CMAKE_SOURCE_DIR}/src/detection/managed_ransom_bait.c
  ${CMAKE_SOURCE_DIR}/src/forensic/forensic_path.c
  ${CMAKE_SOURCE_DIR}/src/response/smb_containment.c
  ${CMAKE_SOURCE_DIR}/src/detection/outbound_exfil_tracker.c)

if(EDR_PCRE2_AVAILABLE)
  add_executable(test_p0_candidate_replay
    ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_candidate_replay.c
    ${EDR_P0_RULE_IR_IMPLEMENTATION_SOURCE}
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/encrypt_p0_rules.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_p0_candidate_replay PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  if(EDR_PCRE2_TARGET)
    target_link_libraries(test_p0_candidate_replay PRIVATE ${EDR_PCRE2_TARGET})
  else()
    target_include_directories(test_p0_candidate_replay PRIVATE ${EDR_PCRE2_INCLUDE_DIR})
    target_link_libraries(test_p0_candidate_replay PRIVATE ${EDR_PCRE2_LIBRARY})
  endif()
  target_link_libraries(test_p0_candidate_replay PRIVATE Threads::Threads)
  edr_apply_test_warnings(test_p0_candidate_replay)
  set(_edr_windows_rule_audit_native_args)
  if(WIN32)
    list(APPEND _edr_windows_rule_audit_native_args --native-windows)
  endif()
  add_test(NAME windows_rule_semantic_audit
    COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_SOURCE_DIR}/scripts/verify_windows_rule_audit.py
      --replay $<TARGET_FILE:test_p0_candidate_replay>
      --bundle ${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json
      --output ${CMAKE_BINARY_DIR}/windows-rule-audit-result.json
      ${_edr_windows_rule_audit_native_args}
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  set_tests_properties(windows_rule_semantic_audit PROPERTIES TIMEOUT 180)

  add_executable(test_p0_rule_ir_record_golden
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_ir_record_golden_test.c
    ${EDR_P0_RULE_IR_IMPLEMENTATION_SOURCE}
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/encrypt_p0_rules.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_p0_rule_ir_record_golden PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/third_party/cjson)
  if(EDR_PCRE2_TARGET)
    target_link_libraries(test_p0_rule_ir_record_golden PRIVATE ${EDR_PCRE2_TARGET})
  else()
    target_include_directories(test_p0_rule_ir_record_golden PRIVATE ${EDR_PCRE2_INCLUDE_DIR})
    target_link_libraries(test_p0_rule_ir_record_golden PRIVATE ${EDR_PCRE2_LIBRARY})
  endif()
  target_link_libraries(test_p0_rule_ir_record_golden PRIVATE Threads::Threads)
  edr_apply_test_warnings(test_p0_rule_ir_record_golden)
  add_test(NAME p0_rule_ir_record_golden COMMAND test_p0_rule_ir_record_golden WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  set_tests_properties(p0_rule_ir_record_golden PROPERTIES
    ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc")

  get_target_property(_process_command_ir_sources test_p0_rule_ir_record_golden SOURCES)
  list(REMOVE_ITEM _process_command_ir_sources ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_ir_record_golden_test.c)
  add_executable(test_process_command_admission test_process_command_admission.c
    ${_process_command_ir_sources} ${CMAKE_SOURCE_DIR}/src/preprocess/process_create_coalescer.c)
  target_include_directories(test_process_command_admission PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_process_command_admission PRIVATE EDR_P0_RULE_IR_TESTING=1)
  if(EDR_PCRE2_TARGET)
    target_link_libraries(test_process_command_admission PRIVATE ${EDR_PCRE2_TARGET})
  else()
    target_include_directories(test_process_command_admission PRIVATE ${EDR_PCRE2_INCLUDE_DIR})
    target_link_libraries(test_process_command_admission PRIVATE ${EDR_PCRE2_LIBRARY})
  endif()
  if(NOT WIN32)
    target_link_libraries(test_process_command_admission PRIVATE Threads::Threads)
  endif()
  edr_apply_test_warnings(test_process_command_admission)
  add_test(NAME process_command_admission COMMAND test_process_command_admission)
  set_tests_properties(process_command_admission PROPERTIES
    ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc"
    TIMEOUT 60)

  add_executable(test_p0_rule_ir_exclusions
    ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_rule_ir_exclusions.c
    ${EDR_P0_RULE_IR_IMPLEMENTATION_SOURCE}
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/encrypt_p0_rules.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_p0_rule_ir_exclusions PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  if(EDR_PCRE2_TARGET)
    target_link_libraries(test_p0_rule_ir_exclusions PRIVATE ${EDR_PCRE2_TARGET})
  else()
    target_include_directories(test_p0_rule_ir_exclusions PRIVATE ${EDR_PCRE2_INCLUDE_DIR})
    target_link_libraries(test_p0_rule_ir_exclusions PRIVATE ${EDR_PCRE2_LIBRARY})
  endif()
  target_link_libraries(test_p0_rule_ir_exclusions PRIVATE Threads::Threads)
  edr_apply_test_warnings(test_p0_rule_ir_exclusions)
  add_test(NAME p0_rule_ir_exclusions COMMAND test_p0_rule_ir_exclusions
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

  if(NOT WIN32)
    add_executable(test_p0_rule_ir_snapshot
      ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_rule_ir_snapshot.c
      ${EDR_P0_RULE_IR_IMPLEMENTATION_SOURCE}
      ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
      ${CMAKE_SOURCE_DIR}/src/preprocess/encrypt_p0_rules.c
      ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c
      ${CMAKE_SOURCE_DIR}/src/command/sha256.c
      ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
    target_include_directories(test_p0_rule_ir_snapshot PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
    target_compile_definitions(test_p0_rule_ir_snapshot PRIVATE EDR_P0_RULE_IR_TESTING=1)
    if(EDR_PCRE2_TARGET)
      target_link_libraries(test_p0_rule_ir_snapshot PRIVATE ${EDR_PCRE2_TARGET} Threads::Threads)
    else()
      target_include_directories(test_p0_rule_ir_snapshot PRIVATE ${EDR_PCRE2_INCLUDE_DIR})
      target_link_libraries(test_p0_rule_ir_snapshot PRIVATE ${EDR_PCRE2_LIBRARY} Threads::Threads)
    endif()
    edr_apply_test_warnings(test_p0_rule_ir_snapshot)
    add_test(NAME p0_rule_ir_snapshot COMMAND test_p0_rule_ir_snapshot WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    set_tests_properties(p0_rule_ir_snapshot PROPERTIES
      ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json")

    if(EDR_WITH_P0_RULES_OPENSSL AND OpenSSL_FOUND)
      add_executable(test_p0_rule_ir_envelope_boundary
        ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_rule_ir_envelope_boundary.c
        ${EDR_P0_RULE_IR_IMPLEMENTATION_SOURCE}
        ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
        ${CMAKE_SOURCE_DIR}/src/preprocess/encrypt_p0_rules.c
        ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c
        ${CMAKE_SOURCE_DIR}/src/command/sha256.c
        ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
      target_include_directories(test_p0_rule_ir_envelope_boundary PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
      target_compile_definitions(test_p0_rule_ir_envelope_boundary PRIVATE
        EDR_P0_ENCRYPT_TESTING=1 EDR_HAVE_OPENSSL_FL=1)
      if(EDR_PCRE2_TARGET)
        target_link_libraries(test_p0_rule_ir_envelope_boundary PRIVATE
          ${EDR_PCRE2_TARGET} OpenSSL::Crypto)
      else()
        target_include_directories(test_p0_rule_ir_envelope_boundary PRIVATE ${EDR_PCRE2_INCLUDE_DIR})
        target_link_libraries(test_p0_rule_ir_envelope_boundary PRIVATE
          ${EDR_PCRE2_LIBRARY} OpenSSL::Crypto)
      endif()
      target_link_libraries(test_p0_rule_ir_envelope_boundary PRIVATE Threads::Threads)
      edr_apply_test_warnings(test_p0_rule_ir_envelope_boundary)
      add_test(NAME p0_rule_ir_envelope_boundary COMMAND test_p0_rule_ir_envelope_boundary
        WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
      get_target_property(_runtime_delivery_sources test_p0_rule_ir_envelope_boundary SOURCES)
      list(REMOVE_ITEM _runtime_delivery_sources ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_rule_ir_envelope_boundary.c)
      add_executable(test_p0_runtime_delivery test_p0_runtime_delivery.c ${_runtime_delivery_sources})
      target_include_directories(test_p0_runtime_delivery PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
      target_compile_definitions(test_p0_runtime_delivery PRIVATE EDR_P0_ENCRYPT_TESTING=1 EDR_HAVE_OPENSSL_FL=1)
      if(EDR_PCRE2_TARGET)
        target_link_libraries(test_p0_runtime_delivery PRIVATE ${EDR_PCRE2_TARGET} OpenSSL::Crypto Threads::Threads)
      else()
        target_include_directories(test_p0_runtime_delivery PRIVATE ${EDR_PCRE2_INCLUDE_DIR})
        target_link_libraries(test_p0_runtime_delivery PRIVATE ${EDR_PCRE2_LIBRARY} OpenSSL::Crypto Threads::Threads)
      endif()
      edr_apply_test_warnings(test_p0_runtime_delivery)
      add_test(NAME p0_runtime_delivery COMMAND test_p0_runtime_delivery WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

    endif()
  endif()

  add_executable(test_p0_validation_matrix
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_validation_matrix_test.c
    ${EDR_P0_RULE_IR_IMPLEMENTATION_SOURCE}
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/adaptive_collection.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/sensor_interest.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/encrypt_p0_rules.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_p0_validation_matrix PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_p0_validation_matrix PRIVATE EDR_SENSOR_INTEREST_TESTING=1)
  if(EDR_P0_TEST_MATRIX_SHA256)
    file(SHA256 "${EDR_P0_TEST_CONFIG_DIR}/p0_validation_matrix_data.inc" _p0_matrix_sha256)
    if(NOT _p0_matrix_sha256 STREQUAL EDR_P0_TEST_MATRIX_SHA256)
      message(FATAL_ERROR "Private P0 replay matrix digest changed before compilation")
    endif()
    configure_file("${EDR_P0_TEST_CONFIG_DIR}/p0_validation_matrix_data.inc"
      "${CMAKE_CURRENT_BINARY_DIR}/p0_validation_matrix_frozen.inc" COPYONLY)
    target_include_directories(test_p0_validation_matrix PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_compile_definitions(test_p0_validation_matrix PRIVATE
      EDR_P0_TEST_MATRIX_SHA256="${EDR_P0_TEST_MATRIX_SHA256}")
  endif()
  if(EDR_PCRE2_TARGET)
    target_link_libraries(test_p0_validation_matrix PRIVATE ${EDR_PCRE2_TARGET})
  else()
    target_include_directories(test_p0_validation_matrix PRIVATE ${EDR_PCRE2_INCLUDE_DIR})
    target_link_libraries(test_p0_validation_matrix PRIVATE ${EDR_PCRE2_LIBRARY})
  endif()
  target_link_libraries(test_p0_validation_matrix PRIVATE Threads::Threads)
  edr_apply_test_warnings(test_p0_validation_matrix)
  add_test(NAME p0_validation_matrix COMMAND test_p0_validation_matrix WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  set_tests_properties(p0_validation_matrix PROPERTIES
    ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc;EDR_SENSOR_INTEREST_PATH=${EDR_P0_TEST_CONFIG_DIR}/sensor_interest_manifest.json")
endif()

add_executable(test_windows_event_policy ${CMAKE_CURRENT_SOURCE_DIR}/test_windows_event_policy.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c)
target_include_directories(test_windows_event_policy PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_windows_event_policy PRIVATE Threads::Threads)
edr_apply_test_warnings(test_windows_event_policy)
add_test(NAME windows_event_policy COMMAND test_windows_event_policy WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_evidence_heavy_hitter ${CMAKE_CURRENT_SOURCE_DIR}/test_evidence_heavy_hitter.c)
target_include_directories(test_evidence_heavy_hitter PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_evidence_heavy_hitter PRIVATE Threads::Threads)
edr_apply_test_warnings(test_evidence_heavy_hitter)
add_test(NAME evidence_heavy_hitter COMMAND test_evidence_heavy_hitter WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_adaptive_retention ${CMAKE_CURRENT_SOURCE_DIR}/test_adaptive_retention.c)
target_include_directories(test_adaptive_retention PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_adaptive_retention PRIVATE Threads::Threads)
edr_apply_test_warnings(test_adaptive_retention)
add_test(NAME adaptive_retention COMMAND test_adaptive_retention WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_health_cadence ${CMAKE_CURRENT_SOURCE_DIR}/test_health_cadence.c)
target_include_directories(test_health_cadence PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/core)
edr_apply_test_warnings(test_health_cadence)
add_test(NAME health_cadence COMMAND test_health_cadence WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

if(SQLite3_FOUND)
  add_executable(test_adaptive_retention_replay ${CMAKE_CURRENT_SOURCE_DIR}/test_adaptive_retention_replay.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
    ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
    ${CMAKE_SOURCE_DIR}/src/storage/local_evidence_cache.c
    ${CMAKE_SOURCE_DIR}/src/storage/queue_sqlite.c
    ${CMAKE_SOURCE_DIR}/src/transport/report_events_ack.c
    ${CMAKE_SOURCE_DIR}/src/storage/evidence_context_store.c
    ${CMAKE_SOURCE_DIR}/src/storage/evidence_cache_migration.c
    ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_match.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_ir_stub.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
    ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_adaptive_retention_replay PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(test_adaptive_retention_replay PRIVATE SQLite3::SQLite3)
  else()
    target_link_libraries(test_adaptive_retention_replay PRIVATE SQLite::SQLite3)
  endif()
  target_compile_definitions(test_adaptive_retention_replay PRIVATE
    EDR_HAVE_SQLITE=1 EDR_LOCAL_EVIDENCE_CACHE_TESTING=1 EDR_HAVE_NANOPB=1)
  if(UNIX)
    target_link_libraries(test_adaptive_retention_replay PRIVATE Threads::Threads)
  endif()
  if(NOT MSVC)
    target_link_libraries(test_adaptive_retention_replay PRIVATE m)
  endif()
  target_link_libraries(test_adaptive_retention_replay PRIVATE edr_egress_policy edr_validation_trace)
  edr_apply_test_warnings(test_adaptive_retention_replay)
  add_test(NAME adaptive_retention_replay COMMAND test_adaptive_retention_replay WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

  add_executable(test_owner_manifest_zstd_replay ${CMAKE_CURRENT_SOURCE_DIR}/test_owner_manifest_zstd_replay.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
    ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
    ${CMAKE_SOURCE_DIR}/src/storage/local_evidence_cache.c
    ${CMAKE_SOURCE_DIR}/src/storage/queue_sqlite.c
    ${CMAKE_SOURCE_DIR}/src/transport/report_events_ack.c
    ${CMAKE_SOURCE_DIR}/src/storage/evidence_context_store.c
    ${CMAKE_SOURCE_DIR}/src/storage/evidence_cache_migration.c
    ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_match.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_ir_stub.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
    ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_owner_manifest_zstd_replay PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(test_owner_manifest_zstd_replay PRIVATE SQLite3::SQLite3)
  else()
    target_link_libraries(test_owner_manifest_zstd_replay PRIVATE SQLite::SQLite3)
  endif()
  target_compile_definitions(test_owner_manifest_zstd_replay PRIVATE
    EDR_HAVE_SQLITE=1 EDR_LOCAL_EVIDENCE_CACHE_TESTING=1 EDR_HAVE_NANOPB=1)
  if(EDR_WITH_ZSTD AND EDR_ZSTD_AVAILABLE)
    target_compile_definitions(test_owner_manifest_zstd_replay PRIVATE EDR_HAVE_ZSTD=1)
    if(EDR_ZSTD_TARGET)
      target_link_libraries(test_owner_manifest_zstd_replay PRIVATE ${EDR_ZSTD_TARGET})
    else()
      target_include_directories(test_owner_manifest_zstd_replay PRIVATE ${EDR_ZSTD_INCLUDE_DIR})
      target_link_libraries(test_owner_manifest_zstd_replay PRIVATE ${EDR_ZSTD_LIBRARY})
    endif()
  endif()
  if(UNIX)
    target_link_libraries(test_owner_manifest_zstd_replay PRIVATE Threads::Threads)
  endif()
  if(NOT MSVC)
    target_link_libraries(test_owner_manifest_zstd_replay PRIVATE m)
  endif()
  target_link_libraries(test_owner_manifest_zstd_replay PRIVATE edr_egress_policy edr_validation_trace)
  edr_apply_test_warnings(test_owner_manifest_zstd_replay)
  add_test(NAME owner_manifest_zstd_replay COMMAND test_owner_manifest_zstd_replay WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
endif()

add_executable(test_pe_verify ${CMAKE_CURRENT_SOURCE_DIR}/test_pe_verify.c
  ${CMAKE_SOURCE_DIR}/src/command/pe_verify.c)
target_include_directories(test_pe_verify PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_pe_verify)
add_test(NAME pe_verify COMMAND test_pe_verify WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_p0_direct_emit_suppression ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_direct_emit_suppression.c
  ${CMAKE_CURRENT_SOURCE_DIR}/stub_command_fact_resolver.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_source_only_contract.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_direct_emit.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_deferred_snapshot.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_match.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_enforcement.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_p0_direct_emit_suppression PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_compile_definitions(test_p0_direct_emit_suppression PRIVATE EDR_P0_DIRECT_EMIT_TESTING=1 EDR_HAVE_NANOPB=1)
target_sources(test_p0_direct_emit_suppression PRIVATE
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c)
target_link_libraries(test_p0_direct_emit_suppression PRIVATE Threads::Threads edr_egress_policy edr_validation_trace)
edr_apply_test_warnings(test_p0_direct_emit_suppression)
add_test(NAME p0_direct_emit_suppression COMMAND test_p0_direct_emit_suppression WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(p0_direct_emit_suppression PROPERTIES TIMEOUT 120)

if(SQLite3_FOUND)
  get_target_property(_p0_capacity_sources test_p0_direct_emit_suppression SOURCES)
  list(REMOVE_ITEM _p0_capacity_sources ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_direct_emit_suppression.c)
  add_executable(test_p0_source_only_capacity_recovery
    ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_source_only_capacity_recovery.c
    ${_p0_capacity_sources}
    ${CMAKE_SOURCE_DIR}/src/storage/queue_sqlite.c
    ${CMAKE_SOURCE_DIR}/src/core/time_util.c
    ${CMAKE_SOURCE_DIR}/src/transport/report_events_ack.c)
  target_include_directories(test_p0_source_only_capacity_recovery PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_p0_source_only_capacity_recovery PRIVATE
    EDR_P0_DIRECT_EMIT_TESTING=1 EDR_HAVE_NANOPB=1 EDR_HAVE_SQLITE=1 EDR_STORAGE_QUEUE_TESTING=1)
  target_link_libraries(test_p0_source_only_capacity_recovery PRIVATE
    Threads::Threads edr_egress_policy edr_validation_trace)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(test_p0_source_only_capacity_recovery PRIVATE SQLite3::SQLite3)
  else()
    target_link_libraries(test_p0_source_only_capacity_recovery PRIVATE SQLite::SQLite3)
  endif()
  edr_apply_test_warnings(test_p0_source_only_capacity_recovery)
  add_test(NAME p0_source_only_capacity_recovery COMMAND test_p0_source_only_capacity_recovery)
  set_tests_properties(p0_source_only_capacity_recovery PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}" TIMEOUT 60)
endif()

add_executable(test_p0_deferred_snapshot test_p0_deferred_snapshot.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_deferred_snapshot.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_p0_deferred_snapshot PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_p0_deferred_snapshot)
add_test(NAME p0_deferred_snapshot COMMAND test_p0_deferred_snapshot)

add_executable(test_preprocess_p0_dispatch_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_preprocess_p0_dispatch_contract.c)
edr_apply_test_warnings(test_preprocess_p0_dispatch_contract)
add_test(NAME preprocess_p0_dispatch_contract COMMAND test_preprocess_p0_dispatch_contract
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
set_tests_properties(preprocess_p0_dispatch_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}")

add_executable(test_collection_admission ${CMAKE_CURRENT_SOURCE_DIR}/test_collection_admission.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/adaptive_collection.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/sensor_interest.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_ir_stub.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_collection_admission PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_compile_definitions(test_collection_admission PRIVATE EDR_ADAPTIVE_COLLECTION_TESTING=1)
target_link_libraries(test_collection_admission PRIVATE Threads::Threads)
edr_apply_test_warnings(test_collection_admission)
add_test(NAME collection_admission COMMAND test_collection_admission WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_ps4104_reassembly test_ps4104_reassembly.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_ps4104_reassembly PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/collector)
target_link_libraries(test_ps4104_reassembly PRIVATE Threads::Threads)
if(WIN32)
  target_sources(test_ps4104_reassembly PRIVATE
    ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c)
  target_link_libraries(test_ps4104_reassembly PRIVATE advapi32)
endif()
edr_apply_test_warnings(test_ps4104_reassembly)
add_test(NAME ps4104_reassembly COMMAND test_ps4104_reassembly)
set_tests_properties(ps4104_reassembly PROPERTIES TIMEOUT 60)

add_executable(test_script_preview ${CMAKE_CURRENT_SOURCE_DIR}/test_script_preview.c
  ${CMAKE_SOURCE_DIR}/src/collector/amsi_etw_context.c)
target_include_directories(test_script_preview PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(test_script_preview PRIVATE Threads::Threads)
edr_apply_test_warnings(test_script_preview)
add_test(NAME script_preview COMMAND test_script_preview)
set_tests_properties(script_preview PROPERTIES TIMEOUT 30)

add_executable(test_p0_rule_ir_stub_health
  ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_rule_ir_stub_health.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_ir_stub.c)
target_include_directories(test_p0_rule_ir_stub_health PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_p0_rule_ir_stub_health)
add_test(NAME p0_rule_ir_nonproduction_stub_health COMMAND test_p0_rule_ir_stub_health)

add_executable(test_preprocess_dedup ${CMAKE_CURRENT_SOURCE_DIR}/test_preprocess_dedup.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/dedup.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c)
target_include_directories(test_preprocess_dedup PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_preprocess_dedup)
add_test(NAME preprocess_dedup COMMAND test_preprocess_dedup WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_process_tree_cache ${CMAKE_CURRENT_SOURCE_DIR}/test_process_tree_cache.c
  ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c)
target_include_directories(test_process_tree_cache PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(test_process_tree_cache PRIVATE EDR_PTC_TESTING=1)
if(UNIX)
  target_link_libraries(test_process_tree_cache PRIVATE Threads::Threads)
endif()
edr_apply_test_warnings(test_process_tree_cache)
add_test(NAME process_tree_cache COMMAND test_process_tree_cache WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_parent_context_binding ${CMAKE_CURRENT_SOURCE_DIR}/test_parent_context_binding.c
  ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c)
target_include_directories(test_parent_context_binding PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(UNIX)
  target_link_libraries(test_parent_context_binding PRIVATE Threads::Threads)
endif()
edr_apply_test_warnings(test_parent_context_binding)
add_test(NAME parent_context_binding COMMAND test_parent_context_binding WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_local_evidence_cache_candidate ${CMAKE_CURRENT_SOURCE_DIR}/test_local_evidence_cache_candidate.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
  ${CMAKE_SOURCE_DIR}/src/storage/local_evidence_cache.c
  ${CMAKE_SOURCE_DIR}/src/storage/queue_sqlite.c
  ${CMAKE_SOURCE_DIR}/src/transport/report_events_ack.c
  ${CMAKE_SOURCE_DIR}/src/storage/evidence_context_store.c
  ${CMAKE_SOURCE_DIR}/src/storage/evidence_cache_migration.c
  ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_match.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_ir_stub.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_local_evidence_cache_candidate PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
if(SQLite3_FOUND)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(test_local_evidence_cache_candidate PRIVATE SQLite3::SQLite3)
  else()
    target_link_libraries(test_local_evidence_cache_candidate PRIVATE SQLite::SQLite3)
  endif()
  target_compile_definitions(test_local_evidence_cache_candidate PRIVATE
    EDR_HAVE_SQLITE=1 EDR_LOCAL_EVIDENCE_CACHE_TESTING=1)
endif()
if(EDR_WITH_ZSTD AND EDR_ZSTD_AVAILABLE)
  target_compile_definitions(test_local_evidence_cache_candidate PRIVATE EDR_HAVE_ZSTD=1)
  if(NOT EDR_ZSTD_TARGET)
    target_include_directories(test_local_evidence_cache_candidate PRIVATE ${EDR_ZSTD_INCLUDE_DIR})
  endif()
  if(SQLite3_FOUND)
    add_test(NAME owner_manifest_frame COMMAND test_local_evidence_cache_candidate --owner-manifest-frame
             WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  endif()
endif()
if(UNIX)
  target_link_libraries(test_local_evidence_cache_candidate PRIVATE Threads::Threads)
endif()
if(NOT MSVC)
  target_link_libraries(test_local_evidence_cache_candidate PRIVATE m)
endif()
target_compile_definitions(test_local_evidence_cache_candidate PRIVATE EDR_HAVE_NANOPB=1)
target_link_libraries(test_local_evidence_cache_candidate PRIVATE edr_egress_policy edr_validation_trace)
edr_apply_test_warnings(test_local_evidence_cache_candidate)
if(SQLite3_FOUND)
  add_test(NAME alert_window_recall COMMAND test_local_evidence_cache_candidate --alert-window-recall WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  if(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
    add_test(NAME file_write_history_pilot
      COMMAND test_local_evidence_cache_candidate --file-write-history-pilot
      WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    set_tests_properties(file_write_history_pilot PROPERTIES TIMEOUT 60 RESOURCE_LOCK local_evidence_cache_fixture)
  endif()
  add_test(NAME registry_pre_window_contract COMMAND test_local_evidence_cache_candidate --registry-pre-window-contract
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  add_test(NAME registry_source_fidelity COMMAND test_local_evidence_cache_candidate --registry-source-fidelity
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  add_test(NAME alert_window_contention COMMAND test_local_evidence_cache_candidate --alert-window-contention
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  set_tests_properties(alert_window_recall alert_window_contention registry_pre_window_contract registry_source_fidelity
    PROPERTIES TIMEOUT 150 RESOURCE_LOCK local_evidence_cache_fixture)
  if(TEST owner_manifest_frame)
    set_tests_properties(owner_manifest_frame PROPERTIES TIMEOUT 150
      RESOURCE_LOCK local_evidence_cache_fixture)
  endif()
endif()
add_test(NAME local_evidence_cache_candidate COMMAND test_local_evidence_cache_candidate --suite context WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
if(SQLite3_FOUND AND OpenSSL_FOUND AND EDR_WITH_ZSTD AND EDR_ZSTD_AVAILABLE)
  add_executable(test_ordinary_history_dual_core test_ordinary_history_dual_core.c)
  target_include_directories(test_ordinary_history_dual_core PRIVATE ${CMAKE_SOURCE_DIR}/src/storage)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(test_ordinary_history_dual_core PRIVATE SQLite3::SQLite3)
  else()
    target_link_libraries(test_ordinary_history_dual_core PRIVATE SQLite::SQLite3)
  endif()
  target_link_libraries(test_ordinary_history_dual_core PRIVATE OpenSSL::Crypto)
  if(EDR_ZSTD_TARGET)
    target_link_libraries(test_ordinary_history_dual_core PRIVATE ${EDR_ZSTD_TARGET})
  else()
    target_include_directories(test_ordinary_history_dual_core PRIVATE ${EDR_ZSTD_INCLUDE_DIR})
    target_link_libraries(test_ordinary_history_dual_core PRIVATE ${EDR_ZSTD_LIBRARY})
  endif()
  if(NOT MSVC)
    target_link_libraries(test_ordinary_history_dual_core PRIVATE m)
  endif()
  edr_apply_test_warnings(test_ordinary_history_dual_core)
  add_test(NAME ordinary_history_dual_core COMMAND test_ordinary_history_dual_core
           WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  set_tests_properties(ordinary_history_dual_core PROPERTIES TIMEOUT 60)
endif()
if(SQLite3_FOUND AND OpenSSL_FOUND)
  get_target_property(stage3_script_sources test_local_evidence_cache_candidate SOURCES)
  list(REMOVE_ITEM stage3_script_sources ${CMAKE_CURRENT_SOURCE_DIR}/test_local_evidence_cache_candidate.c)
  add_executable(test_p0_script_stage3
    ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_script_stage3.c
    ${stage3_script_sources})
  target_include_directories(test_p0_script_stage3 PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,INCLUDE_DIRECTORIES>
    ${CMAKE_SOURCE_DIR}/src/collector)
  target_compile_definitions(test_p0_script_stage3 PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,COMPILE_DEFINITIONS>
    EDR_HAVE_OPENSSL_FL=1)
  target_link_libraries(test_p0_script_stage3 PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,LINK_LIBRARIES> OpenSSL::Crypto)
  if(EDR_WITH_SQLCIPHER)
    target_compile_definitions(test_p0_script_stage3 PRIVATE EDR_HAVE_SQLCIPHER=1)
  endif()
  if(WIN32)
    target_link_libraries(test_p0_script_stage3 PRIVATE crypt32)
  endif()
  edr_apply_test_warnings(test_p0_script_stage3)
  add_test(NAME p0_script_stage3 COMMAND test_p0_script_stage3
           WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  set_tests_properties(p0_script_stage3 PROPERTIES TIMEOUT 90
    RESOURCE_LOCK local_evidence_cache_fixture)
endif()
if(SQLite3_FOUND)
  # Only this explicitly built diagnostic wraps SQLite calls. The production
  # owner and normal contract binary retain their original sources and flags.
  get_target_property(retention_sync_sources test_local_evidence_cache_candidate SOURCES)
  list(REMOVE_ITEM retention_sync_sources ${CMAKE_SOURCE_DIR}/src/storage/local_evidence_cache.c)
  add_executable(test_retention_sync_attribution EXCLUDE_FROM_ALL
    ${retention_sync_sources} ${CMAKE_CURRENT_SOURCE_DIR}/retention_sync_storage.c)
  target_include_directories(test_retention_sync_attribution PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,INCLUDE_DIRECTORIES>)
  target_compile_definitions(test_retention_sync_attribution PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,COMPILE_DEFINITIONS>
    EDR_RETENTION_SYNC_ATTRIBUTION=1)
  target_link_libraries(test_retention_sync_attribution PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,LINK_LIBRARIES>)
  edr_apply_test_warnings(test_retention_sync_attribution)
  # An explicitly requested diagnostic, not a passing CTest. Exit 1 reports
  # the known identical-source replay gap after physical candidate retirement.
  get_target_property(retired_replay_sources test_local_evidence_cache_candidate SOURCES)
  list(REMOVE_ITEM retired_replay_sources ${CMAKE_CURRENT_SOURCE_DIR}/test_local_evidence_cache_candidate.c)
  add_executable(evidence_cache_retired_replay_probe EXCLUDE_FROM_ALL
    ${CMAKE_CURRENT_SOURCE_DIR}/evidence_cache_retired_replay_probe.c ${retired_replay_sources})
  target_include_directories(evidence_cache_retired_replay_probe PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,INCLUDE_DIRECTORIES>)
  target_compile_definitions(evidence_cache_retired_replay_probe PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,COMPILE_DEFINITIONS>)
  target_link_libraries(evidence_cache_retired_replay_probe PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,LINK_LIBRARIES>)
  edr_apply_test_warnings(evidence_cache_retired_replay_probe)
  add_executable(test_evidence_recall_contract
    ${CMAKE_CURRENT_SOURCE_DIR}/test_evidence_recall_contract.c ${retired_replay_sources})
  target_include_directories(test_evidence_recall_contract PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,INCLUDE_DIRECTORIES>)
  target_compile_definitions(test_evidence_recall_contract PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,COMPILE_DEFINITIONS>)
  target_link_libraries(test_evidence_recall_contract PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,LINK_LIBRARIES>)
  edr_apply_test_warnings(test_evidence_recall_contract)
  add_test(NAME evidence_recall_contract COMMAND test_evidence_recall_contract)
  set_tests_properties(evidence_recall_contract PROPERTIES TIMEOUT 30)
endif()
add_test(NAME local_evidence_cache_migration COMMAND test_local_evidence_cache_candidate --suite migration WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
add_test(NAME local_evidence_cache_retention COMMAND test_local_evidence_cache_candidate --suite retention WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
add_test(NAME local_evidence_cache_context_layout COMMAND test_local_evidence_cache_candidate --compact-startup-contract WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
add_test(NAME local_evidence_cache_startup_budget COMMAND test_local_evidence_cache_candidate --startup-logical-budget WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
add_test(NAME local_evidence_cache_pressure_continuation COMMAND test_local_evidence_cache_candidate --pressure-continuation-empty WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(local_evidence_cache_candidate local_evidence_cache_migration
  local_evidence_cache_context_layout local_evidence_cache_startup_budget local_evidence_cache_pressure_continuation PROPERTIES TIMEOUT 150
  RESOURCE_LOCK local_evidence_cache_fixture)
# Startup pre-clock expiry exercises a real 20ms wall-clock maintenance slice;
# avoid parallel CTest CPU/disk contention on hosted Windows runners.
set_tests_properties(local_evidence_cache_startup_budget PROPERTIES RUN_SERIAL TRUE)
# Override the telemetry runner's default timeout for this suite only.
set_tests_properties(local_evidence_cache_retention PROPERTIES TIMEOUT 0
  RESOURCE_LOCK local_evidence_cache_fixture)
if(WIN32)
  # This contract seeds 4200 durable rows before measuring bounded retention.
  # Hosted NTFS runners spent 143 s in seed xSync calls before the old 150 s
  # harness limit. Keep every assertion and production budget; bound fixture
  # preparation separately from the retention scheduler's own clock checks.
  set_tests_properties(local_evidence_cache_pressure_continuation PROPERTIES TIMEOUT 600)
endif()
if(WIN32)
  # Structured connection scope uses Windows' validated numeric IP parser.
  foreach(target test_detection_decision test_detection_regression
                 test_detection_sensor_bridge test_telemetry_admission test_p0_observation_semantics
                 test_local_evidence_cache_candidate)
    target_link_libraries(${target} PRIVATE ws2_32)
  endforeach()
endif()

if(WIN32)
  if(SQLite3_FOUND AND EDR_ENABLE_REGISTRY_CONTENT_PILOT)
    target_link_libraries(test_local_evidence_cache_candidate PRIVATE crypt32)
  endif()
  # Same cache/admission/encoder owners as the cache contracts; only the TDH
  # property lookup is replaced in the native UTF-16 producer fixture.
  get_target_property(registry_observation_sources test_local_evidence_cache_candidate SOURCES)
  list(REMOVE_ITEM registry_observation_sources ${CMAKE_CURRENT_SOURCE_DIR}/test_local_evidence_cache_candidate.c)
  add_executable(test_registry_name_observation_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/test_registry_name_observation_windows.c
    ${registry_observation_sources}
    ${CMAKE_SOURCE_DIR}/src/collector/etw_tdh_win.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/telemetry_admission.c)
  target_include_directories(test_registry_name_observation_windows PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,INCLUDE_DIRECTORIES>)
  target_compile_definitions(test_registry_name_observation_windows PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,COMPILE_DEFINITIONS>
    EDR_TDH_TESTING=1)
  target_link_libraries(test_registry_name_observation_windows PRIVATE
    $<TARGET_PROPERTY:test_local_evidence_cache_candidate,LINK_LIBRARIES> tdh)
  edr_apply_test_warnings(test_registry_name_observation_windows)
  add_test(NAME registry_name_observation_native COMMAND test_registry_name_observation_windows
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  set_tests_properties(registry_name_observation_native PROPERTIES TIMEOUT 150
    RESOURCE_LOCK local_evidence_cache_fixture)
endif()

if(SQLite3_FOUND)
  add_executable(test_command_fact_transport
    ${CMAKE_CURRENT_SOURCE_DIR}/test_command_fact_transport.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_deferred_snapshot.c
    ${CMAKE_SOURCE_DIR}/src/storage/local_evidence_cache.c
    ${CMAKE_SOURCE_DIR}/src/storage/evidence_context_store.c
    ${CMAKE_SOURCE_DIR}/src/storage/evidence_cache_migration.c
    ${CMAKE_SOURCE_DIR}/src/storage/queue_sqlite.c
    ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_match.c
    ${EDR_P0_RULE_IR_IMPLEMENTATION_SOURCE}
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/p0_source_only_contract.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/windows_file_identity.c
    ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
    ${CMAKE_SOURCE_DIR}/src/serialize/alert_governor.c
    ${CMAKE_SOURCE_DIR}/src/serialize/behavior_alert_emit.c
    ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
    ${CMAKE_SOURCE_DIR}/src/proto/edr/v1/event.pb.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/src/core/time_util.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c
    ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_common.c
    ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
    ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_decode.c)
  if(EDR_PCRE2_AVAILABLE)
    target_sources(test_command_fact_transport PRIVATE
      ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_from_slot.c
      ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_direct_emit.c
      ${CMAKE_SOURCE_DIR}/src/preprocess/adaptive_collection.c
      ${CMAKE_SOURCE_DIR}/src/detection/policy_enforcement.c
      ${CMAKE_SOURCE_DIR}/src/preprocess/encrypt_p0_rules.c
      ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c)
    target_compile_definitions(test_command_fact_transport PRIVATE
      EDR_P0_TEST_REAL_IR=1 EDR_P0_DIRECT_EMIT_TESTING=1)
    target_link_libraries(test_command_fact_transport PRIVATE ${EDR_PCRE2_TARGET})
  endif()
  # Append SQLite's shared include prefix after the verified static matcher;
  # its dynamic pcre2.h hardcodes static mode off despite PCRE2_STATIC.
  target_link_libraries(test_command_fact_transport PRIVATE edr_ave_test_common)
  if(WIN32 AND EDR_ENABLE_REGISTRY_CONTENT_PILOT)
    target_link_libraries(test_command_fact_transport PRIVATE crypt32)
  endif()
  edr_apply_test_warnings(test_command_fact_transport)
  add_test(NAME command_fact_transport COMMAND test_command_fact_transport)
  if(EDR_PCRE2_AVAILABLE)
    set_tests_properties(command_fact_transport PROPERTIES
      ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc")
    if(EDR_P0_TEST_CONFIG_AVAILABLE)
      target_compile_definitions(test_command_fact_transport PRIVATE EDR_LOCAL_EVIDENCE_CACHE_TESTING=1)
      if(EDR_WITH_ZSTD AND EDR_ZSTD_AVAILABLE)
        target_compile_definitions(test_command_fact_transport PRIVATE EDR_HAVE_ZSTD=1)
        if(NOT EDR_ZSTD_TARGET)
          target_include_directories(test_command_fact_transport PRIVATE ${EDR_ZSTD_INCLUDE_DIR})
        endif()
      endif()
      # A protected recovery build must pass the positive contract. The
      # original lost-window probe remains available for legacy configurations.
      set(_p0_cutoff_mode --replay-counterexample)
      if(EDR_WITH_ZSTD AND EDR_ZSTD_AVAILABLE AND EDR_WITH_P0_RULES_OPENSSL AND OpenSSL_FOUND)
        set(_p0_cutoff_mode --require-recovery)
      endif()
      add_test(NAME p0_retention_cutoff_counterexample COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_retention.py $<TARGET_FILE:test_command_fact_transport> ${_p0_cutoff_mode})
      add_test(NAME p0_dual_flow COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_dual_flow.py $<TARGET_FILE:test_command_fact_transport>)
      set_tests_properties(p0_retention_cutoff_counterexample p0_dual_flow PROPERTIES TIMEOUT 90
        ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc")
    endif()
  endif()
endif()

add_executable(test_deep_collector_manifest ${CMAKE_CURRENT_SOURCE_DIR}/test_deep_collector_manifest.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_deep_collector_manifest PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(WIN32)
  target_sources(test_deep_collector_manifest PRIVATE
    ${CMAKE_SOURCE_DIR}/src/platform/windows_spawn_lock.c)
endif()
edr_apply_test_warnings(test_deep_collector_manifest)
add_test(NAME deep_collector_manifest COMMAND test_deep_collector_manifest WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_ave_pipeline ${CMAKE_CURRENT_SOURCE_DIR}/test_ave_pipeline.c
  ${_edr_test_ave_sdk_sources} ${_edr_test_behavior_emit_sources})
target_link_libraries(test_ave_pipeline PRIVATE edr_ave_test_common)
if(WIN32)
  target_sources(test_ave_pipeline PRIVATE ${CMAKE_SOURCE_DIR}/src/attack_surface/listen_table_win.c)
  target_sources(test_ave_pipeline PRIVATE ${CMAKE_SOURCE_DIR}/src/ave/ave_sign_whitelist_win.c)
else()
  target_sources(test_ave_pipeline PRIVATE ${CMAKE_SOURCE_DIR}/src/ave/ave_sign_whitelist_stub.c)
endif()

if(WIN32)
  foreach(_edr_ave_windows_test test_ave_sdk test_ave_pipeline)
    target_sources(${_edr_ave_windows_test} PRIVATE
      ${CMAKE_SOURCE_DIR}/src/attack_surface/attack_surface_win_util.c)
    target_link_libraries(${_edr_ave_windows_test} PRIVATE iphlpapi ws2_32)
  endforeach()
endif()

add_executable(test_ave_behavior_features_m3a ${CMAKE_CURRENT_SOURCE_DIR}/test_ave_behavior_features_m3a.c ${CMAKE_SOURCE_DIR}/src/ave/ave_behavior_features.c)
target_include_directories(test_ave_behavior_features_m3a PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_executable(test_ave_cross_engine_parse ${CMAKE_CURRENT_SOURCE_DIR}/test_ave_cross_engine_parse.c ${CMAKE_SOURCE_DIR}/src/ave/ave_cross_engine_parse.c)
target_include_directories(test_ave_cross_engine_parse PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_executable(test_ave_cross_engine_feed_quality
  ${CMAKE_CURRENT_SOURCE_DIR}/test_ave_cross_engine_feed_quality.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_cross_engine_feed.c
  ${CMAKE_SOURCE_DIR}/src/ave/ave_cross_engine_parse.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c)
target_include_directories(test_ave_cross_engine_feed_quality PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(NOT WIN32)
  target_link_libraries(test_ave_cross_engine_parse PRIVATE m)
  target_link_libraries(test_ave_cross_engine_feed_quality PRIVATE m)
endif()
if(NOT WIN32)
  target_link_libraries(test_ave_behavior_features_m3a PRIVATE m)
endif()
add_test(NAME ave_behavior_features_m3a COMMAND test_ave_behavior_features_m3a WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
add_test(NAME ave_cross_engine_parse COMMAND test_ave_cross_engine_parse WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
add_test(NAME ave_cross_engine_feed_quality COMMAND test_ave_cross_engine_feed_quality WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_ave_behavior_features_m3b ${CMAKE_CURRENT_SOURCE_DIR}/test_ave_behavior_features_m3b.c ${CMAKE_SOURCE_DIR}/src/ave/ave_behavior_features.c)
target_include_directories(test_ave_behavior_features_m3b PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(NOT WIN32)
  target_link_libraries(test_ave_behavior_features_m3b PRIVATE m)
endif()
add_test(NAME ave_behavior_features_m3b COMMAND test_ave_behavior_features_m3b WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

find_program(EDR_PYTHON3 python3)
if(EDR_PYTHON3)
  add_test(
    NAME ave_behavior_m3b_python_parity
    COMMAND ${EDR_PYTHON3} "${CMAKE_SOURCE_DIR}/scripts/behavior_encode_m3b.py"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
endif()

add_executable(test_config_fp ${CMAKE_CURRENT_SOURCE_DIR}/test_config_fp.c ${CMAKE_SOURCE_DIR}/src/config/config.c ${CMAKE_SOURCE_DIR}/third_party/tomlc99/toml.c)
target_include_directories(test_config_fp PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/tomlc99)

add_executable(test_phase2_policy_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_phase2_policy_contract.c
  ${CMAKE_SOURCE_DIR}/src/config/config.c
  ${CMAKE_SOURCE_DIR}/src/command/command_util.c
  ${CMAKE_SOURCE_DIR}/third_party/tomlc99/toml.c)
target_include_directories(test_phase2_policy_contract PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/tomlc99)
edr_apply_test_warnings(test_phase2_policy_contract)
add_test(NAME phase2_policy_contract COMMAND test_phase2_policy_contract WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_phase3_policy_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_phase3_policy_contract.c
  ${CMAKE_SOURCE_DIR}/src/config/config.c
  ${CMAKE_SOURCE_DIR}/src/pmfe/pmfe_target_policy.c
  ${CMAKE_SOURCE_DIR}/src/storage/local_baseline.c
  ${CMAKE_SOURCE_DIR}/src/storage/local_baseline_sidecar.c
  ${CMAKE_SOURCE_DIR}/third_party/tomlc99/toml.c)
target_include_directories(test_phase3_policy_contract PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/tomlc99)
if(WIN32)
  foreach(_target IN ITEMS test_config_fp test_phase2_policy_contract test_phase3_policy_contract)
    target_link_libraries(${_target} PRIVATE advapi32 crypt32)
  endforeach()
endif()
edr_apply_test_warnings(test_phase3_policy_contract)
add_test(NAME phase3_policy_contract COMMAND test_phase3_policy_contract WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_pmfe_detail ${CMAKE_CURRENT_SOURCE_DIR}/test_pmfe_detail.c)
edr_apply_test_warnings(test_pmfe_detail)
add_test(NAME pmfe_scan_detail_format COMMAND test_pmfe_detail WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_pmfe_pe_arch
  ${CMAKE_CURRENT_SOURCE_DIR}/test_pmfe_pe_arch.c
  ${CMAKE_SOURCE_DIR}/src/pmfe/pmfe_pe_arch.c)
target_include_directories(test_pmfe_pe_arch PRIVATE ${CMAKE_SOURCE_DIR}/src/pmfe)
edr_apply_test_warnings(test_pmfe_pe_arch)
add_test(NAME pmfe_pe_architectures COMMAND test_pmfe_pe_arch WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_pmfe_evidence
  ${CMAKE_CURRENT_SOURCE_DIR}/test_pmfe_evidence.c
  ${CMAKE_SOURCE_DIR}/src/pmfe/pmfe_evidence.c)
target_include_directories(test_pmfe_evidence PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/pmfe)
edr_apply_test_warnings(test_pmfe_evidence)
add_test(NAME pmfe_same_region_evidence COMMAND test_pmfe_evidence)

add_executable(test_pmfe_injection_generation
  ${CMAKE_CURRENT_SOURCE_DIR}/test_pmfe_injection_generation.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/correlation_engine.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/process_generation.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_pmfe_injection_generation PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(test_pmfe_injection_generation PRIVATE Threads::Threads)
edr_apply_test_warnings(test_pmfe_injection_generation)
add_test(NAME pmfe_injection_generation COMMAND test_pmfe_injection_generation)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(test_pmfe_linux_maps ${CMAKE_CURRENT_SOURCE_DIR}/test_pmfe_linux_maps.c ${CMAKE_SOURCE_DIR}/src/pmfe/pmfe_linux_scan_util.c)
  target_include_directories(test_pmfe_linux_maps PRIVATE ${CMAKE_SOURCE_DIR}/src/pmfe)
  add_test(NAME pmfe_linux_maps_parse COMMAND test_pmfe_linux_maps WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
endif()

foreach(_edr_warning_target IN ITEMS
    test_ave_fp
    test_ave_sdk
    test_ave_suppression
    test_ave_pipeline
    test_config_fp)
  edr_apply_test_warnings(${_edr_warning_target})
endforeach()

add_test(NAME ave_file_fingerprint COMMAND test_ave_fp WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
add_test(NAME ave_sdk_smoke COMMAND test_ave_sdk WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(ave_sdk_smoke PROPERTIES TIMEOUT 30)
add_test(NAME ave_suppression_sqlite COMMAND test_ave_suppression WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
add_test(NAME ave_scan_pipeline COMMAND test_ave_pipeline WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
add_test(NAME config_fingerprint COMMAND test_config_fp WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_resource_metrics
  ${CMAKE_CURRENT_SOURCE_DIR}/test_resource_metrics.c
  ${CMAKE_SOURCE_DIR}/src/resource/resource.c)
target_include_directories(test_resource_metrics PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(WIN32)
  target_link_libraries(test_resource_metrics PRIVATE psapi)
endif()
add_test(NAME resource_metrics_hot_reconfigure COMMAND test_resource_metrics
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
edr_absolutize_sources(_edr_shellcode_sources_abs ${EDR_SHELLCODE_SRCS})
add_executable(test_shellcode ${CMAKE_CURRENT_SOURCE_DIR}/test_shellcode.c ${_edr_shellcode_sources_abs})
target_include_directories(test_shellcode PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/windivert
)
if(WIN32)
  target_sources(test_shellcode PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/stub_shellcode_runtime_hooks.c)
endif()
if(EDR_YARA_AVAILABLE)
  target_compile_definitions(test_shellcode PRIVATE EDR_HAVE_YARA=1)
  if(EDR_YARA_TARGET)
    target_link_libraries(test_shellcode PRIVATE ${EDR_YARA_TARGET})
  else()
    target_include_directories(test_shellcode PRIVATE ${YARA_INCLUDE_DIR})
    target_link_libraries(test_shellcode PRIVATE ${YARA_LIB})
  endif()
endif()
if(WIN32)
  target_link_libraries(test_shellcode PRIVATE advapi32 ws2_32 iphlpapi)
endif()
if(UNIX AND NOT WIN32)
  target_link_libraries(test_shellcode PRIVATE m)
endif()
edr_apply_test_warnings(test_shellcode)
add_test(NAME shellcode_modules COMMAND test_shellcode WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(shellcode_modules PROPERTIES LABELS "shellcode")

# §A bundled shellcode YARA 规则可加载 + 已知漏洞命中（无 YARA 时回退内置匹配器）
add_executable(test_shellcode_yara_rules ${CMAKE_CURRENT_SOURCE_DIR}/test_shellcode_yara_rules.c ${_edr_shellcode_sources_abs})
target_include_directories(test_shellcode_yara_rules PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/windivert
)
if(WIN32)
  target_sources(test_shellcode_yara_rules PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/stub_shellcode_runtime_hooks.c)
endif()
target_compile_definitions(test_shellcode_yara_rules PRIVATE
  EDR_SHELLCODE_RULES_DIR="${CMAKE_SOURCE_DIR}/src/shellcode_detector/rules")
if(EDR_YARA_AVAILABLE)
  target_compile_definitions(test_shellcode_yara_rules PRIVATE EDR_HAVE_YARA=1)
  if(EDR_YARA_TARGET)
    target_link_libraries(test_shellcode_yara_rules PRIVATE ${EDR_YARA_TARGET})
  else()
    target_include_directories(test_shellcode_yara_rules PRIVATE ${YARA_INCLUDE_DIR})
    target_link_libraries(test_shellcode_yara_rules PRIVATE ${YARA_LIB})
  endif()
endif()
if(WIN32)
  target_link_libraries(test_shellcode_yara_rules PRIVATE advapi32 ws2_32 iphlpapi)
endif()
if(UNIX AND NOT WIN32)
  target_link_libraries(test_shellcode_yara_rules PRIVATE m)
endif()
edr_apply_test_warnings(test_shellcode_yara_rules)
add_test(NAME shellcode_yara_rules COMMAND test_shellcode_yara_rules WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(shellcode_yara_rules PROPERTIES LABELS "shellcode")

add_executable(test_yara_rule_catalog_compile ${CMAKE_CURRENT_SOURCE_DIR}/test_yara_rule_catalog_compile.c)
target_include_directories(test_yara_rule_catalog_compile PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(test_yara_rule_catalog_compile PRIVATE
  EDR_FORENSIC_RULES_DIR="${CMAKE_SOURCE_DIR}/rules/forensic"
  EDR_SHELLCODE_RULES_DIR="${CMAKE_SOURCE_DIR}/src/shellcode_detector/rules"
  EDR_WEBSHELL_RULES_DIR="${CMAKE_SOURCE_DIR}/src/webshell_detector/rules")
if(EDR_YARA_AVAILABLE)
  target_compile_definitions(test_yara_rule_catalog_compile PRIVATE EDR_HAVE_YARA=1)
  if(EDR_YARA_TARGET)
    target_link_libraries(test_yara_rule_catalog_compile PRIVATE ${EDR_YARA_TARGET})
  else()
    target_include_directories(test_yara_rule_catalog_compile PRIVATE ${YARA_INCLUDE_DIR})
    target_link_libraries(test_yara_rule_catalog_compile PRIVATE ${YARA_LIB})
  endif()
endif()
edr_apply_test_warnings(test_yara_rule_catalog_compile)
add_test(NAME yara_rule_catalog_compile COMMAND test_yara_rule_catalog_compile WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

# P0 #2/#3 流级去重 + TLS 记录短路（纯逻辑，跨平台）
add_executable(test_shellcode_flow_dedup
  ${CMAKE_CURRENT_SOURCE_DIR}/test_shellcode_flow_dedup.c
  ${CMAKE_SOURCE_DIR}/src/shellcode_detector/flow_dedup.c
  ${CMAKE_SOURCE_DIR}/src/shellcode_detector/proto_parse.c)
target_include_directories(test_shellcode_flow_dedup PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_shellcode_flow_dedup)
add_test(NAME shellcode_flow_dedup COMMAND test_shellcode_flow_dedup WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(shellcode_flow_dedup PROPERTIES LABELS "shellcode")

add_executable(test_shellcode_tcp_reassembly
  ${CMAKE_CURRENT_SOURCE_DIR}/test_shellcode_tcp_reassembly.c
  ${CMAKE_SOURCE_DIR}/src/shellcode_detector/tcp_reassembly.c)
target_include_directories(test_shellcode_tcp_reassembly PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_shellcode_tcp_reassembly)
add_test(NAME shellcode_tcp_reassembly COMMAND test_shellcode_tcp_reassembly
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(shellcode_tcp_reassembly PROPERTIES LABELS "shellcode")

add_executable(test_shellcode_server_benchmark
  ${CMAKE_CURRENT_SOURCE_DIR}/test_shellcode_server_benchmark.c
  ${CMAKE_SOURCE_DIR}/src/shellcode_detector/tcp_reassembly.c
  ${CMAKE_SOURCE_DIR}/src/shellcode_detector/proto_parse.c
  ${CMAKE_SOURCE_DIR}/src/shellcode_detector/shellcode_entropy.c
  ${CMAKE_SOURCE_DIR}/src/shellcode_detector/shellcode_heuristic.c)
target_include_directories(test_shellcode_server_benchmark PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_shellcode_server_benchmark)
if(UNIX AND NOT WIN32)
  target_link_libraries(test_shellcode_server_benchmark PRIVATE m)
endif()
add_test(NAME shellcode_server_benchmark COMMAND test_shellcode_server_benchmark
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(shellcode_server_benchmark PROPERTIES
  LABELS "shellcode;performance;release-gate"
  TIMEOUT 30)

add_executable(test_shellcode_runtime_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_shellcode_runtime_contract.c)
edr_apply_test_warnings(test_shellcode_runtime_contract)
add_test(NAME shellcode_runtime_truth_contract COMMAND test_shellcode_runtime_contract
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(shellcode_runtime_truth_contract PROPERTIES
  ENVIRONMENT "EDR_SOURCE_DIR=${CMAKE_SOURCE_DIR}"
  LABELS "shellcode")

# 端侧网络扇出/扫描检测器核心逻辑
add_executable(test_net_fanout
  ${CMAKE_CURRENT_SOURCE_DIR}/test_net_fanout.c
  ${CMAKE_SOURCE_DIR}/src/detection/net_fanout_core.c
  ${CMAKE_SOURCE_DIR}/src/detection/net_fanout_detector.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_net_fanout PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/detection ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_net_fanout)
add_test(NAME net_fanout COMMAND test_net_fanout WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

# §B1 子系统心跳逻辑
add_executable(test_self_protect_heartbeat
  ${CMAKE_CURRENT_SOURCE_DIR}/test_self_protect_heartbeat.c
  ${CMAKE_SOURCE_DIR}/src/self_protect/self_protect.c
  ${CMAKE_SOURCE_DIR}/src/core/event_bus.c
  ${CMAKE_SOURCE_DIR}/src/self_protect/heartbeat.c
  ${CMAKE_SOURCE_DIR}/src/core/time_util.c)
target_include_directories(test_self_protect_heartbeat PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_self_protect_heartbeat)
add_test(NAME self_protect_heartbeat COMMAND test_self_protect_heartbeat WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

# Release blocker: ordinary behavior-alert output must stay within the endpoint/rule SLO.
add_executable(test_alert_governor_cardinality
  ${CMAKE_CURRENT_SOURCE_DIR}/stub_command_fact_resolver.c
  ${CMAKE_CURRENT_SOURCE_DIR}/test_alert_governor_cardinality.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/p0_source_only_contract.c
  ${CMAKE_SOURCE_DIR}/src/serialize/alert_governor.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_alert_emit.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/forensic/process_tree_cache.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
  ${CMAKE_SOURCE_DIR}/src/proto/edr/v1/event.pb.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_common.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_alert_governor_cardinality PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_compile_definitions(test_alert_governor_cardinality PRIVATE EDR_HAVE_NANOPB=1)
target_link_libraries(test_alert_governor_cardinality PRIVATE edr_ave_test_common)
if(UNIX AND NOT WIN32)
  target_link_libraries(test_alert_governor_cardinality PRIVATE Threads::Threads)
endif()
edr_apply_test_warnings(test_alert_governor_cardinality)
add_test(NAME alert_cardinality_release_gate COMMAND test_alert_governor_cardinality WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(alert_cardinality_release_gate PROPERTIES LABELS "release-gate")

add_executable(test_policy_v2
  ${CMAKE_CURRENT_SOURCE_DIR}/test_policy_v2.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c)
target_include_directories(test_policy_v2 PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_policy_v2)
add_test(NAME endpoint_policy_v2_modes COMMAND test_policy_v2 WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_forensic_result_contract
  ${CMAKE_CURRENT_SOURCE_DIR}/test_forensic_result_contract.c
  ${CMAKE_SOURCE_DIR}/src/command/forensic_result_contract.c
  ${CMAKE_SOURCE_DIR}/src/transport/egress_purpose_json.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_forensic_result_contract PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_forensic_result_contract)
add_test(NAME forensic_result_contract COMMAND test_forensic_result_contract WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_event_batch_max_age
  ${CMAKE_CURRENT_SOURCE_DIR}/test_event_batch_max_age.c
  ${CMAKE_SOURCE_DIR}/src/transport/event_batch.c)
target_include_directories(test_event_batch_max_age PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(NOT WIN32)
  target_link_libraries(test_event_batch_max_age PRIVATE Threads::Threads)
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/third_party/lz4/lz4.c")
  target_sources(test_event_batch_max_age PRIVATE ${CMAKE_SOURCE_DIR}/third_party/lz4/lz4.c)
  target_include_directories(test_event_batch_max_age PRIVATE ${CMAKE_SOURCE_DIR}/third_party/lz4)
  target_compile_definitions(test_event_batch_max_age PRIVATE EDR_HAVE_LZ4=1)
endif()
edr_apply_test_warnings(test_event_batch_max_age)
add_test(NAME event_batch_max_age COMMAND test_event_batch_max_age WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
set_tests_properties(event_batch_max_age PROPERTIES TIMEOUT 30)

add_test(NAME edr_agent_smoke COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/agent_smoke.sh $<TARGET_FILE:edr_agent>)
set_tests_properties(edr_agent_smoke PROPERTIES TIMEOUT 30)


add_executable(test_collector_health_json test_collector_health_json.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_collector_health_json PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_collector_health_json)
add_test(NAME collector_health_disposition_json COMMAND test_collector_health_json)

add_executable(test_health_upload test_health_upload.c
  ${CMAKE_SOURCE_DIR}/src/transport/health_upload.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_health_upload PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_health_upload)
add_test(NAME health_upload COMMAND test_health_upload)

add_executable(test_egress_batch_policy test_egress_batch_policy.c
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c)
target_link_libraries(test_egress_batch_policy PRIVATE edr_egress_policy edr_validation_trace)
target_compile_definitions(test_egress_batch_policy PRIVATE EDR_HAVE_NANOPB=1)
if(WIN32)
  target_link_libraries(test_egress_batch_policy PRIVATE ws2_32)
endif()
edr_apply_test_warnings(test_egress_batch_policy)
add_test(NAME egress_batch_policy COMMAND test_egress_batch_policy)
add_executable(test_egress_request_policy test_egress_request_policy.c
  ${CMAKE_SOURCE_DIR}/src/command/agent_update_manifest.c)
target_link_libraries(test_egress_request_policy PRIVATE edr_egress_policy)
edr_apply_test_warnings(test_egress_request_policy)
add_test(NAME egress_request_policy COMMAND test_egress_request_policy)
add_executable(test_command_result_egress test_command_result_egress.c
  ${CMAKE_SOURCE_DIR}/src/command/shell_exec.c
  ${CMAKE_SOURCE_DIR}/src/command/command_util.c
  ${CMAKE_SOURCE_DIR}/src/command/forensic_result_contract.c
  ${CMAKE_SOURCE_DIR}/src/command/command_state.c
  ${CMAKE_SOURCE_DIR}/src/command/command_cancel.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/transport/command_result_json.c)
target_link_libraries(test_command_result_egress PRIVATE edr_egress_policy Threads::Threads)
if(WIN32)
  target_sources(test_command_result_egress PRIVATE ${CMAKE_SOURCE_DIR}/src/platform/windows_spawn_lock.c)
  target_link_libraries(test_command_result_egress PRIVATE advapi32 ws2_32)
endif()
edr_apply_test_warnings(test_command_result_egress)
add_test(NAME command_result_egress COMMAND test_command_result_egress)
add_test(NAME command_result_fair_batch COMMAND test_command_result_egress --fair-result-batch)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(test_linux_audit_process test_linux_audit_process.c
    ${CMAKE_SOURCE_DIR}/src/collector/linux_audit_process.c)
  target_include_directories(test_linux_audit_process PRIVATE ${CMAKE_SOURCE_DIR}/src/collector)
  edr_apply_test_warnings(test_linux_audit_process)
  add_test(NAME linux_audit_process_identity COMMAND test_linux_audit_process)

  add_executable(test_alert_file_metadata_linux test_alert_file_metadata_linux.c)
  target_include_directories(test_alert_file_metadata_linux PRIVATE ${CMAKE_SOURCE_DIR}/include)
  edr_apply_test_warnings(test_alert_file_metadata_linux)
  add_test(NAME alert_file_metadata_linux COMMAND test_alert_file_metadata_linux)
endif()
add_test(NAME alert_window_private_result_egress COMMAND test_command_result_egress --alert-window)

add_executable(test_command_result_compaction test_command_result_compaction.c
  ${CMAKE_SOURCE_DIR}/src/command/command_state.c
  ${CMAKE_SOURCE_DIR}/src/command/command_cancel.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/transport/command_result_json.c)
target_link_libraries(test_command_result_compaction PRIVATE edr_egress_policy Threads::Threads)
if(WIN32)
  target_link_libraries(test_command_result_compaction PRIVATE advapi32 ws2_32)
endif()
edr_apply_test_warnings(test_command_result_compaction)
add_test(NAME command_result_compaction COMMAND test_command_result_compaction)


target_link_libraries(test_deep_collector_manifest PRIVATE edr_egress_policy)

if(SQLite3_FOUND)
  add_executable(test_queue_recovery test_queue_recovery.c
    ${CMAKE_SOURCE_DIR}/src/storage/queue_sqlite.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/src/core/time_util.c
    ${CMAKE_SOURCE_DIR}/src/transport/report_events_ack.c
    ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c)
  target_compile_definitions(test_queue_recovery PRIVATE EDR_HAVE_SQLITE=1 EDR_STORAGE_QUEUE_TESTING=1)
  target_sources(test_queue_recovery PRIVATE ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c)
  target_compile_definitions(test_queue_recovery PRIVATE EDR_HAVE_NANOPB=1)
  target_link_libraries(test_queue_recovery PRIVATE edr_validation_trace)
  target_link_libraries(test_queue_recovery PRIVATE edr_egress_policy Threads::Threads)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(test_queue_recovery PRIVATE SQLite3::SQLite3)
  else()
    target_link_libraries(test_queue_recovery PRIVATE SQLite::SQLite3)
  endif()
  edr_apply_test_warnings(test_queue_recovery)
  add_test(NAME queue_recovery_real_codec COMMAND test_queue_recovery)
  set_tests_properties(queue_recovery_real_codec PROPERTIES TIMEOUT 60)
endif()


# Compile the actual queue/codec/HTTPS owners, with the agent's exact build
# features. The test entry point only uses synthetic loopback data; collectors
# and the service main loop are never started.
if(SQLite3_FOUND AND OpenSSL_FOUND)
  get_target_property(_egress_agent_sources edr_agent SOURCES)
  set(_egress_tls_sources)
  foreach(_source IN LISTS _egress_agent_sources)
    if(NOT _source MATCHES "(^|/)main\\.c$|\\.rc$")
      if(IS_ABSOLUTE "${_source}")
        list(APPEND _egress_tls_sources "${_source}")
      else()
        list(APPEND _egress_tls_sources "${CMAKE_SOURCE_DIR}/${_source}")
      endif()
    endif()
  endforeach()
  # These fixtures exercise the same runtime owners with identical features.
  # Compile those owners once, retaining assertion-enabled test objects rather
  # than reusing the product's release objects. agent.c is embedded by the
  # policy/startup fixtures; pmfe_engine.c has lifecycle-only timing hooks.
  # Keep both translation units in each fixture so their substitutions and
  # test-only definitions cannot leak into another fixture or the product.
  set(_runtime_test_agent_source ${CMAKE_SOURCE_DIR}/src/core/agent.c)
  set(_runtime_test_pmfe_source ${CMAKE_SOURCE_DIR}/src/pmfe/pmfe_engine.c)
  list(REMOVE_ITEM _egress_tls_sources
    ${_runtime_test_agent_source} ${_runtime_test_pmfe_source})
  add_library(edr_runtime_test_common OBJECT ${_egress_tls_sources})
  target_include_directories(edr_runtime_test_common PUBLIC
    $<TARGET_PROPERTY:edr_agent,INCLUDE_DIRECTORIES>)
  target_compile_definitions(edr_runtime_test_common PUBLIC
    $<TARGET_PROPERTY:edr_agent,COMPILE_DEFINITIONS>)
  target_link_libraries(edr_runtime_test_common PUBLIC
    $<TARGET_PROPERTY:edr_agent,LINK_LIBRARIES>)
  edr_apply_test_warnings(edr_runtime_test_common)

  if((WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux") AND EDR_WITH_INGEST_HTTPS_OPENSSL)
    add_executable(test_forensic_upload_capability test_forensic_upload_capability.c
      ${_runtime_test_pmfe_source})
    target_link_libraries(test_forensic_upload_capability PRIVATE edr_runtime_test_common)
    edr_apply_test_warnings(test_forensic_upload_capability)
    add_test(NAME forensic_upload_capability COMMAND test_forensic_upload_capability)
    set_tests_properties(forensic_upload_capability PROPERTIES TIMEOUT 20)
  endif()

  add_executable(test_egress_tls_client test_egress_tls_client.c
    ${_runtime_test_agent_source} ${_runtime_test_pmfe_source})
  target_link_libraries(test_egress_tls_client PRIVATE edr_runtime_test_common)
  target_compile_definitions(test_egress_tls_client PRIVATE EDR_TEST_EXTENDED_EGRESS=1)
  edr_apply_test_warnings(test_egress_tls_client)
  add_executable(test_alert_window_signed_replay test_alert_window_signed_replay.c
    ${_runtime_test_agent_source} ${_runtime_test_pmfe_source})
  target_link_libraries(test_alert_window_signed_replay PRIVATE edr_runtime_test_common)
  edr_apply_test_warnings(test_alert_window_signed_replay)
  # The signed process replay uses synthetic XML and the real storage path.
  # Exercise it on system SQLite too, independent of the optional rule writer.
  if((WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux") AND EDR_WITH_INGEST_HTTPS_OPENSSL)
    add_test(NAME signed_process_script_replay COMMAND ${Python3_EXECUTABLE} -B -c
      "import os,subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--history-v2-process-post'],cwd=d.name,env={k:v for k,v in os.environ.items() if not k.startswith('EDR_')},check=True)"
      $<TARGET_FILE:test_alert_window_signed_replay>)
    set_tests_properties(signed_process_script_replay PROPERTIES TIMEOUT 30)
  endif()
  if(EDR_WITH_SQLCIPHER)
    add_executable(test_sqlcipher_provider test_sqlcipher_provider.c)
    target_link_libraries(test_sqlcipher_provider PRIVATE SQLite3::SQLite3)
    target_compile_definitions(test_sqlcipher_provider PRIVATE EDR_SQLCIPHER_VERSION="${EDR_SQLCIPHER_VERSION}")
    edr_apply_test_warnings(test_sqlcipher_provider)
    # Stock SQLite owns the input and final read. Never point the probe at
    # installed data. An immutable read is safe after both writers closed and
    # the WAL is confirmed empty, even when the host cannot open WAL mode=ro.
    add_test(NAME sqlcipher_provider COMMAND ${Python3_EXECUTABLE} -B -c [=[
import pathlib, sqlite3, subprocess, sys, tempfile
from contextlib import closing
with tempfile.TemporaryDirectory() as work:
    path = pathlib.Path(work) / "legacy.db"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE items(value TEXT)")
        db.execute("INSERT INTO items VALUES('plain')")
    subprocess.run([sys.argv[1]], cwd=work, timeout=60, check=True)
    wal = path.with_name("legacy.db-wal")
    if wal.exists() and wal.stat().st_size:
        raise ValueError("legacy writer left outstanding WAL data")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        if db.execute("SELECT value FROM items ORDER BY rowid").fetchall() != [("plain",), ("retained",)]:
            raise ValueError("stock SQLite could not verify legacy rows")
]=] $<TARGET_FILE:test_sqlcipher_provider>)
    add_test(NAME evidence_history_dual COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/test_history_dual.py $<TARGET_FILE:test_alert_window_signed_replay>)
    add_test(NAME dual_history_rollback COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/test_history_rollback.py $<TARGET_FILE:edr_agent>)
    set_tests_properties(sqlcipher_provider evidence_history_dual dual_history_rollback PROPERTIES TIMEOUT 120)
  endif()
  # The 4104 sequence writer needs the real matcher and its test clock.
  # The canonical tests and history trials both enable the clock.
  if(EDR_PCRE2_AVAILABLE AND EDR_WITH_P0_RULES_OPENSSL AND
     (EDR_P0_TEST_CONFIG_AVAILABLE OR EDR_TEST_HISTORY_SEGMENTS))
    add_test(NAME p0_script_marker_recall COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_script_markers.py
      $<TARGET_FILE:test_command_fact_transport> $<TARGET_FILE:test_alert_window_signed_replay>)
    set_tests_properties(p0_script_marker_recall PROPERTIES TIMEOUT 90)
    add_test(NAME p0_script_evidence COMMAND ${Python3_EXECUTABLE} -B -c
      "import os,subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--p0-script-evidence'],cwd=d.name,env={k:v for k,v in os.environ.items() if not k.startswith('EDR_')},check=True)"
      $<TARGET_FILE:test_command_fact_transport>)
    set_tests_properties(p0_script_evidence PROPERTIES TIMEOUT 30)
    add_test(NAME p0_script_cas COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/test_p0_script_cas.py
      $<TARGET_FILE:test_command_fact_transport> $<TARGET_FILE:test_alert_window_signed_replay>
      $<TARGET_FILE:edr_agent>)
    set_tests_properties(p0_script_cas PROPERTIES TIMEOUT 120)
  endif()
  if(EDR_TEST_HISTORY_SEGMENTS)
    # Keep experiment definitions off the installed Agent. A stock SQLite
    # library cannot link sqlite3_key and cannot silently run this trial.
    add_executable(test_ordinary_history_segment test_ordinary_history_segment.c)
    target_link_libraries(test_ordinary_history_segment PRIVATE edr_ave_test_common)
    edr_apply_test_warnings(test_ordinary_history_segment)
    add_executable(test_ordinary_history_compact test_ordinary_history_compact.c)
    target_link_libraries(test_ordinary_history_compact PRIVATE edr_ave_test_common)
    edr_apply_test_warnings(test_ordinary_history_compact)
    add_test(NAME ordinary_history_compact_codec COMMAND test_ordinary_history_compact)
    add_test(NAME ordinary_history_segment_recovery COMMAND test_ordinary_history_segment)
    set_tests_properties(ordinary_history_segment_recovery ordinary_history_compact_codec PROPERTIES TIMEOUT 30)
    foreach(target edr_runtime_test_common test_command_fact_transport test_ordinary_history_segment test_ordinary_history_compact)
      target_compile_definitions(${target} PRIVATE EDR_TEST_HISTORY_SEGMENTS=1
        EDR_LOCAL_EVIDENCE_CACHE_TESTING=1 SQLITE_HAS_CODEC=1 EDR_HAVE_OPENSSL_FL=1)
      target_include_directories(${target} BEFORE PRIVATE ${SQLite3_INCLUDE_DIR})
      target_link_libraries(${target} PRIVATE OpenSSL::Crypto)
      if(EDR_ZSTD_TARGET)
        target_link_libraries(${target} PRIVATE ${EDR_ZSTD_TARGET})
      else()
        target_include_directories(${target} PRIVATE ${EDR_ZSTD_INCLUDE_DIR})
        target_link_libraries(${target} PRIVATE ${EDR_ZSTD_LIBRARY})
      endif()
    endforeach()
    target_compile_definitions(test_alert_window_signed_replay PRIVATE
      EDR_LOCAL_EVIDENCE_CACHE_TESTING=1 EDR_TEST_HISTORY_SEGMENTS=1)
    foreach(layout segment compact direct)
      add_test(NAME ordinary_history_${layout}_pages COMMAND ${Python3_EXECUTABLE} -c
        "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--history-${layout}-pages'],cwd=d.name,check=True)"
        $<TARGET_FILE:test_alert_window_signed_replay>)
      set_tests_properties(ordinary_history_${layout}_pages PROPERTIES TIMEOUT 30)
    endforeach()
    add_test(NAME ordinary_history_trial_replay COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/run_ordinary_history_replay_trial.py $<TARGET_FILE:test_alert_window_signed_replay>)
    set_tests_properties(ordinary_history_trial_replay PROPERTIES TIMEOUT 90)
    add_test(NAME ordinary_history_preview_profiles COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/run_ordinary_history_replay_trial.py $<TARGET_FILE:test_alert_window_signed_replay>
      --profiles --layouts control direct paged --levels 0 1)
    add_test(NAME ordinary_history_4104_projections COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/run_ordinary_history_replay_trial.py $<TARGET_FILE:test_alert_window_signed_replay>
      --profiles xml-distinct xml-stable xml-varied --layouts control direct paged --levels 0 1)
    add_test(NAME ordinary_history_signed_scope COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/run_ordinary_history_scope_trial.py $<TARGET_FILE:test_alert_window_signed_replay>)
    add_test(NAME ordinary_history_case_hold COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/run_ordinary_history_hold_trial.py $<TARGET_FILE:test_alert_window_signed_replay>)
    add_test(NAME ordinary_history_script_pair COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/run_ordinary_history_pair_trial.py $<TARGET_FILE:test_alert_window_signed_replay>)
    add_test(NAME ordinary_history_script_recovery COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/run_ordinary_history_recovery_trial.py $<TARGET_FILE:test_alert_window_signed_replay>)
    add_test(NAME ordinary_history_script_pages COMMAND ${Python3_EXECUTABLE} -c
      "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--history-v2-script-pages'],cwd=d.name,check=True)"
      $<TARGET_FILE:test_alert_window_signed_replay>)
    set_tests_properties(ordinary_history_script_pages PROPERTIES TIMEOUT 30)
    add_test(NAME ordinary_history_preview_format COMMAND ${Python3_EXECUTABLE} -c
      "import os,subprocess,sys,tempfile
for layout in ['direct','segment']:
    for level,test in [('0','trial-format'),('1','trial-format'),('1',layout+'-pages'),('3',layout+'-corrupt'),('5','trial-edges')]:
        env = {k:v for k,v in os.environ.items() if not k.startswith('EDR_')}
        env.update(EDR_TEST_HISTORY_SEGMENTS='1',EDR_TEST_HISTORY_GROW='page',
                   EDR_TEST_HISTORY_COMPACT='direct' if layout=='direct' else '0',EDR_TEST_HISTORY_ZSTD=level)
        with tempfile.TemporaryDirectory() as d:
            subprocess.run([sys.argv[1],'--history-'+test],env=env,cwd=d,check=True,timeout=30)"
      $<TARGET_FILE:test_alert_window_signed_replay>)
    set_tests_properties(ordinary_history_preview_profiles ordinary_history_4104_projections ordinary_history_signed_scope
      ordinary_history_case_hold ordinary_history_script_pair ordinary_history_script_recovery
      ordinary_history_preview_format PROPERTIES TIMEOUT 90)
    foreach(scenario metadata edges)
      add_test(NAME ordinary_history_trial_${scenario} COMMAND ${Python3_EXECUTABLE} -c
        "import os,pathlib,subprocess,sys,tempfile
for mode,compact,grow in [('0','0','0'),('text','0','0'),('1','1','0'),('1','direct','0'),('1','0','0'),('1','0','1'),('1','0','page')]:
    with tempfile.TemporaryDirectory() as d:
        env = {k:v for k,v in os.environ.items() if not k.startswith('EDR_')}
        env.update(EDR_TEST_HISTORY_SEGMENTS=mode,EDR_TEST_HISTORY_COMPACT=compact,EDR_TEST_HISTORY_GROW=grow)
        subprocess.run([sys.argv[1],'--history-trial-${scenario}'],env=env,cwd=d,check=True)
        if '${scenario}' == 'edges':
            sizes = {p.name:p.stat().st_blocks*512 for p in pathlib.Path(d).glob('script-edges.db*')}
            history = sum(v for k,v in sizes.items() if '.ordinary-history' in k)
            print('layout',mode,compact,grow,'history_bytes',history,'cache_bytes',sum(sizes.values()),flush=True)"
        $<TARGET_FILE:test_alert_window_signed_replay>)
      set_tests_properties(ordinary_history_trial_${scenario} PROPERTIES TIMEOUT 60)
    endforeach()
  endif()
  if(EDR_ENABLE_REGISTRY_CONTENT_PILOT AND NOT WIN32)
    # Portable test-only storage. Never set these for the non-Windows product.
    target_compile_definitions(edr_runtime_test_common PRIVATE
      EDR_ENABLE_REGISTRY_CONTENT_PILOT=1 EDR_REGISTRY_CONTENT_HOST_TEST_ONLY=1)
    target_compile_definitions(test_alert_window_signed_replay PRIVATE
      EDR_ENABLE_REGISTRY_CONTENT_PILOT=1 EDR_REGISTRY_CONTENT_HOST_TEST_ONLY=1)
    add_test(NAME registry_content_nonwindows_product_excluded COMMAND ${Python3_EXECUTABLE} -c
      "import pathlib,sys; product=pathlib.Path(sys.argv[1]).read_bytes(); assert not any(word in product for word in (b'EDR_REGISTRY_CONTENT_PILOT_GRANT',b'registry-content-pilot',b'registry_transition_content_v1',b'query_registry_content_json'))"
      $<TARGET_FILE:edr_agent>)
  endif()
  add_test(NAME alert_window_signed_replay COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1]],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  set_tests_properties(alert_window_signed_replay PROPERTIES TIMEOUT 30)
  add_test(NAME evidence_cache_admission COMMAND ${Python3_EXECUTABLE} -B
    ${CMAKE_CURRENT_SOURCE_DIR}/probe_cache_admission.py $<TARGET_FILE:test_alert_window_signed_replay>)
  set_tests_properties(evidence_cache_admission PROPERTIES TIMEOUT 90)
  add_test(NAME alert_window_history_contract COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--history-window'],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  add_test(NAME ordinary_history_page_trial COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--history-page-trial'],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  add_test(NAME ordinary_history_signed_v2 COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--history-v2'],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  foreach(selection windows edges)
    add_test(NAME ordinary_history_v2_${selection} COMMAND ${Python3_EXECUTABLE} -c
      "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--history-v2-${selection}'],cwd=d.name,check=True)"
      $<TARGET_FILE:test_alert_window_signed_replay>)
    set_tests_properties(ordinary_history_v2_${selection} PROPERTIES TIMEOUT 60)
  endforeach()
  set_tests_properties(alert_window_history_contract ordinary_history_page_trial ordinary_history_signed_v2 PROPERTIES TIMEOUT 30)
  add_test(NAME alert_window_signed_gap_detail COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--gap-detail'],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  set_tests_properties(alert_window_signed_gap_detail PROPERTIES TIMEOUT 30)
  add_test(NAME alert_window_signed_network_port COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1]],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  set_tests_properties(alert_window_signed_network_port PROPERTIES TIMEOUT 30
    ENVIRONMENT "EDR_TEST_SIGNED_NETWORK_PORT=1")
  add_test(NAME alert_window_signed_registry_observation COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1]],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  set_tests_properties(alert_window_signed_registry_observation PROPERTIES TIMEOUT 30
    ENVIRONMENT "EDR_TEST_SIGNED_REGISTRY_OBSERVATION=1")
  add_test(NAME alert_window_signed_registry_transition COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--registry-transition', 'extended'],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  set_tests_properties(alert_window_signed_registry_transition PROPERTIES TIMEOUT 30)
  add_test(NAME alert_window_signed_registry_audit_observations
    COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1], '--registry-audit-observations', 'candidate'],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  set_tests_properties(alert_window_signed_registry_audit_observations PROPERTIES TIMEOUT 30)
  if(EDR_ENABLE_REGISTRY_CONTENT_PILOT)
    add_test(NAME registry_content_pilot_signed COMMAND ${Python3_EXECUTABLE} -c
      "import os,subprocess,sys,tempfile,time; env=dict(os.environ,EDR_TEST_TRANSITION_STAMP=str(time.time_ns()-1000000000)); temp=tempfile.TemporaryDirectory(); runs=[subprocess.check_output([sys.argv[1],'--registry-content-pilot',arm],cwd=tempfile.mkdtemp(dir=temp.name),env=env,text=True) for arm in ('disabled','enabled')]; print(''.join(runs),end=''); receipts=lambda run:[line for line in run.splitlines() if line.startswith(('legacy_receipt=','audit_observation_receipt='))]; assert len(receipts(runs[0]))==3 and receipts(runs[0])==receipts(runs[1])"
      $<TARGET_FILE:test_alert_window_signed_replay>)
    set_tests_properties(registry_content_pilot_signed PROPERTIES TIMEOUT 30)
    add_test(NAME registry_content_pilot_actor_replay COMMAND ${Python3_EXECUTABLE} -c
      "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1],'--registry-content-pilot-actor'],cwd=d.name,check=True)"
      $<TARGET_FILE:test_alert_window_signed_replay>)
    set_tests_properties(registry_content_pilot_actor_replay PROPERTIES TIMEOUT 30)
    if(NOT WIN32 AND EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
      add_test(NAME registry_content_preserves_file_pilot_reserve COMMAND ${Python3_EXECUTABLE} -c
        "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); [subprocess.run([sys.argv[1],'--registry-content-pilot-headroom',arm],cwd=tempfile.mkdtemp(dir=d.name),check=True) for arm in ('file-only','dual')]"
        $<TARGET_FILE:test_alert_window_signed_replay>)
    endif()
  endif()
  add_test(NAME alert_window_signed_file_write COMMAND ${Python3_EXECUTABLE} -c
    "import subprocess,sys,tempfile; d=tempfile.TemporaryDirectory(); subprocess.run([sys.argv[1]],cwd=d.name,check=True)"
    $<TARGET_FILE:test_alert_window_signed_replay>)
  set_tests_properties(alert_window_signed_file_write PROPERTIES TIMEOUT 30
    ENVIRONMENT "EDR_TEST_SIGNED_FILE_WRITE=1")
  add_test(NAME alert_window_private_transport COMMAND ${Python3_EXECUTABLE} -B
    ${CMAKE_SOURCE_DIR}/tests/test_alert_window_transport.py $<TARGET_FILE:test_alert_window_signed_replay>)
  set_tests_properties(alert_window_private_transport PROPERTIES TIMEOUT 45)

  add_executable(test_forensic_baseline_staging test_forensic_baseline_staging.c
    ${_runtime_test_agent_source} ${_runtime_test_pmfe_source})
  target_link_libraries(test_forensic_baseline_staging PRIVATE edr_runtime_test_common)
  edr_apply_test_warnings(test_forensic_baseline_staging)
  add_test(NAME forensic_baseline_staging COMMAND test_forensic_baseline_staging)
  set_tests_properties(forensic_baseline_staging PROPERTIES TIMEOUT 30)
  add_test(NAME egress_loopback_mtls COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_SOURCE_DIR}/tests/test_egress_tls_receiver.py
    --client $<TARGET_FILE:test_egress_tls_client> --exclude-update-download)
  set_tests_properties(egress_loopback_mtls PROPERTIES TIMEOUT 150)
  # The delivery timing contracts need their own finite budget; the original
  # DNS/TLS and signed-admission scenarios retain the original deadline.
  add_test(NAME egress_command_delivery_mtls COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_SOURCE_DIR}/tests/test_egress_tls_receiver.py
    --client $<TARGET_FILE:test_egress_tls_client> --command-delivery-only)
  set_tests_properties(egress_command_delivery_mtls PROPERTIES TIMEOUT 150)
  # Keep the original contracts' finite budget while admitting the new signed
  # download contracts through the same native client and real mTLS receiver.
  add_test(NAME egress_update_download_mtls COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_SOURCE_DIR}/tests/test_egress_tls_receiver.py
    --client $<TARGET_FILE:test_egress_tls_client> --update-download-only)
  set_tests_properties(egress_update_download_mtls PROPERTIES TIMEOUT 150)
  add_test(NAME attack_surface_command_admission COMMAND test_egress_tls_client
    --attack-surface-admission ${CMAKE_CURRENT_BINARY_DIR}/asurf-admission-state)
  set_tests_properties(attack_surface_command_admission PROPERTIES TIMEOUT 30)
  add_test(NAME authorized_local_query_contract COMMAND test_egress_tls_client
    --local-query-contract ${CMAKE_CURRENT_BINARY_DIR}/authorized-local-query-state)
  set_tests_properties(authorized_local_query_contract PROPERTIES TIMEOUT 30)
  add_executable(test_pmfe_lifecycle test_pmfe_lifecycle.c
    ${_runtime_test_agent_source} ${_runtime_test_pmfe_source})
  target_compile_definitions(test_pmfe_lifecycle PRIVATE EDR_PMFE_LIFECYCLE_TESTING=1)
  target_link_libraries(test_pmfe_lifecycle PRIVATE edr_runtime_test_common)
  edr_apply_test_warnings(test_pmfe_lifecycle)
  add_test(NAME pmfe_lifecycle_policy_switch COMMAND test_pmfe_lifecycle)
  set_tests_properties(pmfe_lifecycle_policy_switch PROPERTIES TIMEOUT 60)
endif()

add_executable(test_runtime_health test_runtime_health.c)
edr_apply_test_warnings(test_runtime_health)
add_test(NAME installer_runtime_health_classification COMMAND test_runtime_health)

add_executable(test_report_events_ack test_report_events_ack.c
  ${CMAKE_SOURCE_DIR}/src/transport/report_events_ack.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_report_events_ack PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_report_events_ack)
add_test(NAME report_events_ack_contract COMMAND test_report_events_ack
  ${CMAKE_SOURCE_DIR}/tests/testdata/report_events_ack_v1.json)

add_executable(test_validation_trace test_validation_trace.c)
target_link_libraries(test_validation_trace PRIVATE edr_validation_trace)
edr_apply_test_warnings(test_validation_trace)
add_test(NAME validation_trace_contract COMMAND test_validation_trace)
set_tests_properties(validation_trace_contract PROPERTIES TIMEOUT 20)

add_executable(test_builtin_forensic_bundle ${CMAKE_CURRENT_SOURCE_DIR}/test_builtin_forensic_bundle.c)
edr_apply_test_warnings(test_builtin_forensic_bundle)
add_test(NAME builtin_forensic_bundle COMMAND test_builtin_forensic_bundle)
if(UNIX AND TARGET forensic_collector)
  add_test(NAME builtin_forensic_bundle_regressions
    COMMAND ${CMAKE_COMMAND} -E env "BIN=$<TARGET_FILE:forensic_collector>"
      ${Python3_EXECUTABLE} -B ${CMAKE_SOURCE_DIR}/tools/forensic_collector/test_bundle.py)
endif()

# The same focused contract list owns the build dependencies and CTest label.
# Native Windows runner refuses missing real SQLite/IR/TLS contracts.
add_custom_target(telemetry_minimization_tests)
# SQLite resource ownership uses Python and needs no native build target.
add_test(NAME egress_receiver_resources COMMAND ${Python3_EXECUTABLE} -B
  ${CMAKE_CURRENT_SOURCE_DIR}/test_egress_tls_receiver_resources.py)
set_tests_properties(egress_receiver_resources PROPERTIES LABELS telemetry-minimization)

function(edr_minimization_test test_name target_name)
  if(TEST "${test_name}" AND TARGET "${target_name}")
    set_property(TEST "${test_name}" APPEND PROPERTY LABELS telemetry-minimization)
    add_dependencies(telemetry_minimization_tests "${target_name}")
  endif()
endfunction()
edr_minimization_test(egress_batch_policy test_egress_batch_policy)
edr_minimization_test(egress_request_policy test_egress_request_policy)
edr_minimization_test(command_result_egress test_command_result_egress)
edr_minimization_test(alert_window_private_result_egress test_command_result_egress)
edr_minimization_test(alert_window_signed_replay test_alert_window_signed_replay)
edr_minimization_test(alert_window_signed_network_port test_alert_window_signed_replay)
edr_minimization_test(alert_window_signed_file_write test_alert_window_signed_replay)
edr_minimization_test(alert_window_private_transport test_alert_window_signed_replay)
edr_minimization_test(command_result_compaction test_command_result_compaction)
edr_minimization_test(authorized_local_query_contract test_egress_tls_client)
edr_minimization_test(queue_recovery_real_codec test_queue_recovery)
edr_minimization_test(evidence_recall_contract test_evidence_recall_contract)
edr_minimization_test(local_evidence_cache_candidate test_local_evidence_cache_candidate)
edr_minimization_test(local_evidence_cache_migration test_local_evidence_cache_candidate)
edr_minimization_test(local_evidence_cache_retention test_local_evidence_cache_candidate)
edr_minimization_test(local_evidence_cache_context_layout test_local_evidence_cache_candidate)
edr_minimization_test(local_evidence_cache_startup_budget test_local_evidence_cache_candidate)
edr_minimization_test(local_evidence_cache_pressure_continuation test_local_evidence_cache_candidate)
edr_minimization_test(storage_queue_sqlite_contract test_storage_queue_sqlite)
edr_minimization_test(p0_source_only_capacity_recovery test_p0_source_only_capacity_recovery)
edr_minimization_test(detection_decision_combo test_detection_decision)
edr_minimization_test(detection_regression_scenarios test_detection_regression)
edr_minimization_test(detection_sensor_bridge test_detection_sensor_bridge)
edr_minimization_test(etw_process_payload_identity_native test_etw_process_payload_windows)
edr_minimization_test(collector_file_read_windows test_collector_file_read_windows)
edr_minimization_test(process_tree_cache test_process_tree_cache)
edr_minimization_test(parent_context_binding test_parent_context_binding)
edr_minimization_test(process_create_coalescer_state_machine test_process_create_coalescer)
edr_minimization_test(telemetry_admission test_telemetry_admission)
edr_minimization_test(deep_collector_manifest test_deep_collector_manifest)
edr_minimization_test(p0_source_only_durable_contract test_p0_source_only_durable_contract)
edr_minimization_test(egress_loopback_mtls test_egress_tls_client)
edr_minimization_test(egress_command_delivery_mtls test_egress_tls_client)
edr_minimization_test(egress_update_download_mtls test_egress_tls_client)
edr_minimization_test(pmfe_lifecycle_policy_switch test_pmfe_lifecycle)
edr_minimization_test(report_events_ack_contract test_report_events_ack)
edr_minimization_test(health_upload test_health_upload)
edr_minimization_test(behavior_record_alert_proto_contract test_behavior_record_alert_proto)
edr_minimization_test(behavior_record_alert_emit_contract test_behavior_record_alert_emit)
edr_minimization_test(ave_parent_integrity test_ave_parent_integrity)
edr_minimization_test(ave_parent_integrity_mutex test_ave_parent_integrity_mutex)

edr_minimization_test(validation_trace_contract test_validation_trace)

if(EDR_PCRE2_AVAILABLE AND EDR_WITH_P0_RULES_OPENSSL AND OpenSSL_FOUND)
  get_target_property(_p0_operation_sources test_p0_rule_ir_record_golden SOURCES)
  list(REMOVE_ITEM _p0_operation_sources ${CMAKE_SOURCE_DIR}/src/preprocess/p0_rule_ir_record_golden_test.c)
  add_executable(test_p0_operation test_p0_operation.c ${_p0_operation_sources})
  target_include_directories(test_p0_operation PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_p0_operation PRIVATE EDR_HAVE_OPENSSL_FL=1)
  # Both fixtures consume authenticated EDR1 bytes. Keep the verified static
  # PCRE2 headers ahead of OpenSSL/SQLite's shared vcpkg include directory.
  target_link_libraries(test_p0_operation PRIVATE ${EDR_PCRE2_TARGET} OpenSSL::Crypto edr_ave_test_common)
  edr_apply_test_warnings(test_p0_operation)
  add_test(NAME p0_operation COMMAND test_p0_operation)
  set_tests_properties(p0_operation PROPERTIES ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc")
  add_executable(test_p0_rule_ir_purpose_archive test_p0_rule_ir_purpose_archive.c ${_p0_operation_sources}
    ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
    ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c)
  target_include_directories(test_p0_rule_ir_purpose_archive PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_p0_rule_ir_purpose_archive PRIVATE
    EDR_P0_ENCRYPT_TESTING=1 EDR_P0_RULE_IR_TESTING=1 EDR_HAVE_OPENSSL_FL=1)
  target_link_libraries(test_p0_rule_ir_purpose_archive PRIVATE ${EDR_PCRE2_TARGET} OpenSSL::Crypto edr_ave_test_common)
  edr_apply_test_warnings(test_p0_rule_ir_purpose_archive)
  add_test(NAME p0_rule_ir_purpose_archive COMMAND test_p0_rule_ir_purpose_archive)
  set_tests_properties(p0_rule_ir_purpose_archive PROPERTIES ENVIRONMENT "EDR_P0_IR_PATH=${EDR_P0_TEST_CONFIG_DIR}/p0_rule_bundle_ir_v1.json.enc")
  add_executable(test_p0_projection_startup test_p0_projection_startup.c ${_p0_operation_sources})
  target_include_directories(test_p0_projection_startup PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_p0_projection_startup PRIVATE
    EDR_P0_ENCRYPT_TESTING=1 EDR_P0_RULE_IR_TESTING=1 EDR_HAVE_OPENSSL_FL=1)
  target_link_libraries(test_p0_projection_startup PRIVATE ${EDR_PCRE2_TARGET} OpenSSL::Crypto Threads::Threads)
  edr_apply_test_warnings(test_p0_projection_startup)
  add_test(NAME p0_projection_startup COMMAND test_p0_projection_startup)
  set_tests_properties(p0_projection_startup PROPERTIES TIMEOUT 20)
elseif(EDR_PCRE2_AVAILABLE)
  message(STATUS "P0 encrypted operation/purpose fixtures require EDR_WITH_P0_RULES_OPENSSL and OpenSSL::Crypto")
endif()

# Canonical v10 inputs carry purpose authority and must use authenticated EDR1
# bytes through the real loader, including in matcher and transport fixtures.
if(EDR_PCRE2_AVAILABLE AND EDR_WITH_P0_RULES_OPENSSL AND OpenSSL_FOUND)
  foreach(_authenticated_p0_fixture
      edr_test_p0_direct_common test_p0_source_only_durable_contract test_p0_observation_semantics
      test_p0_candidate_replay test_p0_rule_ir_record_golden
      test_process_command_admission test_p0_validation_matrix test_command_fact_transport)
    if(TARGET ${_authenticated_p0_fixture})
      target_compile_definitions(${_authenticated_p0_fixture} PRIVATE EDR_HAVE_OPENSSL_FL=1)
      target_link_libraries(${_authenticated_p0_fixture} PRIVATE OpenSSL::Crypto)
    endif()
  endforeach()
elseif(EDR_PCRE2_AVAILABLE AND EDR_P0_TEST_CONFIG_AVAILABLE)
  message(FATAL_ERROR "Canonical P0 integration fixtures require OpenSSL for authenticated EDR1 inputs")
endif()

edr_minimization_test(p0_observation_semantics test_p0_observation_semantics)
edr_minimization_test(p0_operation test_p0_operation)
edr_minimization_test(p0_rule_ir_record_golden test_p0_rule_ir_record_golden)
edr_minimization_test(p0_rule_ir_snapshot test_p0_rule_ir_snapshot)

edr_minimization_test(p0_rule_ir_purpose_archive test_p0_rule_ir_purpose_archive)
edr_minimization_test(ave_sdk_smoke test_ave_sdk)

# Synthetic plaintext fixtures and retained purpose envelopes stay in the build
# directory; production targets never accept plaintext historical authority.
foreach(_p0_fixture p0_source_only_durable_contract p0_observation_semantics
    p0_rule_ir_record_golden p0_rule_ir_exclusions p0_rule_ir_snapshot
    p0_rule_ir_envelope_boundary p0_validation_matrix p0_operation p0_candidate_replay)
  if(TARGET test_${_p0_fixture})
    target_compile_definitions(test_${_p0_fixture} PRIVATE EDR_P0_RULE_IR_TESTING=1)
    if(TEST ${_p0_fixture})
      set_property(TEST ${_p0_fixture} APPEND PROPERTY ENVIRONMENT
        "EDR_P0_PURPOSE_ARCHIVE_BASE=${CMAKE_CURRENT_BINARY_DIR}/${_p0_fixture}-authority")
    endif()
  endif()
endforeach()
if(TEST windows_rule_semantic_audit)
  set_property(TEST windows_rule_semantic_audit APPEND PROPERTY ENVIRONMENT
    "EDR_P0_PURPOSE_ARCHIVE_BASE=${CMAKE_CURRENT_BINARY_DIR}/windows-rule-audit-authority")
endif()
edr_minimization_test(p0_validation_matrix test_p0_validation_matrix)

add_executable(test_periodic_schedule ${CMAKE_CURRENT_SOURCE_DIR}/test_periodic_schedule.c)
target_include_directories(test_periodic_schedule PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_periodic_schedule)
add_test(NAME periodic_schedule_boundaries COMMAND test_periodic_schedule)

if(SQLite3_FOUND AND OpenSSL_FOUND AND EDR_WITH_INGEST_HTTPS_OPENSSL)
  add_executable(test_conditional_policy test_conditional_policy.c ${_runtime_test_pmfe_source})
  target_link_libraries(test_conditional_policy PRIVATE edr_runtime_test_common)
  edr_apply_test_warnings(test_conditional_policy)
  add_test(NAME conditional_policy_authenticated_cache COMMAND ${Python3_EXECUTABLE} -B
    ${CMAKE_SOURCE_DIR}/tests/test_conditional_policy.py --client $<TARGET_FILE:test_conditional_policy>)
  set_tests_properties(conditional_policy_authenticated_cache PROPERTIES TIMEOUT 60)

  add_executable(test_evidence_cache_policy test_evidence_cache_policy.c ${_runtime_test_pmfe_source})
  target_link_libraries(test_evidence_cache_policy PRIVATE edr_runtime_test_common)
  edr_apply_test_warnings(test_evidence_cache_policy)
  add_test(NAME evidence_cache_signed_policy COMMAND ${Python3_EXECUTABLE} -B
    ${CMAKE_SOURCE_DIR}/tests/test_evidence_cache_policy.py --client $<TARGET_FILE:test_evidence_cache_policy>)
  set_tests_properties(evidence_cache_signed_policy PROPERTIES TIMEOUT 60)

  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND EDR_WITH_LINUX_COLLECTOR)
    add_executable(test_linux_collector_policy test_linux_collector_policy.c ${_runtime_test_pmfe_source})
    target_link_libraries(test_linux_collector_policy PRIVATE edr_runtime_test_common)
    edr_apply_test_warnings(test_linux_collector_policy)
    add_test(NAME linux_collector_signed_policy COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_SOURCE_DIR}/tests/test_linux_collector_policy.py --client $<TARGET_FILE:test_linux_collector_policy>)
    set_tests_properties(linux_collector_signed_policy PROPERTIES TIMEOUT 55 SKIP_RETURN_CODE 77)
  endif()

  add_executable(test_runtime_rule_startup test_runtime_rule_startup.c ${_runtime_test_pmfe_source})
  target_link_libraries(test_runtime_rule_startup PRIVATE edr_runtime_test_common)
  edr_apply_test_warnings(test_runtime_rule_startup)
  add_test(NAME runtime_rule_cold_start_schedule COMMAND test_runtime_rule_startup)
endif()

add_executable(test_attack_surface_groups test_attack_surface_groups.c
  ${CMAKE_SOURCE_DIR}/src/command/command_contract.c
  ${CMAKE_SOURCE_DIR}/src/command/command_registry.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_attack_surface_groups PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_attack_surface_groups)
add_test(NAME attack_surface_sampled_groups COMMAND test_attack_surface_groups)

add_executable(test_log_rotation test_log_rotation.c)
target_include_directories(test_log_rotation PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_log_rotation)
add_test(NAME log_rotation_retention_and_restart COMMAND ${Python3_EXECUTABLE} -B
  ${CMAKE_SOURCE_DIR}/tests/test_log_rotation.py --client $<TARGET_FILE:test_log_rotation>)
set_tests_properties(log_rotation_retention_and_restart PROPERTIES TIMEOUT 30)

if(WIN32)
  add_executable(test_log_headless_windows test_log_headless_windows.c)
  edr_apply_test_warnings(test_log_headless_windows)
  add_test(NAME windows_headless_log_stream_initialization COMMAND test_log_headless_windows
    $<TARGET_FILE:test_log_rotation>)
  set_tests_properties(windows_headless_log_stream_initialization PROPERTIES TIMEOUT 30)
endif()

# Real filesystem query plus deterministic boundary arithmetic, no fake disk provider.
add_executable(test_storage_physical_guard test_storage_physical_guard.c
  ${CMAKE_SOURCE_DIR}/src/storage/storage_reservation.c)
target_include_directories(test_storage_physical_guard PRIVATE ${PROJECT_SOURCE_DIR}/include)
edr_apply_test_warnings(test_storage_physical_guard)
add_test(NAME storage_physical_guard COMMAND test_storage_physical_guard)

# Installer compatibility preflight uses the exact production CLI implementation,
# real TOML parser and real command owner calibration; it never starts an Agent.
add_executable(storage_space_preflight_client storage_space_preflight_client.c
  ${CMAKE_SOURCE_DIR}/src/storage/evidence_cache_migration.c
  ${CMAKE_SOURCE_DIR}/src/storage/evidence_context_store.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c
  ${CMAKE_SOURCE_DIR}/src/config/config.c
  ${CMAKE_SOURCE_DIR}/third_party/tomlc99/toml.c
  ${CMAKE_SOURCE_DIR}/src/command/command_state.c
  ${CMAKE_SOURCE_DIR}/src/command/command_cancel.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/src/transport/command_result_json.c)
target_include_directories(storage_space_preflight_client PRIVATE
  ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/third_party/tomlc99 ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(storage_space_preflight_client PRIVATE edr_egress_policy Threads::Threads)
if(SQLite3_FOUND)
  target_compile_definitions(storage_space_preflight_client PRIVATE EDR_HAVE_SQLITE=1)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(storage_space_preflight_client PRIVATE SQLite3::SQLite3)
  else()
    target_link_libraries(storage_space_preflight_client PRIVATE SQLite::SQLite3)
  endif()
endif()
if(WIN32)
  target_link_libraries(storage_space_preflight_client PRIVATE advapi32 ws2_32)
  target_compile_definitions(storage_space_preflight_client PRIVATE EDR_COMMAND_STATE_INVENTORY_TEST=1)
endif()
edr_apply_test_warnings(storage_space_preflight_client)
add_test(NAME storage_space_preflight COMMAND ${Python3_EXECUTABLE} -B
  ${CMAKE_SOURCE_DIR}/tests/test_storage_space_preflight.py --client $<TARGET_FILE:storage_space_preflight_client>)
set_tests_properties(storage_space_preflight PROPERTIES TIMEOUT 60)

# Reuse only the explicitly matched test compile variants below. Consumers
# retain their own include/definition/link contracts; TARGET_OBJECTS adds no
# usage requirements. Product, P0, mutex and storage-injection variants remain
# independently compiled, and every shared object keeps test assertions on.
add_library(edr_test_cjson OBJECT ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
add_library(edr_test_sha256 OBJECT ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
add_library(edr_test_behavior_record OBJECT ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c)
add_library(edr_test_policy_v2 OBJECT ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c)
add_library(edr_test_time_util OBJECT ${CMAKE_SOURCE_DIR}/src/core/time_util.c)
add_library(edr_test_command_cancel OBJECT ${CMAKE_SOURCE_DIR}/src/command/command_cancel.c)
add_library(edr_test_windows_event_policy OBJECT ${CMAKE_SOURCE_DIR}/src/preprocess/windows_event_policy.c)
add_library(edr_test_preprocess_env OBJECT ${CMAKE_SOURCE_DIR}/src/preprocess/preprocess_env.c)
add_library(edr_test_toml OBJECT ${CMAKE_SOURCE_DIR}/third_party/tomlc99/toml.c)
add_library(edr_test_detection_common OBJECT
  ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
  ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
  ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c)
foreach(_shared_test_target
    edr_test_cjson edr_test_sha256 edr_test_behavior_record edr_test_policy_v2
    edr_test_time_util edr_test_command_cancel edr_test_windows_event_policy
    edr_test_preprocess_env edr_test_toml edr_test_detection_common)
  target_include_directories(${_shared_test_target} PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/third_party/cjson
    ${CMAKE_SOURCE_DIR}/third_party/tomlc99)
  edr_apply_test_warnings(${_shared_test_target})
endforeach()

add_library(edr_test_ave_codec OBJECT
  ${CMAKE_SOURCE_DIR}/src/serialize/behavior_proto.c
  ${CMAKE_SOURCE_DIR}/src/proto/edr/v1/event.pb.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_common.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_encode.c
  ${CMAKE_SOURCE_DIR}/third_party/nanopb/pb_decode.c)
target_link_libraries(edr_test_ave_codec PRIVATE edr_ave_test_common)
edr_apply_test_warnings(edr_test_ave_codec)

set(edr_test_detection_common_consumers
  test_telemetry_admission test_detection_decision test_detection_regression test_detection_sensor_bridge)
set(edr_test_ave_codec_consumers
  test_behavior_record_alert_emit test_behavior_record_alert_proto test_ave_parent_integrity test_ave_sdk test_ave_pipeline)
foreach(_shared_test_target edr_test_detection_common edr_test_ave_codec)
  get_target_property(_shared_test_sources ${_shared_test_target} SOURCES)
  foreach(_consumer IN LISTS ${_shared_test_target}_consumers)
    if(TARGET ${_consumer})
      get_target_property(_consumer_sources ${_consumer} SOURCES)
      list(REMOVE_ITEM _consumer_sources ${_shared_test_sources})
      set_property(TARGET ${_consumer} PROPERTY SOURCES ${_consumer_sources})
      target_sources(${_consumer} PRIVATE $<TARGET_OBJECTS:${_shared_test_target}>)
    endif()
  endforeach()
endforeach()

# Gate declarations require the complete test/target graph before binding
# their build dependencies and labels, including the periodic/runtime owners.
include(${CMAKE_SOURCE_DIR}/cmake/AgentRuntimeGate.cmake)
if(WIN32)
  include(${CMAKE_SOURCE_DIR}/cmake/WindowsReleaseGate.cmake)
endif()

if(NOT EDR_P0_TEST_CONFIG_AVAILABLE)
  foreach(_p0_integration p0_source_only_durable_contract p0_observation_semantics
      p0_rule_ir_record_golden p0_rule_ir_snapshot p0_validation_matrix process_command_admission
      p0_operation p0_rule_ir_purpose_archive
      windows_rule_semantic_audit etw_network_decode_native)
    if(TEST ${_p0_integration})
      set_tests_properties(${_p0_integration} PROPERTIES DISABLED TRUE)
    endif()
  endforeach()
  if(EDR_PCRE2_AVAILABLE AND TEST command_fact_transport)
    set_tests_properties(command_fact_transport PROPERTIES DISABLED TRUE)
  endif()
endif()

# Opt-in synthetic pipeline cost probe; no default CTest registration.
include(${CMAKE_CURRENT_SOURCE_DIR}/pipeline_stop_diag/Target.cmake)
include(${CMAKE_CURRENT_SOURCE_DIR}/pipeline_stop_diag/ServiceTarget.cmake)

if(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT AND TARGET edr_runtime_test_common)
  add_executable(file_write_history_fixture file_write_history_fixture.c
    ${_runtime_test_agent_source} ${_runtime_test_pmfe_source})
  target_link_libraries(file_write_history_fixture PRIVATE edr_runtime_test_common)
  edr_apply_test_warnings(file_write_history_fixture)
  get_filename_component(_file_history_openssl_prefix "${OPENSSL_INCLUDE_DIR}" DIRECTORY)
  find_program(EDR_FILE_HISTORY_TEST_OPENSSL NAMES openssl
    HINTS "${OPENSSL_ROOT_DIR}" "${_file_history_openssl_prefix}"
    PATH_SUFFIXES bin tools/openssl)
  set(_file_history_openssl_arg)
  if(EDR_FILE_HISTORY_TEST_OPENSSL)
    set(_file_history_openssl_arg --openssl "${EDR_FILE_HISTORY_TEST_OPENSSL}")
  endif()
  add_test(NAME file_write_history_signed_restart COMMAND ${Python3_EXECUTABLE} -B
    ${CMAKE_CURRENT_SOURCE_DIR}/test_file_write_history_restart.py $<TARGET_FILE:file_write_history_fixture>
    ${_file_history_openssl_arg})
  set_tests_properties(file_write_history_signed_restart PROPERTIES TIMEOUT 90)
  add_test(NAME file_write_source_signed_restart COMMAND ${Python3_EXECUTABLE} -B
    ${CMAKE_CURRENT_SOURCE_DIR}/test_file_write_source_pilot.py $<TARGET_FILE:file_write_history_fixture>
    ${_file_history_openssl_arg})
  set_tests_properties(file_write_source_signed_restart PROPERTIES TIMEOUT 60)
  add_test(NAME file_write_history_offline_delivery COMMAND ${Python3_EXECUTABLE} -B
    ${CMAKE_CURRENT_SOURCE_DIR}/test_file_write_history_offline.py $<TARGET_FILE:test_egress_tls_client>
    ${_file_history_openssl_arg})
  set_tests_properties(file_write_history_offline_delivery PROPERTIES TIMEOUT 120)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(test_listener_summary_linux test_listener_summary_linux.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_listener_summary_linux PRIVATE ${CMAKE_SOURCE_DIR}/third_party/cjson)
  edr_apply_test_warnings(test_listener_summary_linux)
  add_test(NAME listener_summary_linux COMMAND test_listener_summary_linux)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_test(NAME linux_file_writer_launcher
    COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/test_linux_file_writer_launcher.py)
  set_tests_properties(linux_file_writer_launcher PROPERTIES TIMEOUT 20)
endif()

add_executable(test_http_backoff
  ${CMAKE_CURRENT_SOURCE_DIR}/test_http_backoff.c
  ${CMAKE_SOURCE_DIR}/src/transport/http_backoff.c)
target_include_directories(test_http_backoff PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(UNIX)
  target_link_libraries(test_http_backoff PRIVATE m)
endif()
edr_apply_test_warnings(test_http_backoff)
add_test(NAME http_backoff_contract COMMAND test_http_backoff)

add_executable(test_local_baseline
  ${CMAKE_CURRENT_SOURCE_DIR}/test_local_baseline.c
  ${CMAKE_SOURCE_DIR}/src/storage/local_baseline.c)
target_include_directories(test_local_baseline PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(UNIX)
  target_link_libraries(test_local_baseline PRIVATE m)
endif()
edr_apply_test_warnings(test_local_baseline)
add_test(NAME local_baseline_sidecar_contract COMMAND test_local_baseline)

if(SQLite3_FOUND)
  add_executable(test_local_baseline_sidecar
    ${CMAKE_CURRENT_SOURCE_DIR}/test_local_baseline_sidecar.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/src/storage/local_baseline.c
    ${CMAKE_SOURCE_DIR}/src/storage/local_baseline_sidecar.c)
  target_include_directories(test_local_baseline_sidecar PRIVATE ${CMAKE_SOURCE_DIR}/include)
  target_compile_definitions(test_local_baseline_sidecar PRIVATE EDR_HAVE_SQLITE=1)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(test_local_baseline_sidecar PRIVATE SQLite3::SQLite3)
  else()
    target_link_libraries(test_local_baseline_sidecar PRIVATE SQLite::SQLite3)
  endif()
  if(UNIX)
    target_link_libraries(test_local_baseline_sidecar PRIVATE m Threads::Threads)
  endif()
  if(WIN32)
    target_link_libraries(test_local_baseline_sidecar PRIVATE crypt32)
  endif()
  edr_apply_test_warnings(test_local_baseline_sidecar)
  add_test(NAME local_baseline_sqlite_wal_sidecar COMMAND test_local_baseline_sidecar)
endif()

add_executable(test_tuf_verify
  ${CMAKE_CURRENT_SOURCE_DIR}/test_tuf_verify.c
  ${CMAKE_SOURCE_DIR}/src/transport/tuf_verify.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(test_tuf_verify PRIVATE ${CMAKE_SOURCE_DIR}/include)
edr_apply_test_warnings(test_tuf_verify)
add_test(NAME tuf_verify_contract COMMAND test_tuf_verify)

if(SQLite3_FOUND)
  add_executable(test_native_v5_capabilities
    ${CMAKE_CURRENT_SOURCE_DIR}/test_native_v5_capabilities.c
    ${CMAKE_SOURCE_DIR}/src/core/response_capability_manifest.c
    ${CMAKE_SOURCE_DIR}/src/command/command_contract.c
    ${CMAKE_SOURCE_DIR}/src/command/command_registry.c
    ${CMAKE_SOURCE_DIR}/src/command/command_process.c
    ${CMAKE_SOURCE_DIR}/src/command/command_util.c
    ${CMAKE_SOURCE_DIR}/src/command/command_state.c
    ${CMAKE_SOURCE_DIR}/src/command/sha256.c
    ${CMAKE_SOURCE_DIR}/src/response/hash_blocklist.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_decision.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/detection_profile.c
    ${CMAKE_SOURCE_DIR}/src/preprocess/behavior_record.c
    ${CMAKE_SOURCE_DIR}/src/detection/policy_v2.c
    ${CMAKE_SOURCE_DIR}/src/pmfe/pmfe_export_diff.c
    ${CMAKE_SOURCE_DIR}/src/forensic/process_inspect.c
    ${CMAKE_SOURCE_DIR}/src/collector/amsi_etw_context.c
    ${CMAKE_SOURCE_DIR}/src/storage/local_baseline.c
    ${CMAKE_SOURCE_DIR}/src/storage/local_baseline_sidecar.c
    ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
  target_include_directories(test_native_v5_capabilities PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/third_party/cjson)
  target_compile_definitions(test_native_v5_capabilities PRIVATE EDR_HAVE_SQLITE=1)
  if(TARGET SQLite3::SQLite3)
    target_link_libraries(test_native_v5_capabilities PRIVATE SQLite3::SQLite3)
  else()
    target_link_libraries(test_native_v5_capabilities PRIVATE SQLite::SQLite3)
  endif()
  if(OpenSSL_FOUND)
    target_compile_definitions(test_native_v5_capabilities PRIVATE EDR_HAVE_OPENSSL_FL=1)
    target_link_libraries(test_native_v5_capabilities PRIVATE OpenSSL::Crypto)
  endif()
  target_link_libraries(test_native_v5_capabilities PRIVATE Threads::Threads edr_egress_policy)
  if(UNIX)
    target_link_libraries(test_native_v5_capabilities PRIVATE m)
  endif()
  if(WIN32)
    target_link_libraries(test_native_v5_capabilities PRIVATE edr_test_generation_query)
    target_link_libraries(test_native_v5_capabilities PRIVATE advapi32 ws2_32 psapi crypt32)
  endif()
  edr_apply_test_warnings(test_native_v5_capabilities)
  add_test(NAME native_v5_capabilities COMMAND test_native_v5_capabilities WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
endif()

add_executable(test_spki_pinning
  ${CMAKE_CURRENT_SOURCE_DIR}/test_spki_pinning.c
  ${CMAKE_SOURCE_DIR}/src/transport/spki_pinning.c)
target_include_directories(test_spki_pinning PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(WIN32)
  target_link_libraries(test_spki_pinning PRIVATE ncrypt)
endif()
edr_apply_test_warnings(test_spki_pinning)
add_test(NAME spki_pinning_contract COMMAND test_spki_pinning)

add_executable(test_proxy_discovery
  ${CMAKE_CURRENT_SOURCE_DIR}/test_proxy_discovery.c
  ${CMAKE_SOURCE_DIR}/src/transport/proxy_discovery.c)
target_include_directories(test_proxy_discovery PRIVATE ${CMAKE_SOURCE_DIR}/include)
if(WIN32)
  target_link_libraries(test_proxy_discovery PRIVATE winhttp secur32)
endif()
edr_apply_test_warnings(test_proxy_discovery)
add_test(NAME proxy_discovery_contract COMMAND test_proxy_discovery)

add_executable(test_case_original_scope test_case_original_scope.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_case_original_scope PRIVATE
  ${CMAKE_SOURCE_DIR}/src/command ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_case_original_scope)
add_test(NAME case_original_scope COMMAND test_case_original_scope)

add_executable(test_case_original_transport test_case_original_transport.c
  ${CMAKE_SOURCE_DIR}/src/transport/egress_purpose_json.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(test_case_original_transport PRIVATE
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/transport
  ${CMAKE_SOURCE_DIR}/third_party/cjson)
edr_apply_test_warnings(test_case_original_transport)
add_test(NAME case_original_transport COMMAND test_case_original_transport)

# Deduplicate pure macro-free helper sources across all test executables in
# this directory (including targets registered after the gate includes above).
get_directory_property(_edr_test_dir_targets BUILDSYSTEM_TARGETS)
foreach(_shared_test_target
    edr_test_cjson edr_test_sha256 edr_test_behavior_record edr_test_policy_v2
    edr_test_time_util edr_test_command_cancel edr_test_windows_event_policy
    edr_test_preprocess_env edr_test_toml)
  get_target_property(_shared_test_source ${_shared_test_target} SOURCES)
  foreach(_consumer IN LISTS _edr_test_dir_targets)
    get_target_property(_consumer_type ${_consumer} TYPE)
    if(_consumer_type STREQUAL "EXECUTABLE")
      get_target_property(_consumer_sources ${_consumer} SOURCES)
      if(_consumer_sources)
        list(FIND _consumer_sources "${_shared_test_source}" _found_idx)
        if(NOT _found_idx EQUAL -1)
          list(REMOVE_ITEM _consumer_sources "${_shared_test_source}")
          set_property(TARGET ${_consumer} PROPERTY SOURCES ${_consumer_sources})
          target_sources(${_consumer} PRIVATE $<TARGET_OBJECTS:${_shared_test_target}>)
        endif()
      endif()
    endif()
  endforeach()
endforeach()

# Tiered concurrency safety: guard shared working-directory files, fixed
# loopback network ports, and Windows PowerShell host execution with
# explicit RESOURCE_LOCK groups so CTest --parallel remains deterministic
# while preserving existing local_evidence_cache_fixture locks and RUN_SERIAL.
foreach(_cmd_state_test IN ITEMS
    command_inbox_persistence
    command_upload_outbox_recovery
    command_executor_thread_isolation
    command_active_type_thread_isolation
    command_cancellation_registry
    storage_space_preflight)
  if(TEST ${_cmd_state_test})
    set_property(TEST ${_cmd_state_test} APPEND PROPERTY RESOURCE_LOCK build_dir_command_state)
  endif()
endforeach()

foreach(_loopback_test IN ITEMS
    egress_loopback_mtls
    egress_command_delivery_mtls
    egress_update_download_mtls
    egress_receiver_resources
    conditional_policy_authenticated_cache
    alert_window_private_transport
    alert_window_signed_file_write
    alert_window_signed_network_port
    alert_window_signed_replay
    openssl_tls_handshake
    socket_connect_timeout_contract
    runtime_rule_cold_start_schedule)
  if(TEST ${_loopback_test})
    set_property(TEST ${_loopback_test} APPEND PROPERTY RESOURCE_LOCK loopback_network)
  endif()
endforeach()

foreach(_win_ps_test IN ITEMS
    windows_agent_update_invocation
    windows_autorun_acl
    windows_autorun_task
    windows_inno_evidence_space
    windows_inplace_collector_transaction
    windows_installer_acl_behavior
    windows_installer_health_behavior
    windows_installer_log_redaction
    windows_isolation_mock_behavior
    windows_release_collector_pe_closure
    windows_storage_space_preflight
    windows_task_exit_behavior
    windows_task_trace_environment
    windows_update_physical_guard
    windows_updater_admission
    windows_updater_atomic_json
    windows_updater_health_clock
    windows_updater_installer_job
    windows_updater_publisher
    windows_updater_stop
    windows_updater_storage_start
    windows_updater_task_recovery)
  if(TEST ${_win_ps_test})
    set_property(TEST ${_win_ps_test} APPEND PROPERTY RESOURCE_LOCK windows_ps_host)
  endif()
endforeach()

# Shared dependencies for standalone tests that compile behavior_from_slot.c or
# detection_decision.c directly (instead of linking the full Agent runtime).
add_library(edr_test_ransom_behavior_deps STATIC
  ${CMAKE_SOURCE_DIR}/src/detection/managed_ransom_bait.c
  ${CMAKE_SOURCE_DIR}/src/detection/outbound_exfil_tracker.c
  ${CMAKE_SOURCE_DIR}/src/response/smb_containment.c
  ${CMAKE_SOURCE_DIR}/src/forensic/forensic_path.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c)
target_include_directories(edr_test_ransom_behavior_deps PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(edr_test_ransom_behavior_deps PRIVATE Threads::Threads)
if(WIN32)
  target_link_libraries(edr_test_ransom_behavior_deps PRIVATE advapi32 ws2_32)
endif()
edr_apply_test_warnings(edr_test_ransom_behavior_deps)

add_library(edr_test_loldrivers_deps STATIC
  ${CMAKE_SOURCE_DIR}/src/detection/loldrivers_db.c
  ${CMAKE_SOURCE_DIR}/src/command/sha256.c
  ${CMAKE_SOURCE_DIR}/third_party/cjson/cJSON.c)
target_include_directories(edr_test_loldrivers_deps PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/cjson)
target_link_libraries(edr_test_loldrivers_deps PRIVATE Threads::Threads)
edr_apply_test_warnings(edr_test_loldrivers_deps)

get_property(_all_dir_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(_t IN LISTS _all_dir_targets)
  get_target_property(_t_type ${_t} TYPE)
  if(NOT _t_type STREQUAL "EXECUTABLE")
    continue()
  endif()
  get_target_property(_t_srcs ${_t} SOURCES)
  if(NOT _t_srcs)
    continue()
  endif()
  string(JOIN ";" _t_srcs_str ${_t_srcs})
  if(_t_srcs_str MATCHES "behavior_from_slot\\.c")
    target_link_libraries(${_t} PRIVATE edr_test_ransom_behavior_deps)
  endif()
  if(_t_srcs_str MATCHES "detection_decision\\.c" OR _t_srcs_str MATCHES "edr_test_detection_common")
    target_link_libraries(${_t} PRIVATE edr_test_loldrivers_deps)
  endif()
endforeach()
