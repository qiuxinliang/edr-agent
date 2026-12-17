# Agent-owned PCRE2 producer triplet for native ARM64 Windows releases.
# Only the isolated producer prefix uses this triplet; the rest of the
# product dependency closure keeps its existing linkage choices.
set(VCPKG_TARGET_ARCHITECTURE arm64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE static)
# The producer verifies and links only the Release static archive.
set(VCPKG_BUILD_TYPE release)
