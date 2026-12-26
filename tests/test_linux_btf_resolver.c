#include "edr/linux_btf_resolver.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void build_btf_hdr(uint8_t out[24], int big_endian, uint8_t version,
                          uint32_t hdr_len, uint32_t type_off, uint32_t type_len,
                          uint32_t str_off, uint32_t str_len) {
  memset(out, 0, 24);
  if (big_endian) {
    out[0] = 0xeb; out[1] = 0x9f;
    out[2] = version;
    out[4] = (uint8_t)(hdr_len >> 24); out[5] = (uint8_t)(hdr_len >> 16);
    out[6] = (uint8_t)(hdr_len >> 8); out[7] = (uint8_t)hdr_len;
    out[8] = (uint8_t)(type_off >> 24); out[9] = (uint8_t)(type_off >> 16);
    out[10] = (uint8_t)(type_off >> 8); out[11] = (uint8_t)type_off;
    out[12] = (uint8_t)(type_len >> 24); out[13] = (uint8_t)(type_len >> 16);
    out[14] = (uint8_t)(type_len >> 8); out[15] = (uint8_t)type_len;
    out[16] = (uint8_t)(str_off >> 24); out[17] = (uint8_t)(str_off >> 16);
    out[18] = (uint8_t)(str_off >> 8); out[19] = (uint8_t)str_off;
    out[20] = (uint8_t)(str_len >> 24); out[21] = (uint8_t)(str_len >> 16);
    out[22] = (uint8_t)(str_len >> 8); out[23] = (uint8_t)str_len;
  } else {
    out[0] = 0x9f; out[1] = 0xeb;
    out[2] = version;
    out[4] = (uint8_t)hdr_len; out[5] = (uint8_t)(hdr_len >> 8);
    out[6] = (uint8_t)(hdr_len >> 16); out[7] = (uint8_t)(hdr_len >> 24);
    out[8] = (uint8_t)type_off; out[9] = (uint8_t)(type_off >> 8);
    out[10] = (uint8_t)(type_off >> 16); out[11] = (uint8_t)(type_off >> 24);
    out[12] = (uint8_t)type_len; out[13] = (uint8_t)(type_len >> 8);
    out[14] = (uint8_t)(type_len >> 16); out[15] = (uint8_t)(type_len >> 24);
    out[16] = (uint8_t)str_off; out[17] = (uint8_t)(str_off >> 8);
    out[18] = (uint8_t)(str_off >> 16); out[19] = (uint8_t)(str_off >> 24);
    out[20] = (uint8_t)str_len; out[21] = (uint8_t)(str_len >> 8);
    out[22] = (uint8_t)(str_len >> 16); out[23] = (uint8_t)(str_len >> 24);
  }
}

int main(void) {
  uint8_t hdr[24];
  build_btf_hdr(hdr, 0, 1, 24, 0, 16, 16, 8);
  assert(edr_linux_btf_header_valid(hdr, sizeof(hdr), 48) == 1);
  assert(edr_linux_btf_header_valid(hdr, sizeof(hdr), 47) == 0); /* truncated */

  build_btf_hdr(hdr, 1, 1, 24, 0, 16, 16, 8);
  assert(edr_linux_btf_header_valid(hdr, sizeof(hdr), 48) == 1); /* BE valid */

  build_btf_hdr(hdr, 0, 2, 24, 0, 16, 16, 8);
  assert(edr_linux_btf_header_valid(hdr, sizeof(hdr), 48) == 0); /* bad version */

  build_btf_hdr(hdr, 0, 1, 24, 0, 20, 16, 8);
  assert(edr_linux_btf_header_valid(hdr, sizeof(hdr), 64) == 0); /* overlapping sections */

  build_btf_hdr(hdr, 0, 1, 24, 0xffffffffu, 16, 0, 8);
  assert(edr_linux_btf_header_valid(hdr, sizeof(hdr), 64) == 0); /* overflow */

  memset(hdr, 0xaa, sizeof(hdr));
  assert(edr_linux_btf_header_valid(hdr, sizeof(hdr), 64) == 0); /* bad magic */

  assert(edr_linux_btf_release_safe("6.6.0-72.0.0.76.oe2403sp1.x86_64") == 1);
  assert(edr_linux_btf_release_safe("4.19.90-24.4.v2101.ky10.aarch64") == 1);
  assert(edr_linux_btf_release_safe("../etc/passwd") == 0);
  assert(edr_linux_btf_release_safe("6.6/evil") == 0);
  assert(edr_linux_btf_release_safe("6.6 evil") == 0);
  assert(edr_linux_btf_release_safe("") == 0);

  assert(edr_linux_btf_source_valid("vmlinux") == 1);
  assert(edr_linux_btf_source_valid("custom_btf") == 1);
  assert(edr_linux_btf_source_valid("none") == 1);
  assert(edr_linux_btf_source_valid("bogus") == 0);

#ifndef _WIN32
  char tmpl[] = "/tmp/edr-btf-test-XXXXXX";
  int fd = mkstemp(tmpl);
  assert(fd >= 0);
  uint8_t blob[48];
  memset(blob, 0, sizeof(blob));
  build_btf_hdr(blob, 0, 1, 24, 0, 16, 16, 8);
  assert(write(fd, blob, sizeof(blob)) == (ssize_t)sizeof(blob));
  close(fd);
  assert(chmod(tmpl, 0644) == 0);
  assert(edr_linux_btf_file_valid(tmpl, 0) == 1);
  assert(chmod(tmpl, 0666) == 0);
  assert(edr_linux_btf_file_valid(tmpl, 0) == 0); /* world-writable rejected */
  unlink(tmpl);
#endif

  puts("PASS test_linux_btf_resolver");
  return 0;
}
