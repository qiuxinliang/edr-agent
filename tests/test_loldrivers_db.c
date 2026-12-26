#include "edr/loldrivers_db.h"
#include "edr/sha256.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <io.h>
#define unlink _unlink
#else
#include <unistd.h>
#endif

int main(void) {
  char basis[32] = {0};

  /* 1. Built-in SHA-256 match beats benign filename */
  assert(edr_loldrivers_match_record(
      "01AA278B07B58DC46C84BD0B1B5C8E9EE4E62EA0BF7A695862444AF32E87F1FD",
      "C:\\Temp\\innocent.sys", "", basis, sizeof(basis)) == 1);
  assert(strcmp(basis, "sha256") == 0);

  /* 2. Filename match */
  basis[0] = '\0';
  assert(edr_loldrivers_match_record("", "C:\\Windows\\Temp\\ThrottleStop.SYS",
                                     "", basis, sizeof(basis)) == 1);
  assert(strcmp(basis, "name") == 0);

  /* 3. Signer match */
  basis[0] = '\0';
  assert(edr_loldrivers_match_record("", "C:\\Temp\\renamed_drv.sys",
                                     "CN=Zemana Ltd.", basis, sizeof(basis)) == 1);
  assert(strcmp(basis, "signer") == 0);

  /* 4. Benign driver must not match */
  assert(edr_loldrivers_match_record("", "C:\\Windows\\System32\\drivers\\tcpip.sys",
                                     "Microsoft Windows", basis, sizeof(basis)) == 0);

  /* 5. On-disk temp file hashing + dynamic JSON reload */
  char bin_path[512];
  char json_path[512];
#ifdef _WIN32
  char tmp_dir[384] = {0};
  assert(GetTempPathA(sizeof(tmp_dir), tmp_dir) > 0u);
  snprintf(bin_path, sizeof(bin_path), "%stest_loldrv_sample.sys", tmp_dir);
  snprintf(json_path, sizeof(json_path), "%stest_loldrv_catalog.json", tmp_dir);
#else
  snprintf(bin_path, sizeof(bin_path), "/tmp/test_loldrv_sample.sys");
  snprintf(json_path, sizeof(json_path), "/tmp/test_loldrv_catalog.json");
#endif
  const char *payload = "SYNTHETIC-TEST-DRIVER-BYTES";
  FILE *fp = fopen(bin_path, "wb");
  assert(fp != NULL);
  assert(fwrite(payload, 1, strlen(payload), fp) == strlen(payload));
  fclose(fp);

  char hex[65];
  assert(edr_sha256_hex((const uint8_t *)payload, strlen(payload), hex) == 0);

  FILE *jf = fopen(json_path, "wb");
  assert(jf != NULL);
  fprintf(jf,
          "{\"schema\":\"edr.loldrivers.v1\",\"version\":\"test\","
          "\"drivers\":[{\"name\":\"custom_vuln.sys\",\"sha256\":\"%s\"}],"
          "\"abused_signers\":[\"BadSignerTest\"]}\n",
          hex);
  fclose(jf);

  assert(edr_loldrivers_load_file(json_path) == 0);

  basis[0] = '\0';
  assert(edr_loldrivers_match_record("", bin_path, "", basis, sizeof(basis)) == 1);
  assert(strcmp(basis, "sha256") == 0);

  basis[0] = '\0';
  assert(edr_loldrivers_match_record("", "/tmp/x.sys", "CN=BadSignerTest", basis, sizeof(basis)) == 1);
  assert(strcmp(basis, "signer") == 0);

  unlink(bin_path);
  unlink(json_path);
  printf("test_loldrivers_db OK\n");
  return 0;
}
