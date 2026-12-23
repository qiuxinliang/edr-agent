#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "edr/config.h"

static void write_temp_toml(const char *path, const char *content) {
  FILE *fp = fopen(path, "wb");
  assert(fp != NULL);
  assert(fwrite(content, 1, strlen(content), fp) == strlen(content));
  assert(fclose(fp) == 0);
}

int main(void) {
  const char *with_csv = "/tmp/edr_test_route_seed_with_csv.toml";
  const char *without_csv = "/tmp/edr_test_route_seed_without_csv.toml";
  EdrConfig cfg;
  EdrError err;

  write_temp_toml(
      with_csv,
      "[server]\n"
      "address = \"https://edr.corp.internal:443\"\n"
      "[agent]\n"
      "tenant_id = \"tenant-a\"\n"
      "[platform]\n"
      "rest_base_url = \"https://edr.corp.internal/api/v1\"\n"
      "base_urls_csv = \"https://edr.corp.internal/api/v1,https://10.10.1.11/api/v1,https://10.10.2.11/api/v1\"\n");
  memset(&cfg, 0, sizeof(cfg));
  err = edr_config_load(with_csv, &cfg);
  assert(err == EDR_OK);
  assert(strcmp(cfg.platform.rest_base_url, "https://edr.corp.internal/api/v1") == 0);
  assert(strcmp(cfg.platform.base_urls_csv,
                "https://edr.corp.internal/api/v1,https://10.10.1.11/api/v1,https://10.10.2.11/api/v1") == 0);
  edr_config_free_heap(&cfg);

  write_temp_toml(
      without_csv,
      "[platform]\n"
      "rest_base_url = \"https://edr.corp.internal/api/v1\"\n");
  memset(&cfg, 0, sizeof(cfg));
  err = edr_config_load(without_csv, &cfg);
  assert(err == EDR_OK);
  assert(cfg.platform.base_urls_csv[0] == '\0');
  edr_config_free_heap(&cfg);

  (void)unlink(with_csv);
  (void)unlink(without_csv);
  printf("test_route_seed_csv PASS\n");
  return 0;
}
