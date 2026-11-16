#include "edr/attack_surface_egress.h"
#include "edr/attack_surface_inventory.h"
#include "cJSON.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

static cJSON *inventory(const EdrConfig *cfg) {
  EdrAsurfInventorySummary summary;
  FILE *fp = tmpfile();
  assert(fp);
  fputc('{', fp);
  edr_asurf_inventory_write_json(fp, cfg, 0, &summary);
  fputc('}', fp);
  long length = ftell(fp);
  assert(length > 0);
  rewind(fp);
  char *body = calloc((size_t)length + 1u, 1u);
  assert(body && fread(body, 1u, (size_t)length, fp) == (size_t)length);
  fclose(fp);
  cJSON *root = cJSON_Parse(body);
  free(body);
  assert(root);
  return root;
}

static void expect_status(cJSON *root, const char *bucket, const char *expected) {
  cJSON *value = cJSON_GetObjectItemCaseSensitive(
      cJSON_GetObjectItemCaseSensitive(root, bucket), "collectionStatus");
  assert(cJSON_IsString(value) && strcmp(value->valuestring, expected) == 0);
}

static void executable(const char *path, const char *body) {
  FILE *fp = fopen(path, "w");
  assert(fp);
  assert(fputs(body, fp) >= 0);
  assert(fclose(fp) == 0 && chmod(path, 0700) == 0);
}

static void real_socket_ownership(void) {
#ifdef __linux__
  if (access("/usr/bin/ss", X_OK) != 0 && access("/usr/sbin/ss", X_OK) != 0) return;
  int listener = socket(AF_INET, SOCK_STREAM, 0);
  assert(listener >= 0);
  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  assert(listen(listener, 1) == 0);
  socklen_t len = sizeof(addr);
  assert(getsockname(listener, (struct sockaddr *)&addr, &len) == 0);
  int client = socket(AF_INET, SOCK_STREAM, 0);
  assert(client >= 0 && connect(client, (struct sockaddr *)&addr, len) == 0);
  int accepted = accept(listener, NULL, NULL);
  assert(accepted >= 0 && dup2(client, 999) == 999);
  EdrConfig cfg = {0};
  cfg.attack_surface.egress_top_n = 512;
  EdrAsurfEgressRow rows[512];
  int count, suspicious, truncated, found = 0;
  assert(edr_asurf_collect_egress(&cfg, rows, 512, &count, &suspicious, &truncated) == 0);
  for (int i = 0; i < count; ++i) {
    if (rows[i].remote_port == ntohs(addr.sin_port)) {
      assert(rows[i].pid == (int)getpid());
      assert(strcmp(rows[i].proc_name, "ss") != 0);
      found = 1;
    }
  }
  assert(found);
  close(999); close(accepted); close(client); close(listener);
#endif
}

int main(void) {
  real_socket_ownership();
  EdrConfig cfg = {0};
  cfg.attack_surface.egress_top_n = 10;
  cJSON *root = inventory(&cfg);
  expect_status(root, "services", "disabled");
  expect_status(root, "localAccounts", "disabled");
  expect_status(root, "installedSoftware", "disabled");
  expect_status(root, "browserExtensions", "disabled");
  cJSON_Delete(root);

  cfg.attack_surface.browser_enabled = 1;
  cfg.attack_surface.software_enabled = 1;
  root = inventory(&cfg);
  expect_status(root, "installedSoftware", "unsupported");
  expect_status(root, "browserExtensions", "unsupported");
  cJSON_Delete(root);

  char directory[] = "/tmp/edr-asurf-collection-XXXXXX";
  assert(mkdtemp(directory));
  assert(setenv("PATH", directory, 1) == 0);
  char ss[512], systemctl[512];
  snprintf(ss, sizeof(ss), "%s/ss", directory);
  snprintf(systemctl, sizeof(systemctl), "%s/systemctl", directory);
  executable(ss, "#!/bin/sh\nexit 0\n");
  executable(systemctl, "#!/bin/sh\nprintf 'example.service enabled\\n'\nexit 0\n");

  EdrAsurfEgressRow rows[10];
  int count, suspicious, truncated;
  assert(edr_asurf_collect_egress(&cfg, rows, 10, &count, &suspicious, &truncated) == 0);
  assert(count == 0 && suspicious == 0);
  executable(ss, "#!/bin/sh\n[ \"$#\" -eq 1 ] || exit 9\nprintf 'State Recv-Q Send-Q Local Peer Process\\nESTAB 0 0 192.0.2.1:40000 198.51.100.2:4444 users:((\"agent\",pid=7,fd=12))\\n'\n");
  assert(edr_asurf_collect_egress(&cfg, rows, 10, &count, &suspicious, &truncated) == 0);
  assert(count == 1 && suspicious == 1 && rows[0].pid == 7);
  assert(rows[0].remote_port == 4444 && strcmp(rows[0].remote_ip, "198.51.100.2") == 0);
  cfg.attack_surface.services_enabled = 1;
  root = inventory(&cfg);
  expect_status(root, "services", "partial");
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(
      cJSON_GetObjectItemCaseSensitive(root, "services"), "items")) == 1);
  cJSON_Delete(root);

  executable(ss, "#!/bin/sh\nexit 7\n");
  executable(systemctl, "#!/bin/sh\nexit 7\n");
  assert(edr_asurf_collect_egress(&cfg, rows, 10, &count, &suspicious, &truncated) == -1);
  root = inventory(&cfg);
  expect_status(root, "services", "unknown");
  cJSON_Delete(root);
  assert(unlink(ss) == 0 && unlink(systemctl) == 0);
  assert(edr_asurf_collect_egress(&cfg, rows, 10, &count, &suspicious, &truncated) == -1);
  assert(rmdir(directory) == 0);
  return 0;
}
