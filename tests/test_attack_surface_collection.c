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
  int datagram = socket(AF_INET, SOCK_DGRAM, 0);
  assert(datagram >= 0 && connect(datagram, (struct sockaddr *)&addr, len) == 0);
  assert(edr_asurf_collect_egress(&cfg, rows, 512, &count, &suspicious, &truncated) >= 0);
  int udp_found = 0;
  for (int i = 0; i < count; ++i) {
    if (rows[i].remote_port == ntohs(addr.sin_port)) {
      assert(rows[i].pid == (int)getpid());
      assert(strcmp(rows[i].proc_name, "ss") != 0);
      found |= !strcmp(rows[i].protocol, "tcp");
      udp_found |= !strcmp(rows[i].protocol, "udp");
    }
  }
  assert(found && udp_found);
  close(datagram);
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

  char directory[] = "/tmp/edr-asurf-collection-XXXXXX";
  assert(mkdtemp(directory));
  assert(setenv("PATH", directory, 1) == 0);
  char ss[512], systemctl[512], netstat[512];
  snprintf(ss, sizeof(ss), "%s/ss", directory);
  snprintf(systemctl, sizeof(systemctl), "%s/systemctl", directory);
  snprintf(netstat, sizeof(netstat), "%s/netstat", directory);
  executable(ss, "#!/bin/sh\nexit 0\n");
  executable(systemctl, "#!/bin/sh\ncase \"$1\" in\n"
      "list-unit-files) printf 'example.service enabled\\n';;\n"
      "list-units) printf 'example.service loaded active running\\n';;\n"
      "show) printf 'Id=example.service\\nActiveState=active\\nUser=daemon\\nMainPID=41\\nExecStart={ path=/usr/bin/example ; argv[]=exclusive-fixture-argument ; }\\n';;\n"
      "esac\n");

  EdrAsurfEgressRow rows[10];
  int count, suspicious, truncated;
  assert(edr_asurf_collect_egress(&cfg, rows, 10, &count, &suspicious, &truncated) == 0);
  assert(count == 0 && suspicious == 0);
  executable(ss, "#!/bin/sh\n[ \"$#\" -eq 1 ] || exit 9\nprintf 'Netid State Recv-Q Send-Q Local Peer Process\\ntcp ESTAB 0 0 192.0.2.1:40000 198.51.100.2:4444 users:((\"agent\",pid=7,fd=12))\\n'\n");
  assert(edr_asurf_collect_egress(&cfg, rows, 10, &count, &suspicious, &truncated) == 0);
  assert(count == 1 && suspicious == 1 && rows[0].pid == 7);
  assert(rows[0].remote_port == 4444 && strcmp(rows[0].remote_ip, "198.51.100.2") == 0);
  cfg.attack_surface.services_enabled = 1;
  root = inventory(&cfg);
  expect_status(root, "services", "collected");
  const cJSON *services = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "services"), "items");
  assert(cJSON_GetArraySize(services) == 1);
  const cJSON *service = cJSON_GetArrayItem(services, 0);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(service,"binaryPath")), "/usr/bin/example"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(service,"account")), "daemon"));
  assert(cJSON_GetObjectItemCaseSensitive(service,"pid")->valueint == 41);
  cJSON_Delete(root);

  executable(ss, "#!/bin/sh\nexit 7\n");
  executable(systemctl, "#!/bin/sh\nexit 7\n");
  executable(netstat, "#!/bin/sh\nprintf 'tcp 0 0 192.0.2.1:3000 198.51.100.2:443 ESTABLISHED 44/fixture\\n"
      "udp 0 0 192.0.2.1:3001 198.51.100.2:53 -\\n'\n");
  assert(edr_asurf_collect_egress(&cfg, rows, 10, &count, &suspicious, &truncated) == 1);
  assert(count == 2 && (rows[0].pid == -1 || rows[1].pid == -1));
  assert(unlink(netstat) == 0);
  assert(edr_asurf_collect_egress(&cfg, rows, 10, &count, &suspicious, &truncated) == -1);
  root = inventory(&cfg);
  const char *fallback = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(
      cJSON_GetObjectItemCaseSensitive(root, "services"), "collectionStatus"));
  assert(!strcmp(fallback, "unknown") || !strcmp(fallback, "partial"));
  cJSON_Delete(root);
  assert(unlink(ss) == 0 && unlink(systemctl) == 0);
  assert(edr_asurf_collect_egress(&cfg, rows, 10, &count, &suspicious, &truncated) == -1);
  assert(rmdir(directory) == 0);
  return 0;
}
