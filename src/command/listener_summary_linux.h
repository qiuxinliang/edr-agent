/* Minimal manual inventory: never reads socket owners or emits addresses. */
#ifndef EDR_LISTENER_SUMMARY_LINUX_H
#define EDR_LISTENER_SUMMARY_LINUX_H
static int listener_summary_authorized(const char *allowed, const char *endpoint) {
  return allowed && *allowed && endpoint && *endpoint && strcmp(endpoint,"auto") && !strcmp(allowed,endpoint);
}
static int listener_summary_rows(cJSON *rows, const char *path, int ipv6, int *truncated) {
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  char line[1024];
  if (!fgets(line, sizeof(line), f)) { fclose(f); return -1; }
  while (fgets(line, sizeof(line), f)) {
    char addr[33]; unsigned port, state;
    if (sscanf(line, " %*u: %32[0-9A-Fa-f]:%x %*s %x", addr, &port, &state) != 3 || state != 10) continue;
    if (strlen(addr) != (ipv6 ? 32u : 8u) || port == 0 || port > 65535) { fclose(f); return -1; }
    int wildcard = 1;
    for (size_t i = 0; addr[i]; ++i) if (addr[i] != '0') wildcard = 0;
    int loopback = ipv6 ? !strcmp(addr,"00000000000000000000000001000000") : !strncmp(addr + 6,"7F",2);
    const char *protocol = ipv6 ? "tcp6" : "tcp";
    const char *scope = loopback ? "loopback" : wildcard ? "all_interfaces" : "interface";
    int duplicate = 0; cJSON *previous;
    cJSON_ArrayForEach(previous,rows) {
      if (cJSON_GetObjectItemCaseSensitive(previous,"port")->valueint == (int)port &&
          !strcmp(cJSON_GetObjectItemCaseSensitive(previous,"protocol")->valuestring,protocol) &&
          !strcmp(cJSON_GetObjectItemCaseSensitive(previous,"scope")->valuestring,scope)) duplicate = 1;
    }
    if (duplicate) continue;
    if (cJSON_GetArraySize(rows) >= 128) { *truncated = 1; break; }
    cJSON *row = cJSON_CreateObject();
    if (!row || !cJSON_AddNumberToObject(row,"port",port) ||
        !cJSON_AddStringToObject(row,"protocol",protocol) ||
        !cJSON_AddStringToObject(row,"scope",scope) ||
        !cJSON_AddItemToArray(rows,row)) { cJSON_Delete(row); fclose(f); return -1; }
  }
  int failed = ferror(f); fclose(f); return failed ? -1 : 0;
}
static char *listener_summary_collect(void) {
  cJSON *root = cJSON_CreateObject(), *rows = cJSON_CreateArray();
  if (!root || !rows) { cJSON_Delete(root); cJSON_Delete(rows); return NULL; }
  int truncated = 0;
  if (listener_summary_rows(rows,"/proc/net/tcp",0,&truncated) || listener_summary_rows(rows,"/proc/net/tcp6",1,&truncated)) {
    cJSON_Delete(root); cJSON_Delete(rows); return NULL;
  }
  time_t now = time(NULL); struct tm utc; char stamp[32];
  if (!gmtime_r(&now,&utc) || !strftime(stamp,sizeof(stamp),"%Y-%m-%dT%H:%M:%SZ",&utc)) { cJSON_Delete(root); cJSON_Delete(rows); return NULL; }
  if (!cJSON_AddNumberToObject(root,"schemaVersion",1) ||
      !cJSON_AddStringToObject(root,"sampledAt",stamp) ||
      !cJSON_AddBoolToObject(root,"truncated",truncated) ||
      !cJSON_AddItemToObject(root,"listeners",rows)) {
    cJSON_Delete(root); cJSON_Delete(rows); return NULL;
  }
  char *result = cJSON_PrintUnformatted(root); cJSON_Delete(root); return result;
}
#endif
