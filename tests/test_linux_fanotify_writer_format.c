#include "../src/collector/linux_fanotify_writer_format.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  const char *scopes[] = {"/var/www/html", "/data/app"};
  assert(edr_fanotify_scope_match("/var/www/html/shell.php", scopes, 2) == 1);
  assert(edr_fanotify_scope_match("/data/app/sub/index.jsp", scopes, 2) == 1);
  assert(edr_fanotify_scope_match("/var/www/html2/file.php", scopes, 2) == 0);
  assert(edr_fanotify_scope_match("/var/www/html/../etc/passwd", scopes, 2) == 0);
  assert(edr_fanotify_scope_match("/tmp/other.php", scopes, 2) == 0);

  uint64_t ticks = 0;
  /* Comm contains spaces and nested parentheses; starttime is field 22. */
  const char *stat_line =
      "4242 (web (worker) #1) S 100 4242 4242 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 123456 999 10";
  assert(edr_fanotify_parse_proc_stat_starttime(stat_line, &ticks) == 0);
  assert(ticks == 123456ULL);
  assert(edr_fanotify_parse_proc_stat_starttime("bad line", &ticks) == -1);
  assert(edr_fanotify_parse_proc_stat_starttime("1 (x) S 0 0", &ticks) == -1);

  char line[2048];
  int n = edr_fanotify_format_write_event(
      4242u, 1000000ULL, 2000000ULL, 512ULL, 265289729ULL, 98765ULL,
      "/data/app/a.php", "nginx", line, sizeof(line));
  assert(n > 0);
  assert(strstr(line, "\"schema\":\"edr.linux.file_write.v1\"") != NULL);
  assert(strstr(line, "\"pid\":4242,\"tid\":4242") != NULL);
  assert(strstr(line, "\"start_ns\":\"1000000\",\"task_start_ns\":\"1000000\"") != NULL);
  assert(strstr(line, "\"event_boot_ns\":\"2000000\",\"bytes\":512") != NULL);
  assert(strstr(line, "\"operation\":\"write\"") != NULL);
  assert(strstr(line, "\"complete\":true}\n") != NULL);

  assert(edr_fanotify_format_write_event(
      4242u, 2000000ULL, 1000000ULL, 512ULL, 1ULL, 2ULL,
      "/data/app/a.php", "nginx", line, sizeof(line)) == -1);
  assert(edr_fanotify_format_write_event(
      4242u, 1000000ULL, 2000000ULL, 512ULL, 1ULL, 2ULL,
      "/data/app/a.php", "bad/exe", line, sizeof(line)) == -1);

  assert(edr_fanotify_format_status("ready", "ok", 7, 0, 0, 2, line, sizeof(line)) > 0);
  assert(strcmp(line, "{\"schema\":\"edr.linux.file_write.status.v1\",\"state\":\"ready\",\"cause\":\"ok\",\"events\":7,\"dropped\":0,\"scope_count\":2}\n") == 0);
  assert(edr_fanotify_format_status("degraded", "stats_unavailable", 0, 0, 1, 2, line, sizeof(line)) > 0);
  assert(strstr(line, "\"dropped\":null") != NULL);
  assert(edr_fanotify_format_status("ready", "ok", 0, 0, 1, 2, line, sizeof(line)) == -1);

  assert(edr_fanotify_format_exited_write_event(
             4242u, 2000000ULL, 512ULL, 8388625ULL, 98765ULL, "/data1/a.bin", line, sizeof(line)) > 0);
  assert(strstr(line, "\"schema\":\"edr.linux.file_write.exited.v1\"") != NULL);
  assert(strstr(line, "\"pid\":4242,\"tid\":4242") != NULL);
  assert(strstr(line, "\"identity_state\":\"exited\",\"complete\":true}\n") != NULL);
  assert(edr_fanotify_format_exited_write_event(
             0u, 2000000ULL, 512ULL, 8388625ULL, 98765ULL, "/data1/a.bin", line, sizeof(line)) == -1);
  assert(edr_fanotify_format_exited_write_event(
             4242u, 0ULL, 512ULL, 8388625ULL, 98765ULL, "/data1/a.bin", line, sizeof(line)) == -1);
  assert(edr_fanotify_format_exited_write_event(
             4242u, 2000000ULL, 512ULL, 8388625ULL, 98765ULL, "../bad", line, sizeof(line)) == -1);

  puts("PASS test_linux_fanotify_writer_format");
  return 0;
}
