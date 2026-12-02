#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "edr/command.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/command/command_file_metadata_path_linux.inc"

#define CHECK(v) do { if (!(v)) { fprintf(stderr, "line %d: %s\n", __LINE__, #v); return 1; } } while (0)

int main(void) {
  char dir[] = "/tmp/edr-object-metadata-XXXXXX";
  CHECK(mkdtemp(dir));
  char ordinary[128], symlink_path[128], fifo[128], absent[128], linked_dir[128], via_link[160];
  snprintf(ordinary, sizeof(ordinary), "%s/plain", dir);
  snprintf(symlink_path, sizeof(symlink_path), "%s/link", dir);
  snprintf(fifo, sizeof(fifo), "%s/fifo", dir);
  snprintf(absent, sizeof(absent), "%s/absent", dir);
  snprintf(linked_dir, sizeof(linked_dir), "%s/linked_directory", dir);
  snprintf(via_link, sizeof(via_link), "%s/plain", linked_dir);
  int fd = open(ordinary, O_WRONLY | O_CREAT | O_EXCL, 0600);
  CHECK(fd >= 0 && write(fd, "abc", 3) == 3 && close(fd) == 0);
  CHECK(chmod(ordinary, 0) == 0);
  if (geteuid() != 0) CHECK(access(ordinary, R_OK) != 0);
  CHECK(symlink(ordinary, symlink_path) == 0 && symlink(dir, linked_dir) == 0);
  CHECK(mkfifo(fifo, 0600) == 0);

  EdrAlertFileMetadata got = alert_file_metadata_at_path(ordinary);
  CHECK(got.execution == EdrCmdExecOk && got.exit_code == 0 && got.size_bytes == 3);
  CHECK(got.mtime_unix_ms > 0 && !strcmp(got.status, "observed"));
  CHECK(!strcmp(alert_file_metadata_at_path(symlink_path).reason, "symlink_refused"));
  CHECK(!strcmp(alert_file_metadata_at_path(via_link).reason, "symlink_refused"));
  CHECK(!strcmp(alert_file_metadata_at_path(fifo).reason, "non_regular"));
  CHECK(!strcmp(alert_file_metadata_at_path(dir).reason, "non_regular"));
  CHECK(!strcmp(alert_file_metadata_at_path(absent).reason, "not_found"));
  CHECK(unlink(ordinary) == 0 && unlink(symlink_path) == 0 && unlink(fifo) == 0 &&
        unlink(linked_dir) == 0 && rmdir(dir) == 0);
  puts("Read-protected regular file metadata; missing, two symlinks, FIFO and directory handled");
  return 0;
}
