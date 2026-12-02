/* Every component is inspected on its own O_PATH descriptor. The final
 * observation uses that descriptor for all fields and never opens file data. */
typedef struct EdrAlertFileMetadata {
  const char *status;
  const char *reason;
  EdrCommandExecutionStatus execution;
  int exit_code;
  int64_t size_bytes;
  int64_t mtime_unix_ms;
} EdrAlertFileMetadata;

static EdrAlertFileMetadata alert_file_open_failure(int error) {
  if (error == ENOENT || error == ENOTDIR)
    return (EdrAlertFileMetadata){"missing", "not_found", EdrCmdExecFailed, 3, 0, 0};
  if (error == ELOOP)
    return (EdrAlertFileMetadata){"rejected", "symlink_refused", EdrCmdExecRejected, 2, 0, 0};
  return (EdrAlertFileMetadata){"unavailable",
      (error == EACCES || error == EPERM) ? "permission_denied" : "io_error",
      EdrCmdExecFailed, 4, 0, 0};
}

static EdrAlertFileMetadata alert_file_metadata_at_path(char *path) {
  int parent = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (parent < 0) return alert_file_open_failure(errno);
  for (char *component = path + 1; component;) {
    char *separator = strchr(component, '/');
    if (separator) *separator = '\0';
    int child = openat(parent, component, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    int open_error = errno;
    if (separator) *separator = '/';
    close(parent);
    if (child < 0) return alert_file_open_failure(open_error);

    struct stat observed;
    if (fstat(child, &observed) != 0) {
      int stat_error = errno;
      close(child);
      return alert_file_open_failure(stat_error);
    }
    if (S_ISLNK(observed.st_mode) || (separator ? !S_ISDIR(observed.st_mode) : !S_ISREG(observed.st_mode))) {
      close(child);
      return (EdrAlertFileMetadata){"rejected",
          S_ISLNK(observed.st_mode) ? "symlink_refused" : "non_regular",
          EdrCmdExecRejected, 2, 0, 0};
    }
    if (!separator) {
      close(child);
      const int64_t max_json_int = INT64_C(9007199254740991);
      int64_t seconds = observed.st_mtim.tv_sec;
      if (observed.st_size < 0 || observed.st_size > max_json_int ||
          seconds > max_json_int / 1000 || seconds < -max_json_int / 1000) {
        return (EdrAlertFileMetadata){"unavailable", "metadata_out_of_range", EdrCmdExecFailed, 4, 0, 0};
      }
      int64_t modified = seconds * 1000 + observed.st_mtim.tv_nsec / 1000000;
      if (modified > max_json_int || modified < -max_json_int)
        return (EdrAlertFileMetadata){"unavailable", "metadata_out_of_range", EdrCmdExecFailed, 4, 0, 0};
      return (EdrAlertFileMetadata){"observed", "ok", EdrCmdExecOk, 0, observed.st_size, modified};
    }
    parent = child;
    component = separator + 1;
  }
  close(parent);
  return (EdrAlertFileMetadata){"rejected", "path_not_allowed", EdrCmdExecRejected, 2, 0, 0};
}
