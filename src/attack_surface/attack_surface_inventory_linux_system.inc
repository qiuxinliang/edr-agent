/* systemd/SysV service metadata, cron, and local configuration sources. */
typedef struct {
  char name[256];
  char start_type[48];
  char state[32];
  char account[128];
  char binary[512];
  unsigned int pid;
} LinuxUnit;

static int suffix_is(const char *text, const char *suffix) {
  size_t size = strlen(text), n = strlen(suffix);
  return size > n && strcmp(text + size - n, suffix) == 0;
}

static int unit_name_ok(const char *name, const char *suffix) {
  if (*name == '-' || !suffix_is(name, suffix)) return 0;
  for (; *name; ++name) {
    if (!isalnum((unsigned char)*name) && !strchr("_.@:-\\", *name)) return 0;
  }
  return 1;
}

static int find_unit(const LinuxUnit *units, int count, const char *name) {
  for (int i = 0; i < count; ++i) {
    if (strcmp(units[i].name, name) == 0) return i;
  }
  return -1;
}

static void read_unit_names(char *buffer, LinuxUnit *units, int *count, int *truncated, int unit_files) {
  char *next = NULL;
  for (char *line = strtok_r(buffer, "\n", &next); line; line = strtok_r(NULL, "\n", &next)) {
    char name[256], state[48], active[32];
    int fields = sscanf(line, "%255s %47s %31s", name, state, active);
    if (fields < 2 || !unit_name_ok(name, ".service")) continue;
    int index = find_unit(units, *count, name);
    if (index < 0) {
      if (*count >= AS_INV_SERVICES_MAX) {
        *truncated = 1;
        break;
      }
      index = (*count)++;
      snprintf(units[index].name, sizeof(units[index].name), "%s", name);
    }
    if (unit_files) snprintf(units[index].start_type, sizeof(units[index].start_type), "%s", state);
    else if (fields == 3) snprintf(units[index].state, sizeof(units[index].state), "%s", active);
  }
}

static int is_unit_enabled(const char *state) {
  return !strcmp(state, "enabled") || !strcmp(state, "enabled-runtime");
}

static void copy_unit_details(const LinuxUnit *details, LinuxUnit *units, int count) {
  int index = find_unit(units, count, details->name);
  if (index < 0) return;
  LinuxUnit *unit = &units[index];
  if (details->start_type[0]) snprintf(unit->start_type, sizeof(unit->start_type), "%s", details->start_type);
  if (details->state[0]) snprintf(unit->state, sizeof(unit->state), "%s", details->state);
  snprintf(unit->account, sizeof(unit->account), "%s", details->account);
  snprintf(unit->binary, sizeof(unit->binary), "%s", details->binary);
  unit->pid = details->pid;
}

static int read_service_details(char *buffer, LinuxUnit *units, int count, int *truncated) {
  const char *argv[AS_INV_SERVICES_MAX + 6] = {
    "systemctl", "show", "--no-pager", "--property=Id,ActiveState,UnitFileState,User,ExecStart,MainPID", "--"
  };
  size_t argc = 5;
  for (int i = 0; i < count; ++i) {
    if (!suffix_is(units[i].name, "@.service")) argv[argc++] = units[i].name;
  }
  if (argc == 5) return 1;
  argv[argc] = NULL;
  EdrSurfaceRead result = edr_surface_capture(argv, buffer, AS_LINUX_INVENTORY_BYTES);
  if (!complete_tool_read(result)) return 0;
  *truncated |= result == EDR_SURFACE_READ_PARTIAL;
  LinuxUnit entry = {0};
  for (char *cur = buffer; cur;) {
    char *line = take_field(&cur, '\n');
    if (!*line) {
      if (entry.name[0]) copy_unit_details(&entry, units, count);
      memset(&entry, 0, sizeof(entry));
      continue;
    }
    char *key = take_field(&line, '=');
    if (!line) continue;
    if (strcmp(key, "Id") == 0) {
      if (entry.name[0]) {
        copy_unit_details(&entry, units, count);
        memset(&entry, 0, sizeof(entry));
      }
      snprintf(entry.name, sizeof(entry.name), "%s", line);
    } else if (strcmp(key, "ActiveState") == 0) {
      snprintf(entry.state, sizeof(entry.state), "%s", line);
    } else if (strcmp(key, "UnitFileState") == 0) {
      snprintf(entry.start_type, sizeof(entry.start_type), "%s", line);
    } else if (strcmp(key, "User") == 0) {
      snprintf(entry.account, sizeof(entry.account), "%s", line);
    } else if (strcmp(key, "MainPID") == 0) {
      (void)read_id(line, &entry.pid);
    } else if (strcmp(key, "ExecStart") == 0 && !strncmp(line, "{ path=/", 8)) {
      const char *end = strstr(line + 7, " ;");
      if (end && (size_t)(end - (line + 7)) < sizeof(entry.binary)) {
        memcpy(entry.binary, line + 7, (size_t)(end - (line + 7)));
      }
    }
  }
  if (entry.name[0] && result == EDR_SURFACE_READ_OK) copy_unit_details(&entry, units, count);
  return 1;
}

static int read_sysv_services(LinuxUnit *units, int *count, int *truncated) {
  DIR *dir = opendir("/etc/init.d");
  if (!dir) return 0;
  struct dirent *entry;
  unsigned int examined = 0;
  while ((entry = readdir(dir)) != NULL) {
    if (++examined > 512u) { *truncated = 1; break; }
    if (*entry->d_name == '.') continue;
    struct stat st;
    if (fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(st.st_mode) || !(st.st_mode & 0111)) continue;
    if (*count >= AS_INV_SERVICES_MAX) {
      *truncated = 1;
      break;
    }
    LinuxUnit *unit = &units[(*count)++];
    snprintf(unit->name, sizeof(unit->name), "%s", entry->d_name);
    snprintf(unit->binary, sizeof(unit->binary), "/etc/init.d/%s", entry->d_name);
    snprintf(unit->start_type, sizeof(unit->start_type), "%s", "sysv");
  }
  closedir(dir);
  return 1;
}

static void emit_linux_services(FILE *f, EdrAsurfInventorySummary *s) {
  fprintf(f, "\"services\":{\"items\":[");
  LinuxUnit *units = calloc(AS_INV_SERVICES_MAX, sizeof(*units));
  char *buffer = malloc(AS_LINUX_INVENTORY_BYTES);
  if (!units || !buffer) {
    free(units);
    free(buffer);
    finish_linux_bucket(f, "unknown", 0, 1);
    return;
  }
  const char *const files[] = {"systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager", NULL};
  const char *const loaded[] = {"systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain", "--full", NULL};
  EdrSurfaceRead configured = edr_surface_capture(files, buffer, AS_LINUX_INVENTORY_BYTES);
  int count = 0, truncated = configured == EDR_SURFACE_READ_PARTIAL;
  if (complete_tool_read(configured)) read_unit_names(buffer, units, &count, &truncated, 1);
  EdrSurfaceRead running = edr_surface_capture(loaded, buffer, AS_LINUX_INVENTORY_BYTES);
  if (complete_tool_read(running)) {
    truncated |= running == EDR_SURFACE_READ_PARTIAL;
    read_unit_names(buffer, units, &count, &truncated, 0);
  }
  int has_systemd = complete_tool_read(configured) || complete_tool_read(running);
  int details_known = has_systemd && read_service_details(buffer, units, count, &truncated);
  int has_sysv = !has_systemd && read_sysv_services(units, &count, &truncated);
  int partial = configured != EDR_SURFACE_READ_OK || running != EDR_SURFACE_READ_OK || !details_known;
  for (int i = 0; i < count; ++i) {
    const LinuxUnit *unit = &units[i];
    if (i) fputc(',', f);
    fprintf(f, "{\"id\":"); inv_json_escape(f, unit->name);
    fprintf(f, ",\"name\":"); inv_json_escape(f, unit->name);
    if (unit->state[0]) { fprintf(f, ",\"state\":"); inv_json_escape(f, unit->state); }
    else if (!suffix_is(unit->name, "@.service")) partial = 1;
    if (unit->start_type[0]) { fprintf(f, ",\"startType\":"); inv_json_escape(f, unit->start_type); }
    if (unit->account[0]) { fprintf(f, ",\"account\":"); inv_json_escape(f, unit->account); }
    if (unit->binary[0]) { fprintf(f, ",\"binaryPath\":"); inv_json_escape(f, unit->binary); }
    if (unit->pid && unit->pid <= INT_MAX) fprintf(f, ",\"pid\":%u", unit->pid);
    fputc('}', f);
    if (strcmp(unit->start_type, "enabled") == 0) ++s->auto_start_service_count;
  }
  free(units);
  free(buffer);
  s->service_count = count;
  finish_linux_bucket(f, !has_systemd && !has_sysv ? "unknown" :
                         partial || truncated ? "partial" : "collected", truncated, 1);
}

static FILE *open_inventory_file(const char *path) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return NULL;
  struct stat st;
  FILE *fp = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? fdopen(fd, "r") : NULL;
  if (!fp) close(fd);
  return fp;
}

typedef struct {
  FILE *out;
  int count;
  int enabled;
  int truncated;
} LinuxTaskSample;

static void emit_linux_task(LinuxTaskSample *sample, const char *id, const char *path, const char *name,
                            const char *user, const char *trigger, const char *action, int enabled) {
  if (sample->count >= AS_INV_TASKS_MAX) {
    sample->truncated = 1;
    return;
  }
  FILE *f = sample->out;
  if (sample->count++) fputc(',', f);
  fprintf(f, "{\"id\":"); inv_json_escape(f, id);
  fprintf(f, ",\"path\":"); inv_json_escape(f, path);
  fprintf(f, ",\"name\":"); inv_json_escape(f, name);
  fprintf(f, ",\"enabled\":%s", enabled ? "true" : "false");
  if (user && *user) { fprintf(f, ",\"principal\":"); inv_json_escape(f, user); }
  fprintf(f, ",\"triggers\":["); inv_json_escape(f, trigger);
  fprintf(f, "],\"actions\":[");
  if (action && *action) inv_json_escape(f, action);
  fprintf(f, "]}");
  sample->enabled += enabled;
}

static void read_crontab(LinuxTaskSample *sample, const char *path, const char *owner) {
  FILE *fp = open_inventory_file(path);
  if (!fp) return;
  char line[2048];
  unsigned int row = 0;
  while (!sample->truncated && fgets(line, sizeof(line), fp)) {
    if (++row > 4096u || (!strchr(line, '\n') && !feof(fp))) {
      sample->truncated = 1;
      break;
    }
    trim_line(line);
    if (!line[0] || line[0] == '#') continue;
    char *next = NULL;
    const char *token = strtok_r(line, " \t", &next);
    if (!token || strchr(token, '=')) continue;
    char trigger[160];
    size_t length = strlen(token);
    if (length >= sizeof(trigger)) continue;
    memcpy(trigger, token, length + 1);
    if (*token != '@') {
      for (int i = 0; i < 4; ++i) {
        token = strtok_r(NULL, " \t", &next);
        if (!token || length + 1u + strlen(token) >= sizeof(trigger)) {
          length = 0;
          break;
        }
        trigger[length++] = ' ';
        strcpy(trigger + length, token);
        length += strlen(token);
      }
      if (!length) continue;
    }
    const char *user = owner ? owner : strtok_r(NULL, " \t", &next);
    const char *program = strtok_r(NULL, " \t", &next);
    if (!user || !program) continue;
    char id[600];
    snprintf(id, sizeof(id), "%s:%u", path, row);
    /* Only the executable token. Arguments can contain credentials. */
    if (*program != '/' || strchr(program, 96) || strpbrk(program, "\"';&|$<>=\\")) program = NULL;
    emit_linux_task(sample, id, path, id, user, trigger, program, 1);
  }
  fclose(fp);
}

typedef enum { LINUX_CRON_PERIODIC, LINUX_CRON_SYSTEM, LINUX_CRON_USER } LinuxCronKind;

static void collect_cron_directory(LinuxTaskSample *sample, const char *path, LinuxCronKind kind) {
  DIR *dir = opendir(path);
  if (!dir) return;
  struct dirent *entry;
  unsigned int examined = 0;
  while (!sample->truncated && (entry = readdir(dir)) != NULL) {
    if (++examined > 512u) { sample->truncated = 1; break; }
    if (*entry->d_name == '.') continue;
    struct stat st;
    if (fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) continue;
    char file[512];
    snprintf(file, sizeof(file), "%s/%s", path, entry->d_name);
    if (kind == LINUX_CRON_PERIODIC) {
      emit_linux_task(sample, file, file, entry->d_name, NULL, path, file, (st.st_mode & 0111) != 0);
    } else read_crontab(sample, file, kind == LINUX_CRON_USER ? entry->d_name : NULL);
  }
  closedir(dir);
}

static void collect_systemd_timers(LinuxTaskSample *sample) {
  const char *const argv[] = {"systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager", NULL};
  char *buffer = malloc(AS_LINUX_INVENTORY_BYTES);
  if (!buffer) return;
  EdrSurfaceRead result = edr_surface_capture(argv, buffer, AS_LINUX_INVENTORY_BYTES);
  if (complete_tool_read(result)) {
    char *next = NULL;
    for (char *line = strtok_r(buffer, "\n", &next); line && !sample->truncated; line = strtok_r(NULL, "\n", &next)) {
      char unit[256], state[48];
      if (sscanf(line, "%255s %47s", unit, state) != 2 || !unit_name_ok(unit, ".timer")) continue;
      emit_linux_task(sample, unit, unit, unit, NULL, "systemd timer", NULL, is_unit_enabled(state));
    }
    sample->truncated |= result == EDR_SURFACE_READ_PARTIAL;
  }
  free(buffer);
}

static void emit_linux_cron_tasks(FILE *f, EdrAsurfInventorySummary *s) {
  fprintf(f, "\"scheduledTasks\":{\"items\":[");
  LinuxTaskSample sample = {.out = f};
  read_crontab(&sample, "/etc/crontab", NULL);
  collect_cron_directory(&sample, "/etc/cron.d", LINUX_CRON_SYSTEM);
  collect_cron_directory(&sample, "/var/spool/cron", LINUX_CRON_USER);
  collect_cron_directory(&sample, "/var/spool/cron/crontabs", LINUX_CRON_USER);
  const char *periods[] = {"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"};
  for (size_t i = 0; i < sizeof(periods) / sizeof(periods[0]) && !sample.truncated; ++i) {
    collect_cron_directory(&sample, periods[i], LINUX_CRON_PERIODIC);
  }
  if (!sample.truncated) collect_systemd_timers(&sample);
  s->scheduled_task_count = sample.count;
  s->enabled_scheduled_task_count = sample.enabled;
  finish_linux_bucket(f, "partial", sample.truncated, 1);
}

static void emit_startup_path(FILE *f, int *count, const char *path, const char *source, int enabled) {
  if ((*count)++) fputc(',', f);
  fprintf(f, "{\"id\":"); inv_json_escape(f, path);
  fprintf(f, ",\"source\":"); inv_json_escape(f, source);
  fprintf(f, ",\"name\":"); inv_json_escape(f, path);
  fprintf(f, ",\"command\":"); inv_json_escape(f, path);
  fprintf(f, ",\"enabled\":%s}", enabled ? "true" : "false");
}

static void emit_linux_startup(FILE *f, EdrAsurfInventorySummary *s) {
  const char *paths[] = {"/etc/rc.local", "/etc/rc.d/rc.local", "/etc/profile"};
  int count = 0, truncated = 0;
  fprintf(f, "\"startupItems\":{\"items\":[");
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    struct stat st;
    if (lstat(paths[i], &st) == 0 && S_ISREG(st.st_mode)) {
      emit_startup_path(f, &count, paths[i], i < 2 ? "rc.local" : "login-profile",
                        i >= 2 || (st.st_mode & 0111));
    }
  }
  DIR *dir = opendir("/etc/profile.d");
  if (dir) {
    struct dirent *entry;
    unsigned int examined = 0;
    while ((entry = readdir(dir)) != NULL) {
      if (++examined > 512u) { truncated = 1; break; }
      struct stat st;
      if (*entry->d_name == '.' || !suffix_is(entry->d_name, ".sh") ||
          fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) continue;
      if (count >= AS_INV_STARTUP_MAX) { truncated = 1; break; }
      char path[512];
      snprintf(path, sizeof(path), "/etc/profile.d/%s", entry->d_name);
      emit_startup_path(f, &count, path, "login-profile", 1);
    }
    closedir(dir);
  }
  s->startup_item_count = count;
  finish_linux_bucket(f, "partial", truncated, 1);
}

typedef struct {
  char name[128];
  char home[1024];
  char shell[512];
  unsigned int uid, gid;
} LocalAccountRow;

typedef struct {
  char name[128];
  char members[2048];
  unsigned int gid;
} LocalGroupRow;

static int read_local_accounts(LocalAccountRow *rows, int *truncated) {
  FILE *fp = open_inventory_file("/etc/passwd");
  if (!fp) return -1;
  char line[4096];
  int count = 0;
  while (fgets(line, sizeof(line), fp)) {
    if ((!strchr(line, '\n') && !feof(fp)) || count >= AS_INV_ACCOUNTS_MAX) {
      *truncated = 1;
      break;
    }
    LinuxAccount account;
    if (!parse_passwd(line, &account) || strlen(account.name) >= sizeof(rows[0].name) ||
        strlen(account.home) >= sizeof(rows[0].home) || strlen(account.shell) >= sizeof(rows[0].shell)) continue;
    LocalAccountRow *row = &rows[count++];
    snprintf(row->name, sizeof(row->name), "%s", account.name);
    snprintf(row->home, sizeof(row->home), "%s", account.home);
    snprintf(row->shell, sizeof(row->shell), "%s", account.shell);
    row->uid = account.uid;
    row->gid = account.gid;
  }
  int failed = ferror(fp);
  fclose(fp);
  return failed && !count ? -1 : count;
}

static int read_local_groups(LocalGroupRow *rows, int *truncated) {
  FILE *fp = open_inventory_file("/etc/group");
  if (!fp) return -1;
  char buffer[4096];
  int count = 0;
  while (fgets(buffer, sizeof(buffer), fp)) {
    if ((!strchr(buffer, '\n') && !feof(fp)) || count >= AS_INV_GROUPS_MAX) {
      *truncated = 1;
      break;
    }
    trim_line(buffer);
    char *line = buffer;
    const char *name = take_field(&line, ':');
    (void)take_field(&line, ':');
    const char *gid = take_field(&line, ':');
    const char *members = take_field(&line, ':');
    unsigned int group_id;
    if (!*name || !members || line || !read_id(gid, &group_id) ||
        strlen(name) >= sizeof(rows[0].name) || strlen(members) >= sizeof(rows[0].members)) continue;
    LocalGroupRow *row = &rows[count++];
    snprintf(row->name, sizeof(row->name), "%s", name);
    snprintf(row->members, sizeof(row->members), "%s", members);
    row->gid = group_id;
  }
  int failed = ferror(fp);
  fclose(fp);
  return failed && !count ? -1 : count;
}

static int linux_privileged_group(const char *name) {
  return !strcmp(name, "sudo") || !strcmp(name, "wheel") ||
         !strcmp(name, "docker") || !strcmp(name, "lxd");
}

static int member_present(const char *members, const char *name) {
  size_t length = strlen(name);
  for (const char *part = members; *part;) {
    const char *comma = strchr(part, ',');
    size_t len = comma ? (size_t)(comma - part) : strlen(part);
    if (len == length && memcmp(part, name, len) == 0) return 1;
    if (!comma) break;
    part = comma + 1;
  }
  return 0;
}

static void emit_linux_accounts_groups(FILE *f, EdrAsurfInventorySummary *s) {
  LocalAccountRow *accounts = calloc(AS_INV_ACCOUNTS_MAX, sizeof(*accounts));
  LocalGroupRow *groups = calloc(AS_INV_GROUPS_MAX, sizeof(*groups));
  int truncated_users = 0, truncated_groups = 0;
  int account_count = accounts ? read_local_accounts(accounts, &truncated_users) : -1;
  int group_count = groups ? read_local_groups(groups, &truncated_groups) : -1;

  fprintf(f, "\"localAccounts\":{\"items\":[");
  for (int i = 0; i < account_count; ++i) {
    const LocalAccountRow *user = &accounts[i];
    if (i) fputc(',', f);
    fprintf(f, "{\"name\":"); inv_json_escape(f, user->name);
    fprintf(f, ",\"uid\":%u,\"home\":", user->uid); inv_json_escape(f, user->home);
    fprintf(f, ",\"shell\":"); inv_json_escape(f, user->shell);
    fprintf(f, ",\"groups\":[");
    int found = 0, admin_member = 0;
    for (int g = 0; g < group_count; ++g) {
      const LocalGroupRow *group = &groups[g];
      if (group->gid != user->gid && !member_present(group->members, user->name)) continue;
      if (found++) fputc(',', f);
      inv_json_escape(f, group->name);
      admin_member |= linux_privileged_group(group->name);
    }
    int privileged = !user->uid || admin_member;
    fprintf(f, "],\"privileged\":%s", privileged ? "true" : "false");
    if (privileged) {
      fprintf(f, ",\"riskLevel\":%d,\"riskReason\":", user->uid ? 2 : 3);
      inv_json_escape(f, user->uid ? "Member of a privileged local group" : "UID 0 account");
      ++s->privileged_account_count;
    }
    if (admin_member) ++s->admin_group_member_count;
    /* Presence in passwd does not establish whether authentication is enabled. */
    fputc('}', f);
  }
  finish_linux_bucket(f, account_count < 0 ? "unknown" : "partial", truncated_users || truncated_groups, 1);

  fprintf(f, "\"localGroups\":{\"items\":[");
  for (int i = 0; i < group_count; ++i) {
    const LocalGroupRow *group = &groups[i];
    if (i) fputc(',', f);
    fprintf(f, "{\"name\":"); inv_json_escape(f, group->name);
    int privileged = linux_privileged_group(group->name);
    fprintf(f, ",\"privileged\":%s,\"members\":[", privileged ? "true" : "false");
    char text[sizeof(group->members)];
    snprintf(text, sizeof(text), "%s", group->members);
    char *next = NULL;
    int members = 0;
    for (char *member = strtok_r(text, ",", &next); member; member = strtok_r(NULL, ",", &next)) {
      if (members++) fputc(',', f);
      inv_json_escape(f, member);
    }
    for (int a = 0; a < account_count; ++a) {
      if (accounts[a].gid != group->gid || member_present(group->members, accounts[a].name)) continue;
      if (members++) fputc(',', f);
      inv_json_escape(f, accounts[a].name);
    }
    fprintf(f, "],\"memberCount\":%d}", members);
  }
  finish_linux_bucket(f, group_count < 0 ? "unknown" : "partial", truncated_groups || truncated_users, 1);
  free(groups);
  free(accounts);
}

typedef struct {
  FILE *out;
  int count;
  int truncated;
  int sources;
  int errors;
} LinuxShares;

static void write_linux_share(LinuxShares *sample, const char *type, const char *name, const char *path) {
  if (sample->count >= AS_INV_SHARES_MAX) {
    sample->truncated = 1;
    return;
  }
  FILE *f = sample->out;
  if (sample->count++) fputc(',', f);
  fprintf(f, "{\"name\":"); inv_json_escape(f, name);
  fprintf(f, ",\"path\":"); inv_json_escape(f, path);
  fprintf(f, ",\"type\":"); inv_json_escape(f, type);
  fprintf(f, ",\"remark\":\"Configured share\"}");
}

static FILE *open_share_config(LinuxShares *sample, const char *path) {
  FILE *fp = open_inventory_file(path);
  if (fp) ++sample->sources;
  else if (errno != ENOENT && errno != ENOTDIR) ++sample->errors;
  return fp;
}

static int next_share_line(LinuxShares *sample, FILE *fp, char *line, int size, unsigned int *rows) {
  if (sample->truncated || !fgets(line, size, fp)) return 0;
  if (++*rows > 4096u || (!strchr(line, '\n') && !feof(fp))) {
    sample->truncated = 1;
    return 0;
  }
  trim_line(line);
  return 1;
}

static void collect_nfs_exports(LinuxShares *sample, const char *path) {
  FILE *fp = open_share_config(sample, path);
  if (!fp) return;
  char line[2048];
  unsigned int rows = 0;
  while (next_share_line(sample, fp, line, sizeof(line), &rows)) {
    char *export_path = line;
    int quoted = *export_path == '"';
    if (quoted) ++export_path;
    if (*export_path != '/') continue;
    char *end = quoted ? strchr(export_path, '"') : strpbrk(export_path, " \t");
    if (!end) continue;
    *end = 0;
    write_linux_share(sample, "nfs", export_path, export_path);
  }
  if (ferror(fp)) ++sample->errors;
  fclose(fp);
}

static void collect_smb_shares(LinuxShares *sample) {
  FILE *fp = open_share_config(sample, "/etc/samba/smb.conf");
  if (!fp) return;
  char line[2048], section[256] = {0}, path[1024] = {0};
  unsigned int rows = 0;
  while (next_share_line(sample, fp, line, sizeof(line), &rows)) {
    if (line[0] == '[') {
      if (*section && *path) write_linux_share(sample, "smb", section, path);
      *section = *path = 0;
      char *end = strchr(line, ']');
      if (end && (size_t)(end - (line + 1)) < sizeof(section)) {
        *end = 0;
        trim_line(line + 1);
        if (strcasecmp(line + 1, "global") != 0) memcpy(section, line + 1, strlen(line + 1) + 1);
      }
      continue;
    }
    if (!*section || line[0] == '#' || line[0] == ';') continue;
    char *value = strchr(line, '=');
    if (!value) continue;
    *value++ = 0;
    trim_line(line);
    trim_line(value);
    if (!strcasecmp(line, "path") && *value == '/' && strlen(value) < sizeof(path)) {
      snprintf(path, sizeof(path), "%s", value);
    }
  }
  if (*section && *path && !sample->truncated) write_linux_share(sample, "smb", section, path);
  if (ferror(fp)) ++sample->errors;
  fclose(fp);
}

static void emit_linux_shares(FILE *f, EdrAsurfInventorySummary *s) {
  fprintf(f, "\"shares\":{\"items\":[");
  LinuxShares sample = {.out = f};
  collect_smb_shares(&sample);
  collect_nfs_exports(&sample, "/etc/exports");
  DIR *dir = opendir("/etc/exports.d");
  if (dir) {
    unsigned int examined = 0;
    struct dirent *entry;
    while (!sample.truncated && (entry = readdir(dir)) != NULL) {
      if (++examined > 512u) { sample.truncated = 1; break; }
      if (*entry->d_name == '.' || !suffix_is(entry->d_name, ".exports")) continue;
      char path[512];
      snprintf(path, sizeof(path), "/etc/exports.d/%s", entry->d_name);
      collect_nfs_exports(&sample, path);
    }
    closedir(dir);
  } else if (errno != ENOENT && errno != ENOTDIR) ++sample.errors;
  s->share_count = sample.count;
  finish_linux_bucket(f, !sample.sources && sample.errors ? "unknown" : "partial", sample.truncated, 1);
}
