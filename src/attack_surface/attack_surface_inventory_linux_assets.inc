/* Package database and per-user extension metadata, within the signed inventory mask. */
#include "attack_surface_linux.h"
#include "cJSON.h"

#include <fcntl.h>
#include <limits.h>

#define AS_LINUX_INVENTORY_BYTES (1024u * 1024u)

typedef struct {
  const char *name;
  const char *home;
  const char *shell;
  unsigned int uid;
  unsigned int gid;
} LinuxAccount;

static int read_id(const char *text, unsigned int *value) {
  if (!text || !isdigit((unsigned char)*text)) return 0;
  char *end;
  errno = 0;
  unsigned long number = strtoul(text, &end, 10);
  if (*end || errno || number > UINT_MAX) return 0;
  *value = (unsigned int)number;
  return 1;
}

static char *take_field(char **line, char separator) {
  if (!*line) return NULL;
  char *value = *line;
  *line = strchr(value, separator);
  if (*line) *(*line)++ = 0;
  return value;
}

static int parse_passwd(char *line, LinuxAccount *account) {
  trim_line(line);
  const char *name = take_field(&line, ':');
  (void)take_field(&line, ':');
  const char *uid = take_field(&line, ':');
  const char *gid = take_field(&line, ':');
  (void)take_field(&line, ':');
  const char *home = take_field(&line, ':');
  const char *shell = take_field(&line, ':');
  if (!name || !name[0] || !home || !shell || line ||
      !read_id(uid, &account->uid) || !read_id(gid, &account->gid)) return 0;
  account->name = name;
  account->home = home;
  account->shell = shell;
  return 1;
}

static void finish_linux_bucket(FILE *f, const char *status, int truncated, int comma) {
  fprintf(f, "],\"truncated\":%s,\"collectionStatus\":\"%s\"}%s",
          truncated ? "true" : "false", status, comma ? "," : "");
}

static int complete_tool_read(EdrSurfaceRead status) {
  return status == EDR_SURFACE_READ_OK || status == EDR_SURFACE_READ_PARTIAL;
}

static void emit_linux_installed_software(FILE *f, EdrAsurfInventorySummary *s) {
  fprintf(f, "\"installedSoftware\":{\"items\":[");
  const char *const dpkg[] = {"dpkg-query", "-W",
    "-f=${db:Status-Abbrev}\\t${binary:Package}\\t${Version}\\n", NULL};
  const char *const rpm[] = {"rpm", "-qa", "--qf", "%{NAME}.%{ARCH}\\t%{VERSION}-%{RELEASE}\\n", NULL};
  char *buffer = malloc(AS_LINUX_INVENTORY_BYTES);
  if (!buffer) {
    finish_linux_bucket(f, "unknown", 0, 0);
    return;
  }
  int debian_database = access("/var/lib/dpkg/status", F_OK) == 0;
  EdrSurfaceRead status = edr_surface_capture(debian_database ? dpkg : rpm, buffer, AS_LINUX_INVENTORY_BYTES);
  int dpkg_format = debian_database;
  if (!debian_database && status == EDR_SURFACE_READ_MISSING) {
    status = edr_surface_capture(dpkg, buffer, AS_LINUX_INVENTORY_BYTES);
    dpkg_format = 1;
  }
  if (!complete_tool_read(status)) {
    free(buffer);
    finish_linux_bucket(f, status == EDR_SURFACE_READ_MISSING && !debian_database ?
                           "unsupported" : "unknown", 0, 0);
    return;
  }

  int emitted = 0, truncated = status == EDR_SURFACE_READ_PARTIAL, malformed = 0;
  char *next = NULL;
  for (char *line = strtok_r(buffer, "\n", &next); line; line = strtok_r(NULL, "\n", &next)) {
    char *name = line;
    if (dpkg_format) {
      char *tab = strchr(line, '\t');
      if (!tab || tab - line != 3) {
        malformed = 1;
        continue;
      }
      if (line[1] != 'i') continue;
      name = tab + 1;
    }
    char *version = strchr(name, '\t');
    if (!version || version == name || !version[1] || strchr(version + 1, '\t')) {
      malformed = 1;
      continue;
    }
    *version++ = 0;
    if (strlen(name) >= 512 || strlen(version) >= 512) {
      malformed = 1;
      continue;
    }
    if (emitted >= AS_INV_SOFTWARE_MAX) {
      truncated = 1;
      break;
    }
    if (emitted++) fputc(',', f);
    char id[1024];
    snprintf(id, sizeof(id), "%s@%s", name, version);
    fprintf(f, "{\"id\":"); inv_json_escape(f, id);
    fprintf(f, ",\"name\":"); inv_json_escape(f, name);
    fprintf(f, ",\"version\":"); inv_json_escape(f, version);
    fputc('}', f);
  }
  free(buffer);
  s->installed_software_count = emitted;
  finish_linux_bucket(f, truncated || malformed ? "partial" : "collected", truncated, 0);
}

/* Open directories one component at a time. User profiles must not lead a
 * privileged Agent through symlinks, files, or directories that belong to a
 * different user. Only the fixed, allowlisted extension metadata is opened. */
static int open_profile_dir(int base, const char *path) {
  int fd = fcntl(base, F_DUPFD_CLOEXEC, 3);
  if (fd < 0) return -1;
  for (const char *part = path; *part;) {
    const char *slash = strchr(part, '/');
    size_t len = slash ? (size_t)(slash - part) : strlen(part);
    char component[256];
    if (!len || len >= sizeof(component) ||
        (len == 1 && part[0] == '.') || (len == 2 && !memcmp(part, "..", 2))) {
      close(fd);
      errno = EINVAL;
      return -1;
    }
    memcpy(component, part, len);
    component[len] = 0;
    int next = openat(fd, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int saved_errno = errno;
    close(fd);
    if (next < 0) {
      errno = saved_errno;
      return -1;
    }
    fd = next;
    if (!slash) break;
    part = slash + 1;
  }
  return fd;
}

static int profile_owned(int fd, uid_t user) {
  struct stat st;
  return fstat(fd, &st) == 0 && st.st_uid == user;
}

typedef struct {
  FILE *out;
  int count;
  int unavailable;
  int truncated;
  unsigned int profiles;
} LinuxExtensions;

static int valid_extension_id(const char *id, int chromium) {
  if (!id) return 0;
  size_t size = strlen(id);
  if (chromium && size != 32u) return 0;
  if (!size || size > 160u) return 0;
  for (const unsigned char *c = (const unsigned char *)id; *c; ++c) {
    if (chromium ? (*c < 'a' || *c > 'p') : (!isalnum(*c) && !strchr("@._-{}+", *c))) return 0;
  }
  return 1;
}

static void write_browser_extension(LinuxExtensions *sample, const char *browser,
                                    const char *profile, const char *id, int enabled) {
  if (sample->count >= AS_INV_BROWSER_MAX) {
    sample->truncated = 1;
    return;
  }
  FILE *f = sample->out;
  if (sample->count++) fputc(',', f);
  fprintf(f, "{\"id\":"); inv_json_escape(f, id);
  fprintf(f, ",\"browser\":"); inv_json_escape(f, browser);
  fprintf(f, ",\"profile\":"); inv_json_escape(f, profile);
  if (enabled >= 0) fprintf(f, ",\"enabled\":%s", enabled ? "true" : "false");
  fputc('}', f);
}

static void inspect_firefox_extensions(LinuxExtensions *sample, int profile_fd,
                                       uid_t owner, const char *profile) {
  int fd = openat(profile_fd, "extensions.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    if (errno != ENOENT) sample->unavailable = 1;
    return;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != owner ||
      st.st_size < 2 || st.st_size >= (long)AS_LINUX_INVENTORY_BYTES) {
    close(fd);
    sample->unavailable = 1;
    return;
  }
  size_t cap = (size_t)st.st_size + 1;
  char *data = calloc(cap, 1);
  FILE *file = data ? fdopen(fd, "r") : NULL;
  if (!file) {
    close(fd);
    free(data);
    sample->unavailable = 1;
    return;
  }
  size_t size = fread(data, 1, cap - 1, file);
  int valid = size == cap - 1 && fgetc(file) == EOF && !ferror(file);
  fclose(file);
  cJSON *root = valid ? cJSON_ParseWithLengthOpts(data, cap, NULL, 1) : NULL;
  free(data);
  const cJSON *addons = cJSON_GetObjectItemCaseSensitive(root, "addons");
  if (!cJSON_IsArray(addons)) sample->unavailable = 1;
  const cJSON *addon;
  cJSON_ArrayForEach(addon, addons) {
    const char *type = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(addon, "type"));
    const char *id = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(addon, "id"));
    if (type && strcmp(type, "extension") == 0 && valid_extension_id(id, 0)) {
      const cJSON *active = cJSON_GetObjectItemCaseSensitive(addon, "active");
      write_browser_extension(sample, "Firefox", profile, id, cJSON_IsBool(active) ? cJSON_IsTrue(active) : -1);
      if (sample->truncated) break;
    }
  }
  cJSON_Delete(root);
}

static void inspect_chromium_extensions(LinuxExtensions *sample, int profile_fd, uid_t owner,
                                        const char *browser, const char *profile) {
  int fd = open_profile_dir(profile_fd, "Extensions");
  if (fd < 0) {
    if (errno != ENOENT) sample->unavailable = 1;
    return;
  }
  DIR *dir = profile_owned(fd, owner) ? fdopendir(fd) : NULL;
  if (!dir) {
    close(fd);
    sample->unavailable = 1;
    return;
  }
  struct dirent *entry;
  unsigned int examined = 0;
  while (!sample->truncated && (entry = readdir(dir)) != NULL) {
    if (++examined > 512u) {
      sample->truncated = 1;
      break;
    }
    if (!valid_extension_id(entry->d_name, 1)) continue;
    struct stat st;
    if (fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISDIR(st.st_mode) && st.st_uid == owner) {
      write_browser_extension(sample, browser, profile, entry->d_name, -1);
    } else sample->unavailable = 1;
  }
  closedir(dir);
}

static void inspect_browser_profiles(LinuxExtensions *sample, int home, uid_t owner, const char *account,
                                     const char *location, const char *browser, int firefox) {
  int fd = open_profile_dir(home, location);
  if (fd < 0) {
    if (errno != ENOENT) sample->unavailable = 1;
    return;
  }
  DIR *dir = profile_owned(fd, owner) ? fdopendir(fd) : NULL;
  if (!dir) {
    close(fd);
    sample->unavailable = 1;
    return;
  }
  struct dirent *entry;
  unsigned int examined = 0;
  while (!sample->truncated && (entry = readdir(dir)) != NULL) {
    if (++examined > 512u || sample->profiles >= 64u) {
      sample->truncated = 1;
      break;
    }
    if (*entry->d_name == '.' || (!firefox && strcmp(entry->d_name, "Default") &&
        strncmp(entry->d_name, "Profile ", 8))) continue;
    struct stat st;
    if (fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
      sample->unavailable = 1;
      continue;
    }
    if (!S_ISDIR(st.st_mode)) continue;
    int profile_fd = open_profile_dir(fd, entry->d_name);
    if (profile_fd < 0 || !profile_owned(profile_fd, owner)) {
      if (profile_fd >= 0) close(profile_fd);
      sample->unavailable = 1;
      continue;
    }
    ++sample->profiles;
    char profile[512];
    int length = snprintf(profile, sizeof(profile), "%s/%s", account, entry->d_name);
    if (length < 0 || (size_t)length >= sizeof(profile)) sample->unavailable = 1;
    else if (firefox) inspect_firefox_extensions(sample, profile_fd, owner, profile);
    else inspect_chromium_extensions(sample, profile_fd, owner, browser, profile);
    close(profile_fd);
  }
  closedir(dir);
}

static void emit_linux_browser_extensions(FILE *f, EdrAsurfInventorySummary *s) {
  fprintf(f, "\"browserExtensions\":{\"items\":[");
  FILE *users = fopen("/etc/passwd", "r");
  int root = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (!users || root < 0) {
    if (users) fclose(users);
    if (root >= 0) close(root);
    finish_linux_bucket(f, "unknown", 0, 1);
    return;
  }
  const struct { const char *path; const char *name; } browsers[] = {
    {".mozilla/firefox", "Firefox"}, {".config/chromium", "Chromium"},
    {".config/google-chrome", "Chrome"}, {".config/microsoft-edge", "Edge"},
    {"snap/firefox/common/.mozilla/firefox", "Firefox"},
    {"snap/chromium/common/chromium", "Chromium"},
  };
  LinuxExtensions sample = {.out = f};
  char line[4096];
  unsigned int accounts = 0;
  while (!sample.truncated && fgets(line, sizeof(line), users)) {
    LinuxAccount user;
    if (!parse_passwd(line, &user)) {
      sample.unavailable = 1;
      continue;
    }
    if (++accounts > AS_INV_ACCOUNTS_MAX) {
      sample.truncated = 1;
      break;
    }
    if (!user.home || user.home[0] != '/' || !user.home[1]) continue;
    int home = open_profile_dir(root, user.home + 1);
    if (home < 0) {
      if (errno != ENOENT && errno != ENOTDIR) sample.unavailable = 1;
      continue;
    }
    if (profile_owned(home, (uid_t)user.uid)) {
      for (unsigned int i = 0; i < sizeof(browsers) / sizeof(browsers[0]); ++i) {
        inspect_browser_profiles(&sample, home, (uid_t)user.uid, user.name, browsers[i].path, browsers[i].name, strcmp(browsers[i].name, "Firefox") == 0);
        if (sample.truncated) break;
      }
    } else sample.unavailable = 1;
    close(home);
  }
  if (ferror(users)) sample.unavailable = 1;
  fclose(users);
  close(root);
  s->browser_extension_count = sample.count;
  /* Profiles outside the standard locations and Chromium enablement are not observed. */
  finish_linux_bucket(f, !sample.profiles && sample.unavailable ? "unknown" : "partial", sample.truncated, 1);
}
