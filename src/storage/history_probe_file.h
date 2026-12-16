#ifndef EDR_HISTORY_PROBE_FILE_H
#define EDR_HISTORY_PROBE_FILE_H

/* Read only a bounded prefix, never the pager. 0 = absent, 1 = present,
 * -1 = unavailable, truncated or not a private regular file. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static int history_probe_file(const char *path, unsigned char *header, size_t size) {
#ifdef _WIN32
  WCHAR wide[2048];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide,
                           (int)(sizeof(wide) / sizeof(wide[0])))) return -1;
  HANDLE f = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (f == INVALID_HANDLE_VALUE) {
    DWORD error = GetLastError();
    return (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) ? 0 : -1;
  }
  BY_HANDLE_FILE_INFORMATION info;
  DWORD n = 0;
  int ok = GetFileType(f) == FILE_TYPE_DISK && GetFileInformationByHandle(f, &info) &&
           !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
           info.nNumberOfLinks == 1;
  if (ok && header) ok = ReadFile(f, header, (DWORD)size, &n, NULL) && n == size;
  if (!CloseHandle(f)) ok = 0;
#else
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return errno == ENOENT ? 0 : -1;
  struct stat st;
  int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1;
  if (ok && header) ok = read(fd, header, size) == (ssize_t)size;
  if (close(fd)) ok = 0;
#endif
  return ok ? 1 : -1;
}

#endif
