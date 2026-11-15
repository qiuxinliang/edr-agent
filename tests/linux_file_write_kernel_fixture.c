/* Manual isolated-VM fixture for the native successful-write producer. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int write_case(const char *mode, const char *path, int fd, pid_t parent) {
    struct stat before;
    if (fstat(fd, &before)) return 3;
    ssize_t result;
    if (!strcmp(mode, "writev")) {
        struct iovec vectors[] = {{"safe", 4}, {"-writev", 7}};
        result = writev(fd, vectors, 2);
    } else {
        result = write(fd, "safe-write", !strcmp(mode, "zero") ? 0 : 10);
    }
    printf("{\"case\":\"%s\",\"pid\":%ld,\"parent\":%ld,\"result\":%ld,\"inode\":%lu}\n",
           mode, (long)getpid(), (long)parent, (long)result,
           (unsigned long)before.st_ino);
    struct stat visible;
    int visible_ok = stat(path, &visible) == 0;
    if (!strcmp(mode, "covered-file") &&
        (!visible_ok || visible.st_ino == before.st_ino)) return 10;
    if (!strcmp(mode, "covered-dir") && visible_ok) return 11;
    return !strcmp(mode, "failed") ? result >= 0 :
           !strcmp(mode, "zero") ? result != 0 : result <= 0;
}
int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) return 2;
    const char *mode = argv[1], *path = argv[2];
    if (!strcmp(mode, "inherited-child")) {
        if (argc != 4) return 2;
        return write_case("inherited", path, atoi(argv[3]), getppid());
    }
    int fd = open(path, !strcmp(mode, "failed") ? O_RDONLY : O_WRONLY | O_CREAT, 0600);
    if (fd < 0) { perror("open"); return 3; }
    if (!strcmp(mode, "inherited")) {
        /* Parent opens the descriptor; a distinct exec image writes it. */
        pid_t child = fork();
        if (child < 0) return 4;
        if (!child) {
            char number[32];
            snprintf(number, sizeof(number), "%d", fd);
            execl("/proc/self/exe", argv[0], "inherited-child", path, number, NULL);
            _exit(5);
        }
        int status;
        if (waitpid(child, &status, 0) != child) return 6;
        return !WIFEXITED(status) || WEXITSTATUS(status);
    }
    const char *target = NULL;
    if (!strcmp(mode, "covered-dir")) {
        char *directory = strdup(path);
        if (!directory) return 7;
        char *slash = strrchr(directory, '/');
        if (!slash) return 7;
        *slash = 0;
        target = directory;
        if (mount("tmpfs", target, "tmpfs", 0, "size=1m")) { perror("tmpfs"); return 8; }
    } else if (!strcmp(mode, "covered-file")) {
        if (argc != 4) return 2;
        target = path;
        if (mount(argv[3], target, NULL, MS_BIND, NULL)) { perror("bind"); return 8; }
    }
    int rc = write_case(mode, path, fd, getppid());
    if (target && umount(target)) { perror("umount"); return 9; }
    close(fd);
    return rc;
}
