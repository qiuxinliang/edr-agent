/* Manual isolated-VM fixture for the native successful-write producer. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int fdinfo_directory = -1;

static int report_mount(const char *label, int fd) {
    char path[64], line[128];
    snprintf(path, sizeof(path), "%d", fd);
    int info = openat(fdinfo_directory, path, O_RDONLY | O_CLOEXEC);
    FILE *stream = info < 0 ? NULL : fdopen(info, "r");
    if (!stream) return -1;
    int id = -1;
    while (fgets(line, sizeof(line), stream)) {
        if (sscanf(line, "mnt_id: %d", &id) == 1) break;
    }
    fclose(stream);
    fprintf(stderr, "fixture_mount %s=%d\n", label, id);
    return id;
}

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
    if ((!strcmp(mode, "covered-file") || !strcmp(mode, "private-covered-file")) &&
        (!visible_ok || visible.st_ino == before.st_ino)) return 10;
    if (!strcmp(mode, "covered-dir") && visible_ok) return 11;
    return !strcmp(mode, "failed") ? result >= 0 :
           !strcmp(mode, "zero") ? result != 0 : result <= 0;
}
int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) return 2;
    const char *mode = argv[1], *path = argv[2];
    fdinfo_directory = open("/proc/self/fdinfo", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fdinfo_directory < 0) return 12;
    if (!strcmp(mode, "inherited-child")) {
        if (argc != 4) return 2;
        return write_case("inherited", path, atoi(argv[3]), getppid());
    }
    if (!strcmp(mode, "host-covered-file")) {
        if (argc != 4) return 2;
        int ready[2], go[2];
        if (pipe(ready) || pipe(go)) return 12;
        pid_t child = fork();
        if (child < 0) return 12;
        if (!child) {
            close(ready[0]); close(go[1]);
            if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) _exit(12);
            int fd = open(path, O_WRONLY);
            struct stat st;
            if (fd < 0 || fstat(fd, &st)) _exit(3);
            if (write(ready[1], &st.st_ino, sizeof(st.st_ino)) != sizeof(st.st_ino)) _exit(12);
            char token;
            if (read(go[0], &token, 1) != 1) _exit(12);
            int rc = write_case(mode, path, fd, getppid());
            fflush(stdout); _exit(rc);
        }
        close(ready[1]); close(go[0]);
        ino_t old_inode;
        if (read(ready[0], &old_inode, sizeof(old_inode)) != sizeof(old_inode)) return 12;
        if (mount(argv[3], path, NULL, MS_BIND, NULL)) return 8;
        struct stat visible;
        int proven = !stat(path, &visible) && visible.st_ino != old_inode;
        char token = 1;
        if (write(go[1], &token, 1) != 1) return 12;
        int status;
        if (waitpid(child, &status, 0) != child) return 12;
        if (umount(path)) return 9;
        return !proven || !WIFEXITED(status) || WEXITSTATUS(status);
    }
    if (!strcmp(mode, "private-pid")) {
        int pipefd[2];
        if (pipe(pipefd) || unshare(CLONE_NEWPID)) return 12;
        pid_t child = fork();
        if (child < 0) return 12;
        if (!child) {
            close(pipefd[1]);
            pid_t hostpid;
            if (read(pipefd[0], &hostpid, sizeof(hostpid)) != sizeof(hostpid)) _exit(12);
            int fd = open(path, O_WRONLY | O_CREAT, 0600);
            if (fd < 0) _exit(3);
            struct stat st;
            if (fstat(fd, &st)) _exit(3);
            ssize_t n = write(fd, "safe-write", 10);
            printf("{\"case\":\"private-pid\",\"pid\":%ld,\"parent\":0,\"result\":%ld,\"inode\":%lu}\n",
                   (long)hostpid, (long)n, (unsigned long)st.st_ino);
            fflush(stdout);
            _exit(n == 10 ? 0 : 13);
        }
        close(pipefd[0]);
        if (write(pipefd[1], &child, sizeof(child)) != sizeof(child)) return 12;
        close(pipefd[1]);
        int status;
        if (waitpid(child, &status, 0) != child) return 12;
        return !WIFEXITED(status) || WEXITSTATUS(status);
    }
    int inherited_private_fd = -1;
    if (!strcmp(mode, "private-inherited")) {
        inherited_private_fd = open(path, O_WRONLY | O_CREAT, 0600);
        if (inherited_private_fd < 0) return 3;
    }
    if (!strncmp(mode, "private-", 8)) {
        if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
            perror("private namespace"); return 12;
        }
        if (!strcmp(mode, "private-stacked")) {
            int rootfd = open("/", O_PATH | O_DIRECTORY);
            int previous = report_mount("root_before", rootfd);
            close(rootfd);
            for (int depth = 0; depth < 2; depth++) {
                char staging[PATH_MAX];
                const char *slash = strrchr(path, '/');
                if (!slash || snprintf(staging, sizeof(staging), "%.*s/.edr-stack-XXXXXX",
                                       (int)(slash - path), path) >= (int)sizeof(staging)) {
                    fputs("invalid staging path\n", stderr); return 12;
                }
                if (!mkdtemp(staging) || mount("/", staging, NULL, MS_BIND, NULL)) {
                    perror("create stacked root staging"); return 12;
                }
                rootfd = open(staging, O_PATH | O_DIRECTORY);
                int selected = report_mount("selected", rootfd);
                if (rootfd < 0 || selected <= 0 || selected == previous ||
                    mount(staging, "/", NULL, MS_MOVE, NULL) ||
                    fchdir(rootfd) || chroot(".") || chdir("/")) {
                    perror("select stacked root"); return 12;
                }
                close(rootfd);
                rootfd = open("/", O_PATH | O_DIRECTORY);
                int current = report_mount("root_after", rootfd);
                close(rootfd);
                if (current != selected) {
                    fputs("selected root mount ID mismatch\n", stderr); return 12;
                }
                previous = current;
                if (rmdir(staging)) { perror("remove stacked root staging"); return 12; }
            }
        } else if (!strcmp(mode, "private-covered-root")) {
            if (mount("/", "/", NULL, MS_BIND, NULL)) return 12;
        }
        if (mount("tmpfs", "/tmp", "tmpfs", 0, "size=1m")) {
            perror("private tmp"); return 12;
        }
    }
    int fd = inherited_private_fd >= 0 ? inherited_private_fd : open(path, !strcmp(mode, "failed") ? O_RDONLY : O_WRONLY | O_CREAT, 0600);
    if (fd < 0) { perror("open"); return 3; }
    if (!strcmp(mode, "private-stacked")) report_mount("target", fd);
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
    } else if ((!strcmp(mode, "covered-file") || !strcmp(mode, "private-covered-file"))) {
        if (argc != 4) return 2;
        target = path;
        if (mount(argv[3], target, NULL, MS_BIND, NULL)) { perror("bind"); return 8; }
    }
    if (!strcmp(mode, "private-user") && unshare(CLONE_NEWUSER)) {
        perror("user namespace"); return 12;
    }
    int rc = write_case(mode, path, fd, getppid());
    if (target && umount(target)) { perror("umount"); return 9; }
    close(fd);
    return rc;
}
