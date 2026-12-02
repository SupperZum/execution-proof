/* SPDX-License-Identifier: Apache-2.0
 * Closed GCP proof PID1. Establishes an immutable TCB view before role startup.
 * This launcher does not appraise hardware or qualify an execution producer.
 * Its exact image, kernel and process policy require independent validation.
 */
#define _GNU_SOURCE
#ifdef ONB17_AZURE_PUBLIC_SERIAL
#include <dirent.h>
#endif
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/mount.h>
#include <linux/seccomp.h>
#include <openssl/sha.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef ONB17_AZURE_POD_NETWORK
#include <sys/socket.h>
#include <sys/un.h>
#endif
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif
#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif
#define MAX_BLOB (512U * 1024U * 1024U)
#define ROLE_WATCHDOG_SECONDS 900
#define MAX_ROLE (256U * 1024U * 1024U)
#define SEALS (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)
#define RAMFS_MAGIC_VALUE 0x858458f6UL
#define EROFS_MAGIC_VALUE 0xe0f5e1e2UL
#define DATA_ATTRS (MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC)
#define VIEW_ATTRS (MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV)
static const unsigned char IDX_MAGIC[16] = "ONB17-TCB-IDX1\0\0";
static int pid1;

#define STARTUP_EVENT "ONB17_PROOF_STARTUP_V1 {\"status\":\"%s\",\"stage\":\"%s\",\"errno\":%d}\n"
#ifdef ONB17_AZURE_PUBLIC_SERIAL
static int azure_kmsg = -1;

static void azure_kernel_log(void) {
    const char *path = "/dev/kmsg";
    if (mknod(path, S_IFCHR | 0600, makedev(1, 11)) && errno != EEXIST) return;
    azure_kmsg = open(path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (azure_kmsg < 0) return;
    struct stat info;
    if (fstat(azure_kmsg, &info) || !S_ISCHR(info.st_mode) || info.st_rdev != makedev(1, 11)) {
        close(azure_kmsg);
        azure_kmsg = -1;
        return;
    }
    dprintf(azure_kmsg, "<5>ONB17_AZURE_BOOT KMSG_READY\n");
}
#endif

static void event(const char *status, const char *stage, int error) {
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    if (azure_kmsg >= 0) dprintf(azure_kmsg, "<5>" STARTUP_EVENT, status, stage, error);
#endif
    dprintf(1, STARTUP_EVENT, status, stage, error);
}
#ifdef ONB17_AZURE_PUBLIC_SERIAL
static void azure_serial(const char *phase) {
    if (azure_kmsg >= 0) dprintf(azure_kmsg, "<5>ONB17_AZURE_BOOT %s\n", phase);
    dprintf(1, "ONB17_AZURE_BOOT %s\n", phase);
}

static void azure_network_devices(void) {
    struct stat bus;
    if (stat("/view/sys/bus/vmbus", &bus) || !S_ISDIR(bus.st_mode)) {
        azure_serial("VMBUS_ABSENT");
        return;
    }
    azure_serial("VMBUS_PRESENT");
    DIR *driver = opendir("/view/sys/bus/vmbus/drivers/hv_netvsc");
    if (!driver) {
        azure_serial("NETVSC_UNREGISTERED");
        return;
    }
    int bound = 0;
    for (struct dirent *entry; (entry = readdir(driver));) {
        const char *name = entry->d_name;
        if (strlen(name) == 36 && name[8] == '-' && name[13] == '-' &&
            name[18] == '-' && name[23] == '-') {
            bound = 1;
            break;
        }
    }
    closedir(driver);
    azure_serial(bound ? "NETVSC_BOUND" : "NETVSC_UNBOUND");
}
#endif
static _Noreturn void poweroff(void) {
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    azure_serial("PID1_POWEROFF");
#endif
    sync();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
static _Noreturn void fail(const char *stage) {
    int error = errno;
    event("STARTUP_REJECTED", stage, error);
    if (pid1) poweroff();
    exit(2);
}
static void require(int condition, const char *stage) {
    if (!condition) fail(stage);
}
static void validate(int condition, const char *stage) {
    if (!condition) { errno = EINVAL; fail(stage); }
}
static int fd_result(long result, const char *stage) {
    if (result < 0) fail(stage);
    return (int)result;
}
static void read_exact(int fd, unsigned char *value, size_t size, const char *stage) {
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = pread(fd, value + offset, size - offset, (off_t)offset);
        if (count < 0 && errno == EINTR) continue;
        require(count >= 0, stage);
        validate(count > 0, stage); offset += (size_t)count;
    }
}
static int open_regular(const char *path, uint64_t expected, uint64_t maximum, const char *stage) {
    int fd = fd_result(open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK), stage);
    struct stat info;
    require(!fstat(fd, &info), stage);
    validate(S_ISREG(info.st_mode) && info.st_size > 0 &&
            (uint64_t)info.st_size <= maximum && (!expected || (uint64_t)info.st_size == expected), stage);
    return fd;
}
static uint64_t read_index(const char *path, unsigned char digest[48]) {
    unsigned char index[72];
    int fd = open_regular(path, sizeof(index), sizeof(index), "index-open");
    read_exact(fd, index, sizeof(index), "index-read"); close(fd);
    validate(!memcmp(index, IDX_MAGIC, sizeof(IDX_MAGIC)), "index-magic");
    uint64_t size = 0;
    for (size_t i = 16; i < 24; i++) size = (size << 8) | index[i];
    validate(size && size <= MAX_BLOB, "index-size");
    memcpy(digest, index + 24, 48); return size;
}
static void hash_fd(int fd, uint64_t size, unsigned char digest[48]) {
    SHA512_CTX context;
    unsigned char buffer[8192];
    validate(SHA384_Init(&context) == 1, "hash-init");
    for (uint64_t offset = 0; offset < size;) {
        size_t want = (size - offset) < sizeof(buffer) ? (size_t)(size - offset) : sizeof(buffer);
        ssize_t count = pread(fd, buffer, want, (off_t)offset);
        if (count < 0 && errno == EINTR) continue;
        require(count >= 0, "hash-read");
        validate(count > 0 && SHA384_Update(&context, buffer, (size_t)count) == 1, "hash-read");
        offset += (size_t)count;
    }
    validate(SHA384_Final(digest, &context) == 1, "hash-final");
    memset(buffer, 0, sizeof(buffer)); memset(&context, 0, sizeof(context));
}
static void copy_fd(int input, int output, uint64_t size) {
    unsigned char buffer[8192];
    for (uint64_t offset = 0; offset < size;) {
        size_t want = (size - offset) < sizeof(buffer) ? (size_t)(size - offset) : sizeof(buffer);
        ssize_t count = pread(input, buffer, want, (off_t)offset);
        if (count < 0 && errno == EINTR) continue;
        require(count >= 0, "copy-read");
        validate(count > 0, "copy-read");
        size_t written = 0;
        while (written < (size_t)count) {
            ssize_t n = pwrite(output, buffer + written, (size_t)count - written, (off_t)(offset + written));
            if (n < 0 && errno == EINTR) continue;
            require(n >= 0, "copy-write");
            validate(n > 0, "copy-write"); written += (size_t)n;
        }
        offset += (size_t)count;
    }
    memset(buffer, 0, sizeof(buffer));
}
static void config(int context, unsigned command, const char *key, const char *value) {
    require(!syscall(SYS_fsconfig, context, command, key, value, 0), "fsconfig");
}
static void require_filesystems(void) {
    int fd = fd_result(open("/proc/filesystems", O_RDONLY | O_CLOEXEC | O_NOFOLLOW), "filesystem-registry");
    char value[65537]; size_t used = 0;
    while (used < sizeof(value)) {
        ssize_t count = read(fd, value + used, sizeof(value) - used);
        if (count < 0 && errno == EINTR) continue;
        require(count >= 0, "filesystem-registry-read");
        if (!count) break;
        used += (size_t)count;
    }
    close(fd); validate(used < sizeof(value), "filesystem-registry-bound"); value[used] = 0;
    /* Exact final fields from the kernel seq-file; avoid module-autoload fallbacks. */
    int ramfs = 0, erofs = 0;
    for (char *line = value; line && *line;) {
        char *end = strchr(line, '\n'); if (end) *end = 0;
        char *last = strrchr(line, '\t'); last = last ? last + 1 : line;
        if (!strcmp(last, "ramfs")) ramfs = 1;
        if (!strcmp(last, "erofs")) erofs = 1;
        line = end ? end + 1 : NULL;
    }
    validate(ramfs && erofs, "required-built-in-filesystems");
}
static int sealed_origin(int source, uint64_t size, const unsigned char expected[48]) {
    int origin = fd_result(syscall(SYS_memfd_create, "proof-tcb-origin",
                                  MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL), "memfd");
    require(!fchmod(origin, 0600), "origin-mode");
    copy_fd(source, origin, size);
    require(!fcntl(origin, F_ADD_SEALS, SEALS), "origin-seal");
    int seals = fcntl(origin, F_GET_SEALS);
    require(seals >= 0, "origin-check-seals");
    validate((seals & (SEALS | F_SEAL_EXEC)) == (SEALS | F_SEAL_EXEC), "origin-check-seals");
    unsigned char actual[48]; hash_fd(origin, size, actual);
    validate(!memcmp(actual, expected, 48), "origin-hash"); return origin;
}
static void readonly_flags(int fd, unsigned long magic, unsigned long flags) {
    struct statfs fs; struct statvfs vfs;
    require(!fstatfs(fd, &fs) && !fstatvfs(fd, &vfs), "mount-profile");
    validate((unsigned long)fs.f_type == magic && (vfs.f_flag & flags) == flags, "mount-profile");
}
static int readonly_backing(int origin, uint64_t size, const unsigned char expected[48], int *root_out) {
    int context = fd_result(syscall(SYS_fsopen, "ramfs", FSOPEN_CLOEXEC), "ramfs-open");
    config(context, FSCONFIG_SET_STRING, "mode", "0700");
    config(context, FSCONFIG_CMD_CREATE_EXCL, NULL, NULL);
    int root = fd_result(syscall(SYS_fsmount, context, FSMOUNT_CLOEXEC, DATA_ATTRS), "ramfs-mount");
    close(context);
    int writer = fd_result(openat(root, "image", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600), "ramfs-writer");
    require(!fchmod(writer, 0600), "ramfs-mode"); copy_fd(origin, writer, size);
    int reader = fd_result(openat(root, "image", O_RDONLY | O_NOFOLLOW | O_CLOEXEC), "ramfs-reader");
    close(writer); /* No writer/mapping/alternate mount has been published. */
    context = fd_result(syscall(SYS_fspick, root, "", FSPICK_CLOEXEC | FSPICK_EMPTY_PATH), "ramfs-pick");
    config(context, FSCONFIG_SET_FLAG, "ro", NULL);
    /* Nonforced superblock transition, not merely a per-mount readonly bind. */
    config(context, FSCONFIG_CMD_RECONFIGURE, NULL, NULL); close(context);
    readonly_flags(root, RAMFS_MAGIC_VALUE, ST_RDONLY);
    struct mount_attr attrs = { .attr_set = MOUNT_ATTR_RDONLY | DATA_ATTRS };
    require(!syscall(SYS_mount_setattr, root, "", AT_EMPTY_PATH, &attrs, sizeof(attrs)), "ramfs-attrs");
    readonly_flags(reader, RAMFS_MAGIC_VALUE, ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC);
    struct stat info;
    require(!fstat(reader, &info), "ramfs-file-profile");
    validate(S_ISREG(info.st_mode) && info.st_nlink == 1 &&
            (uint64_t)info.st_size == size && (info.st_mode & 07777) == 0600, "ramfs-file-profile");
    unsigned char actual[48]; hash_fd(reader, size, actual);
    validate(!memcmp(actual, expected, 48), "ramfs-readback-hash");
    *root_out = root; return reader;
}
static int erofs_view(int backing) {
    int context = fd_result(syscall(SYS_fsopen, "erofs", FSOPEN_CLOEXEC), "erofs-open");
    config(context, FSCONFIG_SET_FLAG, "ro", NULL);
    char source[64]; require(snprintf(source, sizeof(source), "/proc/self/fd/%d", backing) > 0, "backing-name");
    config(context, FSCONFIG_SET_STRING, "source", source);
    config(context, FSCONFIG_CMD_CREATE_EXCL, NULL, NULL);
    int root = fd_result(syscall(SYS_fsmount, context, FSMOUNT_CLOEXEC, VIEW_ATTRS), "erofs-mount");
    close(context);
    readonly_flags(root, EROFS_MAGIC_VALUE, ST_RDONLY | ST_NOSUID | ST_NODEV); return root;
}
static int preparation_role(int root) {
    const char *parts[] = { "onb17", "bin", "gcp-proof-preparation" };
    int fd = fcntl(root, F_DUPFD_CLOEXEC, 3); require(fd >= 0, "role-root");
    for (unsigned i = 0; i < 3; i++) {
        int next = fd_result(openat(fd, parts[i], O_RDONLY | O_NOFOLLOW | O_CLOEXEC |
                            (i < 2 ? O_DIRECTORY : 0)), "role-open");
        close(fd); fd = next;
        struct stat info; require(!fstat(fd, &info), "role-owner");
        validate(info.st_uid == 0 &&
                    !(info.st_mode & 0022), "role-owner");
    }
    struct stat info; Elf64_Ehdr header;
    require(!fstat(fd, &info), "role-profile");
    validate(S_ISREG(info.st_mode) && info.st_size >= (off_t)sizeof(header) &&
            (uint64_t)info.st_size <= MAX_ROLE && (info.st_mode & 0111) &&
            !(info.st_mode & 07022), "role-profile");
    read_exact(fd, (unsigned char *)&header, sizeof(header), "role-header");
    validate(!memcmp(header.e_ident, ELFMAG, SELFMAG) && header.e_ident[EI_CLASS] == ELFCLASS64 &&
            header.e_ident[EI_DATA] == ELFDATA2LSB && header.e_machine == EM_X86_64 &&
            (header.e_type == ET_EXEC || header.e_type == ET_DYN) && header.e_ehsize == sizeof(header) &&
            header.e_phnum && header.e_phnum <= 128 && header.e_phentsize == sizeof(Elf64_Phdr) &&
            header.e_phoff <= (uint64_t)info.st_size &&
            header.e_phnum * sizeof(Elf64_Phdr) <= (uint64_t)info.st_size - header.e_phoff, "role-elf");
    for (unsigned i = 0; i < header.e_phnum; i++) {
        Elf64_Phdr ph;
        ssize_t count = pread(fd, &ph, sizeof(ph), (off_t)(header.e_phoff + i * sizeof(ph)));
        require(count >= 0, "role-phdr");
        validate(count == (ssize_t)sizeof(ph), "role-phdr");
        validate(!(ph.p_type == PT_GNU_STACK && (ph.p_flags & PF_X)), "role-stack");
    }
    return fd;
}
static void capabilities(uint64_t keep) {
    for (int cap = 0; cap <= CAP_LAST_CAP; cap++)
        if (!(keep & (1ULL << cap))) require(!prctl(PR_CAPBSET_DROP, cap, 0, 0, 0), "cap-bounding-drop");
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct data[2] = {{0}, {0}};
    for (unsigned i = 0; i < 2; i++) data[i].effective = data[i].permitted = (uint32_t)(keep >> (32 * i));
    require(!syscall(SYS_capset, &header, data), "capset");
}
static int console_profile(void) {
    /* This kernel disables PROC_SYSCTL and forces its compiled command line.
     * Verify that exact profile instead of opening a mutable sysctl interface.
     * Normal kernel console output must stay quiet around binary control frames. */
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    static const char expected[] =
        "console=ttyS0,115200 rdinit=/init panic=1 ip=dhcp "
        "earlycon=uart8250,io,0x3f8,115200n8 printk.devkmsg=on loglevel=7\n";
#else
    static const char expected[] = "noinitrd console=ttyS0,115200 rdinit=/init panic=1 ip=dhcp quiet loglevel=0\n";
    static const char snp_expected[] = "console=ttyS0,115200 rdinit=/init panic=1 ip=dhcp quiet loglevel=0\n";
#endif
    char actual[sizeof(expected)]; size_t used = 0;
    int fd = fd_result(open("/proc/cmdline", O_RDONLY | O_CLOEXEC | O_NOFOLLOW), "console-profile-open");
    for (;;) {
        validate(used < sizeof(actual), "console-profile-bound");
        ssize_t count = read(fd, actual + used, sizeof(actual) - used);
        if (count < 0 && errno == EINTR) continue;
        require(count >= 0, "console-profile-read");
        if (!count) break;
        used += (size_t)count;
    }
    close(fd);
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    validate(used == sizeof(expected) - 1 && !memcmp(actual, expected, used),
             "console-profile-command-line");
    int snp = 1;
#else
    int snp = used == sizeof(snp_expected) - 1 && !memcmp(actual, snp_expected, used);
    validate(snp || (used == sizeof(expected) - 1 && !memcmp(actual, expected, used)),
             "console-profile-command-line");
#endif
    fd = open("/proc/sys/kernel/printk", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) { close(fd); errno = EINVAL; fail("console-profile-mutable"); }
    require(errno == ENOENT, "console-profile-sysctl");
    return snp;
}
static void write_snp_boot_id(void) {
    unsigned char boot_id[32];
    for (size_t offset = 0; offset < sizeof(boot_id);) {
        ssize_t count = getrandom(boot_id + offset, sizeof(boot_id) - offset, 0);
        if (count < 0 && errno == EINTR) continue;
        require(count > 0, "snp-boot-id-random");
        offset += (size_t)count;
    }
    int fd = fd_result(open("/view/run/onb17/snp-boot-id",
                            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0400),
                       "snp-boot-id-open");
    for (size_t offset = 0; offset < sizeof(boot_id);) {
        ssize_t count = write(fd, boot_id + offset, sizeof(boot_id) - offset);
        if (count < 0 && errno == EINTR) continue;
        require(count > 0, "snp-boot-id-write");
        offset += (size_t)count;
    }
    require(!close(fd), "snp-boot-id-close");
}
/* Sample the child without ever entering a blocking wait. Absolute sleeps
 * keep the same deadline across interruptions and scheduler delays. */
static int wait_child(pid_t child, int *status, int timeout_seconds) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return errno;
    const struct timespec deadline = { now.tv_sec + timeout_seconds, now.tv_nsec };
    for (;;) {
        pid_t result = waitpid(child, status, WNOHANG);
        if (result == child) return 0;
        if (result < 0 && errno != EINTR) return errno;
        if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return errno;
        if (now.tv_sec > deadline.tv_sec ||
            (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) return ETIMEDOUT;

        struct timespec next = now;
        next.tv_nsec += 100000000L; /* Poll at most every 100 ms. */
        if (next.tv_nsec >= 1000000000L) {
            next.tv_sec++;
            next.tv_nsec -= 1000000000L;
        }
        if (next.tv_sec > deadline.tv_sec ||
            (next.tv_sec == deadline.tv_sec && next.tv_nsec > deadline.tv_nsec)) next = deadline;
        int error = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
        if (error && error != EINTR) return error;
    }
}
static void supervise_child(pid_t child) {
    int status;
    int error = wait_child(child, &status, ROLE_WATCHDOG_SECONDS);
    if (error) {
        int kill_error = 0, reap_error = 0;
        if (error != ECHILD) {
            if (kill(child, SIGKILL) < 0) kill_error = errno;
            reap_error = wait_child(child, &status, 5);
        }
        event("ROLE_TIMEOUT_OR_WAIT_ERROR", "wait", error);
        if (kill_error || reap_error)
            dprintf(2, "role cleanup: kill errno=%d, reap errno=%d\n", kill_error, reap_error);
        poweroff();
    }
    event(WIFEXITED(status) && WEXITSTATUS(status) == 0 ? "ROLE_EXITED_ZERO" : "ROLE_FAILED", "after-child", 0);
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    if (azure_kmsg >= 0 && WIFEXITED(status))
        dprintf(azure_kmsg, "<5>ONB17_AZURE_CHILD EXIT %d\n", WEXITSTATUS(status));
    if (azure_kmsg >= 0 && WIFSIGNALED(status))
        dprintf(azure_kmsg, "<5>ONB17_AZURE_CHILD SIGNAL %d\n", WTERMSIG(status));
#endif
}
static _Noreturn void boot(void) {
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    azure_kernel_log();
    azure_serial("PID1_ENTRY");
#endif
    clearenv(); umask(077);
    int console = fd_result(open("/dev/console", O_RDWR | O_NOFOLLOW | O_CLOEXEC), "console-open");
    struct stat console_info;
    require(!fstat(console, &console_info), "console-profile");
    validate(S_ISCHR(console_info.st_mode) &&
            major(console_info.st_rdev) == 5 && minor(console_info.st_rdev) == 1, "console-profile");
    for (int fd = 0; fd < 3; fd++) require(dup2(console, fd) == fd && !fcntl(fd, F_SETFD, 0), "console-dup");
    if (console > 2) close(console);
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    azure_serial("PID1_CONSOLE_ATTACHED");
#endif
    require(!prctl(PR_SET_DUMPABLE, 0, 0, 0, 0), "bootstrap-dumpable");
    require(!unshare(CLONE_NEWNS) && !mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private-mount-namespace");
    require(!mkdir("/proc", 0700) || errno == EEXIST, "proc-directory");
    require(!mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, "hidepid=2"), "private-proc");
    int snp = console_profile();
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    azure_serial("PID1_KERNEL_PROFILE_VERIFIED");
#endif
    require_filesystems();
    int capability = prctl(PR_CAPBSET_READ, CAP_LAST_CAP + 1, 0, 0, 0);
    if (capability < 0 && errno != EINVAL) fail("known-capability-abi");
    validate(capability == -1, "known-capability-abi");
    unsigned char expected[48]; uint64_t size = read_index("/boot/tcb-index.bin", expected);
    int source = open_regular("/boot/tcb.erofs", size, MAX_BLOB, "blob-open");
    int origin = sealed_origin(source, size, expected); close(source);
    int ram_root; int backing = readonly_backing(origin, size, expected, &ram_root);
    int root = erofs_view(backing);
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    azure_serial("PID1_EROFS_VALIDATED");
#endif
    int executable = preparation_role(root);
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    azure_serial("PID1_ROLE_EXECUTABLE_VALIDATED");
#endif
    require(!mkdir("/view", 0700) || errno == EEXIST, "role-root-directory");
    require(!syscall(SYS_move_mount, root, "", AT_FDCWD, "/view", MOVE_MOUNT_F_EMPTY_PATH), "attach-erofs");
    require(!mount("tmpfs", "/view/run", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                   "mode=0710,uid=0,gid=1001,size=536870912"), "private-run");
    require(!mkdir("/view/run/onb17", 0750) && !chown("/view/run/onb17", 0, 1001) &&
            !chmod("/view/run/onb17", 0750), "private-control-directory");
    require(!mkdir("/view/run/onb17/tmp", 0700), "private-temporary-directory");
    require(!mount("proc", "/view/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, "hidepid=2"), "role-proc");
    require(!mount("sysfs", "/view/sys", "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL), "role-sys");
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    azure_network_devices();
#endif
    struct stat snp_policy;
    if (!fstatat(root, "onb17/policy/gcp-snp-role.json", &snp_policy, AT_SYMLINK_NOFOLLOW)) {
        validate(snp && S_ISREG(snp_policy.st_mode), "snp-policy-leaf");
        require(!mount("securityfs", "/view/sys/kernel/security", "securityfs",
                       MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL), "role-securityfs");
        write_snp_boot_id();
    } else {
        require(errno == ENOENT, "snp-policy-leaf");
        validate(!snp, "snp-policy-leaf");
    }
    require(!mount("devtmpfs", "/view/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755"), "role-dev");
    require(!mount("configfs", "/view/sys/kernel/config", "configfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL), "role-tsm");
    event("IMMUTABLE_VIEW_ESTABLISHED", "before-role", 0);
    /* Round down before fork so the role's cleanup cutoff precedes PID 1's wait. */
    struct timespec start;
    require(!clock_gettime(CLOCK_MONOTONIC, &start), "role-watchdog-clock");
    char watchdog[80];
    snprintf(watchdog, sizeof(watchdog), "ONB17_WATCHDOG_DEADLINE=%lld",
             (long long)start.tv_sec + ROLE_WATCHDOG_SECONDS);
#ifdef ONB17_AZURE_POD_NETWORK
    // Only the measured preparation process can connect before the workload exists.
    // Keep NET_ADMIN out of both preparation and the Kata role.
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    require(listener >= 0, "network-listener");
    struct sockaddr_un addr = { .sun_family = AF_UNIX, .sun_path = "/view/run/onb17/pod-network.sock" };
    require(!bind(listener, (struct sockaddr *)&addr, sizeof(addr)) &&
            !chmod(addr.sun_path, 0600) && !listen(listener, 1), "network-listen");
    pid_t network = fork(); require(network >= 0, "network-fork");
    if (!network) {
        pid1 = 0;
        require(!prctl(PR_SET_PDEATHSIG, SIGKILL) && getppid() == 1, "network-parent");
        require(!fchdir(root) && !chroot(".") && !chdir("/") && !setgroups(0, NULL), "network-root");
        require(!syscall(SYS_close_range, 3U, UINT_MAX, CLOSE_RANGE_CLOEXEC) &&
                dup2(listener, STDIN_FILENO) == STDIN_FILENO, "network-fds");
        capabilities((1ULL << CAP_NET_ADMIN) | (1ULL << CAP_NET_RAW) | (1ULL << CAP_SYS_ADMIN));
        require(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "network-nnp");
        char *network_args[] = { "/onb17/bin/azure-pod-network", NULL };
        char *network_env[] = { "LC_ALL=C", "PATH=/usr/sbin:/usr/bin", NULL };
        execve(network_args[0], network_args, network_env);
        fail("network-exec");
    }
    close(listener);
#endif
    pid_t child = fork(); require(child >= 0, "fork");
    if (!child) {
        pid1 = 0;
        require(!fchdir(root) && !chroot(".") && !chdir("/"), "child-root");
        require(!setgroups(0, NULL), "role-groups");
        /* These privileged roles are the declared TCB. Host management and the
         * workload receive no generic mount/exec/quote capability. The actual
         * preparation role performs its own exact C/D/A/V/file checks first. */
        uint64_t keep = (1ULL << CAP_CHOWN) | (1ULL << CAP_DAC_OVERRIDE) |
            (1ULL << CAP_FOWNER) | (1ULL << CAP_KILL) | (1ULL << CAP_SETGID) |
            (1ULL << CAP_SETUID) | (1ULL << CAP_SETPCAP) | (1ULL << CAP_SYS_CHROOT) |
            (1ULL << CAP_SYS_PTRACE) | (1ULL << CAP_SYS_ADMIN);
        capabilities(keep);
        require(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "role-nnp");
        require(!prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0), "role-parent");
        validate(getppid() == 1, "role-parent");
        require(!syscall(SYS_close_range, 3U, UINT_MAX, CLOSE_RANGE_CLOEXEC), "role-fds");
        char *args[] = { "/onb17/bin/gcp-proof-preparation", NULL };
        char *env[] = { "LC_ALL=C", "TMPDIR=/run/onb17/tmp", watchdog,
#ifdef ONB17_AZURE_PUBLIC_SERIAL
            "ONB17_AZURE_PUBLIC_BOOT_DIAGNOSTICS=1",
#endif
            NULL };
#ifdef ONB17_AZURE_PUBLIC_SERIAL
        azure_serial("PID1_EXEC_PREPARATION");
#endif
        syscall(SYS_execveat, executable, "", args, env, AT_EMPTY_PATH); fail("child-execveat");
    }
    /* Parent retains private owners, but no remount/ptrace/device authority. */
    capabilities(1ULL << CAP_SYS_BOOT);
    require(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "parent-nnp");
#ifdef ONB17_AZURE_PUBLIC_SERIAL
    azure_serial("PID1_WATCHDOG_ARMED");
#endif
    supervise_child(child);
    close(executable); close(root); close(backing); close(ram_root); close(origin);
    poweroff();
}
int main(int argc, char **argv) {
    pid1 = getpid() == 1;
    if (pid1) boot();
    /* This mode is content-only: no mount, namespace, memfd, capability or exec operations. */
    if (argc != 4 || strcmp(argv[1], "--inspect")) return 64;
    unsigned char expected[48], actual[48]; uint64_t size = read_index(argv[2], expected);
    int source = open_regular(argv[3], size, MAX_BLOB, "inspect-blob");
    hash_fd(source, size, actual); close(source);
    validate(!memcmp(actual, expected, 48), "inspect-hash");
    event("BLOB_BYTES_MATCH_INSPECTION_ONLY", "inspect-no-mount", 0); return 0;
}
