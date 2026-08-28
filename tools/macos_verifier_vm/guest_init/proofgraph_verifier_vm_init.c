#define _GNU_SOURCE 1

/*
 * ProofGraph Linux verifier VM PID 1, lifecycle profile 2.
 *
 * This program is deliberately limited to privileged machine setup.  It
 * mounts an immutable root, proves that the disposable scratch block device
 * is blank, formats and mounts scratch, copies the image-bound bootstrap, and
 * forks exactly one verifier child.  The child enters the immutable root,
 * drops every supplementary group and Linux capability set (including the
 * bounding and ambient sets), changes to uid/gid 65532, enables
 * no_new_privs, closes every descriptor above the console descriptors, and
 * execs the one-shot Python guest agent.  PID 1 never processes a verifier
 * request and powers the VM off after the child exits.
 *
 * This is Linux-only source.  It is compiled as a static native ELF by the
 * separately sealed, offline build contract.  Do not add a shell, config-file
 * parser, network client, recovery console, or fallback executable here.
 */

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/reboot.h>
#include <linux/securebits.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

#ifndef CLOSE_RANGE_UNSHARE
#define CLOSE_RANGE_UNSHARE (1U << 1)
#endif

#ifndef SQUASHFS_MAGIC
#define SQUASHFS_MAGIC 0x73717368
#endif

#ifndef EXT4_SUPER_MAGIC
#define EXT4_SUPER_MAGIC 0xEF53
#endif

#define ROOT_DEVICE "/dev/vda"
#define SCRATCH_DEVICE "/dev/vdb"
#define NEW_ROOT "/newroot"
#define SCRATCH_MOUNT "/run/proofgraph-scratch"
#define HOST_SCRATCH_MOUNT NEW_ROOT SCRATCH_MOUNT
#define SCRATCH_ROOT "/run/proofgraph-scratch/jobs"
#define HOST_SCRATCH_ROOT NEW_ROOT SCRATCH_ROOT
#define BOOTSTRAP_SOURCE "/proofgraph/bootstrap.json"
#define BOOTSTRAP_RUNTIME "/run/proofgraph-scratch/bootstrap.json"
#define HOST_BOOTSTRAP_RUNTIME NEW_ROOT BOOTSTRAP_RUNTIME
#define GUEST_PYTHON "/usr/bin/python3"
#define GUEST_AGENT "/usr/lib/proofgraph/proofgraph_verifier_vm_guest.py"
#define VERIFIER_UID ((uid_t)65532)
#define VERIFIER_GID ((gid_t)65532)
#define MIN_SCRATCH_BYTES (64ULL * 1024ULL * 1024ULL)
#define MAX_SCRATCH_BYTES (512ULL * 1024ULL * 1024ULL * 1024ULL)
#define MAX_BOOTSTRAP_BYTES (4ULL * 1024ULL * 1024ULL)
#define DEVICE_WAIT_ATTEMPTS 300
#define DEVICE_WAIT_NANOSECONDS 100000000L

static unsigned char blank_buffer[1024U * 1024U];

static void write_literal(int descriptor, const char *message)
{
    size_t remaining = strlen(message);
    while (remaining != 0U) {
        ssize_t amount = write(descriptor, message, remaining);
        if (amount < 0 && errno == EINTR) {
            continue;
        }
        if (amount <= 0) {
            return;
        }
        message += (size_t)amount;
        remaining -= (size_t)amount;
    }
}

static _Noreturn void power_off(void)
{
    sync();
    if (reboot(RB_POWER_OFF) < 0) {
        write_literal(STDERR_FILENO,
                      "proofgraph-verifier-init: power-off failed; halted\n");
    }
    for (;;) {
        (void)pause();
    }
}

static _Noreturn void fail(const char *message)
{
    write_literal(STDERR_FILENO, "proofgraph-verifier-init: ");
    write_literal(STDERR_FILENO, message);
    write_literal(STDERR_FILENO, "\n");
    power_off();
}

static void require_directory(const char *path, mode_t forbidden_mode)
{
    struct stat metadata;
    if (lstat(path, &metadata) < 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != 0 || metadata.st_gid != 0 ||
        (metadata.st_mode & forbidden_mode) != 0) {
        fail("required root-owned directory is absent or unsafe");
    }
}

static void make_initial_directory(const char *path, mode_t mode)
{
    struct stat metadata;
    if (mkdir(path, mode) < 0 && errno != EEXIST) {
        fail("cannot create an initramfs mount point");
    }
    if (lstat(path, &metadata) < 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != 0 || metadata.st_gid != 0 ||
        (metadata.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        fail("initramfs mount point is unsafe");
    }
}

static void setup_console(void)
{
    int descriptor = open("/dev/console", O_RDWR | O_CLOEXEC | O_NOCTTY);
    if (descriptor < 0) {
        fail("cannot open the VM console");
    }
    for (int target = STDIN_FILENO; target <= STDERR_FILENO; ++target) {
        if (dup2(descriptor, target) < 0) {
            close(descriptor);
            fail("cannot install the VM console descriptors");
        }
    }
    if (descriptor > STDERR_FILENO) {
        close(descriptor);
    }
}

static struct stat wait_for_block_device(const char *path)
{
    const struct timespec interval = {
        .tv_sec = 0,
        .tv_nsec = DEVICE_WAIT_NANOSECONDS,
    };
    for (unsigned int attempt = 0; attempt < DEVICE_WAIT_ATTEMPTS; ++attempt) {
        struct stat metadata;
        if (lstat(path, &metadata) == 0) {
            if (!S_ISBLK(metadata.st_mode) || metadata.st_uid != 0) {
                fail("expected virtio device path is not a root-owned block device");
            }
            return metadata;
        }
        if (errno != ENOENT) {
            fail("cannot inspect an expected virtio block device");
        }
        if (nanosleep(&interval, NULL) < 0 && errno != EINTR) {
            fail("block-device wait failed");
        }
    }
    fail("expected virtio block device did not appear");
}

static uint64_t require_blank_scratch(void)
{
    int descriptor = open(SCRATCH_DEVICE, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    uint64_t size = 0;
    uint64_t offset = 0;
    if (descriptor < 0) {
        fail("cannot open the disposable scratch block device");
    }
    if (ioctl(descriptor, BLKGETSIZE64, &size) < 0 ||
        size < MIN_SCRATCH_BYTES || size > MAX_SCRATCH_BYTES ||
        (size % 4096ULL) != 0ULL) {
        close(descriptor);
        fail("scratch block-device size is invalid");
    }
    while (offset < size) {
        size_t requested = sizeof(blank_buffer);
        if (size - offset < (uint64_t)requested) {
            requested = (size_t)(size - offset);
        }
        ssize_t amount = pread(descriptor, blank_buffer, requested, (off_t)offset);
        if (amount < 0 && errno == EINTR) {
            continue;
        }
        if (amount <= 0 || (size_t)amount > requested) {
            close(descriptor);
            fail("scratch block device could not be read completely");
        }
        for (ssize_t index = 0; index < amount; ++index) {
            if (blank_buffer[index] != 0U) {
                close(descriptor);
                fail("scratch block device was not newly blank");
            }
        }
        offset += (uint64_t)amount;
    }
    close(descriptor);
    return size;
}

static void require_filesystem(const char *path, long magic)
{
    struct statfs filesystem;
    if (statfs(path, &filesystem) < 0 || filesystem.f_type != magic) {
        fail("mounted filesystem has the wrong type");
    }
}

static void close_unneeded_descriptors_or_exit(void)
{
    if (syscall(SYS_close_range, 3U, ~0U, CLOSE_RANGE_UNSHARE) < 0) {
        _exit(124);
    }
}

static int wait_for_exact_child(pid_t child)
{
    int status = 0;
    pid_t observed;
    do {
        observed = waitpid(child, &status, 0);
    } while (observed < 0 && errno == EINTR);
    if (observed != child || !WIFEXITED(status)) {
        return -1;
    }
    return WEXITSTATUS(status);
}

static void run_scratch_formatter(void)
{
    static char *const formatter_argv[] = {
        "/sbin/mkfs.ext4",
        "-F",
        "-q",
        "-U",
        "00000000-0000-0000-0000-000000000000",
        "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
        "-m",
        "0",
        "/dev/vdb",
        NULL,
    };
    static char *const formatter_environment[] = {
        "HOME=/nonexistent",
        "LANG=C",
        "LC_ALL=C",
        "PATH=/sbin:/usr/sbin:/usr/bin:/bin",
        "TZ=UTC",
        NULL,
    };
    pid_t child = fork();
    if (child < 0) {
        fail("cannot fork the scratch formatter");
    }
    if (child == 0) {
        umask(077);
        if (chroot(NEW_ROOT) < 0 || chdir("/") < 0) {
            _exit(122);
        }
        close_unneeded_descriptors_or_exit();
        execve(formatter_argv[0], formatter_argv, formatter_environment);
        _exit(123);
    }
    if (wait_for_exact_child(child) != 0) {
        fail("the exact scratch formatter failed");
    }
}

static void copy_locked_bootstrap(void)
{
    int source = -1;
    int destination = -1;
    struct stat source_metadata;
    struct stat destination_metadata;
    unsigned char buffer[64U * 1024U];
    uint64_t copied = 0;

    source = open(BOOTSTRAP_SOURCE, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (source < 0 || fstat(source, &source_metadata) < 0 ||
        !S_ISREG(source_metadata.st_mode) || source_metadata.st_uid != 0 ||
        source_metadata.st_gid != 0 || source_metadata.st_nlink != 1 ||
        source_metadata.st_size < 1 ||
        (uint64_t)source_metadata.st_size > MAX_BOOTSTRAP_BYTES ||
        (source_metadata.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        if (source >= 0) {
            close(source);
        }
        fail("locked bootstrap source is absent or unsafe");
    }
    destination = open(HOST_BOOTSTRAP_RUNTIME,
                       O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                       0600);
    if (destination < 0) {
        close(source);
        fail("cannot create the private runtime bootstrap");
    }
    for (;;) {
        ssize_t read_amount = read(source, buffer, sizeof(buffer));
        if (read_amount < 0 && errno == EINTR) {
            continue;
        }
        if (read_amount < 0) {
            close(destination);
            close(source);
            fail("cannot read the locked bootstrap");
        }
        if (read_amount == 0) {
            break;
        }
        if (copied + (uint64_t)read_amount > MAX_BOOTSTRAP_BYTES) {
            close(destination);
            close(source);
            fail("locked bootstrap exceeds its byte cap");
        }
        copied += (uint64_t)read_amount;
        ssize_t written = 0;
        while (written < read_amount) {
            ssize_t amount = write(destination,
                                   buffer + written,
                                   (size_t)(read_amount - written));
            if (amount < 0 && errno == EINTR) {
                continue;
            }
            if (amount <= 0) {
                close(destination);
                close(source);
                fail("cannot write the private runtime bootstrap");
            }
            written += amount;
        }
    }
    if (copied != (uint64_t)source_metadata.st_size ||
        fchown(destination, VERIFIER_UID, VERIFIER_GID) < 0 ||
        fchmod(destination, 0400) < 0 || fsync(destination) < 0 ||
        fstat(destination, &destination_metadata) < 0 ||
        !S_ISREG(destination_metadata.st_mode) ||
        destination_metadata.st_uid != VERIFIER_UID ||
        destination_metadata.st_gid != VERIFIER_GID ||
        (destination_metadata.st_mode & 0777) != 0400 ||
        destination_metadata.st_size != source_metadata.st_size) {
        close(destination);
        close(source);
        fail("runtime bootstrap identity or permissions are invalid");
    }
    close(destination);
    close(source);
}

static int read_last_capability(void)
{
    char payload[16];
    char *end = NULL;
    int descriptor = open("/proc/sys/kernel/cap_last_cap",
                          O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return -1;
    }
    ssize_t amount = read(descriptor, payload, sizeof(payload) - 1U);
    close(descriptor);
    if (amount <= 0 || amount >= (ssize_t)sizeof(payload)) {
        return -1;
    }
    payload[amount] = '\0';
    errno = 0;
    unsigned long value = strtoul(payload, &end, 10);
    if (errno != 0 || end == payload || (*end != '\n' && *end != '\0') ||
        value > 255UL) {
        return -1;
    }
    return (int)value;
}

static void drop_all_privilege_or_exit(void)
{
    int observed_last_capability = read_last_capability();
    unsigned int last_capability;
    uid_t real_uid = 0;
    uid_t effective_uid = 0;
    uid_t saved_uid = 0;
    gid_t real_gid = 0;
    gid_t effective_gid = 0;
    gid_t saved_gid = 0;
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct empty[2] = {{0}};
    struct __user_cap_data_struct observed[2] = {{0}};
    const unsigned int securebits =
        SECBIT_NOROOT | SECBIT_NOROOT_LOCKED |
        SECBIT_NO_SETUID_FIXUP | SECBIT_NO_SETUID_FIXUP_LOCKED |
        SECBIT_KEEP_CAPS_LOCKED;

    if (observed_last_capability < 0) {
        _exit(121);
    }
    last_capability = (unsigned int)observed_last_capability;
    if (prctl(PR_SET_SECUREBITS, securebits, 0L, 0L, 0L) < 0 ||
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0L, 0L, 0L) < 0) {
        _exit(120);
    }
    for (unsigned int capability = 0; capability <= last_capability; ++capability) {
        if (prctl(PR_CAPBSET_DROP, capability, 0L, 0L, 0L) < 0) {
            _exit(119);
        }
    }
    if (setgroups(0, NULL) < 0 || setresgid(VERIFIER_GID, VERIFIER_GID,
                                           VERIFIER_GID) < 0 ||
        setresuid(VERIFIER_UID, VERIFIER_UID, VERIFIER_UID) < 0 ||
        syscall(SYS_capset, &header, &empty) < 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0 ||
        prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) < 0) {
        _exit(118);
    }
    if (getresuid(&real_uid, &effective_uid, &saved_uid) < 0 ||
        getresgid(&real_gid, &effective_gid, &saved_gid) < 0 ||
        real_uid != VERIFIER_UID || effective_uid != VERIFIER_UID ||
        saved_uid != VERIFIER_UID || real_gid != VERIFIER_GID ||
        effective_gid != VERIFIER_GID || saved_gid != VERIFIER_GID ||
        getgroups(0, NULL) != 0 || syscall(SYS_capget, &header, &observed) < 0 ||
        observed[0].effective != 0U || observed[0].permitted != 0U ||
        observed[0].inheritable != 0U || observed[1].effective != 0U ||
        observed[1].permitted != 0U || observed[1].inheritable != 0U ||
        prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1) {
        _exit(117);
    }
    for (unsigned int capability = 0; capability <= last_capability; ++capability) {
        if (prctl(PR_CAPBSET_READ, capability, 0L, 0L, 0L) != 0) {
            _exit(116);
        }
    }
}

static void run_verifier_child(void)
{
    static char *const agent_argv[] = {
        GUEST_PYTHON,
        "-I",
        "-B",
        GUEST_AGENT,
        "--bootstrap",
        BOOTSTRAP_RUNTIME,
        NULL,
    };
    static char *const agent_environment[] = {
        "HOME=/nonexistent",
        "LANG=C",
        "LC_ALL=C",
        "PATH=/usr/bin:/bin",
        "PYTHONHASHSEED=0",
        "PYTHONNOUSERSITE=1",
        "TZ=UTC",
        NULL,
    };
    pid_t child = fork();
    if (child < 0) {
        fail("cannot fork the verifier child");
    }
    if (child == 0) {
        umask(077);
        if (chroot(NEW_ROOT) < 0 || chdir("/") < 0) {
            _exit(115);
        }
        drop_all_privilege_or_exit();
        close_unneeded_descriptors_or_exit();
        execve(agent_argv[0], agent_argv, agent_environment);
        _exit(114);
    }
    if (wait_for_exact_child(child) != 0) {
        write_literal(STDERR_FILENO,
                      "proofgraph-verifier-init: verifier child failed\n");
    }
}

int main(void)
{
    struct stat root_device;
    struct stat scratch_device;
    struct stat chroot_scratch_device;

    if (getpid() != 1 || geteuid() != 0 || getegid() != 0) {
        fail("must execute as privileged Linux PID 1");
    }
    umask(077);
    make_initial_directory("/dev", 0755);
    make_initial_directory(NEW_ROOT, 0700);
    if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC,
              "mode=0755") < 0) {
        fail("cannot mount initial devtmpfs");
    }
    setup_console();
    root_device = wait_for_block_device(ROOT_DEVICE);
    scratch_device = wait_for_block_device(SCRATCH_DEVICE);
    if (root_device.st_rdev == scratch_device.st_rdev) {
        fail("root and scratch resolve to the same block device");
    }
    (void)require_blank_scratch();
    if (mount(ROOT_DEVICE, NEW_ROOT, "squashfs",
              MS_RDONLY | MS_NODEV | MS_NOSUID, NULL) < 0) {
        fail("cannot mount the immutable SquashFS root");
    }
    require_filesystem(NEW_ROOT, SQUASHFS_MAGIC);
    require_directory(NEW_ROOT "/dev", S_IWGRP | S_IWOTH);
    require_directory(NEW_ROOT "/proc", S_IWGRP | S_IWOTH);
    require_directory(NEW_ROOT "/sys", S_IWGRP | S_IWOTH);
    require_directory(HOST_SCRATCH_MOUNT, S_IWGRP | S_IWOTH);
    if (mount("devtmpfs", NEW_ROOT "/dev", "devtmpfs",
              MS_NOSUID | MS_NOEXEC, "mode=0755") < 0 ||
        mount("proc", NEW_ROOT "/proc", "proc",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0 ||
        mount("sysfs", NEW_ROOT "/sys", "sysfs",
              MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0) {
        fail("cannot mount the closed guest pseudo-filesystem set");
    }
    chroot_scratch_device = wait_for_block_device(NEW_ROOT SCRATCH_DEVICE);
    if (chroot_scratch_device.st_rdev != scratch_device.st_rdev) {
        fail("scratch device identity changed across devtmpfs mounts");
    }
    run_scratch_formatter();
    if (mount(SCRATCH_DEVICE, HOST_SCRATCH_MOUNT, "ext4",
              MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL) < 0) {
        fail("cannot mount disposable scratch with the required restrictions");
    }
    require_filesystem(HOST_SCRATCH_MOUNT, EXT4_SUPER_MAGIC);
    if (mkdir(HOST_SCRATCH_ROOT, 0700) < 0 ||
        chown(HOST_SCRATCH_ROOT, VERIFIER_UID, VERIFIER_GID) < 0 ||
        chmod(HOST_SCRATCH_ROOT, 0700) < 0) {
        fail("cannot materialize the private verifier job root");
    }
    copy_locked_bootstrap();
    run_verifier_child();
    power_off();
}
