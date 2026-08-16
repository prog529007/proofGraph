/*
 * One-process, output-capped launcher for the isolated CaDiCaL incubator.
 *
 * This executable has no evidence or receipt authority.  It exists so the
 * already pinned solver can be execve'd under ProofGraph's process_limit=1
 * sandbox without an intermediate shell or an unbounded proof/result file.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define EXIT_USAGE 64
#define EXIT_INPUT 66
#define EXIT_INTERNAL 70
#define MAX_OUTPUT_FILE_BYTES (16 * 1024 * 1024)

static int absolute_path(const char *path) {
  return path && path[0] == '/' && strlen(path) < PATH_MAX;
}

static int regular_nonsymlink(const char *path, int executable) {
  struct stat metadata;
  if (!absolute_path(path) || lstat(path, &metadata))
    return 0;
  if (!S_ISREG(metadata.st_mode) || S_ISLNK(metadata.st_mode))
    return 0;
  return !executable || access(path, X_OK) == 0;
}

static int has_compressed_formula_suffix(const char *path) {
  static const char *suffixes[] = {".xz", ".lzma", ".bz2", ".gz", ".7z"};
  const size_t path_length = strlen(path);
  size_t index;
  for (index = 0; index < sizeof(suffixes) / sizeof(suffixes[0]); ++index) {
    const size_t suffix_length = strlen(suffixes[index]);
    if (path_length >= suffix_length &&
        !strcmp(path + path_length - suffix_length, suffixes[index]))
      return 1;
  }
  return 0;
}

static int empty_real_directory(const char *path) {
  struct stat metadata;
  int descriptor;
  DIR *directory;
  struct dirent *entry;
  int empty = 1;

  if (!absolute_path(path) || lstat(path, &metadata))
    return 0;
  if (!S_ISDIR(metadata.st_mode) || S_ISLNK(metadata.st_mode))
    return 0;
  descriptor = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (descriptor < 0)
    return 0;
  directory = fdopendir(descriptor);
  if (!directory) {
    close(descriptor);
    return 0;
  }
  errno = 0;
  while ((entry = readdir(directory))) {
    if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
      empty = 0;
      break;
    }
  }
  if (errno)
    empty = 0;
  if (closedir(directory))
    empty = 0;
  return empty;
}

static int set_limit(int resource, rlim_t value) {
  const struct rlimit limit = {value, value};
  return setrlimit(resource, &limit);
}

static int bound_standard_descriptors(const char *output) {
  char stdout_path[PATH_MAX];
  char stderr_path[PATH_MAX];
  int input;
  int standard_output;
  int standard_error;
  int stdout_length;
  int stderr_length;

  stdout_length =
      snprintf(stdout_path, sizeof(stdout_path), "%s/stdout.log", output);
  stderr_length =
      snprintf(stderr_path, sizeof(stderr_path), "%s/stderr.log", output);
  if (stdout_length < 0 || (size_t)stdout_length >= sizeof(stdout_path) ||
      stderr_length < 0 || (size_t)stderr_length >= sizeof(stderr_path))
    return -1;
  input = open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  standard_output = open(stdout_path,
                         O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                         0600);
  standard_error = open(stderr_path,
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                        0600);
  if (input < 0 || standard_output < 0 || standard_error < 0) {
    if (input >= 0)
      close(input);
    if (standard_output >= 0)
      close(standard_output);
    if (standard_error >= 0)
      close(standard_error);
    return -1;
  }
  if (dup2(input, STDIN_FILENO) < 0 ||
      dup2(standard_output, STDOUT_FILENO) < 0 ||
      dup2(standard_error, STDERR_FILENO) < 0) {
    close(input);
    close(standard_output);
    close(standard_error);
    return -1;
  }
  if (close(input) || close(standard_output) || close(standard_error))
    return -1;
  return 0;
}

int main(int argc, char **argv) {
  const char *solver;
  const char *formula;
  const char *output;
  const char *mode;
  char result[PATH_MAX];
  char proof[PATH_MAX];
  int result_length;
  int proof_length;
  char *model_argv[10];
  char *lrat_argv[12];
  char *environment[] = {
      "HOME=/nonexistent", "LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin",
      "TZ=UTC", NULL};

  if (argc != 5)
    return EXIT_USAGE;
  solver = argv[1];
  formula = argv[2];
  output = argv[3];
  mode = argv[4];
  if (strcmp(mode, "model") && strcmp(mode, "lrat"))
    return EXIT_USAGE;
  if (!regular_nonsymlink(solver, 1) || !regular_nonsymlink(formula, 0) ||
      has_compressed_formula_suffix(formula) ||
      !empty_real_directory(output))
    return EXIT_INPUT;
  result_length = snprintf(result, sizeof(result), "%s/result.txt", output);
  proof_length = snprintf(proof, sizeof(proof), "%s/raw.lrat", output);
  if (result_length < 0 || (size_t)result_length >= sizeof(result) ||
      proof_length < 0 || (size_t)proof_length >= sizeof(proof))
    return EXIT_INPUT;

  if (set_limit(RLIMIT_CORE, 0) ||
      set_limit(RLIMIT_FSIZE, (rlim_t)MAX_OUTPUT_FILE_BYTES) ||
      set_limit(RLIMIT_NOFILE, 32))
    return EXIT_INTERNAL;
  if (signal(SIGXFSZ, SIG_DFL) == SIG_ERR)
    return EXIT_INTERNAL;
  (void)umask(077);
  if (bound_standard_descriptors(output))
    return EXIT_INTERNAL;

  model_argv[0] = (char *)solver;
  model_argv[1] = "--strict";
  model_argv[2] = "--no-binary";
  model_argv[3] = "--factor=false";
  model_argv[4] = "--seed=0";
  model_argv[5] = "-w";
  model_argv[6] = result;
  model_argv[7] = (char *)formula;
  model_argv[8] = NULL;
  model_argv[9] = NULL;

  lrat_argv[0] = (char *)solver;
  lrat_argv[1] = "--strict";
  lrat_argv[2] = "--lrat";
  lrat_argv[3] = "--no-binary";
  lrat_argv[4] = "--factor=false";
  lrat_argv[5] = "--seed=0";
  lrat_argv[6] = "-w";
  lrat_argv[7] = result;
  lrat_argv[8] = (char *)formula;
  lrat_argv[9] = proof;
  lrat_argv[10] = NULL;
  lrat_argv[11] = NULL;

  execve(solver, !strcmp(mode, "model") ? model_argv : lrat_argv, environment);
  return EXIT_INTERNAL;
}
