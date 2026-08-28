from __future__ import annotations

from pathlib import Path
import re
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.verifier_vm_image_build_v2 import (
    LinuxVerifierVMInitLifecycleV2,
    REVIEWED_INIT_SOURCE_DIGEST,
    REVIEWED_INIT_SOURCE_NAME,
)


class LinuxVerifierVMGuestInitSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.repository = Path(__file__).resolve().parents[1]
        cls.source_path = (
            cls.repository
            / "tools"
            / "macos_verifier_vm"
            / "guest_init"
            / REVIEWED_INIT_SOURCE_NAME
        )
        cls.payload = cls.source_path.read_bytes()
        cls.source = cls.payload.decode("ascii")
        cls.lifecycle = LinuxVerifierVMInitLifecycleV2(
            architecture="aarch64"
        ).with_digest()

    @classmethod
    def _function_body(cls, name: str) -> str:
        match = re.search(
            rf"\b{name}\s*\([^;]*?\)\s*\{{",
            cls.source,
            flags=re.DOTALL,
        )
        if match is None:
            raise AssertionError(f"missing C function {name}")
        start = match.end() - 1
        depth = 0
        for index in range(start, len(cls.source)):
            character = cls.source[index]
            if character == "{":
                depth += 1
            elif character == "}":
                depth -= 1
                if depth == 0:
                    return cls.source[start + 1 : index]
        raise AssertionError(f"unterminated C function {name}")

    def test_checked_in_source_has_the_reviewed_digest(self) -> None:
        self.assertEqual(sha256_digest(self.payload), REVIEWED_INIT_SOURCE_DIGEST)
        self.assertLess(len(self.payload), 1024 * 1024)
        self.assertIn("ProofGraph Linux verifier VM PID 1", self.source)

    def test_lifecycle_paths_and_identity_are_literal_source_constants(self) -> None:
        expected_macros = {
            "ROOT_DEVICE": self.lifecycle.root_block_device,
            "SCRATCH_DEVICE": self.lifecycle.scratch_block_device,
            "NEW_ROOT": self.lifecycle.new_root,
            "SCRATCH_MOUNT": self.lifecycle.scratch_mount,
            "BOOTSTRAP_SOURCE": self.lifecycle.bootstrap_source,
            "BOOTSTRAP_RUNTIME": self.lifecycle.bootstrap_runtime_path,
            "GUEST_PYTHON": self.lifecycle.guest_python_path,
            "GUEST_AGENT": self.lifecycle.guest_agent_path,
        }
        for name, value in expected_macros.items():
            self.assertIn(f'#define {name} "{value}"', self.source)
        self.assertIn("#define VERIFIER_UID ((uid_t)65532)", self.source)
        self.assertIn("#define VERIFIER_GID ((gid_t)65532)", self.source)

    def test_root_and_scratch_mounts_are_exact_and_fail_closed(self) -> None:
        main = self._function_body("main")
        for required in (
            'mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC',
            'mount(ROOT_DEVICE, NEW_ROOT, "squashfs",',
            "MS_RDONLY | MS_NODEV | MS_NOSUID",
            'mount("proc", NEW_ROOT "/proc", "proc",',
            'mount("sysfs", NEW_ROOT "/sys", "sysfs",',
            'mount(SCRATCH_DEVICE, HOST_SCRATCH_MOUNT, "ext4",',
            "MS_NODEV | MS_NOEXEC | MS_NOSUID",
            "require_filesystem(NEW_ROOT, SQUASHFS_MAGIC)",
            "require_filesystem(HOST_SCRATCH_MOUNT, EXT4_SUPER_MAGIC)",
        ):
            self.assertIn(required, main)
        self.assertLess(main.index("require_blank_scratch()"), main.index("run_scratch_formatter()"))
        self.assertLess(main.index("run_scratch_formatter()"), main.index("mount(SCRATCH_DEVICE"))
        self.assertNotIn("MS_REMOUNT", self.source)

    def test_blank_requirement_reads_the_entire_bounded_device(self) -> None:
        body = self._function_body("require_blank_scratch")
        for required in (
            "ioctl(descriptor, BLKGETSIZE64, &size)",
            "while (offset < size)",
            "pread(descriptor, blank_buffer, requested, (off_t)offset)",
            "blank_buffer[index] != 0U",
            "offset += (uint64_t)amount",
            "scratch block device was not newly blank",
        ):
            self.assertIn(required, body)

    def test_formatter_argv_matches_the_lifecycle_exactly(self) -> None:
        body = self._function_body("run_scratch_formatter")
        expected = (self.lifecycle.scratch_format_tool, *self.lifecycle.scratch_format_arguments)
        cursor = 0
        for argument in expected:
            quoted = f'"{argument}"'
            position = body.find(quoted, cursor)
            self.assertGreaterEqual(position, 0, f"missing formatter argument {argument}")
            cursor = position + len(quoted)
        self.assertIn("chroot(NEW_ROOT)", body)
        self.assertIn("close_unneeded_descriptors_or_exit()", body)
        self.assertIn("execve(formatter_argv[0], formatter_argv, formatter_environment)", body)

    def test_bootstrap_is_exclusive_private_and_owned_by_verifier(self) -> None:
        body = self._function_body("copy_locked_bootstrap")
        for required in (
            "O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW",
            "fchown(destination, VERIFIER_UID, VERIFIER_GID)",
            "fchmod(destination, 0400)",
            "fsync(destination)",
            "destination_metadata.st_uid != VERIFIER_UID",
            "destination_metadata.st_gid != VERIFIER_GID",
        ):
            self.assertIn(required, body)

    def test_unprivileged_child_drops_every_privilege_class_before_exec(self) -> None:
        drop = self._function_body("drop_all_privilege_or_exit")
        ordered = (
            "PR_SET_SECUREBITS",
            "PR_CAP_AMBIENT_CLEAR_ALL",
            "PR_CAPBSET_DROP",
            "setgroups(0, NULL)",
            "setresgid(VERIFIER_GID",
            "setresuid(VERIFIER_UID",
            "SYS_capset",
            "PR_SET_NO_NEW_PRIVS",
            "SYS_capget",
            "PR_CAPBSET_READ",
        )
        cursor = 0
        for token in ordered:
            position = drop.find(token, cursor)
            self.assertGreaterEqual(position, 0, f"missing or reordered privilege step {token}")
            cursor = position + len(token)

        child = self._function_body("run_verifier_child")
        for token in (
            "chroot(NEW_ROOT)",
            "drop_all_privilege_or_exit()",
            "close_unneeded_descriptors_or_exit()",
            "execve(agent_argv[0], agent_argv, agent_environment)",
        ):
            self.assertIn(token, child)
        self.assertLess(child.index("chroot(NEW_ROOT)"), child.index("drop_all_privilege_or_exit()"))
        self.assertLess(child.index("drop_all_privilege_or_exit()"), child.index("close_unneeded_descriptors_or_exit()"))
        self.assertLess(child.index("close_unneeded_descriptors_or_exit()"), child.index("execve(agent_argv[0]"))
        self.assertIn('"-I"', child)
        self.assertIn('"-B"', child)
        self.assertIn('"--bootstrap"', child)

    def test_privileged_pid1_never_becomes_the_request_processor(self) -> None:
        main = self._function_body("main")
        self.assertLess(main.index("run_verifier_child()"), main.index("power_off()"))
        self.assertIn("wait_for_exact_child(child)", self._function_body("run_verifier_child"))
        self.assertEqual(self.source.count("fork()"), 2)
        for forbidden in (
            '"/bin/sh"',
            "curl",
            "wget",
        ):
            self.assertNotIn(forbidden, self.source)
        for forbidden_call in ("system", "popen", "dlopen", "socket", "connect"):
            self.assertIsNone(
                re.search(rf"\b{forbidden_call}\s*\(", self.source),
                forbidden_call,
            )


if __name__ == "__main__":
    unittest.main()
