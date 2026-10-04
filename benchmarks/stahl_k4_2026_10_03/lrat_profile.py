"""Build and run the bounded Stahl computational LRAT replay profile.

This is a NEW, benchmark-specific in-memory profile.  It derives its C source
from the reviewed small-profile checker by replacing only the exact resource
declaration block.  The original source, build lock and acceptance profile stay
unchanged.  Success is computational replay evidence, not a Lean kernel theorem
or registration of a ProofGraph evidence authority.  There is no streaming
claim: formula, proof, and the live clause database occupy bounded memory.

The large limits require a 64-bit Linux host.  Replay is additionally limited
by address space, CPU time and wall time; resource exhaustion is not UNSAT.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import stat
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
PROFILE_NAME = "stahl-full-lrat-text-v1"
SOURCE_SHA256 = "e46e1a493a633973867cb6b03a9284d0dcad24b2e259d9ce310dec3f74593c13"
COMPILER = Path("/usr/bin/gcc")
FORMULA_BYTES = 128 * 1024 * 1024
PROOF_BYTES = 512 * 1024 * 1024
MAX_MEMORY_BYTES = 8 * 1024 * 1024 * 1024
MAX_WALL_SECONDS = 1800

ORIGINAL_DECLARATIONS = b'''#define PROFILE_NAME "dense-full-lrat-text-v1"

#define MAX_FORMULA_BYTES ((size_t)16U * 1024U * 1024U)
#define MAX_FORMULA_LINE_BYTES ((size_t)1024U * 1024U)
#define MAX_VARIABLES UINT32_C(1000000)
#define MAX_INITIAL_CLAUSES UINT32_C(1000000)
#define MAX_INITIAL_LITERALS UINT64_C(4000000)
#define MAX_INITIAL_CLAUSE_WIDTH UINT32_C(100000)

#define MAX_PROOF_BYTES ((size_t)16U * 1024U * 1024U)
#define MAX_PROOF_LINE_BYTES ((size_t)2U * 1024U * 1024U)
#define MAX_ACTIONS UINT32_C(1000000)
#define MAX_ADDITIONS UINT32_C(1000000)
#define MAX_DELETIONS UINT32_C(1000000)
#define MAX_TOKENS UINT64_C(16000000)
#define MAX_CLAUSE_ID UINT32_C(2000000)
#define MAX_LIVE_CLAUSES UINT32_C(2000000)
#define MAX_LEARNED_LITERALS UINT64_C(4000000)
#define MAX_HINTS UINT64_C(16000000)
#define MAX_DELETION_IDS UINT64_C(8000000)
#define MAX_REPLAY_LITERAL_VISITS UINT64_C(67108864)'''

STAHL_DECLARATIONS = b'''#define PROFILE_NAME "stahl-full-lrat-text-v1"

#define MAX_FORMULA_BYTES ((size_t)128U * 1024U * 1024U)
#define MAX_FORMULA_LINE_BYTES ((size_t)1024U * 1024U)
#define MAX_VARIABLES UINT32_C(2000000)
#define MAX_INITIAL_CLAUSES UINT32_C(6000000)
#define MAX_INITIAL_LITERALS UINT64_C(20000000)
#define MAX_INITIAL_CLAUSE_WIDTH UINT32_C(100000)

#define MAX_PROOF_BYTES ((size_t)512U * 1024U * 1024U)
#define MAX_PROOF_LINE_BYTES ((size_t)2U * 1024U * 1024U)
#define MAX_ACTIONS UINT32_C(8000000)
#define MAX_ADDITIONS UINT32_C(8000000)
#define MAX_DELETIONS UINT32_C(8000000)
#define MAX_TOKENS UINT64_C(160000000)
#define MAX_CLAUSE_ID UINT32_C(16000000)
#define MAX_LIVE_CLAUSES UINT32_C(14000000)
#define MAX_LEARNED_LITERALS UINT64_C(64000000)
#define MAX_HINTS UINT64_C(128000000)
#define MAX_DELETION_IDS UINT64_C(64000000)
#define MAX_REPLAY_LITERAL_VISITS UINT64_C(17179869184)'''

COMPILE_FLAGS = (
    "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Wconversion",
    "-Wshadow", "-Wstrict-prototypes", "-Werror", "-fno-common",
    "-fstack-protector-strong", "-D_FORTIFY_SOURCE=3", "-fPIE",
)
LINK_FLAGS = ("-Wl,-z,relro,-z,now", "-pie")


class ProfileError(ValueError):
    """Build, protocol, identity or process bounds failed."""


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _file_digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    return "sha256:" + sha.hexdigest()


def derive_source(source: bytes) -> bytes:
    """Accept the frozen original source only; replace one declaration block."""
    if type(source) is not bytes or hashlib.sha256(source).hexdigest() != SOURCE_SHA256:
        raise ProfileError("original C replay source differs from its reviewed digest")
    if source.count(ORIGINAL_DECLARATIONS) != 1:
        raise ProfileError("original profile declaration block is not unique")
    return source.replace(ORIGINAL_DECLARATIONS, STAHL_DECLARATIONS, 1)


def _require_host() -> None:
    if sys.platform != "linux" or sys.maxsize < 2**63 - 1:
        raise ProfileError("this bounded computational checker requires 64-bit Linux")


def build_checker(
    destination: Path, *, repository_root: Path = ROOT,
    compiler: Path = COMPILER, required_version: str | None = None,
) -> dict[str, object]:
    """Build a fresh executable, returning identities for the benchmark lock.

    The actual compiler version and executable digest are returned so the
    experiment lock can bind the exact compiler used.  An optional version
    requirement supports reproducing a prior build.  No byte equivalence is
    asserted between different compilers.  The complete compiler
    and linker closure is not claimed to be a formal or hermetic build receipt.
    """
    _require_host()
    destination = Path(destination).absolute()
    if destination.exists() or destination.is_symlink():
        raise ProfileError("checker destination already exists")
    if not destination.parent.is_dir():
        raise ProfileError("checker destination parent must already exist")
    source = (Path(repository_root) / "sat_lrat_c" / "checker.c").read_bytes()
    generated = derive_source(source)
    compiler = Path(compiler)
    if not compiler.is_absolute() or not compiler.is_file():
        raise ProfileError("compiler must name an absolute executable file path")
    version = subprocess.run(
        [str(compiler), "--version"], check=False, capture_output=True,
        text=True, timeout=10,
    )
    if version.returncode != 0 or not version.stdout.splitlines():
        raise ProfileError("could not identify the pinned compiler")
    first_line = version.stdout.splitlines()[0]
    if required_version is not None and first_line != required_version:
        raise ProfileError("compiler version differs from the requested reproduction")
    compiler_digest = _file_digest(compiler)
    with tempfile.TemporaryDirectory(prefix="stahl-lrat-build-") as temporary:
        build_dir = Path(temporary)
        generated_path = build_dir / "checker.c"
        binary_path = build_dir / "stahl-lrat-check"
        generated_path.write_bytes(generated)
        argv = [str(compiler), *COMPILE_FLAGS, str(generated_path), *LINK_FLAGS,
                "-o", str(binary_path)]
        built = subprocess.run(argv, check=False, capture_output=True, timeout=60)
        if built.returncode != 0:
            raise ProfileError("pinned checker compilation failed")
        payload = binary_path.read_bytes()
        if not payload.startswith(b"\x7fELF"):
            raise ProfileError("compiler did not produce an ELF executable")
        # Exclusive creation avoids replacing any existing benchmark executable.
        with destination.open("xb") as output:
            output.write(payload)
        destination.chmod(0o755)
    return {
        "schema_version": 1,
        "profile": PROFILE_NAME,
        "authority": "benchmark-computational-replay-only",
        "storage_model": "bounded-private-in-memory-buffers-and-clause-database",
        "original_source_digest": _digest(source),
        "generated_source_digest": _digest(generated),
        "compiler_path": str(compiler),
        "compiler_version": first_line,
        "compiler_executable_digest": compiler_digest,
        "compile_argv": [str(compiler), *COMPILE_FLAGS, "<generated-checker.c>",
                         *LINK_FLAGS, "-o", "<stahl-lrat-check>"],
        "binary_digest": _digest(payload),
        "binary_byte_count": len(payload),
        "formula_max_bytes": FORMULA_BYTES,
        "proof_max_bytes": PROOF_BYTES,
        "process_max_address_space_bytes": MAX_MEMORY_BYTES,
        "process_max_wall_seconds": MAX_WALL_SECONDS,
    }


_SUCCESS_FIELDS = {
    "result_version", "status", "profile", "formula_payload_digest",
    "proof_payload_digest", "formula_byte_count", "proof_byte_count",
    "formula_variable_count", "formula_clause_count", "proof_step_count",
    "addition_count", "deletion_count", "final_empty_clause_id",
    "replay_literal_visits",
}


def run_checker(
    binary: Path, formula: Path, proof: Path, *,
    timeout_seconds: int | float = MAX_WALL_SECONDS,
    memory_bytes: int = MAX_MEMORY_BYTES,
    expected_binary_digest: str | None = None,
) -> dict[str, object]:
    """Replay with OS process limits and require the exact result protocol.

    The returned digests identify the private bytes actually replayed.  The
    caller must bind them to its independently regenerated formula and submitted
    proof.  An exception or rejected result provides no negative evidence.
    """
    _require_host()
    if (type(timeout_seconds) not in (int, float)
            or not math.isfinite(timeout_seconds)
            or not 0 < timeout_seconds <= MAX_WALL_SECONDS):
        raise ProfileError("invalid checker wall-time bound")
    if type(memory_bytes) is not int or not 0 < memory_bytes <= MAX_MEMORY_BYTES:
        raise ProfileError("invalid checker address-space bound")
    binary = Path(binary).absolute()
    mode = binary.lstat().st_mode
    if not stat.S_ISREG(mode):
        raise ProfileError("checker executable must be a regular nonsymlink file")
    if expected_binary_digest is not None and _file_digest(binary) != expected_binary_digest:
        raise ProfileError("checker executable differs from the frozen binary digest")

    def process_limits() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        cpu = max(1, math.ceil(timeout_seconds))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    try:
        completed = subprocess.run(
            [str(binary), str(Path(formula).absolute()), str(Path(proof).absolute())],
            check=False, capture_output=True, timeout=timeout_seconds,
            preexec_fn=process_limits, env={"LC_ALL": "C"},
        )
    except subprocess.TimeoutExpired as exc:
        raise ProfileError("checker wall-time budget exhausted") from exc
    if completed.stderr or len(completed.stdout) > 8192 or completed.stdout.count(b"\n") != 1:
        raise ProfileError("checker output violates its one-line protocol")

    def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ProfileError("checker output repeats a JSON field")
            result[key] = value
        return result

    try:
        result = json.loads(completed.stdout, object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError) as exc:
        raise ProfileError("checker output is not valid JSON") from exc
    if type(result) is not dict or type(result.get("result_version")) is not int or result["result_version"] != 1:
        raise ProfileError("checker result version differs from its protocol")
    if result.get("status") == "conformant":
        if completed.returncode != 0 or set(result) != _SUCCESS_FIELDS or result["profile"] != PROFILE_NAME:
            raise ProfileError("checker success contradicts its profile or exit code")
        for key in _SUCCESS_FIELDS - {"status", "profile", "formula_payload_digest", "proof_payload_digest"}:
            if type(result[key]) is not int or result[key] < 0:
                raise ProfileError("checker success has an invalid count")
        for key in ("formula_payload_digest", "proof_payload_digest"):
            value = result[key]
            if (type(value) is not str or len(value) != 71 or not value.startswith("sha256:")
                    or any(ch not in "0123456789abcdef" for ch in value[7:])):
                raise ProfileError("checker success has an invalid digest")
    elif result.get("status") == "rejected":
        exits = {"wire": 2, "semantic": 2, "resource": 3, "usage": 64,
                 "input": 66, "internal": 70}
        if (set(result) != {"result_version", "status", "reason"}
                or type(result.get("reason")) is not str
                or result.get("reason") not in exits
                or completed.returncode != exits[result["reason"]]):
            raise ProfileError("checker rejection contradicts its protocol")
    else:
        raise ProfileError("checker returned an unknown status")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="operation", required=True)
    build = subparsers.add_parser("build", help="build a fresh pinned checker")
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--compiler", type=Path, default=COMPILER)
    build.add_argument("--required-version", help="optional exact compiler first version line")
    args = parser.parse_args(argv)
    try:
        report = build_checker(args.output, compiler=args.compiler,
                               required_version=args.required_version)
    except (ProfileError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
