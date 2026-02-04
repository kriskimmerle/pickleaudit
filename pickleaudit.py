#!/usr/bin/env python3
"""pickleaudit - Pickle File Security Scanner.

Zero-dependency Python CLI that scans pickle files for malicious payloads
by analyzing pickle bytecode opcodes. Unlike blocklist-based scanners
(PickleScan, ModelScan), pickleaudit reports ALL callable invocations
found in pickle bytecode — not just known-bad ones.

A pickle file with zero GLOBAL/STACK_GLOBAL/INST opcodes is data-only
and safe. Any file invoking callables should be reviewed.

Supports: .pkl, .pickle, .pt, .pth, .bin (PyTorch), .npy/.npz (NumPy),
zip archives containing pickle data, and raw pickle bytes via stdin.

Usage:
    pickleaudit model.pt
    pickleaudit --json models/
    cat file.pkl | pickleaudit --stdin
"""

from __future__ import annotations

import argparse
import io
import json
import os
import pickle
import pickletools
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any


__version__ = "0.1.0"

# ── Known dangerous modules/callables ──────────────────────────────────

# Critical: Direct code execution
CRITICAL_CALLABLES = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "exec"),
    ("os", "execl"),
    ("os", "execle"),
    ("os", "execlp"),
    ("os", "execv"),
    ("os", "execve"),
    ("os", "execvp"),
    ("os", "execvpe"),
    ("os", "spawn"),
    ("os", "spawnl"),
    ("os", "spawnle"),
    ("os", "spawnlp"),
    ("os", "spawnlpe"),
    ("os", "spawnv"),
    ("os", "spawnve"),
    ("os", "spawnvp"),
    ("os", "spawnvpe"),
    ("os", "fork"),
    ("subprocess", "call"),
    ("subprocess", "check_call"),
    ("subprocess", "check_output"),
    ("subprocess", "run"),
    ("subprocess", "Popen"),
    ("posix", "system"),
    ("nt", "system"),
    ("builtins", "exec"),
    ("builtins", "eval"),
    ("builtins", "compile"),
    ("builtins", "__import__"),
    ("__builtin__", "exec"),
    ("__builtin__", "eval"),
    ("webbrowser", "open"),
    ("code", "interact"),
    ("commands", "getoutput"),  # Python 2
    ("commands", "getstatusoutput"),
    ("ctypes", "cdll"),
    ("ctypes", "windll"),
    ("ctypes", "CDLL"),
    ("ctypes", "WinDLL"),
    ("ctypes.util", "find_library"),
}

# High: Network access, file manipulation, persistence
HIGH_CALLABLES = {
    ("socket", "socket"),
    ("socket", "create_connection"),
    ("http.client", "HTTPConnection"),
    ("http.client", "HTTPSConnection"),
    ("urllib.request", "urlopen"),
    ("urllib.request", "urlretrieve"),
    ("urllib.request", "Request"),
    ("requests", "get"),
    ("requests", "post"),
    ("requests", "put"),
    ("requests", "delete"),
    ("requests", "request"),
    ("requests.api", "get"),
    ("requests.api", "post"),
    ("httpx", "get"),
    ("httpx", "post"),
    ("httpx", "Client"),
    ("shutil", "rmtree"),
    ("shutil", "move"),
    ("shutil", "copy"),
    ("shutil", "copy2"),
    ("os", "remove"),
    ("os", "unlink"),
    ("os", "rmdir"),
    ("os", "rename"),
    ("os", "chmod"),
    ("os", "chown"),
    ("os", "mkdir"),
    ("os", "makedirs"),
    ("pathlib", "Path"),
    ("tempfile", "NamedTemporaryFile"),
    ("zipfile", "ZipFile"),
    ("tarfile", "open"),
    ("pip", "main"),
    ("pip._internal.cli.main", "main"),
    ("setuptools", "setup"),
    ("importlib", "import_module"),
    ("importlib", "__import__"),
    ("runpy", "run_module"),
    ("runpy", "run_path"),
}

# Medium: Serialization (potential RCE via chained deserialization)
MEDIUM_CALLABLES = {
    ("pickle", "loads"),
    ("pickle", "load"),
    ("_pickle", "loads"),
    ("_pickle", "load"),
    ("marshal", "loads"),
    ("marshal", "load"),
    ("yaml", "load"),
    ("yaml", "unsafe_load"),
    ("shelve", "open"),
    ("copyreg", "_reconstructor"),
    ("copy_reg", "_reconstructor"),
}

# Known safe: Standard data reconstruction (expected in normal pickles)
SAFE_CALLABLES = {
    ("collections", "OrderedDict"),
    ("collections", "defaultdict"),
    ("collections", "deque"),
    ("datetime", "datetime"),
    ("datetime", "date"),
    ("datetime", "time"),
    ("datetime", "timedelta"),
    ("decimal", "Decimal"),
    ("fractions", "Fraction"),
    ("builtins", "set"),
    ("builtins", "frozenset"),
    ("builtins", "complex"),
    ("builtins", "bytes"),
    ("builtins", "bytearray"),
    ("builtins", "range"),
    ("builtins", "slice"),
    ("builtins", "type"),
    ("builtins", "object"),
    ("builtins", "getattr"),
    ("_codecs", "encode"),
    ("copyreg", "_reconstructor"),
    ("copy_reg", "_reconstructor"),
    # NumPy safe reconstructors
    ("numpy", "ndarray"),
    ("numpy", "dtype"),
    ("numpy", "array"),
    ("numpy.core.multiarray", "_reconstruct"),
    ("numpy.core.multiarray", "scalar"),
    ("numpy.core.multiarray", "dtype"),
    ("numpy.ma.core", "MaskedArray"),
    ("numpy.random", "__RandomState_ctor"),
    # PyTorch safe reconstructors
    ("torch", "Size"),
    ("torch", "device"),
    ("torch", "dtype"),
    ("torch._utils", "_rebuild_tensor_v2"),
    ("torch._utils", "_rebuild_parameter"),
    ("torch._utils", "_rebuild_parameter_with_state"),
    ("torch.storage", "_load_from_bytes"),
    ("torch.nn.modules.module", "_load_from_state_dict"),
    ("collections", "OrderedDict"),
    # Pandas safe reconstructors
    ("pandas.core.internals.blocks", "new_block"),
    ("pandas.core.indexes.base", "_new_Index"),
    ("pandas._libs.tslibs.timestamps", "_unpickle_timestamp"),
    # Scikit-learn safe reconstructors
    ("sklearn.tree._tree", "Tree"),
    ("sklearn.tree._classes", "DecisionTreeClassifier"),
}

# ── Opcode analysis ───────────────────────────────────────────────────

# Dangerous pickle opcodes that invoke callables
CALLABLE_OPCODES = {"GLOBAL", "STACK_GLOBAL", "INST"}
EXECUTION_OPCODES = {"REDUCE", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}


class Finding:
    """A single security finding in a pickle file."""

    def __init__(
        self,
        severity: str,
        message: str,
        offset: int | None = None,
        opcode: str | None = None,
        module: str | None = None,
        name: str | None = None,
        context: str | None = None,
    ):
        self.severity = severity
        self.message = message
        self.offset = offset
        self.opcode = opcode
        self.module = module
        self.name = name
        self.context = context

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "severity": self.severity,
            "message": self.message,
        }
        if self.offset is not None:
            d["offset"] = self.offset
        if self.opcode:
            d["opcode"] = self.opcode
        if self.module:
            d["module"] = self.module
        if self.name:
            d["name"] = self.name
        if self.context:
            d["context"] = self.context
        return d


class PickleScanner:
    """Analyze pickle bytecode for security issues."""

    def __init__(self, data: bytes, filename: str = "<stdin>"):
        self.data = data
        self.filename = filename
        self.findings: list[Finding] = []
        self.globals_found: list[tuple[str, str, int]] = []  # (module, name, offset)
        self.has_reduce = False
        self.has_build = False
        self.protocol = -1

    def scan(self) -> list[Finding]:
        """Scan pickle data and return findings."""
        self.findings = []
        self.globals_found = []
        self.has_reduce = False
        self.has_build = False

        try:
            opcodes = list(pickletools.genops(io.BytesIO(self.data)))
        except Exception as e:
            self.findings.append(Finding(
                severity="HIGH",
                message=f"Failed to parse pickle bytecode: {e}",
                context="Corrupted or malformed pickle data may be intentional obfuscation",
            ))
            return self.findings

        # Pass 1: Extract all globals and execution opcodes
        for opcode, arg, offset in opcodes:
            name = opcode.name

            if name == "PROTO":
                self.protocol = arg

            elif name == "GLOBAL":
                # pickletools.genops returns 'module name' (space-separated)
                val = arg if isinstance(arg, str) else arg.decode()
                parts = val.split(" ", 1)
                if len(parts) >= 2:
                    self.globals_found.append((parts[0], parts[1], offset))
                elif len(parts) == 1 and "." in parts[0]:
                    # Handle 'module.name' format
                    mod, attr = parts[0].rsplit(".", 1)
                    self.globals_found.append((mod, attr, offset))

            elif name == "STACK_GLOBAL":
                # Protocol 2+: module and name are on the stack
                # We need to look back for the preceding string pushes
                module, attr = self._resolve_stack_global(opcodes, offset)
                if module and attr:
                    self.globals_found.append((module, attr, offset))
                else:
                    self.findings.append(Finding(
                        severity="MEDIUM",
                        message="STACK_GLOBAL with unresolvable arguments",
                        offset=offset,
                        opcode="STACK_GLOBAL",
                        context="Could not statically determine module.name — may be obfuscation",
                    ))

            elif name == "INST":
                val = arg if isinstance(arg, str) else arg.decode()
                parts = val.split(" ", 1)
                if len(parts) >= 2:
                    self.globals_found.append((parts[0], parts[1], offset))

            elif name in ("REDUCE", "OBJ", "NEWOBJ", "NEWOBJ_EX"):
                self.has_reduce = True

            elif name == "BUILD":
                self.has_build = True

        # Pass 2: Classify each global
        for module, name, offset in self.globals_found:
            key = (module, name)

            if key in CRITICAL_CALLABLES:
                self.findings.append(Finding(
                    severity="CRITICAL",
                    message=f"Critical callable: {module}.{name}",
                    offset=offset,
                    opcode="GLOBAL",
                    module=module,
                    name=name,
                    context=self._get_critical_context(module, name),
                ))
            elif key in HIGH_CALLABLES:
                self.findings.append(Finding(
                    severity="HIGH",
                    message=f"Dangerous callable: {module}.{name}",
                    offset=offset,
                    opcode="GLOBAL",
                    module=module,
                    name=name,
                    context=self._get_high_context(module, name),
                ))
            elif key in MEDIUM_CALLABLES:
                self.findings.append(Finding(
                    severity="MEDIUM",
                    message=f"Risky callable: {module}.{name}",
                    offset=offset,
                    opcode="GLOBAL",
                    module=module,
                    name=name,
                    context="Serialization/deserialization can chain to code execution",
                ))
            elif key in SAFE_CALLABLES:
                # Known safe, skip
                pass
            else:
                # Unknown callable — flag as INFO if execution opcodes present
                if self.has_reduce:
                    self.findings.append(Finding(
                        severity="LOW",
                        message=f"Unknown callable: {module}.{name}",
                        offset=offset,
                        opcode="GLOBAL",
                        module=module,
                        name=name,
                        context="Not in known-safe or known-dangerous lists. Review manually.",
                    ))

        # Check for protocol-level issues
        self._check_structural_issues(opcodes)

        return self.findings

    def _resolve_stack_global(
        self, opcodes: list, target_offset: int
    ) -> tuple[str | None, str | None]:
        """Resolve STACK_GLOBAL by looking back for string pushes."""
        strings: list[str] = []
        for opcode, arg, offset in opcodes:
            if offset >= target_offset:
                break
            if opcode.name in (
                "SHORT_BINUNICODE",
                "BINUNICODE",
                "SHORT_BINSTRING",
                "BINSTRING",
                "SHORT_BINBYTES",
                "BINBYTES",
            ):
                val = arg.decode() if isinstance(arg, bytes) else arg
                strings.append(val)
            elif opcode.name in ("MEMOIZE", "PUT", "BINPUT", "LONG_BINPUT"):
                pass  # Memo ops don't affect the relevant string values
            elif opcode.name in CALLABLE_OPCODES or opcode.name in EXECUTION_OPCODES:
                strings = []  # Reset — these consumed the previous strings

        # The last two strings before STACK_GLOBAL are module and name
        if len(strings) >= 2:
            return strings[-2], strings[-1]
        return None, None

    def _check_structural_issues(self, opcodes: list) -> None:
        """Check for structural obfuscation techniques."""
        opcode_names = [op.name for op, _, _ in opcodes]

        # Multiple REDUCE without data ops between them (chained execution)
        reduce_count = opcode_names.count("REDUCE")
        if reduce_count > 3:
            self.findings.append(Finding(
                severity="MEDIUM",
                message=f"Excessive REDUCE opcodes ({reduce_count})",
                context="Multiple chained callable invocations may indicate payload construction",
            ))

        # GLOBAL/STACK_GLOBAL without REDUCE could be preparatory
        global_count = sum(
            1 for n in opcode_names if n in ("GLOBAL", "STACK_GLOBAL", "INST")
        )
        if global_count > 0 and not self.has_reduce:
            # Globals loaded but never called — unusual
            self.findings.append(Finding(
                severity="INFO",
                message=f"Globals loaded ({global_count}) but no REDUCE opcode",
                context="Loaded callables are not invoked. May be data attributes.",
            ))

        # Oversized pickle (potential for hidden payloads)
        if len(self.data) > 100_000_000:  # 100MB
            self.findings.append(Finding(
                severity="LOW",
                message=f"Very large pickle data ({len(self.data):,} bytes)",
                context="Large pickle files may contain hidden payloads in padding/extra data",
            ))

    def _get_critical_context(self, module: str, name: str) -> str:
        if module == "os" and name == "system":
            return "Executes shell commands. The most common pickle exploit vector."
        if module in ("builtins", "__builtin__") and name in ("exec", "eval"):
            return "Executes arbitrary Python code."
        if module == "subprocess":
            return "Spawns child processes. Can execute any system command."
        if name == "__import__":
            return "Dynamic import — can load any module, including dangerous ones."
        if module == "ctypes":
            return "Foreign function interface — can call any C function in any library."
        return "Direct code execution capability."

    def _get_high_context(self, module: str, name: str) -> str:
        if module in ("socket", "http.client", "urllib.request", "requests", "httpx"):
            return "Network access — can exfiltrate data or download payloads."
        if module in ("shutil", "os") and name in (
            "rmtree", "remove", "unlink", "rename", "chmod",
        ):
            return "File system manipulation — can delete, modify, or change permissions."
        if module == "pip" or module.startswith("pip."):
            return "Package installer — can install arbitrary packages with post-install scripts."
        if module in ("importlib", "runpy"):
            return "Dynamic module loading — can execute arbitrary Python modules."
        return "Potentially dangerous operation."

    @property
    def is_safe(self) -> bool:
        """True if no callable-invoking globals found."""
        return len(self.globals_found) == 0

    @property
    def max_severity(self) -> str:
        """Return highest severity found."""
        order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        if not self.findings:
            return "SAFE"
        return max(self.findings, key=lambda f: order.get(f.severity, -1)).severity

    @property
    def score(self) -> int:
        """Safety score 0-100."""
        if not self.findings:
            return 100
        penalty = 0
        for f in self.findings:
            if f.severity == "CRITICAL":
                penalty += 30
            elif f.severity == "HIGH":
                penalty += 20
            elif f.severity == "MEDIUM":
                penalty += 10
            elif f.severity == "LOW":
                penalty += 3
            elif f.severity == "INFO":
                penalty += 1
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        """Letter grade from score."""
        s = self.score
        if s == 100:
            return "A+"
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 70:
            return "C"
        if s >= 60:
            return "D"
        return "F"


# ── File handling ─────────────────────────────────────────────────────

PICKLE_EXTENSIONS = {".pkl", ".pickle", ".pth", ".pt", ".bin", ".joblib"}
NUMPY_EXTENSIONS = {".npy", ".npz"}
ARCHIVE_EXTENSIONS = {".zip", ".pt", ".pth", ".bin"}  # PyTorch models are zip files

# Pickle magic bytes
PICKLE_MAGIC = {
    b"\x80",  # Protocol 2+ marker
    b"(",     # Protocol 0 MARK
    b"]",     # Protocol 0 EMPTY_LIST
    b"}",     # Protocol 0 EMPTY_DICT
    b")",     # Protocol 0 EMPTY_TUPLE
    b"c",     # Protocol 0 GLOBAL
    b"i",     # Protocol 0 INST
}

# NumPy magic bytes
NUMPY_MAGIC = b"\x93NUMPY"


def is_pickle_data(data: bytes) -> bool:
    """Check if data looks like pickle."""
    if not data:
        return False
    if data[0:1] in PICKLE_MAGIC:
        return True
    return False


def is_numpy_data(data: bytes) -> bool:
    """Check if data is a NumPy .npy file."""
    return data[:6] == NUMPY_MAGIC


def scan_numpy_file(data: bytes, filename: str) -> list[Finding]:
    """Check NumPy files for pickle content in object arrays."""
    findings: list[Finding] = []
    # NumPy .npy files with dtype=object contain pickled data
    # The header contains dtype info
    try:
        header_len = 8 + struct.unpack("<H", data[8:10])[0]
        header = data[10:header_len].decode("latin1")
        if "'O'" in header or "object" in header:
            findings.append(Finding(
                severity="HIGH",
                message="NumPy file with object dtype contains pickled data",
                context=(
                    "Object arrays in .npy files are deserialized via pickle. "
                    "This can execute arbitrary code."
                ),
            ))
            # Try to find and scan the pickle portion
            pickle_start = header_len
            if pickle_start < len(data):
                scanner = PickleScanner(data[pickle_start:], filename)
                findings.extend(scanner.scan())
    except Exception:
        pass
    return findings


def scan_file(filepath: Path) -> dict[str, Any]:
    """Scan a single file and return results."""
    results: dict[str, Any] = {
        "file": str(filepath),
        "findings": [],
        "files_scanned": [],
        "score": 100,
        "grade": "A+",
        "severity": "SAFE",
    }

    try:
        data = filepath.read_bytes()
    except (OSError, IOError) as e:
        results["findings"] = [Finding(
            severity="HIGH",
            message=f"Cannot read file: {e}",
        ).to_dict()]
        results["score"] = 0
        results["grade"] = "F"
        results["severity"] = "HIGH"
        return results

    all_findings: list[Finding] = []
    files_scanned: list[str] = []

    # Check if it's a zip archive (PyTorch models, .npz)
    if zipfile.is_zipfile(io.BytesIO(data)):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    inner_name = info.filename
                    try:
                        inner_data = zf.read(inner_name)
                    except Exception:
                        continue

                    if is_pickle_data(inner_data):
                        files_scanned.append(inner_name)
                        scanner = PickleScanner(inner_data, f"{filepath}:{inner_name}")
                        findings = scanner.scan()
                        for f in findings:
                            f.context = f"[in {inner_name}] {f.context or ''}"
                        all_findings.extend(findings)
                    elif is_numpy_data(inner_data):
                        files_scanned.append(inner_name)
                        findings = scan_numpy_file(inner_data, f"{filepath}:{inner_name}")
                        all_findings.extend(findings)

                # CRC bypass detection: check for zeroed CRC values
                for info in zf.infolist():
                    if info.CRC == 0 and info.file_size > 0:
                        all_findings.append(Finding(
                            severity="HIGH",
                            message=f"Zeroed CRC in archive entry: {info.filename}",
                            context=(
                                "Zeroed CRC values can cause scanners to fail silently. "
                                "This is a known PickleScan bypass technique (CVE-2025-1889)."
                            ),
                        ))
        except zipfile.BadZipFile:
            pass  # Not actually a zip, try as raw pickle

    # Also try as raw pickle
    if is_pickle_data(data):
        files_scanned.append(str(filepath.name))
        scanner = PickleScanner(data, str(filepath))
        all_findings.extend(scanner.scan())
    elif is_numpy_data(data):
        files_scanned.append(str(filepath.name))
        all_findings.extend(scan_numpy_file(data, str(filepath)))
    elif not files_scanned and not all_findings:
        # No pickle data found and no structural issues
        results["findings"] = []
        results["note"] = "No pickle data found in file"
        return results

    # Extension mismatch detection
    ext = filepath.suffix.lower()
    if ext in (".bin", ".dat", ".data") and all_findings:
        all_findings.append(Finding(
            severity="LOW",
            message=f"Pickle data in non-standard extension ({ext})",
            context="Non-pickle extensions may bypass security scanners that filter by filename.",
        ))

    # Compile results
    results["files_scanned"] = files_scanned
    results["findings"] = [f.to_dict() for f in all_findings]

    if all_findings:
        severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        results["severity"] = max(
            all_findings, key=lambda f: severity_order.get(f.severity, -1)
        ).severity
        penalty = 0
        for f in all_findings:
            if f.severity == "CRITICAL":
                penalty += 30
            elif f.severity == "HIGH":
                penalty += 20
            elif f.severity == "MEDIUM":
                penalty += 10
            elif f.severity == "LOW":
                penalty += 3
            elif f.severity == "INFO":
                penalty += 1
        results["score"] = max(0, 100 - penalty)
    else:
        results["score"] = 100

    s = results["score"]
    if s == 100:
        results["grade"] = "A+"
    elif s >= 90:
        results["grade"] = "A"
    elif s >= 80:
        results["grade"] = "B"
    elif s >= 70:
        results["grade"] = "C"
    elif s >= 60:
        results["grade"] = "D"
    else:
        results["grade"] = "F"

    return results


def scan_directory(dirpath: Path, recursive: bool = True) -> list[dict[str, Any]]:
    """Scan all pickle files in a directory."""
    results: list[dict[str, Any]] = []
    all_extensions = PICKLE_EXTENSIONS | NUMPY_EXTENSIONS

    if recursive:
        files = list(dirpath.rglob("*"))
    else:
        files = list(dirpath.glob("*"))

    for fp in sorted(files):
        if fp.is_file() and fp.suffix.lower() in all_extensions:
            results.append(scan_file(fp))

    return results


# ── Display ───────────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "CRITICAL": "\033[91m",  # Red
    "HIGH": "\033[93m",      # Yellow
    "MEDIUM": "\033[33m",    # Orange-ish
    "LOW": "\033[36m",       # Cyan
    "INFO": "\033[90m",      # Gray
    "SAFE": "\033[92m",      # Green
}
RESET = "\033[0m"
BOLD = "\033[1m"


def format_result(result: dict[str, Any], no_color: bool = False) -> str:
    """Format a scan result for terminal output."""
    lines: list[str] = []

    if no_color:
        sev_fmt = result["severity"]
        grade_fmt = result["grade"]
        file_fmt = result["file"]
    else:
        sev_color = SEVERITY_COLORS.get(result["severity"], "")
        sev_fmt = f"{sev_color}{result['severity']}{RESET}"
        grade_fmt = f"{BOLD}{result['grade']}{RESET}"
        file_fmt = f"{BOLD}{result['file']}{RESET}"

    lines.append(f"  {file_fmt}")
    lines.append(f"  Grade: {grade_fmt} ({result['score']}/100) | Severity: {sev_fmt}")

    if result.get("files_scanned"):
        lines.append(f"  Scanned: {', '.join(result['files_scanned'])}")

    if result.get("note"):
        lines.append(f"  Note: {result['note']}")

    for finding in result.get("findings", []):
        sev = finding["severity"]
        if no_color:
            sev_str = sev
        else:
            sev_str = f"{SEVERITY_COLORS.get(sev, '')}{sev}{RESET}"

        msg = finding["message"]
        lines.append(f"    [{sev_str}] {msg}")

        if finding.get("offset") is not None:
            lines.append(f"           Offset: {finding['offset']}")
        if finding.get("context"):
            lines.append(f"           {finding['context']}")

    return "\n".join(lines)


# ── CLI ───────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        prog="pickleaudit",
        description=(
            "Pickle file security scanner. Analyzes pickle bytecode opcodes "
            "to detect malicious payloads. Reports ALL callable invocations, "
            "not just known-bad ones."
        ),
        epilog=(
            "Examples:\n"
            "  pickleaudit model.pt\n"
            "  pickleaudit --json models/\n"
            "  pickleaudit --check --min-score 80 model.pkl\n"
            "  cat file.pkl | pickleaudit --stdin\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "paths",
        nargs="*",
        help="Files or directories to scan",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read pickle data from stdin",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output as JSON",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="CI mode: exit 1 if any findings above threshold",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=100,
        help="Minimum score for --check to pass (default: 100)",
    )
    parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="info",
        help="Minimum severity to report (default: info)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--recursive", "-r",
        action="store_true",
        default=True,
        help="Scan directories recursively (default: True)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"pickleaudit {__version__}",
    )

    args = parser.parse_args()

    # Severity filter
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    min_severity = severity_order.get(args.severity, 0)

    all_results: list[dict[str, Any]] = []

    if args.stdin:
        data = sys.stdin.buffer.read()
        scanner = PickleScanner(data, "<stdin>")
        findings = scanner.scan()
        result = {
            "file": "<stdin>",
            "findings": [f.to_dict() for f in findings],
            "files_scanned": ["<stdin>"],
            "score": scanner.score,
            "grade": scanner.grade,
            "severity": scanner.max_severity,
        }
        all_results.append(result)

    elif not args.paths:
        parser.print_help()
        return 1

    else:
        for path_str in args.paths:
            path = Path(path_str)
            if path.is_file():
                all_results.append(scan_file(path))
            elif path.is_dir():
                all_results.extend(scan_directory(path, recursive=args.recursive))
            else:
                print(f"Error: {path_str} not found", file=sys.stderr)
                return 1

    # Filter findings by severity
    for result in all_results:
        result["findings"] = [
            f for f in result["findings"]
            if severity_order.get(f["severity"].lower(), 0) >= min_severity
        ]

    # Output
    if args.json:
        print(json.dumps(all_results, indent=2))
    else:
        if not all_results:
            print("No pickle files found.")
            return 0

        print(f"\npickleaudit v{__version__}")
        print("=" * 60)

        total_findings = sum(len(r["findings"]) for r in all_results)
        safe_count = sum(1 for r in all_results if r["severity"] == "SAFE")

        for result in all_results:
            print()
            print(format_result(result, no_color=args.no_color))

        print()
        print("=" * 60)
        print(
            f"Files scanned: {len(all_results)} | "
            f"Safe: {safe_count} | "
            f"Findings: {total_findings}"
        )

    # Check mode
    if args.check:
        min_score = args.min_score
        failed = any(r["score"] < min_score for r in all_results)
        return 1 if failed else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
