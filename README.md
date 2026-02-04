# pickleaudit

**Pickle File Security Scanner** — Detect malicious payloads in Python pickle files by analyzing bytecode opcodes.

Zero dependencies. Uses Python's stdlib `pickletools` to disassemble pickle bytecode and identify dangerous callables.

## Why not PickleScan?

[PickleScan](https://github.com/mmaitre314/picklescan) has been bypassed **7+ times** in 2025 alone:
- [JFrog: 3 zero-day bypasses](https://jfrog.com/blog/unveiling-3-zero-day-vulnerabilities-in-picklescan/) (Dec 2025)
- [Sonatype: 4 critical vulnerabilities](https://www.sonatype.com/blog/bypassing-picklescan-sonatype-discovers-four-vulnerabilities) (Nov 2025)
- [Cisco: Scanner fuzzing reveals more bypasses](https://blogs.cisco.com/ai/hardening-pickle-file-scanners) (Dec 2025)

**The fundamental problem:** PickleScan, ModelScan, and similar tools use a **blocklist** approach — they maintain a list of known-dangerous module.name pairs. Attackers bypass them using subclasses, import aliases, and structural manipulation.

**pickleaudit takes a different approach:**
1. **Reports ALL callable invocations** — not just known-bad ones
2. **A pickle with zero GLOBAL opcodes is data-only and safe** — anything else needs review
3. **Detects structural bypasses** — CRC zeroing, extension mismatches, chained REDUCE
4. **Zero dependencies** — just Python 3.9+ stdlib (`pickletools`, `zipfile`)

## Install

```bash
# Just copy the single file
curl -O https://raw.githubusercontent.com/kriskimmerle/pickleaudit/main/pickleaudit.py
chmod +x pickleaudit.py

# Or clone
git clone https://github.com/kriskimmerle/pickleaudit.git
```

No pip install. No dependencies. Just Python 3.9+.

## Usage

### Scan a file

```bash
$ python3 pickleaudit.py model.pt

pickleaudit v0.1.0
============================================================

  model.pt
  Grade: F (70/100) | Severity: CRITICAL
  Scanned: archive/data.pkl
    [CRITICAL] Critical callable: os.system
           Offset: 2
           Executes shell commands. The most common pickle exploit vector.

============================================================
Files scanned: 1 | Safe: 0 | Findings: 1
```

### Scan a directory

```bash
$ python3 pickleaudit.py models/
```

### JSON output

```bash
$ python3 pickleaudit.py --json model.pt
```

### CI mode

```bash
# Fail if any file has findings (score < 100)
$ python3 pickleaudit.py --check model.pt

# Fail if score drops below 80
$ python3 pickleaudit.py --check --min-score 80 model.pt
```

### Filter by severity

```bash
$ python3 pickleaudit.py --severity critical model.pt
```

### Read from stdin

```bash
$ cat model.pkl | python3 pickleaudit.py --stdin
```

## What It Detects

### Severity: CRITICAL
Direct code execution — the payload can run arbitrary commands:
- `os.system`, `os.popen`, `os.exec*`, `os.spawn*`
- `subprocess.Popen`, `subprocess.run`, `subprocess.call`
- `builtins.eval`, `builtins.exec`, `builtins.compile`
- `builtins.__import__`
- `ctypes.CDLL`, `ctypes.cdll`

### Severity: HIGH
Network access, file manipulation, package installation:
- `urllib.request.urlopen`, `requests.get`, `httpx.Client`
- `socket.socket`, `socket.create_connection`
- `shutil.rmtree`, `os.remove`, `os.chmod`
- `pip.main` (installs arbitrary packages)
- `importlib.import_module`, `runpy.run_module`
- **CRC zeroing** in zip archives (known PickleScan bypass)

### Severity: MEDIUM
Chained deserialization (potential RCE):
- `pickle.loads`, `marshal.loads`, `yaml.load`
- Excessive REDUCE opcodes (chained execution)

### Severity: LOW/INFO
- Unknown callables not in safe/dangerous lists
- Non-standard file extensions for pickle data
- Large pickle files
- Globals loaded without REDUCE

### Known-Safe (Not Flagged)
Standard data reconstruction:
- `collections.OrderedDict`, `datetime.datetime`, `decimal.Decimal`
- NumPy: `numpy.ndarray`, `numpy.core.multiarray._reconstruct`
- PyTorch: `torch._utils._rebuild_tensor_v2`, `torch.Size`
- Pandas: `pandas.core.internals.blocks.new_block`
- scikit-learn: `sklearn.tree._tree.Tree`

## Supported File Formats

| Format | Extensions | Notes |
|--------|-----------|-------|
| Raw pickle | `.pkl`, `.pickle` | All protocols (0-5) |
| PyTorch models | `.pt`, `.pth`, `.bin` | Zip archives with pickle |
| NumPy | `.npy`, `.npz` | Object arrays contain pickle |
| Joblib | `.joblib` | Pickle-based |
| Any zip | `.zip` | Scans pickle files inside |

## How It Works

1. **Disassemble** pickle bytecode using `pickletools.genops()`
2. **Extract** all GLOBAL/STACK_GLOBAL/INST opcodes (callable references)
3. **Classify** each callable as CRITICAL/HIGH/MEDIUM/LOW/SAFE
4. **Check** for structural bypass techniques (CRC zeroing, extension mismatch)
5. **Report** with offset, module.name, severity, and context

The key insight: **a pickle file that contains zero callable-invoking opcodes is data-only and provably safe.** Any pickle that loads external callables is potentially dangerous, regardless of whether those callables are in a blocklist.

## Requirements

- Python 3.9+
- No external dependencies

## License

MIT
