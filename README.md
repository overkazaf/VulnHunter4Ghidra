<div align="center">

# VulnHunter4Ghidra

**Hybrid High P-Code SSA & angr VEX/Z3 Binary Vulnerability Detection and Taint Analysis Workbench for Ghidra & CI/CD**

[English](./README.md) | [简体中文](./README_CN.md) · [🌐 Live Documentation & Showcase](https://overkazaf.github.io/VulnHunter4Ghidra/)

[![Stars](https://img.shields.io/github/stars/overkazaf/VulnHunter4Ghidra?style=flat-square&color=10b981)](https://github.com/overkazaf/VulnHunter4Ghidra/stargazers)
[![Ghidra](https://img.shields.io/badge/Ghidra-11.x%2B-bf360c?style=flat-square)](https://ghidra-sre.org/)
[![Language](https://img.shields.io/badge/Java_21%2B_%7C_Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](./pyproject.toml)
[![Engines](https://img.shields.io/badge/Engines-High_P--Code_SSA_%2B_angr_VEX_%2B_Z3-0ea5e9?style=flat-square)](#architecture--analysis-pipeline)
[![Tests](https://img.shields.io/badge/Tests-71_Passed_%7C_100%25_F1_(--O0_%26_--O2)-10b981?style=flat-square)](#benchmark-scorecard)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0_DevSecOps_Gate-f59e0b?style=flat-square)](#headless-cli-docker--devsecops-cicd)
[![Docs](https://img.shields.io/badge/Docs-GitHub_Pages-38bdf8?style=flat-square)](https://overkazaf.github.io/VulnHunter4Ghidra/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue?style=flat-square)](./Module.manifest)

</div>

---

**VulnHunter4Ghidra** uncovers memory corruption, pointer lifecycle bugs, integer overflows, and command/format-string injection vulnerabilities in compiled native binaries (`ELF`, `PE`, `Mach-O`, Android JNI `.so`, `.dylib`, and raw stripped firmware). Inspired by enterprise taint and static analyzers (`Semgrep`, `cwe_checker`, `angr`, `AppShark`), it operates both as an **interactive Ghidra CodeBrowser Workbench** (fusing Ghidra Decompiler `HighFunction` P-Code SSA with Python `angr` VEX IR + Z3 SMT) and as a **standalone `vulnhunter` CLI / Docker scanner** emitting OASIS **SARIF 2.1.0** with differential `--baseline` CI/CD gating.

---

## Key Highlights & Differentiators

- **Hybrid Dual-IR Engine (`High P-Code SSA ∩ angr VEX`)** — Runs Ghidra Decompiler's native `PCodeTaintAnalyzer` (supporting all 20+ SLEIGH CPU architectures, headerless MCU ROM dumps, and zero-Python offline mode) alongside Python `angr` VEX + Z3. Findings independently confirmed by both IR engines are automatically promoted to `[HYBRID]` high confidence.
- **Optimization-Resilient (`-O0` to `-O2` / `-Os`) Data-Flow Taint** — Unifies `rsp` / `rbp` stack-frame coordinates, tracks interprocedural arguments/returns and `-O2` tail-call jumpouts (`jmp` / `b`), propagates taint across string/numeric helpers (`snprintf`, `atoi`, `strdup`), and suppresses hardcoded `.rodata` format/command constants and bounded stack copies.
- **Stateful Pointer Lifecycle & Arithmetic CWE Machines** — Dedicated SSA & VEX state machines for Use-After-Free (`CWE-416`, recognizing `p = NULL` and reallocation sanitization with zero false positives on clean `free`), Double Free (`CWE-415`), Unchecked NULL Dereference (`CWE-476`), Integer Overflow to Allocation/Copy (`CWE-190`), and Stack Frame OOB Write (`CWE-120`).
- **Bounded Z3 Symbolic Feasibility Verifier (`--verify`)** — Hooks external PLT and Mach-O import stubs with symbolic summaries and checks path satisfiability via `SimulationManager` + Z3 (`verified: true`), pruning contradictory dead branches before reporting.
- **Isolated Token-Authenticated `stdio` IPC** — `EngineManager` spawns a dedicated `--stdio` Python subprocess per Ghidra window with a 128-bit session token, PIE `getImageBase()` alignment, and `fd 1 -> stderr` native stdout isolation (zero TCP port collisions or unauthorized local socket exposure).
- **Interactive Triage & Extensible Rule Packs** — Dockable `Findings` / `Sources` / `Sinks` tables, hop-by-hop `Taint Path` tree with one-click navigation, 3-color Listing/Decompiler `TaintPathHighlighter`, `.gpr` `Bookmark` persistence (`CONFIRMED` / `FALSE_POSITIVE`), and hot-reloadable `.toml` / `.json` rules (`rules/embedded_iot.toml`).

---

## Architecture & Analysis Pipeline

```mermaid
flowchart LR
    subgraph IN["1. Binary & Rule Inputs"]
        BIN["ELF · PE · Mach-O<br/>Android JNI .so · Raw Firmware"]
        RUL["TOML / JSON Rule Packs<br/>rules/embedded_iot.toml"]
    end

    subgraph JAVA["2. Ghidra Workbench (Java 21)"]
        PS["ProgramScanner<br/>PIE Base · Thunks · -O2 Tail-Calls"]
        SSA["PCodeTaintAnalyzer<br/>HighFunction SSA · Zero-Python"]
        MRG["Hybrid Fusion Merger<br/>SSA + VEX Cross-Confirm"]
        UI["VulnHunterProvider + Highlighter<br/>3-Color Slice · .gpr Bookmarks"]
    end

    subgraph PY["3. Python Static & Symbolic Engine"]
        ENG["VulnHunterEngine & rules.py<br/>CFGFast Cache · Symbol Norm"]
        VEX["taint.py + detectors.py<br/>VEX Data-Flow · Lifecycle Machines"]
        Z3["verifier.py (Z3 SMT)<br/>Bounded Feasibility Pruning"]
        OUT["sarif.py & vulnhunter CLI<br/>SARIF 2.1.0 · --baseline CI Gate"]
    end

    BIN --> PS --> SSA --> MRG --> UI
    BIN --> ENG
    RUL --> SSA
    RUL --> ENG
    PS <-- "Authenticated stdio JSON-Line Pipe" --> ENG
    ENG --> VEX --> Z3 --> MRG
    Z3 --> OUT
```

![VulnHunter4Ghidra Hybrid System Architecture](docs/assets/architecture-light.svg)

---

## Feature Matrix & Supported CWE Classes

### Ecosystem Comparison

| Capability | **VulnHunter4Ghidra v2.0** | `cwe_checker` | `AppShark` (ByteDance) |
|---|---|---|---|
| **Target Artifacts** | **Native binaries (`ELF`, `PE`, `Mach-O`, JNI `.so`, firmware)** | Native binaries (batch headless) | Android APK (Java / Dalvik bytecode) |
| **Analysis Engine** | **Hybrid Ghidra High P-Code SSA + `angr` VEX + Z3** | P-Code pattern heuristics | Soot / FlowDroid (Jimple IR) |
| **Architectures** | **20+ SLEIGH CPUs (x86_64, ARM64, MIPS, PPC, RISC-V, MCUs)** | Major ELF/PE ISAs | Dalvik / JVM only |
| **False-Positive Control** | **`.rodata` constant filter, stack-slot bounds, `p = NULL` & Z3 pruning** | Limited constant/bounds context | Sanitizer rule matching |
| **Interactive Reverse UI** | **Dockable Ghidra workbench, 3-color path highlight & Bookmarks** | Batch CLI output only | Batch CLI output only |
| **DevSecOps CI/CD Gate** | **OASIS SARIF 2.1.0 `codeFlows` + `--baseline` diff gate + Docker** | JSON / plain text | JSON / HTML report |

### Supported CWE Vulnerability Detectors

| CWE | Vulnerability Class | Default Severity | Detection Mechanism |
|---|---|---|---|
| `CWE-78` | OS Command Injection | **Critical** | Tainted non-constant command buffer reaching `system`, `popen`, `exec*`, `WinExec`, `CreateProcessA` |
| `CWE-120` | Buffer Copy Without Checking Size | **Critical** | Tainted copy/length or oversized write into stack/heap buffer (`strcpy`, `memcpy`, `sprintf`, `fgets`, `recv`, `read`) |
| `CWE-134` | Uncontrolled Format String | **Critical** | Tainted non-constant format string argument in `printf`, `sprintf`, `snprintf`, `fprintf`, `syslog` |
| `CWE-416` | Use-After-Free (UAF) | **Critical** | Stateful SSA/VEX tracking of pointer dereference or argument reuse after `free` without reassignment |
| `CWE-415` | Double Free | **Critical** | Stateful SSA/VEX detection of repeated `free` / `cfree` / `HeapFree` without intervening reassignment |
| `CWE-190` | Integer Overflow or Wraparound | **High** | Intra/interprocedural tainted integer arithmetic (`Add` / `Mul` / `Shl`) sizing `malloc` / `calloc` / `realloc` / `memcpy` |
| `CWE-476` | NULL Pointer Dereference | **Medium** | Allocator return (`malloc` / `calloc` / `realloc`) dereferenced or written prior to conditional NULL guard |

---

## Prerequisites & Installation

### Prerequisites

- **Ghidra** `11.x+` and **JDK** `21+` (for building and running the Ghidra GUI extension)
- **Python** `3.10+` with `angr>=9.2` *(optional in `P-Code SSA Only` mode; required for `Hybrid` mode, `vulnhunter` CLI, and Z3 `--verify`)*

### 1. Build & Install the Ghidra Extension

```bash
git clone https://github.com/overkazaf/VulnHunter4Ghidra.git
cd VulnHunter4Ghidra

export GHIDRA_INSTALL_DIR=/path/to/ghidra_11.x
gradle buildExtension -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR"

# Install in Ghidra:
# File → Install Extensions... → Add (+) → select dist/*_VulnHunter4Ghidra.zip
# Restart Ghidra, then enable in CodeBrowser: File → Configure → Analysis → VulnHunter4Ghidra
```

### 2. Install the Python Engine & Standalone `vulnhunter` CLI

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# Verify CLI installation
vulnhunter --help
```

---

## Quickstart & Real Usage Examples

### 1. Interactive Ghidra Workbench Mode

1. Open a binary or firmware dump in **CodeBrowser** and open **VulnHunter4Ghidra — Taint & CWE Workbench**.
2. Select the engine mode on the toolbar:
   - **`Hybrid (P-Code + angr)`** *(default)* — Cross-verifies Ghidra SSA and `angr` VEX findings.
   - **`P-Code SSA Only`** — 100% offline Java analysis for raw MCU firmware or Python-free workstations.
   - **`angr VEX Only`** — Pure Python VEX + Z3 execution.
3. Configure interprocedural **Depth**, toggle **Z3 Verify**, and click **Scan & Analyze**.
4. Click any row in **Findings** to jump to the sink and highlight `Source` (blue), `Propagation` (amber), and `Sink` (red) in both Listing and Decompiler.
5. Step through hops in the **Taint Path** tree, right-click findings to persist **`CONFIRMED`** or **`FALSE_POSITIVE`** Ghidra Bookmarks, mark **Custom Source / Sink / Sanitizer** nodes in the Decompiler, or click **Export...** to save `.sarif` / `.json`.

### 2. Headless CLI, Docker & DevSecOps CI/CD

```bash
# 1. Enumerate sources & sinks with custom embedded/IoT firmware rules
vulnhunter scan ./firmware.elf --rules rules/embedded_iot.toml

# 2. Full interprocedural taint + lifecycle analysis with Z3 feasibility pruning
vulnhunter taint ./target_binary --depth 8 --verify

# 3. Export OASIS SARIF 2.1.0 with codeFlows for GitHub Code Scanning / DefectDojo
vulnhunter report ./target_binary --verify --format sarif -o vulnhunter.sarif

# 4. Differential CI gate: mute baseline debt, fail (exit 1) only on NEW High/Critical bugs
vulnhunter report ./target_binary --baseline baseline.sarif --fail-on high --min-confidence medium --json

# 5. Containerized scan via Docker
docker build -t vulnhunter .
docker run --rm -v "$PWD:/workspace" vulnhunter report /workspace/target_binary --verify --format sarif
```

| CLI Exit Code | Meaning |
|---|---|
| `0` | Clean — zero findings at or above `--fail-on` severity after `--baseline` & `--min-confidence` filtering |
| `1` | Gating vulnerability findings detected |
| `2` | Fatal analysis or runtime error |

**GitHub Actions SARIF Upload & Differential Gate:**

```yaml
- name: Binary CWE Scan & Differential Gate
  run: |
    pip install .
    vulnhunter report ./build/app --verify --format sarif -o vulnhunter.sarif
    vulnhunter report ./build/app --baseline .sec/baseline.sarif --fail-on high

- name: Upload SARIF 2.1.0 to GitHub Security
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: vulnhunter.sarif
```

---

## Benchmark Scorecard

VulnHunter4Ghidra ships with an automated Juliet-style paired `bad_*` / `good_*` native C benchmark suite (`python -m benchmark.run_benchmark --opt all`) spanning all 7 CWE classes across both unoptimized (`-O0`) and release-optimized (`-O2`, including tail-call jumpouts and register promotion) builds, backed by **71 unit & binary integration tests** (`pytest -v`):

| Compiler Optimization | Vulnerable (`bad_*`) | Patched (`good_*`) | True Positives | False Positives | Precision | Recall | F1 Score |
|---|---|---|---|---|---|---|---|
| `clang -O0` (with Z3 `--verify`) | 7 | 7 | 7 | 0 | **100.0%** | **100.0%** | **100.0%** |
| `clang -O2` (tail-calls & reg-alloc) | 7 | 7 | 7 | 0 | **100.0%** | **100.0%** | **100.0%** |

---

## Project Layout

```text
VulnHunter4Ghidra/
├── .github/workflows/ci.yml                 # Automated pytest & 7-CWE benchmark CI gate
├── benchmark/run_benchmark.py               # Paired bad_*/good_* 7-CWE (-O0 & -O2) benchmark runner
├── docs/                                    # GitHub Pages showcase & SVG architecture diagrams
├── python/vulnhunter4ghidra_engine/
│   ├── cli.py                               # Standalone `vulnhunter` CLI (scan / taint / report)
│   ├── detectors.py                         # Stateful CWE-415/416/476/190/120 detectors
│   ├── engine.py                            # PIE base alignment, CFGFast cache & scan orchestration
│   ├── models.py                            # Source, Sink, TaintPath, VulnFinding & Confidence models
│   ├── protocol.py & server.py              # Token-guarded stdio / TCP JSON-line RPC server
│   ├── rules.py                             # Symbol canonicalization & TOML/JSON RuleRegistry
│   ├── sarif.py                             # OASIS SARIF 2.1.0 emitter & SHA-256 baseline loader
│   ├── sources.py & sinks.py                # Source & Sink catalog matchers
│   ├── taint.py                             # VEX register/stack & -O2 tail-call data-flow engine
│   └── verifier.py                          # Bounded Z3 symbolic reachability verifier
├── rules/embedded_iot.toml                  # Sample embedded / IoT custom rule pack
├── src/main/java/vulnhunter4ghidra/
│   ├── VulnHunter4GhidraPlugin.java         # Hybrid dual-engine orchestration & background Tasks
│   ├── actions/                             # Scan, single-function & custom Source/Sink/Sanitizer actions
│   ├── engine/                              # EngineManager (per-window stdio) & EngineProtocol
│   ├── highlight/TaintPathHighlighter.java  # 3-color Listing & Decompiler slice colorizer
│   ├── pcode/PCodeTaintAnalyzer.java        # Native Ghidra HighFunction SSA taint & lifecycle engine
│   └── ui/                                  # VulnHunterProvider workbench & ProgramScanner
├── test/                                    # 71 unit, stdio IPC, Z3, SARIF & compiled CWE tests
├── Dockerfile                               # Containerized headless scanner
├── build.gradle                             # Ghidra extension Gradle build
└── pyproject.toml                           # Python package & `vulnhunter` CLI entry point
```

---

## overkazaf Ghidra Security Suite

VulnHunter4Ghidra is part of the open-source **overkazaf Ghidra Security Suite** — an end-to-end binary reverse engineering and vulnerability research workflow for Ghidra:

| Project | Stage | Core Capability | Links |
|---|---|---|---|
| **[D810G](https://github.com/overkazaf/D810G)** | Deobfuscation | OLLVM/Tigress control-flow deflattening, 96 Z3-verified MBA rules, opaque predicate & BCF removal, string decryption, VM analysis | [GitHub](https://github.com/overkazaf/D810G) · [Docs](https://overkazaf.github.io/D810G/) |
| **[Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra)** | Type & Class Recovery | Pure-Java High P-Code SSA interprocedural >4 KB struct, union, array & `-fno-rtti` stripped C++ vtable/hierarchy reconstruction | [GitHub](https://github.com/overkazaf/Structor4Ghidra) · [Docs](https://overkazaf.github.io/Structor4Ghidra/) |
| **[VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra)** *(this repo)* | Taint & CWE Hunting | Hybrid High P-Code SSA + `angr` VEX/Z3 vulnerability scanner, pointer lifecycle state machines, SARIF 2.1.0 & `--baseline` CI gate | [GitHub](https://github.com/overkazaf/VulnHunter4Ghidra) · [Docs](https://overkazaf.github.io/VulnHunter4Ghidra/) |
| **[FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)** | Fuzz Harness Synthesis | 4-axis `angr` target scoring & automated AFL++ / libFuzzer C harness generation with Android NDK, JNI stubs & local-symbol bias resolution | [GitHub](https://github.com/overkazaf/FuzzGen4Ghidra) · [Docs](https://overkazaf.github.io/FuzzGen4Ghidra/) |
| **[Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra)** | Symbolic & Concolic Solving | Interactive `argv` / arg / register / memory symbolization, Find/Avoid steering & Z3 constraint solving via `angr` + `Triton` | [GitHub](https://github.com/overkazaf/Ponce4Ghidra) · [Docs](https://overkazaf.github.io/Ponce4Ghidra/) |

---

## License

Licensed under the **Apache License 2.0** (see [`Module.manifest`](./Module.manifest) and [`pyproject.toml`](./pyproject.toml)).
