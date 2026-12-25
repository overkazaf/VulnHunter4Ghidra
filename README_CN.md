<div align="center">

# VulnHunter4Ghidra

**融合 Ghidra High P-Code SSA 与 angr VEX/Z3 的原生二进制漏洞挖掘与污点分析工作台（Ghidra GUI + SARIF 2.1.0 CI/CD）**

[English](./README.md) | [简体中文](./README_CN.md) · [🌐 Live Documentation & Showcase](https://overkazaf.github.io/VulnHunter4Ghidra/)

[![Stars](https://img.shields.io/github/stars/overkazaf/VulnHunter4Ghidra?style=flat-square&color=10b981)](https://github.com/overkazaf/VulnHunter4Ghidra/stargazers)
[![Ghidra](https://img.shields.io/badge/Ghidra-11.x%2B-bf360c?style=flat-square)](https://ghidra-sre.org/)
[![Language](https://img.shields.io/badge/Java_21%2B_%7C_Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](./pyproject.toml)
[![Engines](https://img.shields.io/badge/Engines-High_P--Code_SSA_%2B_angr_VEX_%2B_Z3-0ea5e9?style=flat-square)](#系统架构与分析流水线)
[![Tests](https://img.shields.io/badge/Tests-71_Passed_%7C_100%25_F1_(--O0_%26_--O2)-10b981?style=flat-square)](#准确率与召回率基准评测)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0_DevSecOps_Gate-f59e0b?style=flat-square)](#无头-clidocker-与-devsecops-cicd-门禁)
[![Docs](https://img.shields.io/badge/Docs-GitHub_Pages-38bdf8?style=flat-square)](https://overkazaf.github.io/VulnHunter4Ghidra/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue?style=flat-square)](./Module.manifest)

</div>

---

**VulnHunter4Ghidra** 面向已编译原生二进制文件（`ELF`、`PE`、`Mach-O`、Android JNI `.so`、`.dylib` 及无符号裸机固件），深度挖掘内存破坏、指针生命周期异常、整数溢出与命令/格式化字符串注入漏洞。它吸收了业界顶尖静态与污点分析工具（`Semgrep`、`cwe_checker`、`angr`、`AppShark`）的设计理念，既可作为 **Ghidra 交互式逆向工作台**（融合 Ghidra 反编译器 `HighFunction` P-Code SSA 与 Python `angr` VEX + Z3 双引擎），也可作为 **独立 `vulnhunter` CLI / Docker 扫描器**直接输出 OASIS **SARIF 2.1.0** 并通过 `--baseline` 增量门禁接入企业 CI/CD。

---

## 核心亮点与差异化优势

- **双引擎混合融合架构（`High P-Code SSA ∩ angr VEX`）** — 同时内置 Java 原生 `PCodeTaintAnalyzer`（支持 Ghidra 全部 20+ 种 SLEIGH 架构、无文件头的单片机裸 ROM 镜像与零 Python 离线模式）及 Python `angr` VEX + Z3 引擎；双引擎交叉印证的漏洞自动提升为 `[HYBRID]` 高置信度并合并证据链。
- **抗编译器优化（`-O0` 至 `-O2` / `-Os`）数据流污点追踪** — 统一 `rsp` 与 `rbp` 栈帧坐标，跨过程追踪参数/返回值及 `-O2` 尾调用优化（Tail-Call `jmp` / `b` 跨函数跳转），穿透 `snprintf` / `atoi` / `strdup` 等传播函数，同时自动过滤 `.rodata` 硬编码常量字面量与安全定长栈拷贝。
- **有状态指针生命周期与算术溢出状态机** — 针对释放后重用（`CWE-416`，精准识别 `p = NULL` 与重新分配消解，正常 `free` 零误报）、双重释放（`CWE-415`）、未判空解引用（`CWE-476`）、整数溢出流入分配/拷贝长度（`CWE-190`）以及栈帧越界写入（`CWE-120`）构建专用语义状态机。
- **有界 Z3 符号路径可行性验证（`--verify`）** — 自动为外部 PLT 与 Mach-O 导入桩挂载符号摘要，通过有界 `SimulationManager` + Z3 验证路径约束可满足性（`verified: true`），剪除条件互斥的死分支假阳性。
- **会话隔离的鉴权 `stdio` JSON-Line 管道** — `EngineManager` 为每个 Ghidra 实例独立拉起带 128 位随机 Token 鉴权的 `--stdio` 子进程，自动同步 PIE `getImageBase()` 并将底层 C 库 `fd 1` 重定向至 `stderr`，彻底杜绝多窗口端口冲突与本地端口暴露风险。
- **交互式审计闭环与可扩展规则包** — 提供可停靠 `Findings` / `Sources` / `Sinks` 面板、`Taint Path` 逐跳追踪树、反汇编与反编译器三色高亮（`TaintPathHighlighter`）、`.gpr` 工程级 `Bookmark` 审计标记（`CONFIRMED` / `FALSE_POSITIVE`），并支持热加载 `.toml` / `.json` 规则包（含 `rules/embedded_iot.toml` 示例）。

---

## 系统架构与分析流水线

```mermaid
flowchart LR
    subgraph IN["1. 二进制与规则输入"]
        BIN["ELF · PE · Mach-O<br/>Android JNI .so · 裸机固件"]
        RUL["TOML / JSON 扩展规则包<br/>rules/embedded_iot.toml"]
    end

    subgraph JAVA["2. Ghidra 交互工作台 (Java 21)"]
        PS["ProgramScanner<br/>PIE 基址同步 · Thunk · -O2 尾调用"]
        SSA["PCodeTaintAnalyzer<br/>HighFunction SSA · 零 Python 依赖"]
        MRG["Hybrid 双引擎融合器<br/>SSA + VEX 交叉印证提权"]
        UI["VulnHunterProvider + Highlighter<br/>三色路径高亮 · .gpr 审计书签"]
    end

    subgraph PY["3. Python 静态与符号执行引擎"]
        ENG["VulnHunterEngine & rules.py<br/>CFGFast 缓存 · 符号归一化"]
        VEX["taint.py + detectors.py<br/>VEX 数据流 · 指针生命周期状态机"]
        Z3["verifier.py (Z3 SMT)<br/>有界符号可行性剪枝"]
        OUT["sarif.py & vulnhunter CLI<br/>SARIF 2.1.0 · --baseline 增量门禁"]
    end

    BIN --> PS --> SSA --> MRG --> UI
    BIN --> ENG
    RUL --> SSA
    RUL --> ENG
    PS <-- "Token 鉴权 stdio JSON-Line 管道" --> ENG
    ENG --> VEX --> Z3 --> MRG
    Z3 --> OUT
```

![VulnHunter4Ghidra 双引擎混合系统架构图](docs/assets/architecture-light-cn.svg)

---

## 功能对比矩阵与 CWE 检测覆盖

### 与同类安全工具对比

| 能力维度 | **VulnHunter4Ghidra v2.0** | `cwe_checker` | `AppShark`（字节跳动） |
|---|---|---|---|
| **核心分析对象** | **原生二进制（`ELF`、`PE`、`Mach-O`、JNI `.so`、裸机固件）** | 原生二进制（批处理无头调用） | Android APK（Java / Dalvik 字节码） |
| **底层分析引擎** | **Ghidra High P-Code SSA + `angr` VEX + Z3 双引擎融合** | 基于 P-Code 的启发式模式匹配 | Soot / FlowDroid（Jimple IR） |
| **处理器架构** | **20+ 种 SLEIGH 架构（x86_64、ARM64、MIPS、PPC、RISC-V、MCU）** | 主流 ELF/PE 架构 | 仅 Dalvik / JVM |
| **误报抑制机制** | **`.rodata` 常量过滤、栈槽区间边界、`p = NULL` 消解与 Z3 死路径剪枝** | 缺乏常量与边界上下文，误报较高 | 规则级 Sanitizer 匹配 |
| **交互式逆向体验** | **Ghidra 原生停靠工作台、三色路径联动染色、单函数秒级分析与书签** | 仅命令行批处理输出 | 仅命令行批处理输出 |
| **DevSecOps 门禁** | **OASIS SARIF 2.1.0 `codeFlows` + `--baseline` 差分门禁 + Docker** | JSON / 纯文本输出 | JSON / HTML 报告 |

### 支持的 7 类 CWE 漏洞检测器

| CWE 编号 | 漏洞类别 | 默认级别 | 核心检测机制 |
|---|---|---|---|
| `CWE-78` | OS 命令注入 | **Critical** | 受污染且非常量的命令字符串流入 `system`、`popen`、`exec*`、`WinExec`、`CreateProcessA` |
| `CWE-120` | 缓冲区越界拷贝/溢出 | **Critical** | 受污染拷贝源/长度或超界数据写入栈/堆缓冲区（`strcpy`、`memcpy`、`sprintf`、`fgets`、`recv`、`read`） |
| `CWE-134` | 不可控格式化字符串 | **Critical** | 受污染且非常量的格式串参数流入 `printf`、`sprintf`、`snprintf`、`fprintf`、`syslog` |
| `CWE-416` | 释放后重用（Use-After-Free） | **Critical** | SSA/VEX 状态机追踪 `free` 后未重新赋值的指针解引用或跨函数传参 |
| `CWE-415` | 双重释放（Double Free） | **Critical** | SSA/VEX 状态机检测同一指针在无重赋值情况下的重复 `free` / `cfree` / `HeapFree` |
| `CWE-190` | 整数溢出或回绕 | **High** | 过程内/跨过程受污染整数经算术运算（`Add` / `Mul` / `Shl`）流入 `malloc` / `calloc` / `realloc` / `memcpy` 大小参数 |
| `CWE-476` | 空指针解引用 | **Medium** | 内存分配返回值（`malloc` / `calloc` / `realloc`）在条件判空前直接解引用或写入 |

---

## 环境要求与安装指南

### 前置依赖

- **Ghidra** `11.x+` 与 **JDK** `21+`（用于构建与运行 Ghidra GUI 插件）
- **Python** `3.10+` 且安装 `angr>=9.2` *（纯 `P-Code SSA Only` 离线模式无需 Python；`Hybrid` 混合模式、`vulnhunter` CLI 与 Z3 `--verify` 需配置）*

### 1. 构建并安装 Ghidra 扩展包

```bash
git clone https://github.com/overkazaf/VulnHunter4Ghidra.git
cd VulnHunter4Ghidra

export GHIDRA_INSTALL_DIR=/path/to/ghidra_11.x
gradle buildExtension -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR"

# 在 Ghidra 中安装：
# File → Install Extensions... → Add (+) → 选择 dist/*_VulnHunter4Ghidra.zip
# 重启 Ghidra 后在 CodeBrowser 中启用：File → Configure → Analysis → VulnHunter4Ghidra
```

### 2. 安装 Python 引擎与独立 `vulnhunter` CLI

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# 验证 CLI 命令
vulnhunter --help
```

---

## 快速开始与实战示例

### 1. Ghidra 交互式工作台流程

1. 在 **CodeBrowser** 中打开目标二进制或固件镜像，唤出 **VulnHunter4Ghidra — Taint & CWE Workbench** 面板。
2. 在工作台工具栏选择引擎模式：
   - **`Hybrid (P-Code + angr)`** *（默认推荐）* — 双引擎交叉验证并自动提权高置信度告警。
   - **`P-Code SSA Only`** — 纯 Java 离线分析，适用于裸机 ROM 固件或无 Python 环境。
   - **`angr VEX Only`** — 纯 Python VEX + Z3 分析。
3. 设置跨函数调用深度 **Depth**、按需勾选 **Z3 Verify**，点击 **Scan & Analyze** 启动后台可取消任务。
4. 在 **Findings** 表中点击任一告警，自动跳转至 Sink 并在 Listing 与 Decompiler 中同步以蓝（Source）、琥珀黄（传播路径）、红（Sink）三色高亮数据流切片。
5. 点击 **Taint Path** 树节点逐跳审查；右键告警标记 **`CONFIRMED`** 或 **`FALSE_POSITIVE`**（写入 `.gpr` Bookmark）；或在反编译器中右键标注 **Custom Source / Sink / Sanitizer**，并点击 **Export...** 导出 `.sarif` / `.json`。

### 2. 无头 CLI、Docker 与 DevSecOps CI/CD 门禁

```bash
# 1. 加载嵌入式/IoT 扩展规则包快速枚举 Source 与 Sink
vulnhunter scan ./firmware.elf --rules rules/embedded_iot.toml

# 2. 执行跨函数污点 + 指针生命周期分析，并开启 Z3 符号可行性验证
vulnhunter taint ./target_binary --depth 8 --verify

# 3. 导出含完整 codeFlows 的 OASIS SARIF 2.1.0 报告（对接 GitHub Code Scanning / DefectDojo）
vulnhunter report ./target_binary --verify --format sarif -o vulnhunter.sarif

# 4. 增量基线门禁：屏蔽存量基线告警，仅在新增 High/Critical 漏洞时返回退出码 1 阻断流水线
vulnhunter report ./target_binary --baseline baseline.sarif --fail-on high --min-confidence medium --json

# 5. 使用 Docker 容器化运行
docker build -t vulnhunter .
docker run --rm -v "$PWD:/workspace" vulnhunter report /workspace/target_binary --verify --format sarif
```

| CLI 退出码 | 含义 |
|---|---|
| `0` | 检查通过 — 经 `--baseline` 与 `--min-confidence` 过滤后无达到 `--fail-on` 阈值的漏洞 |
| `1` | 检出触发门禁阻断阈值的新增或高危漏洞 |
| `2` | 分析异常或运行时错误 |

**GitHub Actions SARIF 上传与增量门禁配置示例：**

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

## 准确率与召回率基准评测

项目内置对标 NIST Juliet 风格的 7 类 CWE 正负样本原生编译评测套件（`python -m benchmark.run_benchmark --opt all`），同时覆盖未优化（`-O0`）与发布级优化（`-O2`，含尾调用跳转与寄存器提升），并配有 **71 项单元与二进制集成测试**（`pytest -v`）：

| 编译优化级别 | 漏洞样本 (`bad_*`) | 修复样本 (`good_*`) | 真正例 (TP) | 误报 (FP) | 准确率 (Precision) | 召回率 (Recall) | F1 分数 |
|---|---|---|---|---|---|---|---|
| `clang -O0`（开启 Z3 `--verify`） | 7 | 7 | 7 | 0 | **100.0%** | **100.0%** | **100.0%** |
| `clang -O2`（含尾调用与寄存器优化） | 7 | 7 | 7 | 0 | **100.0%** | **100.0%** | **100.0%** |

---

## 项目目录结构

```text
VulnHunter4Ghidra/
├── .github/workflows/ci.yml                 # GitHub Actions 自动化测试与 7-CWE 基准门禁
├── benchmark/run_benchmark.py               # 成对 bad_*/good_* 7-CWE (-O0 & -O2) 评测脚本
├── docs/                                    # GitHub Pages 展示主页与 SVG 系统架构图
├── python/vulnhunter4ghidra_engine/
│   ├── cli.py                               # 独立 `vulnhunter` CLI（scan / taint / report）
│   ├── detectors.py                         # 有状态 CWE-415/416/476/190/120 语义检测器
│   ├── engine.py                            # PIE 基址对齐、CFGFast 缓存与分析编排器
│   ├── models.py                            # Source、Sink、TaintPath、VulnFinding 与置信度模型
│   ├── protocol.py & server.py              # Token 鉴权 stdio / TCP JSON-line RPC 服务端
│   ├── rules.py                             # 符号归一化与 TOML/JSON 可扩展规则注册表
│   ├── sarif.py                             # OASIS SARIF 2.1.0 导出与 SHA-256 基线指纹对比
│   ├── sources.py & sinks.py                # Source 与 Sink 识别规则库
│   ├── taint.py                             # VEX 寄存器/栈槽与 -O2 尾调用数据流污点引擎
│   └── verifier.py                          # 有界 Z3 符号路径可行性验证器
├── rules/embedded_iot.toml                  # 嵌入式 / IoT 固件自定义规则包示例
├── src/main/java/vulnhunter4ghidra/
│   ├── VulnHunter4GhidraPlugin.java         # 双引擎混合编排与后台可取消 Task 管理
│   ├── actions/                             # 全量扫描、单函数分析与自定义 Source/Sink/Sanitizer 动作
│   ├── engine/                              # EngineManager（按窗口隔离 stdio）与 EngineProtocol
│   ├── highlight/TaintPathHighlighter.java  # 反汇编与反编译器三色路径高亮器
│   ├── pcode/PCodeTaintAnalyzer.java        # 原生 Ghidra HighFunction SSA 污点与生命周期引擎
│   └── ui/                                  # VulnHunterProvider 工作台面板与 ProgramScanner
├── test/                                    # 71 项单测、stdio IPC、Z3、SARIF 与编译二进制测试
├── Dockerfile                               # 容器化无头扫描镜像
├── build.gradle                             # Ghidra 扩展 Gradle 构建脚本
└── pyproject.toml                           # Python 包配置与 `vulnhunter` CLI 入口定义
```

---

## overkazaf Ghidra 安全工具矩阵（Security Suite）

VulnHunter4Ghidra 是开源 **overkazaf Ghidra Security Suite** 的核心组件之一，五款工具协同构成覆盖“反混淆 → 类型重建 → 漏洞挖掘 → Fuzz 驱动生成 → 符号求解”的完整二进制安全分析闭环：

| 项目 | 分析阶段 | 核心能力 | 链接 |
|---|---|---|---|
| **[D810G](https://github.com/overkazaf/D810G)** | 反混淆还原 | OLLVM/Tigress 控制流平坦化还原、96 条 Z3 验证 MBA 化简规则、不透明谓词与虚假控制流消除、字符串解密与 VM 分析 | [GitHub](https://github.com/overkazaf/D810G) · [文档站](https://overkazaf.github.io/D810G/) |
| **[Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra)** | 类型与类重建 | 纯 Java High P-Code SSA 跨过程超 4 KB 结构体、联合体、数组与 `-fno-rtti` 剥离符号 C++ 虚表/继承层级恢复 | [GitHub](https://github.com/overkazaf/Structor4Ghidra) · [文档站](https://overkazaf.github.io/Structor4Ghidra/) |
| **[VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra)** *(当前仓库)* | 污点与漏洞挖掘 | 融合 High P-Code SSA 与 `angr` VEX/Z3 的二进制 CWE 漏洞扫描器、指针生命周期状态机、SARIF 2.1.0 与 `--baseline` 增量门禁 | [GitHub](https://github.com/overkazaf/VulnHunter4Ghidra) · [文档站](https://overkazaf.github.io/VulnHunter4Ghidra/) |
| **[FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)** | Fuzz 驱动合成 | 基于 `angr` 四维目标评分与 Ghidra 类型恢复，自动生成支持 Android NDK、JNI 桩与本地符号偏移解析的 AFL++ / libFuzzer C Harness | [GitHub](https://github.com/overkazaf/FuzzGen4Ghidra) · [文档站](https://overkazaf.github.io/FuzzGen4Ghidra/) |
| **[Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra)** | 符号与混合执行 | 一键符号化 `argv` / 函数参数 / 寄存器 / 内存、Find/Avoid 路径引导，基于 `angr` + `Triton` 双后端与 Z3 交互式求解约束 | [GitHub](https://github.com/overkazaf/Ponce4Ghidra) · [文档站](https://overkazaf.github.io/Ponce4Ghidra/) |

---

## 开源协议

本项目基于 **Apache License 2.0** 开源（详见 [`Module.manifest`](./Module.manifest) 与 [`pyproject.toml`](./pyproject.toml)）。
