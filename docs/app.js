(function () {
  'use strict';

  var STORAGE_THEME_KEY = 'vulnhunter4ghidra-theme';
  var STORAGE_LANG_KEY = 'vulnhunter4ghidra-lang';

  var TRANSLATIONS = {
    en: {
      'suite.bar': 'overkazaf · Ghidra Security Suite',
      'nav.architecture': 'Architecture',
      'nav.capabilities': 'Capabilities',
      'nav.cwe': 'CWE Matrix',
      'nav.quickstart': 'Quick Start',
      'nav.benchmarks': 'Benchmarks',
      'nav.suite': 'Ghidra Suite',

      'hero.eyebrow': 'Ghidra 11.x Workbench · Headless SARIF 2.1.0 & Docker CI Scanner',
      'hero.subtitle':
        'Hybrid High P-Code SSA & angr VEX/Z3 vulnerability detection and taint analysis workbench for native binaries (ELF, PE, Mach-O, Android JNI .so, and stripped firmware) — interactively in Ghidra or headlessly in DevSecOps CI/CD gates.',
      'hero.cta.quickstart': 'Quick Start & CLI',
      'hero.cta.arch': 'Explore Architecture',
      'hero.cta.github': 'View on GitHub',
      'hero.install.label': 'Quick Install & SARIF Scan',
      'hero.card.title': 'Verified 7-CWE Benchmark Telemetry',
      'hero.kpi.f1': 'Precision, Recall & F1 across 7 CWE classes at both -O0 & -O2',
      'hero.kpi.ir': 'Ghidra HighFunction SSA + Python angr VEX [HYBRID] fusion',
      'hero.kpi.arch': 'x86_64, ARM64, MIPS, PPC, RISC-V & offline SLEIGH MCUs',
      'hero.kpi.tests': 'Unit, authenticated stdio IPC, Z3, SARIF & compiled binary tests',

      'code.copy': 'Copy',
      'code.copied': 'Copied!',

      'arch.kicker': 'Hybrid Dual-Engine Topology',
      'arch.title': 'Architecture & 5-Stage Analysis Pipeline',
      'arch.lead':
        'Two cooperating analysis runtimes connected over an isolated, 128-bit session-token-authenticated stdio JSON-line pipe — eliminating TCP port collisions, socket exposure, and PIE base mismatches.',
      'pipe.s1.t': 'Align & Normalize',
      'pipe.s1.d': 'Sync Ghidra PIE imageBase to angr, resolve Mach-O/PLT thunks, strip *_chk wrappers, and load .toml rule packs.',
      'pipe.s2.t': 'Dual-IR Extraction',
      'pipe.s2.d': 'Decompile functions to HighFunction SSA in Java while building single-pass cached CFGFast + VEX IRSBs in Python.',
      'pipe.s3.t': 'Taint & Lifecycle',
      'pipe.s3.d': 'Propagate register/stack/interproc taint, suppress .rodata constants, and step UAF/Double-Free/NULL state machines.',
      'pipe.s4.t': 'Z3 & Hybrid Fusion',
      'pipe.s4.d': 'Prune dead unsat paths with bounded Z3 symbolic execution and boost findings confirmed by both SSA and VEX.',
      'pipe.s5.t': 'Triage & CI Gate',
      'pipe.s5.d': 'Highlight 3-color slices in Ghidra, save .gpr Bookmarks, or emit SARIF 2.1.0 gated against --baseline fingerprints.',

      'cap.kicker': 'Technical Differentiators',
      'cap.title': 'Six Core Security Engineering Capabilities',
      'cap.lead':
        'Purpose-built to eliminate CFG-only false-positive floods, PIE address skew, -O2 tail-call blindness, and legacy alert fatigue.',
      'cap.c1.t': 'Dual-Engine Cross-Verification',
      'cap.c1.d': "Combines Ghidra's type-rich HighFunction SSA with angr VEX + Z3. Even on raw MCU ROM dumps without ELF/PE headers or offline hosts, P-Code SSA Only mode works out of the box.",
      'cap.c2.t': 'Unified Stack-Frame & Constant Filter',
      'cap.c2.d': 'Unifies rsp/rbp frame coordinates across compiler prologues, propagates taint through snprintf/atoi/strdup, and suppresses hardcoded .rodata format/command literals.',
      'cap.c3.t': 'Stateful Pointer & Arithmetic Machines',
      'cap.c3.d': 'Replaces naive free() regexes with state machines: recognizes p = NULL and reallocation sanitization, branch-guarded NULL checks, and interprocedural integer overflows.',
      'cap.c4.t': 'Release-Build (-O2 / -Os) Resilience',
      'cap.c4.d': 'Production compilers turn terminal sink calls and wrappers into jmp/b tail-calls. Both ProgramScanner and iter_function_invocations model jumpouts as first-class call edges.',
      'cap.c5.t': 'Bounded Z3 Feasibility Verifier',
      'cap.c5.d': 'Hooks external PLT and Mach-O stubs with symbolic summaries and explores bounded paths via Z3 to mark verified: true findings while pruning contradictory dead branches.',
      'cap.c6.t': 'Differential CI Gate & Rule Packs',
      'cap.c6.d': 'Emits OASIS SARIF 2.1.0 with step-by-step codeFlows for GitHub Security & DefectDojo. Use --baseline prev.sarif --fail-on high to block only newly introduced regressions.',

      'cwe.kicker': 'Detection Coverage',
      'cwe.title': 'Supported CWE Classes & Tool Comparison',
      'cwe.lead': 'Seven semantic detectors spanning injection, buffer corruption, pointer lifecycle, and arithmetic overflow bugs.',
      'cwe.col.type': 'Vulnerability Class',
      'cwe.col.sev': 'Severity',
      'cwe.col.mech': 'Detection Mechanism',
      'cwe.r78.t': 'OS Command Injection',
      'cwe.r78.d': 'Tainted non-constant command reaching system, popen, exec*, WinExec, CreateProcessA',
      'cwe.r120.t': 'Buffer Overflow',
      'cwe.r120.d': 'Tainted copy/input or oversized write into stack/heap buffer (strcpy, memcpy, sprintf, fgets, recv, read)',
      'cwe.r134.t': 'Uncontrolled Format String',
      'cwe.r134.d': 'Tainted non-constant format argument in printf, sprintf, snprintf, fprintf, syslog',
      'cwe.r416.t': 'Use-After-Free (UAF)',
      'cwe.r416.d': 'Stateful SSA/VEX tracking of dereference or argument reuse after free without reassignment',
      'cwe.r415.t': 'Double Free',
      'cwe.r415.d': 'Stateful SSA/VEX detection of repeated free / cfree / HeapFree without intervening reassignment',
      'cwe.r190.t': 'Integer Overflow',
      'cwe.r190.d': 'Intra/interprocedural tainted arithmetic (Add/Mul/Shl) sizing malloc, calloc, realloc, memcpy',
      'cwe.r476.t': 'NULL Pointer Dereference',
      'cwe.r476.d': 'Allocator return (malloc/calloc/realloc) dereferenced or written before conditional NULL guard',

      'cmp.col.cap': 'Capability',
      'cmp.r1.c': 'Primary Target',
      'cmp.r1.vh': 'Native binaries (ELF, PE, Mach-O, JNI .so, firmware)',
      'cmp.r1.cw': 'Native binaries (headless batch)',
      'cmp.r1.as': 'Android APK (Java/Dalvik only)',
      'cmp.r2.c': 'Analysis Engine',
      'cmp.r2.vh': 'Hybrid Ghidra High P-Code SSA + angr VEX + Z3',
      'cmp.r2.cw': 'P-Code pattern heuristics',
      'cmp.r2.as': 'Soot / FlowDroid (Jimple IR)',
      'cmp.r3.c': 'False-Positive Suppression',
      'cmp.r3.vh': '.rodata constant filter, stack bounds, p=NULL & Z3 pruning',
      'cmp.r3.cw': 'Limited constant/bounds sensitivity',
      'cmp.r3.as': 'Sanitizer rule matching',
      'cmp.r4.c': 'Interactive Reverse UI',
      'cmp.r4.vh': 'Dockable Ghidra workbench, 3-color slice & .gpr Bookmarks',
      'cmp.r4.cw': 'CLI batch output only',
      'cmp.r4.as': 'CLI batch output only',
      'cmp.r5.c': 'DevSecOps CI/CD Gate',
      'cmp.r5.vh': 'SARIF 2.1.0 codeFlows + --baseline diff gate + Docker',
      'cmp.r5.cw': 'JSON / plain text',
      'cmp.r5.as': 'JSON / HTML report',

      'qs.kicker': 'Interactive & Headless Workflows',
      'qs.title': 'Quick Start, CLI & CI/CD Integration',
      'qs.lead': 'Build the Ghidra GUI extension, run standalone SARIF 2.1.0 scans from the terminal, or enforce zero-regression gates in GitHub Actions.',
      'qs.build.t': '1. Build Ghidra Extension & Python CLI',
      'qs.cli.t': '2. Standalone CLI, SARIF & Docker',
      'qs.wb.t': '3. Ghidra Workbench Workflow',
      'qs.wb.s1': '<strong>Enable Extension:</strong> Install <code>dist/*_VulnHunter4Ghidra.zip</code> via <em>File → Install Extensions...</em> and enable under <em>File → Configure → Analysis</em>.',
      'qs.wb.s2': '<strong>Select Engine Mode:</strong> Choose <code>Hybrid (P-Code + angr)</code>, <code>P-Code SSA Only</code> (offline/MCU), or <code>angr VEX Only</code>, toggle <em>Z3 Verify</em>, and click <em>Scan &amp; Analyze</em>.',
      'qs.wb.s3': '<strong>3-Color Slice &amp; Hop Tree:</strong> Click any finding to colorize <em>Source</em> (blue), <em>Path</em> (amber), and <em>Sink</em> (red) across Listing &amp; Decompiler.',
      'qs.wb.s4': '<strong>Persist Audit State:</strong> Right-click findings to mark <code>CONFIRMED</code> / <code>FALSE_POSITIVE</code> Bookmarks or export <code>.sarif</code> / <code>.json</code>.',
      'qs.ci.t': '4. GitHub Code Scanning Workflow',

      'bench.kicker': 'Empirical Validation',
      'bench.title': '7-CWE Multi-Optimization Benchmark Scorecard',
      'bench.lead': 'Continuously verified in CI via paired vulnerable (bad_*) and patched/sanitized (good_*) C binaries across CWE-78, CWE-120, CWE-134, CWE-190, CWE-415, CWE-416, and CWE-476.',
      'bench.col.opt': 'Compiler Optimization',

      'suite.kicker': 'End-to-End Binary Analysis Ecosystem',
      'suite.title': 'overkazaf Ghidra Security Suite',
      'suite.lead': 'Five interoperable Ghidra extensions spanning deobfuscation, type reconstruction, taint hunting, fuzz harness synthesis, and symbolic execution.',
      'suite.d810g': 'OLLVM/Tigress deflattening, 96 Z3-verified MBA rules, opaque predicate & BCF removal, string decryption & VM analysis.',
      'suite.structor': 'Pure-Java High P-Code SSA >4 KB struct, union, array & -fno-rtti stripped C++ vtable/hierarchy workbench.',
      'suite.vulnhunter': 'Hybrid High P-Code SSA + angr VEX/Z3 taint & CWE vulnerability scanner with SARIF 2.1.0 CI gates.',
      'suite.fuzzgen': '4-axis angr target scoring & automated AFL++ / libFuzzer C harness generator with Android NDK & JNI stubs.',
      'suite.ponce': 'Interactive symbolic & concolic execution (angr + Triton) with Z3 multi-solution constraint solving.',

      'footer.text': 'VulnHunter4Ghidra v2.0.0 · Apache License 2.0 · Hybrid Ghidra SSA & angr VEX/Z3'
    },
    zh: {
      'suite.bar': 'overkazaf · Ghidra 安全工具矩阵',
      'nav.architecture': '架构流水线',
      'nav.capabilities': '核心特性',
      'nav.cwe': 'CWE 矩阵',
      'nav.quickstart': '快速开始',
      'nav.benchmarks': '基准评测',
      'nav.suite': '安全套件',

      'hero.eyebrow': 'Ghidra 11.x 交互工作台 · 无头 SARIF 2.1.0 与 Docker CI 扫描器',
      'hero.subtitle':
        '融合 Ghidra High P-Code SSA 与 angr VEX/Z3 的原生二进制漏洞挖掘与污点分析工作台，全面支持 ELF、PE、Mach-O、Android JNI .so 与裸机固件的交互式审计及 DevSecOps 增量门禁。',
      'hero.cta.quickstart': '快速开始与 CLI',
      'hero.cta.arch': '查看架构设计',
      'hero.cta.github': '访问 GitHub',
      'hero.install.label': '一键安装与 SARIF 扫描',
      'hero.card.title': '7 类 CWE 基准评测实测指标',
      'hero.kpi.f1': '在 -O0 与 -O2 双优化等级下 7 类 CWE 准确率与召回率均达 100%',
      'hero.kpi.ir': 'Ghidra HighFunction SSA + Python angr VEX 双引擎交叉印证',
      'hero.kpi.arch': '支持 x86_64、ARM64、MIPS、PPC、RISC-V 及离线 SLEIGH 固件',
      'hero.kpi.tests': '覆盖单测、Token 鉴权 stdio 管道、Z3、SARIF 与编译二进制测试',

      'code.copy': '复制',
      'code.copied': '已复制！',

      'arch.kicker': '双引擎混合系统拓扑',
      'arch.title': '系统架构与 5 阶段分析流水线',
      'arch.lead':
        'Java 与 Python 双分析运行时通过带 128 位一次性会话 Token 鉴权的独立 stdio JSON-Line 管道协同工作，彻底消除多窗口端口冲突、本地套接字暴露与 PIE 基址偏差。',
      'pipe.s1.t': '基址对齐与符号归一化',
      'pipe.s1.d': '自动同步 Ghidra PIE imageBase 至 angr，解析 Mach-O/PLT 跳板，剥离 *_chk 包装并加载 .toml 规则包。',
      'pipe.s2.t': '双 IR 并行提取',
      'pipe.s2.d': 'Java 端提取反编译器 HighFunction SSA，Python 端单次构建缓存 CFGFast 与 VEX IRSB 基本块。',
      'pipe.s3.t': '污点追踪与生命周期',
      'pipe.s3.d': '跨寄存器/统一栈帧/跨过程传播污点，过滤 .rodata 常量，驱动 UAF/双重释放/空指针状态机。',
      'pipe.s4.t': 'Z3 剪枝与混合融合',
      'pipe.s4.d': '利用有界 Z3 符号执行剔除互斥死分支，并对 SSA 与 VEX 共同命中的漏洞赋予 [HYBRID] 高置信度。',
      'pipe.s5.t': '交互审计与增量门禁',
      'pipe.s5.d': '在 Ghidra 中三色联动高亮路径并保存 .gpr 书签，或输出经 --baseline 指纹过滤的 SARIF 2.1.0 报告。',

      'cap.kicker': '核心技术优势',
      'cap.title': '六大二进制安全工程特性',
      'cap.lead':
        '专为解决传统二进制静态扫描器“纯 CFG 误报泛滥、PIE 地址错位、-O2 尾调用漏报与存量告警疲劳”而设计。',
      'cap.c1.t': '双引擎交叉验证与纯离线降级',
      'cap.c1.d': '融合富含类型信息的 Ghidra HighFunction SSA 与 angr VEX + Z3；在无文件头的单片机裸 ROM 或无 Python 主机上可直接切换 P-Code SSA Only 离线运行。',
      'cap.c2.t': '统一栈帧坐标与常量误报过滤',
      'cap.c2.d': '自动统一 rsp/rbp 栈槽偏移，穿透 snprintf/atoi/strdup 追踪数据流，并自动抑制硬编码在 .rodata 段的常量格式串与命令字面量。',
      'cap.c3.t': '有状态指针生命周期与算术状态机',
      'cap.c3.d': '摒弃简陋的 free() 正则匹配：精准识别 p = NULL 与重分配消解（正常释放零误报）、分支判空保护以及流入内存分配的跨过程整数溢出。',
      'cap.c4.t': '发布级编译优化（-O2 / -Os）抗性',
      'cap.c4.d': '生产环境编译常将末尾 Sink 调用优化为 jmp/b 尾调用跳转；ProgramScanner 与 Python 引擎均将其建模为一等跨函数调用边。',
      'cap.c5.t': '有界 Z3 符号路径可行性验证',
      'cap.c5.d': '自动为外部 PLT 与 Mach-O 导入桩挂载符号摘要，通过有界 SimulationManager 验证约束可满足性（verified: true），剪除死分支假阳性。',
      'cap.c6.t': 'SARIF 2.1.0 增量基线门禁与规则扩展',
      'cap.c6.d': '原生导出带完整 codeFlows 的 OASIS SARIF 2.1.0；配合 --baseline prev.sarif --fail-on high 屏蔽历史技术债，仅阻断新增高危漏洞。',

      'cwe.kicker': '漏洞检测覆盖',
      'cwe.title': '支持的 7 类 CWE 漏洞与同类工具对比',
      'cwe.lead': '内置七大语义级漏洞检测器，全面覆盖命令/格式串注入、内存越界、指针生命周期与整数算术溢出。',
      'cwe.col.type': '漏洞类型',
      'cwe.col.sev': '默认级别',
      'cwe.col.mech': '核心检测机制',
      'cwe.r78.t': 'OS 命令注入',
      'cwe.r78.d': '受污染且非常量的命令参数流入 system、popen、exec*、WinExec、CreateProcessA',
      'cwe.r120.t': '缓冲区溢出',
      'cwe.r120.d': '受污染拷贝源/长度或超界写入栈/堆缓冲区（strcpy、memcpy、sprintf、fgets、recv、read）',
      'cwe.r134.t': '不可控格式化字符串',
      'cwe.r134.d': '受污染且非常量的格式串实参流入 printf、sprintf、snprintf、fprintf、syslog',
      'cwe.r416.t': '释放后重用 (UAF)',
      'cwe.r416.d': 'SSA/VEX 状态机追踪 free 后未重新赋值的指针解引用或跨函数传参',
      'cwe.r415.t': '双重释放 (Double Free)',
      'cwe.r415.d': 'SSA/VEX 状态机检测同一指针无重赋值情况下的重复 free / cfree / HeapFree',
      'cwe.r190.t': '整数溢出',
      'cwe.r190.d': '过程内/跨过程受污染整数算术运算（Add/Mul/Shl）流入 malloc、calloc、realloc、memcpy 大小参数',
      'cwe.r476.t': '空指针解引用',
      'cwe.r476.d': '内存分配返回值（malloc/calloc/realloc）在条件判空保护前直接解引用或写入',

      'cmp.col.cap': '能力维度',
      'cmp.r1.c': '核心分析对象',
      'cmp.r1.vh': '原生二进制（ELF、PE、Mach-O、JNI .so、裸机固件）',
      'cmp.r1.cw': '原生二进制（无头批处理）',
      'cmp.r1.as': 'Android APK（仅 Java/Dalvik 层）',
      'cmp.r2.c': '底层分析引擎',
      'cmp.r2.vh': 'Ghidra High P-Code SSA + angr VEX + Z3 双引擎混合',
      'cmp.r2.cw': 'P-Code 启发式模式匹配',
      'cmp.r2.as': 'Soot / FlowDroid（Jimple IR）',
      'cmp.r3.c': '误报抑制能力',
      'cmp.r3.vh': '.rodata 常量过滤、栈槽区间边界、p=NULL 消解与 Z3 剪枝',
      'cmp.r3.cw': '常量与边界上下文有限，误报较高',
      'cmp.r3.as': '规则级 Sanitizer 匹配',
      'cmp.r4.c': '交互式逆向界面',
      'cmp.r4.vh': 'Ghidra 停靠工作台、三色路径联动高亮与 .gpr 审计书签',
      'cmp.r4.cw': '仅命令行批量输出',
      'cmp.r4.as': '仅命令行批量输出',
      'cmp.r5.c': 'DevSecOps 门禁集成',
      'cmp.r5.vh': 'SARIF 2.1.0 codeFlows + --baseline 增量门禁 + Docker',
      'cmp.r5.cw': 'JSON / 纯文本',
      'cmp.r5.as': 'JSON / HTML 报告',

      'qs.kicker': '交互式与无头自动化工作流',
      'qs.title': '快速开始、CLI 命令与 CI/CD 集成',
      'qs.lead': '一键构建 Ghidra GUI 扩展包、在终端直接输出 SARIF 2.1.0 报告，或在 GitHub Actions 中部署零新增回归门禁。',
      'qs.build.t': '1. 构建 Ghidra 扩展与安装 Python CLI',
      'qs.cli.t': '2. 独立 CLI、SARIF 导出与增量门禁',
      'qs.wb.t': '3. Ghidra 交互式工作台使用流程',
      'qs.wb.s1': '<strong>安装启用插件：</strong>通过 <em>File → Install Extensions...</em> 安装 <code>dist/*_VulnHunter4Ghidra.zip</code>，并在 <em>File → Configure → Analysis</em> 中启用。',
      'qs.wb.s2': '<strong>选择引擎模式：</strong>按需选择 <code>Hybrid (P-Code + angr)</code>、<code>P-Code SSA Only</code>（离线/固件）或 <code>angr VEX Only</code>，勾选 <em>Z3 Verify</em> 后点击 <em>Scan &amp; Analyze</em>。',
      'qs.wb.s3': '<strong>三色切片与逐跳追踪：</strong>点击任意告警即可在反汇编与反编译器中同步高亮 <em>Source</em>（蓝）、<em>Path</em>（琥珀黄）与 <em>Sink</em>（红）。',
      'qs.wb.s4': '<strong>持久化审计结论：</strong>右键告警标记 <code>CONFIRMED</code> / <code>FALSE_POSITIVE</code> 写入工程书签，或导出 <code>.sarif</code> / <code>.json</code>。',
      'qs.ci.t': '4. GitHub Code Scanning 流水线示例',

      'bench.kicker': '实证基准评测',
      'bench.title': '7 类 CWE 多编译优化等级评测成绩单',
      'bench.lead': '在 CI 中针对 CWE-78、120、134、190、415、416、476 成对编译漏洞函数（bad_*）与修复函数（good_*）持续验证。',
      'bench.col.opt': '编译优化等级',

      'suite.kicker': '端到端二进制安全分析生态',
      'suite.title': 'overkazaf Ghidra Security Suite',
      'suite.lead': '五款协同工作的 Ghidra 安全插件，覆盖“反混淆 → 类型重建 → 污点漏洞挖掘 → Fuzz 驱动合成 → 符号执行求解”完整工作流。',
      'suite.d810g': 'OLLVM/Tigress 控制流平坦化还原、96 条 Z3 验证 MBA 规则、不透明谓词与虚假控制流消除、字符串解密与 VM 分析。',
      'suite.structor': '纯 Java High P-Code SSA 跨过程超 4 KB 结构体、联合体、数组与 -fno-rtti 剥离 C++ 虚表/类层级恢复。',
      'suite.vulnhunter': '融合 High P-Code SSA 与 angr VEX/Z3 的二进制污点与 CWE 漏洞扫描工作台，支持 SARIF 2.1.0 门禁。',
      'suite.fuzzgen': '基于 angr 四维目标评分与 Ghidra 类型恢复，自动生成支持 Android NDK 与 JNI 桩的 AFL++ / libFuzzer 驱动。',
      'suite.ponce': '基于 angr + Triton 双后端与 Z3 的交互式符号与混合执行插件，一键符号化并求解路径约束。',

      'footer.text': 'VulnHunter4Ghidra v2.0.0 · Apache License 2.0 · Ghidra SSA 与 angr VEX/Z3 混合引擎'
    }
  };

  function getSaved(k, fb) {
    try { return window.localStorage.getItem(k) || fb; } catch (_) { return fb; }
  }
  function setSaved(k, v) {
    try { window.localStorage.setItem(k, v); } catch (_) {}
  }

  function applyTheme(theme) {
    var norm = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', norm);
    var btn = document.getElementById('theme-toggle');
    if (btn) {
      btn.textContent = norm === 'light' ? '☾ Dark' : '☀ Light';
    }
    setSaved(STORAGE_THEME_KEY, norm);
  }

  function applyLang(lang) {
    var norm = lang === 'zh' ? 'zh' : 'en';
    var dict = TRANSLATIONS[norm];
    document.documentElement.setAttribute('lang', norm === 'zh' ? 'zh-CN' : 'en');
    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) {
      var k = nodes[i].getAttribute('data-i18n');
      if (Object.prototype.hasOwnProperty.call(dict, k)) {
        nodes[i].textContent = dict[k];
      }
    }
    var htmlNodes = document.querySelectorAll('[data-i18n-html]');
    for (var j = 0; j < htmlNodes.length; j++) {
      var hk = htmlNodes[j].getAttribute('data-i18n-html');
      if (Object.prototype.hasOwnProperty.call(dict, hk)) {
        htmlNodes[j].innerHTML = dict[hk];
      }
    }
    var btn = document.getElementById('lang-toggle');
    if (btn) {
      btn.textContent = norm === 'zh' ? 'EN' : '中文';
    }
    setSaved(STORAGE_LANG_KEY, norm);
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        var ok = document.execCommand('copy');
        document.body.removeChild(ta);
        ok ? resolve() : reject(new Error('copy failed'));
      } catch (e) { reject(e); }
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    applyTheme(getSaved(STORAGE_THEME_KEY, 'dark'));
    var urlLang = null;
    try { urlLang = new URLSearchParams(window.location.search).get('lang'); } catch (_) {}
    applyLang((urlLang === 'zh' || urlLang === 'en') ? urlLang : getSaved(STORAGE_LANG_KEY, 'en'));

    var tBtn = document.getElementById('theme-toggle');
    if (tBtn) {
      tBtn.addEventListener('click', function () {
        applyTheme(document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light');
      });
    }
    var lBtn = document.getElementById('lang-toggle');
    if (lBtn) {
      lBtn.addEventListener('click', function () {
        applyLang(document.documentElement.getAttribute('lang') === 'zh-CN' ? 'en' : 'zh');
      });
    }

    var cBtns = document.querySelectorAll('.copy-btn[data-copy-target]');
    for (var i = 0; i < cBtns.length; i++) {
      (function (btn) {
        btn.addEventListener('click', function () {
          var target = document.getElementById(btn.getAttribute('data-copy-target'));
          if (!target) return;
          copyText((target.textContent || '').trim()).then(function () {
            var lang = document.documentElement.getAttribute('lang') === 'zh-CN' ? 'zh' : 'en';
            btn.classList.add('copied');
            btn.textContent = TRANSLATIONS[lang]['code.copied'];
            window.setTimeout(function () {
              btn.classList.remove('copied');
              var cur = document.documentElement.getAttribute('lang') === 'zh-CN' ? 'zh' : 'en';
              btn.textContent = TRANSLATIONS[cur]['code.copy'];
            }, 1600);
          }, function () {});
        });
      })(cBtns[i]);
    }
  });
})();
