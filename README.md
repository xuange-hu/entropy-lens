# entropy-lens
[![ci](https://github.com/xuange-hu/entropy-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/entropy-lens/actions/workflows/ci.yml)

**一眼看穿文件里的加密载荷 / 压缩块 / 高熵隐藏数据。**

零依赖。滑动窗口 Shannon 熵 → 可疑区间（带精确字节偏移）→ 自包含 HTML 热力图（鼠标悬停看每一格的熵值）。

## 安装

```bash
pip install "git+https://github.com/xuange-hu/entropy-lens.git"
entropy-lens --help  # 装完直接可用；不想装就用 python -m entropy_lens
```

## 3 步跑通

```bash
python -m entropy_lens demo --dir /tmp/demo          # 生成文本/随机/嵌入三份样本并分析
python -m entropy_lens analyze /tmp/demo/embedded.bin --format text
python -m entropy_lens analyze /tmp/demo/embedded.bin --format html --output report.html
```

真实输出（节选）：

```
entropy-lens: embedded.bin (2784 bytes, window=256)
high-entropy windows: 4/11
  suspicious [0x00000300..0x00000700] peak=8.000 bits/byte across 4 window(s)
note: 1 suspicious region(s): high entropy means encrypted/compressed payload or high-cardinality data, not proof of malice
```

## 为什么不一样

- **证据可复核**：每个可疑区间给出 `[起始偏移..结束偏移]` 与峰值 bits/byte，读者能自己算。
- **不妄断**：高熵≠恶意。notes 明确写"加密/压缩/高基数数据皆可能"，避免把压缩文件当木马。
- **可视化**：HTML 无 JS、无外链，离线打开；hover 每格显示 `offset / entropy / 分类`。

## 输出格式

`text`（默认） / `json`（结构化，含每个窗口） / `html`（自包含热力图）。三者共用同一个 `Report`，结论一致。

## 验证

```bash
PYTHONPATH=src python -m pytest -q
```

## 扩展方向

- 增加 gzip/zstd 魔数识别，把"压缩"与"加密"分开标注
- 支持 stdin 流式分析（大文件不落盘）
- 与 secgraph 打通：把高熵区间作为 evidence 节点送入证据图谱

## 同一支舰队

这九个工具共用一套写法：零依赖、确定性、每条结论都带能自己复核的位置（偏移 / 行号 / 指针）。
它们各管一件事，也可以串起来用——报告都是 JSON，喂给下一步不需要适配层。

- [entropy-lens](https://github.com/xuange-hu/entropy-lens) — 字节级香农熵 + HTML 热力图（就是本仓库）
- [jwt-forensics](https://github.com/xuange-hu/jwt-forensics) — JWT 结构取证
- [constant-time-audit](https://github.com/xuange-hu/constant-time-audit) — 时序侧信道候选点
- [canary-config-diff](https://github.com/xuange-hu/canary-config-diff) — 配置漂移只报改变行为的差异
- [blast-radius](https://github.com/xuange-hu/blast-radius) — 凭据泄露的可达范围
- [attest-chain](https://github.com/xuange-hu/attest-chain) — 声明与产物一致性
- [policy-ce-engine](https://github.com/xuange-hu/policy-ce-engine) — agent 工具调用的序列策略
- [prompt-inject-lint](https://github.com/xuange-hu/prompt-inject-lint) — prompt 注入模式静态检查
- [sbom-poison-diff](https://github.com/xuange-hu/sbom-poison-diff) — SBOM 投毒信号对比

要一次性把仓库里所有配置类问题扫成一份 SARIF（含跨引擎互证），用 [seclint](https://github.com/xuange-hu/seclint)。
