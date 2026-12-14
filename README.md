# entropy-lens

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
