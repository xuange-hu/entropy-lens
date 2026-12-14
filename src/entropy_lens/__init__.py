"""entropy-lens: byte-level Shannon entropy lens with a self-contained HTML heatmap.

Zero dependencies. Every conclusion carries the byte offset and the raw entropy
value that produced it, so the reader can verify rather than trust.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field


@dataclass
class Window:
    offset: int
    entropy: float
    kind: str  # low | medium | high | critical

    def as_dict(self) -> dict:
        return {"offset": self.offset, "entropy": round(self.entropy, 4), "kind": self.kind}


@dataclass
class Range:
    start: int
    end: int
    peak: float
    windows: int

    def as_dict(self) -> dict:
        return {
            "start": self.start,
            "end": self.end,
            "peak": round(self.peak, 4),
            "windows": self.windows,
        }


@dataclass
class Report:
    path: str
    size: int
    window: int
    windows: list[Window] = field(default_factory=list)
    ranges: list[Range] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def high_count(self) -> int:
        return sum(1 for w in self.windows if w.kind in ("high", "critical"))

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "size": self.size,
            "window": self.window,
            "high_windows": self.high_count,
            "windows": [w.as_dict() for w in self.windows],
            "suspicious_ranges": [r.as_dict() for r in self.ranges],
            "notes": self.notes,
        }


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte over the byte value distribution."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    total = 0.0
    for c in counts:
        if c:
            p = c / n
            total -= p * math.log2(p)
    return total


def classify(entropy: float) -> str:
    if entropy < 4.0:
        return "low"
    if entropy < 6.5:
        return "medium"
    if entropy < 7.5:
        return "high"
    return "critical"


def analyze(data: bytes, *, path: str = "<bytes>", window: int = 256) -> Report:
    """Slide a window over *data* and classify each window by entropy."""
    if window < 16:
        raise ValueError("window must be >= 16")
    if not data:
        return Report(path=path, size=0, window=window, notes=["empty input"])

    report = Report(path=path, size=len(data), window=window)
    for offset in range(0, len(data), window):
        chunk = data[offset : offset + window]
        entropy = shannon_entropy(chunk)
        report.windows.append(Window(offset=offset, entropy=entropy, kind=classify(entropy)))

    # Merge consecutive high/critical windows into suspicious ranges.
    current: list[Window] = []

    def flush() -> None:
        if not current:
            return
        peak = max(w.entropy for w in current)
        end = current[-1].offset + len(data[current[-1].offset : current[-1].offset + window])
        report.ranges.append(
            Range(start=current[0].offset, end=min(end, len(data)), peak=peak, windows=len(current))
        )
        current.clear()

    for w in report.windows:
        if w.kind in ("high", "critical"):
            current.append(w)
        else:
            flush()
    flush()

    if not report.ranges:
        report.notes.append("no high-entropy region: data looks structured or compressed-free")
    else:
        report.notes.append(
            f"{len(report.ranges)} suspicious region(s): high entropy means encrypted/compressed "
            "payload or high-cardinality data, not proof of malice"
        )
    return report


__all__ = ["Window", "Range", "Report", "shannon_entropy", "classify", "analyze"]
