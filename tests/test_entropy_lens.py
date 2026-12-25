import json
import subprocess
import sys

from entropy_lens import analyze, classify, shannon_entropy


def test_entropy_extremes():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"A" * 100) == 0.0
    assert 7.9 < shannon_entropy(bytes(range(256))) < 8.01


def test_classify_bands():
    assert classify(1.0) == "low"
    assert classify(5.0) == "medium"
    assert classify(7.0) == "high"
    assert classify(7.9) == "critical"


def test_text_is_not_flagged():
    report = analyze(b"the quick brown fox\n" * 50, path="text.bin")
    assert report.high_count == 0
    assert report.ranges == []
    assert any("no high-entropy" in n for n in report.notes)


def test_random_payload_is_flagged_with_exact_offset():
    data = b"A" * 256 + bytes((i * 97 + 13) % 256 for i in range(512))
    report = analyze(data, path="mixed.bin", window=256)
    assert len(report.ranges) == 1
    assert report.ranges[0].start == 256
    assert report.ranges[0].peak >= 6.5
    assert report.ranges[0].end == 768
    assert report.windows[1].offset == 256
    assert report.windows[1].kind in ("high", "critical")


def test_json_and_text_agree():
    data = b"peace" * 200 + bytes(range(256)) * 2
    report = analyze(data, path="x.bin", window=128)
    as_json = report.as_dict()
    assert as_json["path"] == "x.bin"
    assert as_json["high_windows"] == report.high_count == sum(
        1 for w in as_json["windows"] if w["kind"] in ("high", "critical")
    )
    assert len(as_json["suspicious_ranges"]) == len(report.ranges)


def test_window_too_small_rejected():
    try:
        analyze(b"abc", window=4)
    except ValueError:
        pass
    else:
        raise AssertionError("window<16 must be rejected")


def test_cli_demo_end_to_end(tmp_path):
    out = tmp_path / "demo"
    cp = subprocess.run(
        [sys.executable, "-m", "entropy_lens", "demo", "--dir", str(out), "--format", "json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert cp.returncode == 0, cp.stderr
    assert "text.bin" in cp.stdout and "random.bin" in cp.stdout
    assert (out / "text.bin").exists()

    cp2 = subprocess.run(
        [sys.executable, "-m", "entropy_lens", "analyze", str(out / "embedded.bin"),
         "--format", "html", "--output", str(tmp_path / "r.html")],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert cp2.returncode == 0, cp2.stderr
    body = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "<!doctype html>" in body and "Suspicious regions" in body


def test_json_shape_stable():
    report = analyze(bytes(range(256)) * 4, path="r.bin", window=256)
    d = json.loads(json.dumps(report.as_dict()))
    assert set(d) >= {"path", "size", "window", "high_windows", "windows",
                      "suspicious_ranges", "notes"}

def test_missing_or_invalid_input_exits_two(tmp_path):
    from entropy_lens.__main__ import main
    assert main(['analyze', str(tmp_path / 'missing-input')]) == 2
