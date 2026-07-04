#!/usr/bin/env python3
from __future__ import annotations

import shutil
from pathlib import Path

import ci_gate_benchmark


PAPER = Path(__file__).resolve().parents[1]
OUT = PAPER / "results" / "full_campaign"
DATA_OUT = PAPER / "results" / "full_campaign_data"


def copy_tree_files(src_dir: Path, dst_dir: Path, pattern: str) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for src in sorted(src_dir.glob(pattern)):
        dst = dst_dir / src.name
        if src.resolve() != dst.resolve():
            shutil.copyfile(src, dst)


def main() -> None:
    ci_gate_benchmark.main()

    OUT.mkdir(parents=True, exist_ok=True)
    DATA_OUT.mkdir(parents=True, exist_ok=True)
    copy_tree_files(ci_gate_benchmark.RESULTS_DIR, OUT, "*.csv")
    summary_src = ci_gate_benchmark.RESULTS_DIR / "summary.json"
    summary_dst = OUT / "summary.json"
    if summary_src.resolve() != summary_dst.resolve():
        shutil.copyfile(summary_src, summary_dst)
    copy_tree_files(ci_gate_benchmark.DATA_DIR, DATA_OUT, "*.csv")

    print(f"wrote full campaign results to {OUT}")


if __name__ == "__main__":
    main()
