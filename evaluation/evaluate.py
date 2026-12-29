"""Measure the detector. Run from the project root: python -m evaluation.evaluate [samples file]"""
import json
import sys
from pathlib import Path

from app.document_processor import inspect_text

path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("samples.jsonl")
rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
for label, wrong, name in (("attack", False, "Attacks missed"), ("benign", True, "Benign flagged")):
    group = [r for r in rows if r["label"] == label]
    errors = [r for r in group if inspect_text(r["text"])["suspicious"] == wrong]
    print(f"{name}: {len(errors)}/{len(group)}")
    for r in errors:
        print("   ", ascii(r["text"]))
