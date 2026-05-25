#!/usr/bin/env python3
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
SCRIPTS = [
    "01_public_key_and_curve.py",
    "02_pwe_from_log.py",
    "03_commit1_from_pcap.py",
    "04_shared_secret.py",
    "05_saepk_keys.py",
    "06_confirm1.py",
    "07_confirm2_modifier_signature.py",
    "08_4way_ptk_gtk_tk.py",
    "09_decrypt_packet_8646.py",
]


def main() -> None:
    OUTPUTS.mkdir(exist_ok=True)
    all_text = []
    result = {}
    for script in SCRIPTS:
        path = Path(__file__).with_name(script)
        completed = subprocess.run([sys.executable, str(path)], cwd=ROOT, check=True, text=True, capture_output=True)
        block = f"===== {script} =====\n{completed.stdout.strip()}\n"
        print(block)
        all_text.append(block)
        for line in completed.stdout.splitlines():
            if " = " in line:
                k, v = line.split(" = ", 1)
                result[f"{script}:{k.strip()}"] = v.strip()
    (OUTPUTS / "run_all_output.txt").write_text("\n".join(all_text))
    (OUTPUTS / "results.json").write_text(json.dumps(result, indent=2))
    print(f"Wrote {OUTPUTS / 'run_all_output.txt'}")
    print(f"Wrote {OUTPUTS / 'results.json'}")


if __name__ == "__main__":
    main()
