"""Run the ZR EG scratch trial with each build-time NOR programming profile on RAM media."""
from pathlib import Path
import argparse
import shutil
import subprocess
import sys
import tempfile

from build import EG_PROGRAM_BYTES, ROOT, stage_eg_perf

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--sequence-fixture", type=Path, help="directory containing the independent flash-seq run.sh")
args=parser.parse_args()
for mode in EG_PROGRAM_BYTES:
    with tempfile.TemporaryDirectory(prefix="sapp-eg-" + mode + "-") as scratch:
        payload = Path(scratch) / "payload"
        (payload.parent / "host").symlink_to(ROOT / "host", target_is_directory=True)
        shutil.copytree(ROOT / "payload", payload,
                        ignore=shutil.ignore_patterns("build", "build-*", "evidence", "__pycache__"))
        stage_eg_perf(payload, mode)
        print("EG profile", mode, flush=True)
        subprocess.run([sys.executable, "-m", "unittest", "-v", "test_flash_trial"],
                       cwd=payload / "tests", check=True)
        if args.sequence_fixture:
            subprocess.run(["sh", args.sequence_fixture.resolve() / "run.sh", "--no-mutants", "--no-pkg",
                            payload / "tests/flash_seq_fixture.c"], check=True)
