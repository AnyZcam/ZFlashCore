"""Exercise the opt-in CARD_PULL completion record on RAM-backed USB and card fixtures."""
import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--pull-service-trial", action="store_true")
args = parser.parse_args()
with tempfile.TemporaryDirectory(prefix="sapp-pull-perf-test-") as scratch:
    payload = Path(scratch) / "payload"
    (payload.parent / "host").symlink_to(root / "host", target_is_directory=True)
    shutil.copytree(root / "payload", payload,
                    ignore=shutil.ignore_patterns("build", "build-*", "evidence", "__pycache__"))
    subprocess.run(["git", "apply", "--whitespace=error", root / "scripts/profiles/pull-perf.patch"],
                   cwd=payload, check=True)
    if args.pull_service_trial:
        subprocess.run(["git", "apply", "--whitespace=error", root / "scripts/profiles/pull-service-trial.patch"],
                       cwd=payload, check=True)
        cadence = payload.parent / "pull-service-cadence"
        subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                        "-DPAYLOAD_MODEL_ZR", "-DPAYLOAD_MILESTONE_N", "-DPAYLOAD_SAP1=1",
                        "-DPAYLOAD_DEV_EXTRACT=1", "-DUSB_SHELL", "-DNVME_HOST_TEST", "-DNVME_POLL_CAP=1024",
                        "-include", "shell_ffconf.h", "-I.", "-Ifatfs", "tests/pull_service_cadence.c",
                        "nvme_c.c", "-o", cadence], cwd=payload, check=True)
        subprocess.run([cadence], check=True)
    subprocess.run(["sh", "usb/test_shell.sh", "--sap1-dev-tests"], cwd=payload, check=True)
