#!/usr/bin/env python3
"""Build the kernel and publish the service ELFs embedded by that Cargo build."""

import json
from pathlib import Path
import shutil
import subprocess
import sys


def main() -> None:
    destination = Path(sys.argv[1])
    command = [*sys.argv[2:], "--message-format=json-render-diagnostics"]
    result = subprocess.run(command, stdout=subprocess.PIPE, text=True)
    if result.returncode:
        raise SystemExit(result.returncode)

    outputs = {}
    kernel = None
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event["reason"] == "build-script-executed":
            outputs[event["package_id"]] = Path(event["out_dir"])
        elif event["reason"] == "compiler-artifact" and event["executable"]:
            if event["target"]["name"] == "kernel":
                kernel = event

    if kernel is None or kernel["package_id"] not in outputs:
        raise SystemExit("Cargo did not report the kernel executable and its build-script output")

    source = outputs[kernel["package_id"]]
    profile = Path(kernel["executable"]).parent
    destination.mkdir(parents=True, exist_ok=True)
    for name in ("webserver.elf", "netd.elf", "nic-driver.elf"):
        shutil.copy2(source / name, profile / name)
        shutil.copy2(source / name, destination / name)


if __name__ == "__main__":
    main()
