#!/usr/bin/env python3
"""Package a flat Multiboot2 kernel with the locally installed GRUB platforms."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--grub-mkrescue", default="grub-mkrescue")
    parser.add_argument("--grub-file", default="grub-file")
    args = parser.parse_args()
    manifest_path = args.output.with_suffix(".json")
    if args.output == manifest_path:
        parser.error("the ISO and its .json manifest require distinct output paths")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".kernel-iso-", dir=args.output.parent) as directory:
        work = Path(directory)
        root = work / "root"
        boot = root / "boot"
        (boot / "grub").mkdir(parents=True)
        kernel = boot / "kernel.bin"
        shutil.copyfile(args.kernel, kernel)
        subprocess.run([args.grub_file, "--is-x86-multiboot2", str(kernel)], check=True)
        (boot / "grub/grub.cfg").write_text(
            "set timeout=0\nset default=0\n"
            "serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1\n"
            "terminal_output console serial\n"
            "menuentry 'Rust kernel (experimental hardware port)' {\n"
            "    multiboot2 /boot/kernel.bin\n    boot\n}\n",
            encoding="ascii",
        )
        image = work / "image.iso"
        subprocess.run([args.grub_mkrescue, "-o", str(image), str(root)], check=True)
        manifest = {
            "status": "experimental; not approved for public production",
            "boot_protocol": "Multiboot2",
            "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
            "image_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
            "firmware_support": "depends on installed GRUB platform modules; see build output",
        }
        staged_manifest = work / "manifest.json"
        staged_manifest.write_text(json.dumps(manifest, indent=2) + "\n")

        # Serialize publishers. An interruption between renames should leave a
        # missing manifest rather than an old manifest beside the new image.
        parent_fd = os.open(args.output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(parent_fd, fcntl.LOCK_EX)
            manifest_path.unlink(missing_ok=True)
            image.replace(args.output)
            staged_manifest.replace(manifest_path)
        finally:
            os.close(parent_fd)
    print(f"Created {args.output}; manifest: {manifest_path}")


if __name__ == "__main__":
    main()
