import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import make_iso


class IsoManifestTest(unittest.TestCase):
    def test_hashes_the_validated_kernel_when_the_input_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            kernel = Path(directory) / "kernel.bin"
            iso = Path(directory) / "kernel.iso"
            kernel.write_bytes(b"first build")
            validated = []

            def run(command, *, check):
                if command[0] == "grub-file":
                    validated.append(Path(command[-1]).read_bytes())
                    kernel.write_bytes(b"second build")
                else:
                    self.assertEqual(command[0], "grub-mkrescue")
                    staged = (Path(command[-1]) / "boot/kernel.bin").read_bytes()
                    self.assertEqual(validated, [staged])
                    Path(command[2]).write_bytes(b"image of " + staged)

            with patch.object(sys, "argv", ["make_iso", str(kernel), str(iso)]):
                with patch.object(make_iso.subprocess, "run", side_effect=run):
                    make_iso.main()
            manifest = json.loads(iso.with_suffix(".json").read_text())
            self.assertEqual(validated, [b"first build"])
            self.assertEqual(manifest["kernel_sha256"], hashlib.sha256(validated[0]).hexdigest())
            self.assertEqual(manifest["image_sha256"], hashlib.sha256(iso.read_bytes()).hexdigest())
