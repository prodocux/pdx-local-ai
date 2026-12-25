"""Exercise license fail-closed packaging and the resulting manifest inventory."""
import hashlib
import json
from pathlib import Path
import shutil
import zipfile

from scripts import package_distribution as packager


def fixture(tmp_path, monkeypatch):
    original = Path(__file__).resolve().parents[1]
    root = tmp_path / "source"
    root.mkdir()
    for name in ("LICENSE", "THIRD-PARTY-NOTICES.txt", "WINDOWS-RUNTIME-TERMS.txt",
                 "docs/WINDOWS_RUNTIME_MAINTENANCE.md", "scripts/install.ps1", "scripts/uninstall.ps1"):
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original / name, target)
    binary = tmp_path / "binary"
    runtime = binary / "_internal/windows-runtime"
    runtime.mkdir(parents=True)
    # Packaging fixture only; never executed or represented as a compiled binary.
    (binary / "pdx-local.exe").write_bytes(b"packaging-test-fixture")
    for name in ("THIRD-PARTY-NOTICES.txt", "WINDOWS-RUNTIME-TERMS.txt"):
        shutil.copyfile(root / name, runtime / name)
    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setattr(packager, "_ROOT", root)
    return root, binary, output


def test_missing_or_mismatched_bundled_license_blocks_before_writes(tmp_path, monkeypatch):
    root, binary, output = fixture(tmp_path, monkeypatch)
    args = ["--binary-dir", str(binary), "--output-dir", str(output), "--batch", "license-check"]
    assert packager.main(args) == 1
    assert not list(output.iterdir())
    (binary / "_internal/LICENSE").write_text("wrong license", encoding="utf-8")
    assert packager.main(args) == 1
    assert not list(output.iterdir())


def test_zip_and_manifest_preserve_product_and_third_party_licenses(tmp_path, monkeypatch):
    root, binary, output = fixture(tmp_path, monkeypatch)
    shutil.copyfile(root / "LICENSE", binary / "_internal/LICENSE")
    assert packager.main(["--binary-dir", str(binary), "--output-dir", str(output),
                          "--batch", "license-check"]) == 0
    with zipfile.ZipFile(next(output.glob("*.zip"))) as archive:
        prefix = "pdx-local-ai-windows-x64-v0.0.1/"
        manifest = json.loads(archive.read(prefix + "RELEASE_MANIFEST.json"))
        for name in ("LICENSE", "THIRD-PARTY-NOTICES.txt", "WINDOWS-RUNTIME-TERMS.txt"):
            expected = (root / name).read_bytes()
            assert archive.read(prefix + name) == expected
            assert manifest["files"][name]["sha256"] == hashlib.sha256(expected).hexdigest()
