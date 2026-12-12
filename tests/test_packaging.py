"""Check package identities and source boundaries before invoking Windows tooling."""
import importlib.util
import struct
import sys
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("package_release", Path(__file__).resolve().parents[1] / "scripts/package_release.py")
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_candidate


def minimal_pe(imported):
    """A one-section PE32+ image whose import table names the given DLLs."""
    names = b"".join(name.encode() + b"\0" for name in imported)
    descriptors = 20 * (len(imported) + 1)
    section = bytearray(descriptors) + names
    offset = descriptors
    for index, name in enumerate(imported):
        struct.pack_into("<I", section, 20 * index + 12, 0x1000 + offset)
        offset += len(name) + 1
    header = bytearray(0x200)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 60, 64)
    header[64:68] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, 68, 0x8664, 1, 0, 0, 0, 240, 0x22)
    struct.pack_into("<H", header, 88, 0x20B)
    struct.pack_into("<I", header, 88 + 108, 16)
    struct.pack_into("<II", header, 88 + 112 + 8, 0x1000, descriptors)
    struct.pack_into("<8sIIII", header, 88 + 240, b".idata", len(section), 0x1000, len(section), 0x200)
    return bytes(header) + bytes(section)


class PackagingChecks(unittest.TestCase):
    def test_store_manifest_uses_supplied_identity_and_full_trust_entry_point(self):
        identity = {"name": "Example.Snipsera", "publisher": "CN=example", "publisher_display_name": "Personal & Publisher"}
        manifest = PACKAGE.package_manifest(identity, "1.0.0.0")
        self.assertEqual(manifest.find(f"{{{PACKAGE.FOUNDATION}}}Identity").attrib["Publisher"], "CN=example")
        self.assertEqual(manifest.find(f"{{{PACKAGE.FOUNDATION}}}Applications/{{{PACKAGE.FOUNDATION}}}Application").attrib["Executable"], "Snipsera.exe")
        self.assertEqual(manifest.find(f"{{{PACKAGE.FOUNDATION}}}Properties/{{{PACKAGE.FOUNDATION}}}PublisherDisplayName").text, "Personal & Publisher")

    def test_invalid_or_placeholder_identities_are_rejected(self):
        for identity in ({}, {"name": "REPLACE_FROM_PARTNER_CENTER", "publisher": "CN=example", "publisher_display_name": "Example"}, {"name": "../escape", "publisher": "CN=example", "publisher_display_name": "Example"}):
            with self.subTest(identity=identity), self.assertRaises(ValueError): PACKAGE.package_manifest(identity, "1.0.0.0")

    def test_store_package_declares_native_recorder_runtime(self):
        identity = {"name": "Example.Snipsera", "publisher": "CN=example", "publisher_display_name": "Example"}
        manifest = PACKAGE.package_manifest(identity, "1.0.0.0")
        dependency = manifest.find(f"{{{PACKAGE.FOUNDATION}}}Dependencies/{{{PACKAGE.FOUNDATION}}}PackageDependency")
        self.assertIsNotNone(dependency, "A clean Store installation must receive the native C++ runtime")
        self.assertEqual(dependency.attrib, {"Name": "Microsoft.VCLibs.140.00.UWPDesktop", "MinVersion": "14.0.33321.0", "Publisher": "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"})

    def test_store_startup_task_is_opt_in_and_launches_quietly(self):
        manifest = PACKAGE.package_manifest({"name": "Example.Snipsera", "publisher": "CN=example", "publisher_display_name": "Example"}, "1.0.5.0")
        desktop = "http://schemas.microsoft.com/appx/manifest/desktop/windows10"
        extension = manifest.find(f".//{{{desktop}}}Extension")
        self.assertIsNotNone(extension)
        self.assertEqual(extension.attrib["Category"], "windows.startupTask")
        self.assertEqual(extension.attrib["Executable"], "Snipsera.exe")
        self.assertEqual(extension.attrib["{http://schemas.microsoft.com/appx/manifest/uap/windows10/10}Parameters"], "--startup")
        self.assertEqual(extension.find(f"{{{desktop}}}StartupTask").attrib, {"TaskId": "SnipseraStartup", "Enabled": "false", "DisplayName": "Snipsera"})

    def test_store_version_rules_are_enforced(self):
        identity = {"name": "Example.Snipsera", "publisher": "CN=example", "publisher_display_name": "Example"}
        for version in ("0.7.0.0", "1.0.0.1", "1.0.0-preview.1", "1.65536.0.0"):
            with self.subTest(version=version), self.assertRaises(ValueError): PACKAGE.package_manifest(identity, version)

    def test_github_payload_carries_the_recorder_cpp_runtime(self):
        self.assertEqual(PACKAGE.CPP_RUNTIME, ("concrt140.dll", "msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll"))
        self.assertNotIn("InitializeSetup", (PACKAGE.ROOT / "packaging/Snipsera.iss").read_text(encoding="utf-8"), "Setup must not stop on a prerequisite check")

    def test_import_reader_finds_cpp_runtime_imports(self):
        imports = verify_candidate.pe_imports(minimal_pe(["KERNEL32.dll", "VCRUNTIME140.dll", "MSVCP140.dll"]))
        self.assertEqual(imports, {"kernel32.dll", "vcruntime140.dll", "msvcp140.dll"})
        self.assertEqual({name for name in imports if verify_candidate.CPP_RUNTIME_IMPORT.fullmatch(name)}, {"vcruntime140.dll", "msvcp140.dll"})
        self.assertIsNone(verify_candidate.CPP_RUNTIME_IMPORT.fullmatch("vcruntime140_cor3.dll"))
        self.assertEqual(verify_candidate.pe_imports(b"not a program"), set())

    def test_source_package_includes_build_assets_and_excludes_private_work(self):
        paths = {p.relative_to(PACKAGE.ROOT).as_posix() for p in PACKAGE.source_files()}
        self.assertTrue({"packaging/Snipsera.iss", "packaging/AppxManifest.xml", "packaging/store-identity.json", "scripts/package_release.py", "src/Framelet/Assets/Snipsera.ico", "LICENSE", "THIRD-PARTY.md", "docs/licenses/Windows-SDK-License.rtf", "docs/licenses/CsWinRT-MIT.txt"}.issubset(paths))
        self.assertFalse(any(part in {".tools", ".git", "bin", "obj", "design"} for name in paths for part in Path(name).parts))
        self.assertFalse(any(name.startswith("verification/") and name != "verification/verify_packages.py" for name in paths))


if __name__ == "__main__": unittest.main()
