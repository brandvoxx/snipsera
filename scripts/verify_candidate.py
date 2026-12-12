"""Verify candidate archives, source parity, MSIX block hashes and optional signatures."""
import argparse
import base64
import hashlib
import json
import posixpath
import re
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import unquote
from package_release import CPP_RUNTIME, ROOT, source_files, store_images, run_makepri, validate_resource_dump

CPP_RUNTIME_IMPORT = re.compile(r"(?:vcruntime140(?:_1|_threads)?|msvcp140(?:_\w+)?|concrt140|vccorlib140|vcomp140|vcamp140|mfc140\w*)\.dll")


def require(condition, message):
    if not condition: raise ValueError(message)


def safe_names(bundle):
    require(bundle.testzip() is None, "ZIP CRC failure")
    names = [item.orig_filename for item in bundle.infolist()]
    require(len(names) == len({n.casefold() for n in names}), "Duplicate archive path")
    for name in names:
        path = PurePosixPath(name)
        require(not path.is_absolute() and ".." not in path.parts and ":" not in name and "\\" not in name and "\0" not in name, "Unsafe archive path")
    return names


def pe_imports(data):
    """Names of the DLLs a PE file imports, directly or delay-loaded; empty for anything else."""
    if len(data) < 64 or data[:2] != b"MZ": return set()
    header = struct.unpack_from("<I", data, 60)[0]
    if data[header:header + 4] != b"PE\0\0": return set()
    sections, optional_size = struct.unpack_from("<H", data, header + 6)[0], struct.unpack_from("<H", data, header + 20)[0]
    optional = header + 24
    directories = optional + (112 if struct.unpack_from("<H", data, optional)[0] == 0x20B else 96)
    count = struct.unpack_from("<I", data, directories - 4)[0]
    table = [struct.unpack_from("<II", data, directories + 8 * index) for index in range(min(count, 16))]
    spans = [struct.unpack_from("<IIII", data, optional + optional_size + 40 * index + 8) for index in range(sections)]

    def offset(rva):
        for size, address, raw_size, raw in spans:
            if address <= rva < address + max(size, raw_size): return rva - address + raw
        return None

    names = set()
    for index, stride, field in ((1, 20, 12), (13, 32, 4)):
        position = offset(table[index][0]) if index < len(table) and table[index][0] else None
        while position is not None and position + stride <= len(data):
            name = struct.unpack_from("<I", data, position + field)[0]
            start = offset(name) if name else None
            if start is None: break
            names.add(data[start:data.index(b"\0", start)].decode("ascii").lower())
            position += stride
    return names


def verify(candidate, require_signed=False, expected_publisher=None):
    receipt = json.loads((candidate / "package-results.json").read_text(encoding="utf-8"))
    version = receipt["version"]
    require(re.fullmatch(r"\d+\.\d+\.\d+(?:-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?", version), "Invalid candidate version")
    if receipt.get("source_commit"):
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        require(receipt["source_commit"] == head, "Candidate belongs to a different source commit")
    for artifact in receipt["artifacts"]:
        require(Path(artifact["name"]).name == artifact["name"], "Unsafe artifact filename")
        data = (candidate / artifact["name"]).read_bytes()
        require(len(data) == artifact["bytes"] and hashlib.sha256(data).hexdigest() == artifact["sha256"], "Artifact size/hash differs")
    for flavor in ("source", "win-x64"):
        stem = f"Snipsera-{version}-{flavor}/"
        with zipfile.ZipFile(candidate / (stem[:-1] + ".zip")) as bundle:
            names = safe_names(bundle)
            require(all(n.startswith(stem) for n in names), "Unexpected top-level archive folder")
            files = {n[len(stem):]: bundle.read(n) for n in names if not n.endswith("/")}
            manifest = json.loads(files["manifest-sha256.json"])
            require({a["path"] for a in manifest} == set(files) - {"manifest-sha256.json"} and len(manifest) == len(files) - 1, "Manifest inventory differs")
            for item in manifest:
                data = files[item["path"]]
                require(len(data) == item["bytes"] and hashlib.sha256(data).hexdigest() == item["sha256"], "Manifest content differs")
                if flavor == "source": require(data == (ROOT / item["path"]).read_bytes(), "Source byte parity differs: " + item["path"])
            if flavor == "source": require(set(files) - {"manifest-sha256.json"} == {p.relative_to(ROOT).as_posix() for p in source_files()}, "Source allowlist differs")
            if flavor == "win-x64":
                require(all(name in files for name in CPP_RUNTIME), "The GitHub payload is missing the Visual C++ runtime")
                shipped = {name.lower() for name in files}
                for name, data in files.items():
                    if name.lower().endswith((".dll", ".exe")):
                        folder = name.rsplit("/", 1)[0] + "/" if "/" in name else ""
                        missing = {item for item in pe_imports(data) if CPP_RUNTIME_IMPORT.fullmatch(item) and (folder + item).lower() not in shipped}
                        require(not missing, "Payload file imports Visual C++ runtime files it doesn't ship: " + name + " needs " + ", ".join(sorted(missing)))
                receipt_runtime = {item["name"]: item for item in receipt.get("cpp_runtime", {}).get("files", [])}
                require(set(receipt_runtime) == set(CPP_RUNTIME), "Candidate receipt doesn't record the bundled Visual C++ runtime")
                for name in CPP_RUNTIME:
                    require(len(files[name]) == receipt_runtime[name]["bytes"] and hashlib.sha256(files[name]).hexdigest() == receipt_runtime[name]["sha256"], "Bundled Visual C++ runtime differs from the receipt: " + name)
            for name, data in files.items():
                if not name.endswith(".md"): continue
                for link in re.findall(r"\]\(([^)]+)\)", data.decode("utf-8-sig")):
                    if "://" in link or link.startswith(("#", "mailto:")): continue
                    target = posixpath.normpath(posixpath.join(posixpath.dirname(name), unquote(link.split("#")[0])))
                    require(target in files, "Broken packaged documentation link: " + link)
    msix = [candidate / a["name"] for a in receipt["artifacts"] if a["name"].endswith(".msix")]
    require(len(msix) == 1, "Expected exactly one MSIX")
    runtime = candidate / f"Snipsera-{version}-win-x64"
    with zipfile.ZipFile(msix[0]) as bundle:
        names = safe_names(bundle)
        require("AppxSignature.p7x" not in names, "Store submission verification expects an unsigned MSIX")
        manifest = ET.fromstring(bundle.read("AppxManifest.xml"))
        identity = manifest.find("{http://schemas.microsoft.com/appx/manifest/foundation/windows10}Identity").attrib
        require(identity == {"Name": receipt["identity"]["name"], "Publisher": receipt["identity"]["publisher"], "Version": receipt["msix_version"], "ProcessorArchitecture": "x64"}, "MSIX identity differs")
        expected = {p.relative_to(runtime).as_posix(): p.read_bytes() for p in runtime.rglob("*") if p.is_file() and p.relative_to(runtime).as_posix() not in CPP_RUNTIME}
        require(not {name for name in names if name.lower() in CPP_RUNTIME}, "The Store package should use the VCLibs framework, not bundled runtime files")
        for image in store_images(): expected["Assets/" + image.name] = image.read_bytes()
        index = receipt.get("resource_index")
        require(index and index.get("name") == "resources.pri", "Candidate has no package resource index receipt")
        pri = bundle.read("resources.pri")
        require(pri.startswith(b"mrm_pri") and len(pri) == index["bytes"] and hashlib.sha256(pri).hexdigest() == index["sha256"], "Package resource index differs")
        makepri = ROOT / ".tools/packaging/windows-sdk-buildtools/bin/10.0.28000.0/x64/makepri.exe"
        require(makepri.is_file(), "MakePri is required to verify the Store icon resource index")
        with tempfile.TemporaryDirectory(prefix="snipsera-pri-check-") as temporary:
            directory = Path(temporary); saved_pri = directory / "resources.pri"; dump = directory / "index.xml"
            saved_pri.write_bytes(pri)
            run_makepri(makepri, "dump", "/if", saved_pri, "/of", dump, "/dt", "detailed", "/o")
            validate_resource_dump(dump, {"AppxManifest.xml"} | {"Assets/" + image.name for image in store_images()})
        expected["resources.pri"] = pri
        require(set(names) == set(expected) | {"AppxManifest.xml", "AppxBlockMap.xml", "[Content_Types].xml"}, "MSIX inventory differs")
        for name, data in expected.items(): require(bundle.read(name) == data, "MSIX payload differs: " + name)
        for file in ET.fromstring(bundle.read("AppxBlockMap.xml")):
            data = bundle.read(file.attrib["Name"].replace("\\", "/"))
            require(len(data) == int(file.attrib["Size"]), "MSIX block-map size differs")
            for index, block in enumerate(b for b in file if b.tag.endswith("}Block")):
                require(base64.b64decode(block.attrib["Hash"]) == hashlib.sha256(data[index * 65536:(index + 1) * 65536]).digest(), "MSIX block hash differs")
            for full_hash in (b for b in file if b.tag.endswith("}FileHash")):
                require(base64.b64decode(full_hash.attrib["Hash"]) == hashlib.sha256(data).digest(), "MSIX file hash differs")
    if require_signed:
        require(expected_publisher, "An approved certificate subject is required")
        subprocess.run(["pwsh", "-NoProfile", "-File", str(ROOT / "scripts/verify_signatures.ps1"), "-Directory", str(runtime.resolve()), "-ExpectedPublisher", expected_publisher], check=True)
        subprocess.run(["pwsh", "-NoProfile", "-File", str(ROOT / "scripts/verify_signatures.ps1"), "-Files", str((candidate / f"Snipsera-{version}-setup-win-x64.exe").resolve()), "-ExpectedPublisher", expected_publisher], check=True)
    print("Candidate hashes, safe paths, source parity, documentation links and MSIX contents/block hashes passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--require-signed", action="store_true")
    parser.add_argument("--expected-publisher")
    args = parser.parse_args()
    verify(args.candidate, args.require_signed, args.expected_publisher)
