#!/usr/bin/env python3
"""Inventory exact baseline file counterparts; presence never proves implementation parity."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import tempfile

EXCLUDED = {
    "proxy/shadowsocks_2022": "Shadowsocks 2022",
    "proxy/wireguard": "WireGuard",
    "transport/internet/xdrive": "XDrive",
    "transport/internet/finalmask/sudoku": "Sudoku mask",
    "transport/internet/finalmask/xicmp": "XICMP mask",
    "transport/internet/finalmask/xmc": "XMC mask",
}

def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root)

def files(root, local=False):
    args = ["ls-files", "-z"]
    if local:
        args += ["--cached", "--others", "--exclude-standard"]
    return sorted(set(git(root, *args).decode().strip("\0").split("\0")))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def counterpart(name):
    if name.endswith(".go"):
        return name[:-3] + ".rs"
    return {"go.mod": "Cargo.toml", "go.sum": "Cargo.lock"}.get(name, name)

def kind(name):
    if name.endswith("_test.go"):
        return "go_test"
    if name.endswith(".pb.go"):
        return "generated_go"
    if name.endswith(".go"):
        return "go_source"
    if name.endswith(".proto"):
        return "protobuf_schema"
    return "other"

def inventory(baseline, target):
    rows = []
    for name in files(baseline):
        source = baseline / name
        if not source.is_file():
            raise SystemExit(f"Baseline tracked file missing or unsupported: {name}")
        mapped = counterpart(name)
        candidate = target / mapped
        exclusion = next((reason for prefix, reason in EXCLUDED.items()
                          if name.startswith(prefix + "/")), None)
        row = {"baseline": name, "sha256": digest(source), "kind": kind(name),
               "counterpart": mapped, "present": candidate.is_file(),
               "required": exclusion is None}
        if exclusion:
            row["exclusion"] = exclusion
        if candidate.is_file():
            row["counterpart_sha256"] = digest(candidate)
        if name in ("go.mod", "go.sum"):
            row["mapping"] = "language_manifest"
        rows.append(row)
    required = [r for r in rows if r["required"]]
    used = {r["counterpart"] for r in rows}
    extras = [name for name in files(target, local=True)
              if name not in used and not name.startswith("vendor/") and (target / name).is_file()]
    summary = {}
    for category in ("go_source", "go_test", "generated_go", "protobuf_schema", "other"):
        selected = [r for r in required if r["kind"] == category]
        summary[category] = {"required": len(selected), "present": sum(r["present"] for r in selected),
                             "missing": sum(not r["present"] for r in selected)}
    missing_packages = sorted({str(PurePosixPath(r["baseline"]).parent) for r in required
                               if r["kind"] in ("go_source", "go_test", "generated_go")
                               and not (target / PurePosixPath(r["counterpart"]).parent).is_dir()})
    return {"baseline": str(baseline), "commit": git(baseline, "rev-parse", "HEAD").decode().strip(),
            "target": str(target),
            "scope": "All baseline tracked files; six explicitly excluded feature directories only. Mixed feature files remain required.",
            "limitations": ["Presence and hashes only; no claim of matching code, loaded modules, flow, wire, or test behavior.",
                            "All platforms and Go build tags included; a host-only Cargo check cannot establish their implementation.",
                            "Same relative paths required, with .go converted to .rs; only go.mod/go.sum map to Cargo.toml/Cargo.lock.",
                            "No fuzzy aliases, missing-file creation, or replacement of upstream tests with roundtrip counts.",
                            "Local extra paths are descriptive; vendor dependencies are not counted as baseline counterparts."],
            "summary": summary, "excluded_files": len(rows)-len(required),
            "missing_package_directories": missing_packages, "files": rows,
            "local_extra_paths_without_vendor": extras}

def verify_schemas(data, baseline, target):
    names = [row["baseline"] for row in data["files"]
             if row["required"] and row["kind"] == "protobuf_schema"]
    for name in names:
        if not (target / name).is_file() or digest(baseline / name) != digest(target / name):
            raise SystemExit(f"Canonical protobuf schema differs or is missing: {name}")
    with tempfile.TemporaryDirectory(prefix="xray-proto-descriptors-") as directory:
        outputs = []
        for label, root in [("go", baseline), ("rust", target)]:
            output = Path(directory) / (label + ".pb")
            subprocess.run(["protoc", "-I", str(root), "--include_imports",
                            "--descriptor_set_out=" + str(output), *names],
                           cwd=root, check=True)
            outputs.append(output.read_bytes())
        if outputs[0] != outputs[1]:
            raise SystemExit("Canonical schema descriptors differ from baseline")
        print(f"Verified {len(names)} identical canonical schemas and descriptor sets")


def markdown(data):
    rows = data["files"]
    missing = [r for r in rows if r["required"] and not r["present"]]
    lines = ["# Audit struktur file baseline", "", f"Baseline: `{data['baseline']}` commit `{data['commit']}`.",
             "", "Ini inventaris keberadaan file dan hash konten. **Bukan bukti parity implementasi, flow atau test.**",
             "File Go dipetakan ke `.rs` pada path yang sama; `.proto` tetap `.proto`.",
             "`go.mod`/`go.sum` dipetakan eksplisit ke manifest/lock Rust. Tidak ada alias fuzzy.", "",
             "| Jenis baseline | Target wajib | Ada padanan path | Belum ada |",
             "| --- | ---: | ---: | ---: |"]
    for category, counts in data["summary"].items():
        lines.append(f"| {category} | {counts['required']} | {counts['present']} | {counts['missing']} |")
    lines += ["", f"File pada enam direktori pengecualian: {data['excluded_files']}.",
              "File campuran di luar direktori tersebut tetap wajib; contohnya konfigurasi Shadowsocks biasa/2022.",
              "Semua platform/build tag baseline dihitung. File yang ada belum diperiksa apakah benar dimuat compiler.",
              "Data setiap file beserta SHA-256 ada di [PARITY_STRUCTURE.json](PARITY_STRUCTURE.json).", "",
              "## Kelompok dengan padanan yang belum ada", "", "| Kelompok | File belum ada |", "| --- | ---: |"]
    for group, count in Counter(str(PurePosixPath(r["baseline"]).parent) for r in missing).most_common():
        lines.append(f"| `{group}` | {count} |")
    lines += ["", "## Reproduksi", "", "```sh", "python3 testing/parity/structure.py",
              "python3 testing/parity/structure.py --check --verify-schemas", "```", "",
              "Generator membaca checkout referensi tanpa menulisnya. Perbarui artefak setelah perubahan file target;",
              "`--check` membandingkan hasil lengkap, termasuk hash, sehingga artefak lama tidak menjadi bukti keadaan terbaru.",
              "Daftar pengecualian dan empat baseline tetap mengikuti [REFERENCE_BASELINES.md](REFERENCE_BASELINES.md).", ""]
    return "\n".join(lines)

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--baseline", type=Path, default=Path("/root/Xray-core"))
parser.add_argument("--target", type=Path, default=Path(__file__).resolve().parents[2])
parser.add_argument("--check", action="store_true")
parser.add_argument("--require-all-paths", action="store_true", help="fail if any required baseline counterpart path is missing; does not verify behavior")
parser.add_argument("--verify-schemas", action="store_true", help="compile and compare all required canonical protobuf schemas with protoc")
args = parser.parse_args()
base, target = args.baseline.resolve(), args.target.resolve()
data = inventory(base, target)
outputs = {target / "md/PARITY_STRUCTURE.json": json.dumps(data, ensure_ascii=False, indent=2)+"\n",
           target / "md/PARITY_STRUCTURE.md": markdown(data)}
# The two output paths also belong to the local extra-path inventory on first generation.
extras = data["local_extra_paths_without_vendor"]
for path in outputs:
    name = path.relative_to(target).as_posix()
    if name not in extras:
        extras.append(name)
extras.sort()
outputs[target / "md/PARITY_STRUCTURE.json"] = json.dumps(data, ensure_ascii=False, indent=2)+"\n"
for path, content in outputs.items():
    if args.check:
        if not path.is_file() or path.read_text() != content:
            raise SystemExit(f"Structure inventory is stale: {path}")
    else:
        path.write_text(content)
print(json.dumps({"summary": data["summary"], "excluded_files": data["excluded_files"],
                  "missing_package_directories": data["missing_package_directories"]}, indent=2))

if args.verify_schemas:
    verify_schemas(data, base, target)

if args.require_all_paths:
    missing = [row["baseline"] for row in data["files"] if row["required"] and not row["present"]]
    if missing:
        raise SystemExit(f"Required baseline counterparts missing: {len(missing)}; see md/PARITY_STRUCTURE.json")
