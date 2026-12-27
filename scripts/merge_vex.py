#!/usr/bin/env python3
"""Merge our VEX statements into released CycloneDX SBOMs, and keep them in sync with
deny.toml.

Three modes:

  merge_vex.py --check
      Assert that the ids in security/vex.json are exactly the advisories ignored in
      deny.toml. Non-zero exit (with a diff) if they drift. Run in CI next to
      `cargo deny check`, so a new ignore without a VEX statement — or a stale VEX
      statement — fails the build.

  merge_vex.py out/*.cdx.json
      For each CycloneDX file, append a `vulnerabilities` array holding each VEX
      statement whose affected component (name + version) is actually present in that
      SBOM. A statement is attached only where the component exists, so a headless
      SBOM without `xcap`/`quick-xml` never carries the quick-xml statement. Idempotent.

  merge_vex.py --selftest
      Run an in-process test of both the sync check and the merge, no files needed.

The analysis state/justification/response values are the CycloneDX 1.5
vulnerability-analysis enums.
"""
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VEX_PATH = os.path.join(ROOT, "security", "vex.json")
DENY_PATH = os.path.join(ROOT, "deny.toml")

RUSTSEC_RE = re.compile(r'"(RUSTSEC-[0-9]{4}-[0-9]+)"')


def load_vex(path=VEX_PATH):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    return doc["statements"]


def deny_ignore_ids(path=DENY_PATH):
    """The quoted advisory ids inside deny.toml's `ignore = [ ... ]` array (comments
    stripped, so a bare id mentioned in a comment is not counted)."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    start = text.index("ignore")
    lb = text.index("[", start)
    rb = text.index("]", lb)
    body = text[lb + 1 : rb]
    ids = set()
    for line in body.splitlines():
        line = line.split("#", 1)[0]  # drop trailing comment
        ids.update(RUSTSEC_RE.findall(line))
    return ids


def check_sync(vex_path=VEX_PATH, deny_path=DENY_PATH):
    vex_ids = {s["id"] for s in load_vex(vex_path)}
    deny_ids = deny_ignore_ids(deny_path)
    missing = deny_ids - vex_ids          # ignored but no VEX statement
    extra = vex_ids - deny_ids            # VEX statement but not ignored
    if missing or extra:
        if missing:
            print("VEX drift: deny.toml ignores with no security/vex.json statement:")
            for i in sorted(missing):
                print(f"  - {i}")
        if extra:
            print("VEX drift: security/vex.json statements not in deny.toml ignore list:")
            for i in sorted(extra):
                print(f"  - {i}")
        return False
    print(f"VEX in sync with deny.toml ({len(vex_ids)} advisories).")
    return True


def _vuln(statement, comp_ref):
    """A CycloneDX 1.5 vulnerability object for one statement against one component."""
    return {
        "bom-ref": f"vex-{statement['id']}-{comp_ref}",
        "id": statement["id"],
        "source": {"name": "RustSec", "url": statement.get("source_url", "")},
        "description": statement.get("description", ""),
        "analysis": {
            "state": statement["state"],
            "justification": statement["justification"],
            "response": statement.get("response", []),
            "detail": statement.get("detail", ""),
        },
        "affects": [{"ref": comp_ref}],
    }


def _component_ref(comp):
    """A reference usable in affects[].ref: the component's bom-ref, else its purl."""
    return comp.get("bom-ref") or comp.get("purl")


def merge_doc(doc, statements):
    """Attach VEX vulnerabilities to a parsed CycloneDX document in place; return the
    number of (statement, component) pairs attached."""
    comps = doc.get("components", []) or []
    existing = doc.setdefault("vulnerabilities", [])
    have = {(v.get("id"), a.get("ref")) for v in existing for a in v.get("affects", [])}
    added = 0
    for st in statements:
        want_name = st["component"]["name"]
        want_versions = set(st["component"]["versions"])
        for comp in comps:
            if comp.get("name") != want_name or comp.get("version") not in want_versions:
                continue
            ref = _component_ref(comp)
            if not ref or (st["id"], ref) in have:
                continue
            existing.append(_vuln(st, ref))
            have.add((st["id"], ref))
            added += 1
    return added


def merge_file(path, statements):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    added = merge_doc(doc, statements)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    print(f"{os.path.basename(path)}: attached {added} VEX statement(s)")
    return added


def selftest():
    # 1. sync check must pass against the repo's own files.
    assert check_sync(), "repo VEX/deny.toml are out of sync"
    # 2. merge attaches a statement only where the component+version is present.
    statements = load_vex()
    doc_with = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "components": [
            {"type": "library", "name": "quick-xml", "version": "0.39.4",
             "bom-ref": "pkg:cargo/quick-xml@0.39.4", "purl": "pkg:cargo/quick-xml@0.39.4"},
            {"type": "library", "name": "serde", "version": "1.0.0",
             "bom-ref": "pkg:cargo/serde@1.0.0"},
        ],
    }
    n = merge_doc(doc_with, statements)
    assert n >= 1, "expected quick-xml statement to attach"
    vulns = doc_with["vulnerabilities"]
    assert any(v["id"] in ("RUSTSEC-2026-0194", "RUSTSEC-2026-0195") for v in vulns)
    assert all(v["analysis"]["state"] == "not_affected" for v in vulns)
    # idempotent: a second merge adds nothing.
    assert merge_doc(doc_with, statements) == 0, "merge is not idempotent"
    # 3. a SBOM without the affected component gets nothing.
    doc_without = {"specVersion": "1.5",
                   "components": [{"type": "library", "name": "serde", "version": "1.0.0",
                                   "bom-ref": "pkg:cargo/serde@1.0.0"}]}
    assert merge_doc(doc_without, statements) == 0
    assert doc_without.get("vulnerabilities", []) == []
    # 4. a non-vulnerable version of the same crate is not matched.
    doc_fixed = {"specVersion": "1.5",
                 "components": [{"type": "library", "name": "quick-xml", "version": "0.42.0",
                                 "bom-ref": "pkg:cargo/quick-xml@0.42.0"}]}
    assert merge_doc(doc_fixed, statements) == 0, "fixed version must not be flagged"
    print("selftest OK")
    return True


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    if argv[0] == "--check":
        return 0 if check_sync() else 1
    if argv[0] == "--selftest":
        return 0 if selftest() else 1
    # Otherwise: treat args as SBOM paths/globs and merge. Enforce sync first.
    if not check_sync():
        print("refusing to merge while VEX and deny.toml disagree")
        return 1
    statements = load_vex()
    paths = []
    for a in argv:
        paths.extend(sorted(glob.glob(a)))
    if not paths:
        print("no CycloneDX files matched")
        return 1
    for p in paths:
        merge_file(p, statements)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
