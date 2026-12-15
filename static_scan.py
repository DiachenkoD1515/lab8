import ast
import json
from pathlib import Path


def scan_file(path: Path):
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    findings = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and "SECRET" in target.id.upper():
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        findings.append({
                            "file": str(path),
                            "line": node.lineno,
                            "rule": "HARDCODED_SECRET",
                            "severity": "MEDIUM",
                            "detail": f"Hardcoded secret literal assigned to {target.id}",
                        })
        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                func_name = node.func.id

            if func_name == "md5":
                findings.append({
                    "file": str(path),
                    "line": node.lineno,
                    "rule": "WEAK_HASH_MD5",
                    "severity": "MEDIUM",
                    "detail": "Use of cryptographically weak hash function MD5",
                })
            elif func_name == "join":
                findings.append({
                    "file": str(path),
                    "line": node.lineno,
                    "rule": "POTENTIAL_PATH_JOIN",
                    "severity": "LOW",
                    "detail": "os.path.join call; verify input is normalized and confined to base directory",
                })
            elif func_name == "open":
                findings.append({
                    "file": str(path),
                    "line": node.lineno,
                    "rule": "FILE_OPEN_CHECK",
                    "severity": "HIGH",
                    "detail": "File opened; ensure path traversal containment (os.path.realpath) is enforced",
                })

    return findings


if __name__ == "__main__":
    all_findings = []
    for p in sorted(Path("src").glob("*.py")):
        all_findings.extend(scan_file(p))
    out = {"total_warnings": len(all_findings), "findings": all_findings}
    Path("reports/static_before.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
