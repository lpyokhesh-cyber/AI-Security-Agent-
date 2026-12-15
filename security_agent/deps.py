"""Zero-install dependency vulnerability scanning via Google's public OSV API."""

from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from security_agent.scanner import (
    Finding,
    ScannerError,
    _extract_code_snippet,
    _load_auditignore_matcher,
)

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TEMPLATE = "https://api.osv.dev/v1/vulns/{vuln_id}"
OSV_BATCH_LIMIT = 1000

_IGNORED_SCAN_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "env", "node_modules", "__pycache__", ".tox", "dist", "build"}
)

_PINNED_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*===?\s*([A-Za-z0-9.+!_-]+)\s*$"
)

_OSV_SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MODERATE": "Medium",
    "MEDIUM": "Medium",
    "LOW": "Low",
}


@dataclass(frozen=True, slots=True)
class DependencySpec:
    """Single pinned package parsed from a dependency manifest."""

    ecosystem: str
    name: str
    version: str
    manifest_path: Path
    line: int


def _normalize_pypi_name(name: str) -> str:
    """Normalize PyPI package names per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_requirements_txt(file_path: Path) -> list[DependencySpec]:
    """Parse pinned `pkg==version` entries from a `requirements.txt` file using stdlib only."""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise ScannerError(f"Could not read dependency file `{file_path}`: {exc}") from exc

    specs: list[DependencySpec] = []
    for line_no, raw_line in enumerate(lines, start=1):
        # Strip inline comments, environment markers, line continuations, and pip `--hash=...` pins.
        cleaned = raw_line.split("#", 1)[0].split(";", 1)[0].rstrip("\\").strip()
        cleaned = re.sub(r"\s+--hash=\S+", "", cleaned).strip()
        if not cleaned or cleaned.startswith("-"):
            continue
        match = _PINNED_REQ_RE.match(cleaned)
        if not match:
            continue
        pkg_name, pkg_version = match.group(1), match.group(2)
        specs.append(
            DependencySpec(
                ecosystem="PyPI",
                name=_normalize_pypi_name(pkg_name),
                version=pkg_version,
                manifest_path=file_path,
                line=line_no,
            )
        )
    return specs


def _find_package_line_in_lockfile(lines: list[str], package_name: str, version: str) -> int:
    """Best-effort line lookup for a package entry inside `package-lock.json`."""
    needle_pkg = f'"{package_name}"'
    needle_nm = f'"node_modules/{package_name}"'
    needle_ver = f'"version": "{version}"'
    for idx, line in enumerate(lines, start=1):
        if needle_nm in line or needle_pkg in line:
            window = "\n".join(lines[idx - 1 : min(len(lines), idx + 6)])
            if needle_ver in window or version in window:
                return idx
    return 1


def _extract_npm_name_from_lock_key(pkg_key: str) -> str:
    """Extract package name from a lockfile v2/v3 `node_modules/...` key."""
    marker = "node_modules/"
    if marker in pkg_key:
        return pkg_key.rsplit(marker, 1)[-1]
    return pkg_key


def _collect_v1_npm_deps(
    deps_dict: dict[str, Any],
    manifest_path: Path,
    lines: list[str],
    out: list[DependencySpec],
    seen: set[tuple[str, str]],
) -> None:
    """Recursively collect dependencies from npm lockfile v1 `dependencies` tree."""
    for name, info in deps_dict.items():
        if not isinstance(info, dict):
            continue
        version = info.get("version")
        if isinstance(version, str) and version.strip() and not info.get("link"):
            key = (name, version.strip())
            if key not in seen:
                seen.add(key)
                out.append(
                    DependencySpec(
                        ecosystem="npm",
                        name=name,
                        version=version.strip(),
                        manifest_path=manifest_path,
                        line=_find_package_line_in_lockfile(lines, name, version.strip()),
                    )
                )
        nested = info.get("dependencies")
        if isinstance(nested, dict):
            _collect_v1_npm_deps(nested, manifest_path, lines, out, seen)


def _parse_package_lock_json(file_path: Path) -> list[DependencySpec]:
    """Parse npm dependencies from `package-lock.json` (v1, v2, and v3) using stdlib json."""
    try:
        raw_text = file_path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw_text)
    except OSError as exc:
        raise ScannerError(f"Could not read dependency file `{file_path}`: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ScannerError(f"Invalid JSON in `{file_path}`: {exc}") from exc

    if not isinstance(data, dict):
        return []

    lines = raw_text.splitlines()
    specs: list[DependencySpec] = []
    seen: set[tuple[str, str]] = set()

    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_key, info in packages.items():
            if not pkg_key or not isinstance(info, dict) or info.get("link"):
                continue
            pkg_name = info.get("name") or _extract_npm_name_from_lock_key(pkg_key)
            version = info.get("version")
            if (
                isinstance(pkg_name, str)
                and isinstance(version, str)
                and pkg_name
                and version.strip()
            ):
                key = (pkg_name, version.strip())
                if key not in seen:
                    seen.add(key)
                    specs.append(
                        DependencySpec(
                            ecosystem="npm",
                            name=pkg_name,
                            version=version.strip(),
                            manifest_path=file_path,
                            line=_find_package_line_in_lockfile(lines, pkg_name, version.strip()),
                        )
                    )
    elif isinstance(data.get("dependencies"), dict):
        _collect_v1_npm_deps(data["dependencies"], file_path, lines, specs, seen)

    return specs


def discover_dependency_manifests(target_path: Path) -> list[Path]:
    """Locate `requirements.txt` and `package-lock.json` files under `target_path`."""
    resolved = target_path.expanduser().resolve()
    if not resolved.exists():
        raise ScannerError(f"Target path does not exist: {resolved}")

    ignore_matcher = _load_auditignore_matcher(resolved)
    manifests: list[Path] = []

    if resolved.is_file():
        if not ignore_matcher.is_ignored(resolved, is_dir=False):
            manifests.append(resolved)
        return manifests

    for root_dir, dir_names, file_names in os.walk(resolved):
        root_path = Path(root_dir)
        dir_names[:] = sorted(
            d
            for d in dir_names
            if d not in _IGNORED_SCAN_DIRS
            and not ignore_matcher.is_ignored(root_path / d, is_dir=True)
        )
        for file_name in sorted(file_names):
            candidate = root_path / file_name
            if ignore_matcher.is_ignored(candidate, is_dir=False):
                continue
            if file_name == "package-lock.json" or (
                file_name == "requirements.txt"
                or (file_name.startswith("requirements") and candidate.suffix == ".txt")
            ):
                manifests.append(candidate)

    return manifests


def _parse_manifest(file_path: Path) -> list[DependencySpec]:
    """Dispatch a manifest file to the appropriate stdlib parser."""
    if file_path.name == "package-lock.json" or file_path.suffix.lower() == ".json":
        return _parse_package_lock_json(file_path)
    return _parse_requirements_txt(file_path)


_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _cvss_v3_base_score(vector: str) -> float | None:
    """Compute CVSS v3.0/v3.1 Base Score from a vector string using stdlib math."""
    parts: dict[str, str] = {}
    for segment in vector.strip().split("/"):
        if ":" in segment:
            key, val = segment.split(":", 1)
            parts[key.upper()] = val.upper()

    scope = parts.get("S")
    if scope not in {"U", "C"}:
        return None
    try:
        av = _CVSS_AV[parts["AV"]]
        ac = _CVSS_AC[parts["AC"]]
        pr_map = _CVSS_PR_CHANGED if scope == "C" else _CVSS_PR_UNCHANGED
        pr = pr_map[parts["PR"]]
        ui = _CVSS_UI[parts["UI"]]
        c_val = _CVSS_CIA[parts["C"]]
        i_val = _CVSS_CIA[parts["I"]]
        a_val = _CVSS_CIA[parts["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0.0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw_score = impact + exploitability if scope == "U" else 1.08 * (impact + exploitability)
    capped = min(raw_score, 10.0)
    return math.ceil(round(capped, 5) * 10.0) / 10.0


def _severity_from_cvss_entry(score_text: str) -> str | None:
    """Map a numeric CVSS score or CVSS:3.x vector string to a canonical severity."""
    cleaned = score_text.strip()
    if not cleaned:
        return None
    score: float | None = None
    if cleaned.upper().startswith("CVSS:3."):
        score = _cvss_v3_base_score(cleaned)
    else:
        try:
            score = float(cleaned)
        except ValueError:
            score = None

    if score is None:
        return None
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "Info"


def _extract_severity_from_osv(vuln: dict[str, Any]) -> str:
    """Determine normalized severity from OSV `database_specific`, `ecosystem_specific`, or CVSS."""
    db_specific = vuln.get("database_specific")
    if isinstance(db_specific, dict):
        raw = str(db_specific.get("severity", "")).upper().strip()
        if raw in _OSV_SEVERITY_MAP:
            return _OSV_SEVERITY_MAP[raw]

    for entry in vuln.get("affected") or []:
        if not isinstance(entry, dict):
            continue
        eco_spec = entry.get("ecosystem_specific")
        if isinstance(eco_spec, dict):
            raw = str(eco_spec.get("severity", "")).upper().strip()
            if raw in _OSV_SEVERITY_MAP:
                return _OSV_SEVERITY_MAP[raw]

    for sev_item in vuln.get("severity") or []:
        if isinstance(sev_item, dict) and isinstance(sev_item.get("score"), str):
            mapped = _severity_from_cvss_entry(sev_item["score"])
            if mapped:
                return mapped

    # Fall back to High for known CVEs lacking explicit severity metadata.
    return "High"


def _extract_fixed_versions(vuln: dict[str, Any], package_name: str, ecosystem: str) -> list[str]:
    """Collect fixed version numbers from OSV `affected[].ranges[].events`."""
    fixed: list[str] = []
    norm_target = _normalize_pypi_name(package_name) if ecosystem == "PyPI" else package_name

    for entry in vuln.get("affected") or []:
        if not isinstance(entry, dict):
            continue
        pkg = entry.get("package") or {}
        pkg_eco = str(pkg.get("ecosystem", ""))
        pkg_name = str(pkg.get("name", ""))
        norm_entry = _normalize_pypi_name(pkg_name) if pkg_eco == "PyPI" else pkg_name
        if pkg_eco and pkg_eco != ecosystem:
            continue
        if pkg_name and norm_entry != norm_target:
            continue

        for rng in entry.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for evt in rng.get("events") or []:
                if isinstance(evt, dict) and isinstance(evt.get("fixed"), str):
                    ver = evt["fixed"].strip()
                    if ver and ver not in fixed:
                        fixed.append(ver)
    return fixed


def _fetch_osv_vuln_details(client: httpx.Client, vuln_ids: list[str]) -> dict[str, dict[str, Any]]:
    """Fetch full vulnerability records from `/v1/vulns/{id}` for CVEs, summaries, and fixes."""
    details: dict[str, dict[str, Any]] = {}
    for vuln_id in vuln_ids:
        url = OSV_VULN_URL_TEMPLATE.format(vuln_id=vuln_id)
        try:
            resp = client.get(url)
            if resp.status_code == 200:
                payload = resp.json()
                if isinstance(payload, dict):
                    details[vuln_id] = payload
        except (httpx.HTTPError, json.JSONDecodeError):
            continue
    return details


_SEVERITY_PRIORITY: dict[str, int] = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _format_osv_message(
    spec: DependencySpec,
    osv_ids: list[str],
    aliases: list[str],
    summary: str,
    fixed_versions: list[str],
) -> str:
    clean_summary = summary.strip()
    if clean_summary and clean_summary[-1] not in ".!?":
        clean_summary += "."
    fix_note = (
        f"Fixed in: {', '.join(fixed_versions)}."
        if fixed_versions
        else "No fixed version listed in OSV metadata; evaluate upgrade or mitigation."
    )
    all_aliases = _dedupe_preserve_order([a for a in aliases if a not in osv_ids])
    id_part = ", ".join(osv_ids)
    alias_note = f" ({', '.join(all_aliases)})" if all_aliases else ""
    return (
        f"Vulnerable {spec.ecosystem} dependency `{spec.name}=={spec.version}` "
        f"[{id_part}{alias_note}]: {clean_summary} {fix_note}"
    )


def run_dependency_scan(target_path: str) -> list[Finding]:
    """Scan `requirements.txt` and `package-lock.json` files against Google's OSV batch API.

    Args:
        target_path: File or directory path to inspect for dependency manifests.

    Returns:
        Normalized `Finding` instances for packages with known vulnerabilities.
    """
    target = Path(target_path).expanduser().resolve()
    manifests = discover_dependency_manifests(target)
    if not manifests:
        return []

    specs: list[DependencySpec] = []
    for manifest in manifests:
        specs.extend(_parse_manifest(manifest))

    if not specs:
        return []

    batch_queries = [
        {"package": {"name": spec.name, "ecosystem": spec.ecosystem}, "version": spec.version}
        for spec in specs
    ]

    try:
        with httpx.Client(timeout=20.0) as client:
            batch_results: list[dict[str, Any]] = []
            # Chunk requests to OSV's max 1,000 queries per batch call.
            for offset in range(0, len(batch_queries), OSV_BATCH_LIMIT):
                chunk = batch_queries[offset : offset + OSV_BATCH_LIMIT]
                response = client.post(OSV_QUERYBATCH_URL, json={"queries": chunk})
                response.raise_for_status()
                body = response.json()
                results = body.get("results")
                if not isinstance(results, list):
                    raise ScannerError("Unexpected response format from OSV batch API.")
                batch_results.extend(results)

            unique_vuln_ids: list[str] = []
            for item in batch_results:
                if not isinstance(item, dict):
                    continue
                for vuln_stub in item.get("vulns") or []:
                    if isinstance(vuln_stub, dict):
                        vid = str(vuln_stub.get("id", "")).strip()
                        if vid and vid not in unique_vuln_ids:
                            unique_vuln_ids.append(vid)

            vuln_details = (
                _fetch_osv_vuln_details(client, unique_vuln_ids) if unique_vuln_ids else {}
            )
    except httpx.TimeoutException as exc:
        raise ScannerError(f"Timed out querying OSV vulnerability API: {exc}") from exc
    except httpx.ConnectError as exc:
        raise ScannerError(f"Could not reach OSV vulnerability API (`api.osv.dev`): {exc}") from exc
    except httpx.HTTPStatusError as exc:
        raise ScannerError(
            f"OSV API returned HTTP {exc.response.status_code}: {exc.response.text[:200]}"
        ) from exc
    except httpx.HTTPError as exc:
        raise ScannerError(f"HTTP error querying OSV API: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ScannerError(f"Failed to parse OSV API JSON response: {exc}") from exc

    findings_by_key: dict[tuple[Path, int, str, str], Finding] = {}
    for spec, result in zip(specs, batch_results, strict=True):
        if not isinstance(result, dict):
            continue
        for vuln_stub in result.get("vulns") or []:
            if not isinstance(vuln_stub, dict):
                continue
            vuln_id = str(vuln_stub.get("id", "")).strip()
            if not vuln_id:
                continue

            full_vuln = vuln_details.get(vuln_id, vuln_stub)
            aliases = [
                str(alias).strip()
                for alias in (full_vuln.get("aliases") or [])
                if str(alias).strip()
            ]
            cves = [alias for alias in aliases if alias.upper().startswith("CVE-")]
            primary_id = cves[0] if cves else vuln_id

            summary = str(
                full_vuln.get("summary")
                or full_vuln.get("details")
                or f"Known vulnerability {vuln_id}"
            ).strip()
            if len(summary) > 220:
                summary = summary[:217].rstrip() + "..."

            fixed_versions = _extract_fixed_versions(full_vuln, spec.name, spec.ecosystem)
            severity = _extract_severity_from_osv(full_vuln)
            dedupe_key = (spec.manifest_path, spec.line, spec.name, primary_id)

            existing = findings_by_key.get(dedupe_key)
            if existing is not None:
                merged_osv_ids = _dedupe_preserve_order([*existing.metadata["osv_ids"], vuln_id])
                merged_aliases = _dedupe_preserve_order([*existing.metadata["aliases"], *aliases])
                merged_fixed = _dedupe_preserve_order(
                    [*existing.metadata["fixed_versions"], *fixed_versions]
                )
                if _SEVERITY_PRIORITY.get(severity, 0) > _SEVERITY_PRIORITY.get(
                    existing.severity, 0
                ):
                    existing.severity = severity
                existing.metadata["osv_ids"] = merged_osv_ids
                existing.metadata["aliases"] = merged_aliases
                existing.metadata["fixed_versions"] = merged_fixed
                existing.message = _format_osv_message(
                    spec, merged_osv_ids, merged_aliases, existing.metadata["summary"], merged_fixed
                )
                continue

            snippet = _extract_code_snippet(spec.manifest_path, spec.line, context_lines=5)
            message = _format_osv_message(spec, [vuln_id], aliases, summary, fixed_versions)
            findings_by_key[dedupe_key] = Finding(
                source="osv_deps",
                rule_id=f"osv.{primary_id}",
                severity=severity,
                message=message,
                location=str(spec.manifest_path),
                line=spec.line,
                snippet=snippet,
                metadata={
                    "ecosystem": spec.ecosystem,
                    "package": spec.name,
                    "installed_version": spec.version,
                    "osv_ids": [vuln_id],
                    "aliases": aliases,
                    "fixed_versions": fixed_versions,
                    "summary": summary,
                },
            )

    return list(findings_by_key.values())
