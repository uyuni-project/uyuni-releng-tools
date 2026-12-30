#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2026 SUSE LLC and contributors
#
# SPDX-License-Identifier: Apache-2.0

"""
Compare two OBS/IBS projects for Uyuni / MLM release & patch notes automation:
1. Direct source packages & .changes / Debian changelog diffs (issues matched dynamically from /issue_trackers/)
2. Container runtime packages via refreshed *.spdx.json SBOMs (skipped cleanly when projects have no containers
   or only product/appliance image definitions)
- Grouped by scope (Server, Proxy, Server & Proxy, Monitoring/Other)
- Subpackages grouped under parent source RPM while preserving all subpackage names
- Classified by change type ([VERSION], [CHECKIN], [REBUILD])
- Conflict-aware per-container transitions + downgrade/lag warnings
3. Client tools & cross-OS package coverage (RPM, product/image repos, Debian/Ubuntu .deb / .dsc / .changes)
4. Optional cross-architecture drift summary (--arches x86_64,aarch64)
5. Raw JSON report, Markdown report, and editorial AsciiDoc (.adoc) draft snippet

TODO:
- Optional underlying build-time dependency diffing via OBS _buildenv manifests
  (useful for diagnosing rebuild-only diffs or un-SBOM'd build-time deps).

Authentication:
  Delegates all OBS API calls to `osc -A <api_url> api ...`, relying on each
  local or Jenkins agent's configured osc setup (SSH keys, keyrings, oscrc).
"""

import argparse
import ctypes
import difflib
import fcntl
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

##
#  Top-level defaults (all overridable via CLI flags where applicable).
##
INTERNAL_TRACKER_NAMES = {"ijsc", "iptf"}

DEFAULT_CONTAINER_REPO_CANDIDATES = ("containerfile", "containers")

DEFAULT_NON_RPM_REPOS = (
    "containerfile",
    "containers",
    "containerkiwi",
    "images",
    "product",
    "charts",
)

DEFAULT_BUILD_REPO_PRIORITY = (
    "openSUSE_Leap_16",
    "SLE_15_SP7",
    "SUSE_SLES-15-SP7",
    "openSUSE_Tumbleweed",
    "standard",
)
DEFAULT_BUILD_REPO_FALLBACK = ("openSUSE_Leap_16.0", "openSUSE_Tumbleweed")

SHARED_CONTAINER_SCOPES = {
    "proxy-tftpd-image": "Server & Proxy",
}

KIWI_APPLIANCE_SCOPES = {
    "Multi-Linux-Manager-Server": "Server",
    "Multi-Linux-Manager-Proxy": "Proxy",
}

DEFAULT_CVE_MIN_YEAR = 2025

_INCIDENT_SUFFIX_RE = re.compile(r"^(?P<base>.+?)\.(?P<incident>\d+)$")
_DISTURL_RE = re.compile(
    r"^obs://[^/]+/(?P<project>[^/]+)/(?P<repo>[^/]+)/(?P<hash>[0-9a-f]+)-(?P<pkg>[^/:]+)$"
)
_CHANGES_SEP_RE = re.compile(r"^-{10,}\s*$")
_CHANGES_HEADER_RE = re.compile(r"^-+ [A-Za-z]{3} [A-Za-z]{3}\s+\d+ .* - (?P<packager>\S+)$")
_DEB_CHANGELOG_HEADER_RE = re.compile(r"^\S+\s+\([^)]+\)\s+\S+;\s+urgency=\S+")
_RETRO_HINT_RE = re.compile(
    r"\b(?:retroactive|re-?add(?:ed)?\s+cve|cve\s+assignment|assigned\s+cve)\b",
    re.IGNORECASE,
)
_CANONICAL_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$")
_CHANGES_CVE_HASH_RE = re.compile(r"\b(CVE#\d{4}-\d+)\b", re.IGNORECASE)
_ISSUE_LINE_RE = re.compile(r"\b(?:bsc|bnc|boo|gh|jsc|fate)#\S+", re.IGNORECASE)
_INLINE_BSC_RE = re.compile(r"\b(?:bsc|bnc)#(\d+)\b", re.IGNORECASE)
_BUGZILLA_URL_ID_RE = re.compile(r"show_bug\.cgi\?id=(\d+)", re.IGNORECASE)
_DEB_BINARY_RE = re.compile(r"^(?P<name>[A-Za-z0-9.+_-]+)_(?P<ver>[^_]+)_[^_]+\.deb$")

_PRODUCT_DEF_NAMES = {"_product", "000product", "000productcompose", "_product:kiwi"}
_PRODUCT_META_NAMES = {"000package-groups", "000release-packages"}


def _parse_csv_list(raw: str) -> List[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def _default_workspace_cache_root() -> Path:
    ws = os.environ.get("WORKSPACE", "").strip()
    base = Path(ws) if ws else Path(".")
    return base / ".cache" / "uyuni_obs_diff"


# --- Version comparison & naming helpers --------------------------------------


def _load_rpmvercmp():
    for libname in ("librpm.so.10", "librpm.so.9", "librpm.so"):
        try:
            lib = ctypes.CDLL(libname)
            fn = lib.rpmvercmp
            fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
            fn.restype = ctypes.c_int
            return fn
        except OSError:
            continue
    return None


_RPMVERCMP = _load_rpmvercmp()


def _vercmp(a: str, b: str) -> int:
    # Prefer native rpmvercmp when available; fall back to token comparison.
    if _RPMVERCMP is not None:
        return _RPMVERCMP(a.encode("utf-8", errors="replace"), b.encode("utf-8", errors="replace"))
    tok_re = re.compile(r"(\d+|[A-Za-z]+|~|\^)")
    ta = tok_re.findall(a)
    tb = tok_re.findall(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if x == "~":
            return -1
        if y == "~":
            return 1
        if x.isdigit() and y.isdigit():
            ia, ib = int(x), int(y)
            if ia != ib:
                return -1 if ia < ib else 1
        elif x.isdigit():
            return 1
        elif y.isdigit():
            return -1
        else:
            return -1 if x < y else 1
    if len(ta) == len(tb):
        return 0
    if len(ta) > len(tb):
        return -1 if ta[len(tb)] == "~" else 1
    return 1 if tb[len(ta)] == "~" else -1


def compare_evr_direction(old_evr: str, new_evr: str) -> str:
    if old_evr == new_evr:
        return "same"

    def _parts(evr: str) -> Tuple[int, str, str]:
        epoch, sep, rest = evr.partition(":")
        version, release = split_evr(rest if sep else evr)
        epoch_num = int(epoch) if (sep and epoch.isdigit()) else 0
        return epoch_num, version, release

    old_epoch, old_ver, old_rel = _parts(old_evr)
    new_epoch, new_ver, new_rel = _parts(new_evr)
    cmp = (old_epoch > new_epoch) - (old_epoch < new_epoch)
    if not cmp:
        cmp = _vercmp(old_ver, new_ver) or _vercmp(old_rel, new_rel)
    if cmp < 0:
        return "upgrade"
    if cmp > 0:
        return "downgrade"
    return "same"


def normalize_api_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    return url


def build_report_stem(
    api_url: str,
    base_project: str,
    target_project: str,
    run_id: str = "",
) -> str:
    norm_url = normalize_api_url(api_url)
    host = urllib.parse.urlparse(norm_url).hostname or "obs"
    safe_base = re.sub(r"[^A-Za-z0-9._-]+", "_", base_project).strip("_")
    safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", target_project).strip("_")
    digest = hashlib.sha256(
        f"{norm_url}\n{base_project}\n{target_project}".encode("utf-8")
    ).hexdigest()[:8]

    stem = f"{host}__{safe_base}__to__{safe_target}"
    if len(stem) > 170:
        stem = f"{host}__{safe_base[:60]}__to__{safe_target[:60]}__{digest}"
    else:
        stem = f"{stem}__{digest}"

    if run_id:
        safe_run = re.sub(r"[^A-Za-z0-9._-]+", "_", run_id).strip("_")
        if safe_run:
            return f"{stem}__{safe_run}"
    return stem


def parse_container_package_name(pkg_or_file: str) -> Tuple[str, Optional[int], Optional[str]]:
    raw = pkg_or_file.strip()
    flavor: Optional[str] = None
    if ":" in raw:
        raw, flavor_part = raw.split(":", 1)
        flavor = flavor_part.strip() or None
    if raw.endswith("-aggregate"):
        raw = raw[: -len("-aggregate")]
    match = _INCIDENT_SUFFIX_RE.match(raw)
    if match:
        base = match.group("base")
        incident: Optional[int] = int(match.group("incident"))
    else:
        base = raw
        incident = None
    return base, incident, flavor


def normalize_container_key(pkg_or_file: str) -> str:
    base, _, flavor = parse_container_package_name(pkg_or_file)
    return f"{base}:{flavor}" if flavor else base


def parse_obs_disturl(disturl: str) -> Dict[str, Optional[str]]:
    raw = (disturl or "").strip()
    if not raw:
        return {
            "disturl": None,
            "maintenance_project": None,
            "disturl_repo": None,
            "disturl_hash": None,
            "origin_source_pkg": None,
        }
    m = _DISTURL_RE.match(raw)
    if not m:
        return {
            "disturl": raw,
            "maintenance_project": None,
            "disturl_repo": None,
            "disturl_hash": None,
            "origin_source_pkg": None,
        }
    pkg_part = m.group("pkg")
    origin_pkg = pkg_part.split(".", 1)[0] if "." in pkg_part else pkg_part
    return {
        "disturl": raw,
        "maintenance_project": m.group("project"),
        "disturl_repo": m.group("repo"),
        "disturl_hash": m.group("hash"),
        "disturl_pkg": pkg_part or None,
        "origin_source_pkg": origin_pkg or None,
    }


def _latest_changes_block(changes_text: str) -> str:
    """Return the newest entry block from a .changes file so fallback enrichment stays scoped."""
    if not changes_text:
        return ""
    lines = changes_text.splitlines()
    sep_indices = [i for i, ln in enumerate(lines) if _CHANGES_SEP_RE.match(ln.strip())]
    if len(sep_indices) >= 2:
        return "\n".join(lines[: sep_indices[1]]).strip()
    return changes_text.strip()


def canonicalize_cve_id(raw: str) -> Optional[str]:
    token = (raw or "").strip().upper()
    if not token:
        return None
    if _CANONICAL_CVE_RE.match(token):
        return token
    if token.startswith("CVE#"):
        candidate = "CVE-" + token[4:]
        return candidate if _CANONICAL_CVE_RE.match(candidate) else None
    if re.fullmatch(r"\d{4}-\d+", token):
        return f"CVE-{token}"
    return None


def find_changes_hash_cves(text: str) -> Tuple[List[str], List[dict]]:
    normalized: Set[str] = set()
    findings: List[dict] = []
    seen_raw: Set[str] = set()
    for m in _CHANGES_CVE_HASH_RE.finditer(text or ""):
        raw = m.group(1)
        canon = "CVE-" + raw.split("#", 1)[1].upper()
        normalized.add(canon)
        key = raw.lower()
        if key not in seen_raw:
            seen_raw.add(key)
            findings.append({
                "raw": raw,
                "normalized_to": canon,
                "reason": "uses CVE# instead of CVE- in .changes",
            })
    return sorted(normalized), findings


def _is_product_definition_pkg(name: str) -> bool:
    pkg = name.strip()
    base, _, _ = parse_container_package_name(pkg)
    return (
        pkg in _PRODUCT_DEF_NAMES
        or base in _PRODUCT_DEF_NAMES
        or pkg.startswith("_product")
        or pkg.startswith("000product")
    )


def _is_product_meta_pkg(name: str) -> bool:
    pkg = name.strip()
    base, _, _ = parse_container_package_name(pkg)
    return pkg in _PRODUCT_META_NAMES or base in _PRODUCT_META_NAMES


def _is_patchinfo_or_product_pkg(name: str) -> bool:
    pkg = name.strip()
    base, _, _ = parse_container_package_name(pkg)
    return (
        _is_product_definition_pkg(pkg)
        or _is_product_meta_pkg(pkg)
        or base == "patchinfo"
        or pkg.startswith("patchinfo")
    )


def classify_container_scope(container_name: str) -> str:
    name = container_name.strip()
    if name in SHARED_CONTAINER_SCOPES:
        return SHARED_CONTAINER_SCOPES[name]
    for prefix, scope in KIWI_APPLIANCE_SCOPES.items():
        if name == prefix or name.startswith(f"{prefix}-"):
            return scope
    cname = name.lower()
    if "proxy" in cname:
        return "Proxy"
    if "server" in cname or "uyuni-master" in cname:
        return "Server"
    return "Monitoring / Other"


def _combine_scopes(scopes: Set[str]) -> str:
    if not scopes:
        return "Monitoring / Other"
    if len(scopes) == 1:
        return next(iter(scopes))
    if "Server" in scopes and "Proxy" in scopes:
        return "Server & Proxy"
    if "Monitoring / Other" in scopes:
        return "Monitoring / Other"
    return sorted(scopes)[0]


def split_evr(evr: str) -> Tuple[str, str]:
    if "-" in evr:
        ver, rel = evr.rsplit("-", 1)
        return ver, rel
    return evr, ""


def strip_dist_tag(release: str) -> Tuple[str, str]:
    parts = release.split(".")
    dist_parts: List[str] = []
    while parts and not parts[-1].isdigit():
        dist_parts.insert(0, parts.pop())
    return ".".join(parts), ".".join(dist_parts)


def classify_rpm_transition(old_evr: str, new_evr: str) -> str:
    old_ver, old_rel = split_evr(old_evr)
    new_ver, new_rel = split_evr(new_evr)

    if old_ver != new_ver:
        return "version"

    old_num, old_dist = strip_dist_tag(old_rel)
    new_num, new_dist = strip_dist_tag(new_rel)

    if not old_num or not new_num:
        return "checkin"

    old_tokens = old_num.split(".")
    new_tokens = new_num.split(".")

    if len(old_tokens) >= 2 and len(new_tokens) >= 2 and len(old_tokens) == len(new_tokens):
        if old_tokens[:-1] == new_tokens[:-1] and old_dist == new_dist:
            return "rebuild"
        return "checkin"

    return "checkin"


def classify_transition_set(transitions: List[Tuple[str, str]]) -> str:
    rank = {"version": 3, "checkin": 2, "rebuild": 1}
    best = "rebuild"
    for old_v, new_v in transitions:
        c = classify_rpm_transition(old_v, new_v)
        if rank[c] > rank[best]:
            best = c
    return best


def summarize_directions(directions: Set[str]) -> str:
    active = {d for d in directions if d != "same"}
    if not active:
        return "same"
    if len(active) > 1:
        return "mixed"
    return next(iter(active))


def source_rpm_from_purl(locator: str) -> Optional[str]:
    if "upstream=" not in locator:
        return None
    upstream = locator.split("upstream=", 1)[1].split("&", 1)[0]
    upstream = urllib.parse.unquote(upstream)
    if not upstream:
        return None
    for suffix in (".src.rpm", ".nosrc.rpm"):
        if upstream.endswith(suffix):
            upstream = upstream[: -len(suffix)]
            break
    match = re.match(r"^(.+?)-[^-]+-[^-]+$", upstream)
    return match.group(1) if match else upstream


def infer_source_package(
    rpm_name: str,
    purl_source_pkg: Optional[str],
    known_source_pkgs: Set[str],
    origin_source_pkg: Optional[str] = None,
) -> str:
    if origin_source_pkg:
        return origin_source_pkg
    if purl_source_pkg:
        return purl_source_pkg
    if rpm_name in known_source_pkgs:
        return rpm_name
    candidates = [pkg for pkg in known_source_pkgs if rpm_name.startswith(f"{pkg}-")]
    if candidates:
        return max(candidates, key=len)
    return rpm_name


def _compute_listing_fingerprint(entries: Sequence[Dict[str, str]]) -> str:
    payload = json.dumps(
        sorted(
            (
                e.get("filename", ""),
                e.get("size", ""),
                e.get("mtime", ""),
                e.get("md5", ""),
            )
            for e in entries
        ),
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# --- OBS/IBS client with atomic disk caching & flock binary guards ----------


class ObsClient:
    def __init__(
        self,
        api_url: str,
        oscrc_file: Optional[str] = None,
        cache_root: Optional[Path] = None,
        cache_ttl: int = 900,
        refresh_cache: bool = False,
        request_delay: float = 0.05,
    ):
        self.api_url = normalize_api_url(api_url)
        self.cache_root = cache_root or _default_workspace_cache_root()
        self.workdir = self.cache_root / "binaries"
        self.cache_root.mkdir(parents=True, exist_ok=True)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.cache_ttl = max(0, cache_ttl)
        self.refresh_cache = refresh_cache
        self.request_delay = max(0.0, request_delay)
        self._mem_cache: Dict[str, bytes] = {}
        self._api_cache_dir = self.cache_root / "api"
        self._api_cache_dir.mkdir(parents=True, exist_ok=True)

        self.osc_bin = shutil.which("osc")
        if not self.osc_bin:
            raise RuntimeError(
                "`osc` CLI not found in PATH; install and configure osc before running."
            )
        self.explicit_oscrc = oscrc_file

    @property
    def is_authenticated(self) -> bool:
        return True

    def _api_cache_file(self, path: str) -> Path:
        key = hashlib.sha256(f"{self.api_url}\n{path}".encode("utf-8")).hexdigest()
        return self._api_cache_dir / f"{key}.bin"

    def _is_fresh(self, file_path: Path, ttl: Optional[int] = None) -> bool:
        effective_ttl = self.cache_ttl if ttl is None else max(0, ttl)
        if self.refresh_cache or effective_ttl <= 0:
            return False
        try:
            st = file_path.stat()
            if st.st_size <= 0:
                return False
            return (time.time() - st.st_mtime) <= effective_ttl
        except OSError:
            return False

    def _read_disk_cache(self, cache_file: Path, ttl: Optional[int] = None) -> Optional[bytes]:
        if not self._is_fresh(cache_file, ttl=ttl):
            return None
        try:
            data = cache_file.read_bytes()
            return data if data else None
        except OSError:
            return None

    @staticmethod
    def _atomic_replace_bytes(target_file: Path, data: bytes) -> None:
        # Stage via PID/TID temp file and os.replace for concurrent-reader safety.
        tmp_file = target_file.with_name(
            f"{target_file.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        try:
            tmp_file.write_bytes(data)
            os.replace(tmp_file, target_file)
        except OSError:
            tmp_file.unlink(missing_ok=True)
            raise

    def _write_disk_cache_atomic(self, cache_file: Path, data: bytes) -> None:
        if not data:
            return
        try:
            self._atomic_replace_bytes(cache_file, data)
        except OSError:
            pass

    def _osc_api_bytes(self, path: str) -> Optional[bytes]:
        cmd = [self.osc_bin, "-A", self.api_url]
        if self.explicit_oscrc:
            cmd.extend(["--config", self.explicit_oscrc])
        cmd.extend(["api", path])

        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode == 0:
            return proc.stdout

        err_text = proc.stderr.decode("utf-8", errors="replace").strip()
        if (
            "404" in err_text
            or "Not Found" in err_text
            or "unknown_package" in err_text
            or "unknown_repository" in err_text
        ):
            return None
        raise RuntimeError(f"`{' '.join(cmd)}` failed (exit {proc.returncode}): {err_text}")

    def api_bytes(self, path: str) -> Optional[bytes]:
        if not path.startswith("/"):
            path = f"/{path}"

        if not self.refresh_cache and path in self._mem_cache:
            return self._mem_cache[path]

        cache_file = self._api_cache_file(path)
        disk_hit = self._read_disk_cache(cache_file)
        if disk_hit is not None:
            self._mem_cache[path] = disk_hit
            return disk_hit

        if self.request_delay > 0:
            time.sleep(self.request_delay)

        data = self._osc_api_bytes(path)
        if data is not None:
            self._mem_cache[path] = data
            self._write_disk_cache_atomic(cache_file, data)
        return data

    def api_xml(self, path: str) -> Optional[ET.Element]:
        data = self.api_bytes(path)
        return ET.fromstring(data) if data else None

    @staticmethod
    def _q(segment: str) -> str:
        return urllib.parse.quote(segment, safe=":")

    def _tracker_cache_file(self) -> Path:
        root = self.cache_root / "trackers"
        root.mkdir(parents=True, exist_ok=True)
        key = hashlib.sha256(self.api_url.encode("utf-8")).hexdigest()[:16]
        host = urllib.parse.urlparse(self.api_url).hostname or "obs"
        return root / f"{host}-{key}-issue_trackers.xml"

    def _meta_cache_file(self, project: str) -> Path:
        root = self.cache_root / "meta"
        root.mkdir(parents=True, exist_ok=True)
        key = hashlib.sha256(f"{self.api_url}\n{project}".encode("utf-8")).hexdigest()[:16]
        host = urllib.parse.urlparse(self.api_url).hostname or "obs"
        safe_proj = project.replace(":", "_")
        return root / f"{host}-{safe_proj}-{key}-meta.xml"

    def fetch_issue_trackers(self, cache_ttl: int = 86400) -> List[dict]:
        cache_file = self._tracker_cache_file()
        raw_xml = self._read_disk_cache(cache_file, ttl=cache_ttl)

        if raw_xml is None:
            raw_xml = self.api_bytes("/issue_trackers/")
            if raw_xml:
                self._write_disk_cache_atomic(cache_file, raw_xml)

        if not raw_xml:
            raise RuntimeError(f"Failed to retrieve /issue_trackers/ from {self.api_url}")

        root = ET.fromstring(raw_xml)
        trackers: List[dict] = []
        for el in root.findall("issue-tracker"):
            name = (el.findtext("name") or "").strip()
            raw_regex = (el.findtext("regex") or "").strip()
            label = (el.findtext("label") or "").strip()
            publish_txt = (el.findtext("publish-issues") or "true").strip().lower()
            publish_issues = publish_txt == "true"
            if name and raw_regex:
                trackers.append({
                    "name": name,
                    "kind": (el.findtext("kind") or "").strip(),
                    "regex": raw_regex,
                    "label": label or f"{name}#@@@",
                    "publish_issues": publish_issues,
                })
        if not trackers:
            raise RuntimeError(f"/issue_trackers/ on {self.api_url} returned no usable tracker entries")
        return trackers

    def list_project_repo_archs(
        self,
        project: str,
        meta_cache_ttl: int = 3600,
    ) -> Dict[str, List[str]]:
        cache_file = self._meta_cache_file(project)
        raw_xml = self._read_disk_cache(cache_file, ttl=meta_cache_ttl)
        if raw_xml is None:
            raw_xml = self.api_bytes(f"/source/{self._q(project)}/_meta")
            if raw_xml:
                self._write_disk_cache_atomic(cache_file, raw_xml)
        root = ET.fromstring(raw_xml) if raw_xml else None
        if root is None:
            return {}
        repos: Dict[str, List[str]] = {}
        for repo_el in root.findall("repository"):
            rname = (repo_el.get("name") or "").strip()
            if not rname:
                continue
            archs = sorted({
                a.text.strip()
                for a in repo_el.findall("arch")
                if a.text and a.text.strip()
            })
            repos[rname] = archs
        return repos

    def list_source_infos(self, project: str) -> Dict[str, Dict[str, str]]:
        root = self.api_xml(f"/source/{self._q(project)}?view=info")
        result: Dict[str, Dict[str, str]] = {}
        if root is None:
            return result
        for si in root.findall("sourceinfo"):
            pkg = si.get("package", "")
            if not pkg or ":" in pkg:
                continue
            result[pkg] = {
                "srcmd5": si.get("srcmd5", ""),
                "verifymd5": si.get("verifymd5", si.get("srcmd5", "")),
            }
        return result

    def fetch_patchinfo_summary(self, project: str, pkg: str = "patchinfo") -> Optional[dict]:
        """Fetch and parse _patchinfo XML metadata if present (used by MLM)."""
        raw = self.api_bytes(f"/source/{self._q(project)}/{self._q(pkg)}/_patchinfo")
        if not raw:
            return None
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            return None
        summary = (root.findtext("summary") or "").strip()
        description = re.sub(r"\s+", " ", (root.findtext("description") or "")).strip()
        category = (root.findtext("category") or "").strip()
        rating = (root.findtext("rating") or "").strip()
        if not any((summary, description, category, rating)):
            return None
        return {
            "summary": summary,
            "description": description,
            "category": category,
            "rating": rating,
        }

    def fetch_changes_file(self, project: str, package: str) -> str:
        """Fetch RPM .changes or Debian changelog/changes file for a source package."""
        listing = self.api_xml(f"/source/{self._q(project)}/{self._q(package)}")
        if listing is None:
            return ""
        entry_names = [entry.get("name", "") for entry in listing.findall("entry")]
        changes_files = [
            n for n in entry_names
            if n.endswith(".changes") or n in {"changelog", "debian.changelog"}
        ]
        if not changes_files:
            return ""
        base_pkg = package.split(".", 1)[0]
        preferred = [
            f"{base_pkg}.changes",
            f"{package}.changes",
            "debian.changelog",
            "changelog",
        ]
        target = next((p for p in preferred if p in changes_files), sorted(changes_files)[0])
        raw = self.api_bytes(
            f"/source/{self._q(project)}/{self._q(package)}/{self._q(target)}"
        )
        return raw.decode("utf-8", errors="replace") if raw else ""

    def list_build_package_entries(self, project: str, repo: str, arch: str) -> List[Dict[str, str]]:
        root = self.api_xml(f"/build/{self._q(project)}/{self._q(repo)}/{self._q(arch)}")
        if root is not None:
            entries: List[Dict[str, str]] = []
            for e in root.findall("entry"):
                name = (e.get("name") or "").strip()
                if not name:
                    continue
                entries.append({
                    "name": name,
                    "code": (e.get("code") or "").strip(),
                    "srcmd5": (e.get("srcmd5") or "").strip(),
                    "verifymd5": (e.get("verifymd5") or "").strip(),
                })
            entries.sort(key=lambda item: item["name"])
            return entries
        return [{"name": pkg} for pkg in sorted(self.list_source_infos(project).keys())]

    def list_binary_entries(
        self, project: str, repo: str, arch: str, package: str
    ) -> List[Dict[str, str]]:
        root = self.api_xml(
            f"/build/{self._q(project)}/{self._q(repo)}/{self._q(arch)}/{self._q(package)}"
        )
        if root is None:
            return []
        entries: List[Dict[str, str]] = []
        for b in root.findall("binary"):
            filename = (b.get("filename") or "").strip()
            if not filename:
                continue
            entries.append({
                "filename": filename,
                "size": (b.get("size") or "").strip(),
                "mtime": (b.get("mtime") or "").strip(),
                "md5": (b.get("md5") or "").strip(),
            })
        return entries

    @staticmethod
    def _binary_meta_file(dest_file: Path) -> Path:
        return dest_file.with_name(f"{dest_file.name}.meta.json")

    def _matches_remote_fingerprint(
        self,
        dest_file: Path,
        remote_meta: Optional[Dict[str, str]],
        listing_fingerprint: Optional[str],
    ) -> bool:
        if self.refresh_cache or not remote_meta:
            return False
        meta_file = self._binary_meta_file(dest_file)
        try:
            if not dest_file.exists() or dest_file.stat().st_size <= 0:
                return False
            if not meta_file.exists():
                return False
            cached = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        if cached.get("filename") != remote_meta.get("filename"):
            return False
        for key in ("md5", "size", "mtime"):
            r_val = remote_meta.get(key, "")
            if r_val and cached.get(key, "") != r_val:
                return False
        if listing_fingerprint and cached.get("listing_fingerprint"):
            if cached.get("listing_fingerprint") != listing_fingerprint:
                return False
        expected_sha256 = cached.get("sha256", "")
        if expected_sha256:
            actual_sha256 = hashlib.sha256(dest_file.read_bytes()).hexdigest()
            if actual_sha256 != expected_sha256:
                return False
        return True

    def download_binary(
        self,
        project: str,
        repo: str,
        arch: str,
        package: str,
        filename: str,
        remote_meta: Optional[Dict[str, str]] = None,
        listing_fingerprint: Optional[str] = None,
    ) -> Optional[Path]:
        host = urllib.parse.urlparse(self.api_url).hostname or "obs"
        safe_proj = project.replace(":", "_")
        safe_pkg = package.replace(":", "_")
        dest_dir = self.workdir / host / safe_proj / repo / arch / safe_pkg
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_file = dest_dir / filename
        meta_file = self._binary_meta_file(dest_file)
        lock_file = dest_file.with_name(f"{dest_file.name}.lock")

        if self._matches_remote_fingerprint(dest_file, remote_meta, listing_fingerprint):
            return dest_file
        if remote_meta is None and self._is_fresh(dest_file):
            return dest_file

        path = (
            f"/build/{self._q(project)}/{self._q(repo)}/"
            f"{self._q(arch)}/{self._q(package)}/{self._q(filename)}"
        )

        try:
            # Serialize per-binary downloads across threads/processes and publish
            # the payload before the metadata generation record.
            with open(lock_file, "a+", encoding="utf-8") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                try:
                    if self._matches_remote_fingerprint(dest_file, remote_meta, listing_fingerprint):
                        return dest_file
                    data = self._osc_api_bytes(path)
                    if data is None:
                        return None
                    digest = hashlib.sha256(data).hexdigest()
                    meta_payload = {
                        "filename": filename,
                        "size": (remote_meta or {}).get("size", str(len(data))),
                        "mtime": (remote_meta or {}).get("mtime", ""),
                        "md5": (remote_meta or {}).get("md5", ""),
                        "sha256": digest,
                        "listing_fingerprint": listing_fingerprint or "",
                    }
                    self._atomic_replace_bytes(dest_file, data)
                    self._atomic_replace_bytes(
                        meta_file, json.dumps(meta_payload, sort_keys=True).encode("utf-8")
                    )
                finally:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        except OSError:
            return None
        return dest_file


# --- Repository discovery & tracker compilation -----------------------------


def _format_repo_summary(repo_archs: Dict[str, List[str]]) -> str:
    if not repo_archs:
        return "(none)"
    parts = []
    for name in sorted(repo_archs.keys()):
        archs = sorted(set(repo_archs[name]))
        parts.append(f"{name}({','.join(archs)})" if archs else name)
    return ", ".join(parts)


def log_and_build_repo_summary(
    client: ObsClient,
    base_project: str,
    target_project: str,
    container_candidates: Sequence[str],
    non_rpm_repos: Set[str],
    meta_cache_ttl: int = 3600,
    container_repo_spec: str = "auto",
) -> dict:
    base_meta = client.list_project_repo_archs(base_project, meta_cache_ttl=meta_cache_ttl)
    target_meta = client.list_project_repo_archs(target_project, meta_cache_ttl=meta_cache_ttl)
    shared_names = sorted(set(base_meta.keys()) & set(target_meta.keys()))
    shared_container_candidates = [r for r in container_candidates if r in shared_names]
    shared_rpm_repos = [r for r in shared_names if r not in non_rpm_repos]

    print(f"[Repos] base ({base_project}): {_format_repo_summary(base_meta)}", file=sys.stderr)
    print(f"[Repos] target ({target_project}): {_format_repo_summary(target_meta)}", file=sys.stderr)
    print(
        f"[Repos] shared: {', '.join(shared_names) or '(none)'} "
        f"| container_candidates: {', '.join(shared_container_candidates) or '(none)'} "
        f"| rpm/pkg: {', '.join(shared_rpm_repos) or '(none)'}",
        file=sys.stderr,
    )
    spec_lower = (container_repo_spec or "auto").strip().lower()
    if spec_lower == "none":
        pass
    elif ":" in container_repo_spec:
        left_spec, right_spec = [p.strip() for p in container_repo_spec.split(":", 1)]
        left_ok = (
            left_spec.lower() in {"none", "auto"}
            or any(r in base_meta for r in _parse_csv_list(left_spec))
        )
        right_ok = (
            right_spec.lower() in {"none", "auto"}
            or any(r in target_meta for r in _parse_csv_list(right_spec))
        )
        if left_ok and right_ok:
            print(
                f"[Info] Using asymmetric container repo spec ({container_repo_spec}); "
                f"skipping shared-repo candidate check.",
                file=sys.stderr,
            )
        else:
            print(
                f"[Warn] Asymmetric container repo spec ({container_repo_spec}) is missing "
                f"on one or both sides; continuing with available sources.",
                file=sys.stderr,
            )
    elif not shared_container_candidates:
        print(
            f"[Info] No shared container candidate repos ({', '.join(container_candidates)}) "
            f"between {base_project} and {target_project}; continuing with direct sources / client tools.",
            file=sys.stderr,
        )

    return {
        "base": base_meta,
        "target": target_meta,
        "shared": shared_names,
        "shared_container_candidates": shared_container_candidates,
        "shared_rpm": shared_rpm_repos,
    }


def infer_side_container_repos(
    requested: str,
    side_repos: List[str],
    container_candidates: Sequence[str],
    allow_images_fallback: bool = False,
) -> List[str]:
    available = set(side_repos)
    if requested.lower() == "none":
        return []
    if requested.lower() != "auto":
        requested_list = _parse_csv_list(requested)
        missing = [r for r in requested_list if r not in available]
        if missing:
            raise RuntimeError(
                f"Requested container repo(s) not available: {', '.join(missing)} "
                f"(available: {', '.join(sorted(available)) or 'none'})."
            )
        return requested_list

    for cand in container_candidates:
        if cand in available:
            return [cand]

    heuristic = sorted(
        r for r in available
        if "container" in r.lower() and "kiwi" not in r.lower()
    )
    if heuristic:
        return heuristic

    if allow_images_fallback and "images" in available:
        return ["images"]

    return []


def _parse_asymmetric_container_repo_spec(
    requested: str,
    base_proj_repos: List[str],
    target_proj_repos: List[str],
    container_candidates: Sequence[str],
) -> Optional[Tuple[List[str], List[str]]]:
    """Support explicit base:target container repo pairs (e.g., 'containerfile:images')."""
    if ":" not in requested or requested.lower() == "none":
        return None
    left, right = requested.split(":", 1)
    base_side = infer_side_container_repos(left, base_proj_repos, container_candidates)
    target_side = infer_side_container_repos(right, target_proj_repos, container_candidates)
    return base_side, target_side


def resolve_repos(
    requested: str,
    base_repos: List[str],
    target_repos: List[str],
    is_container: bool,
    container_candidates: Sequence[str] = DEFAULT_CONTAINER_REPO_CANDIDATES,
    non_rpm_repos: Set[str] = set(DEFAULT_NON_RPM_REPOS),
    priority_prefixes: Sequence[str] = DEFAULT_BUILD_REPO_PRIORITY,
    fallback_repos: Sequence[str] = DEFAULT_BUILD_REPO_FALLBACK,
) -> List[str]:
    shared = [r for r in target_repos if r in set(base_repos)]
    if requested.lower() == "none":
        return []
    if requested.lower() != "auto":
        return _parse_csv_list(requested)

    if is_container:
        found = [r for r in container_candidates if r in shared]
        if found:
            return found
        raise RuntimeError(
            f"No shared container candidate repos ({', '.join(container_candidates)}) "
            f"found between base ({sorted(set(base_repos))}) and target ({sorted(set(target_repos))})."
        )

    pkg_shared = [r for r in shared if r not in non_rpm_repos]
    if pkg_shared:
        def sort_key(repo_name: str) -> Tuple[int, str]:
            for idx, pref in enumerate(priority_prefixes):
                if repo_name.startswith(pref):
                    return (idx, repo_name)
            return (len(priority_prefixes), repo_name)
        return sorted(pkg_shared, key=sort_key)

    if shared:
        return sorted(shared)
    return list(fallback_repos)


def compile_issue_trackers(trackers: List[dict]) -> List[dict]:
    compiled: List[dict] = []
    for t in trackers:
        name = (t.get("name") or "").strip()
        raw_re = (t.get("regex") or "").strip()
        if not name or not raw_re:
            continue
        pattern = raw_re.replace("@@@", r"(.+?)")
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error:
            print(f"[Warn] Skipping invalid regex for tracker '{name}': {raw_re}", file=sys.stderr)
            continue
        is_internal = (
            name.lower() in INTERNAL_TRACKER_NAMES
            or not bool(t.get("publish_issues", True))
        )
        compiled.append({
            "name": name.lower(),
            "kind": (t.get("kind") or "").strip().lower(),
            "label": (t.get("label") or f"{name}#@@@").strip(),
            "internal": is_internal,
            "regex": rx,
        })
    return compiled


def _format_tracker_match(label: str, match_val: object) -> str:
    if isinstance(match_val, tuple):
        val = "-".join(str(part) for part in match_val if part)
    else:
        val = str(match_val)
    if "@@@" in label:
        formatted = label.replace("@@@", val)
    else:
        formatted = f"{label}{val}"
    if formatted.lower().startswith("boo#"):
        formatted = "bsc#" + formatted[4:]
    return formatted


def extract_refs_from_text(text: str, compiled_trackers: List[dict]) -> Dict[str, List[str]]:
    cves: Set[str] = set()
    bscs: Set[str] = set()
    ghs: Set[str] = set()
    fates: Set[str] = set()
    jscs: Set[str] = set()
    internal_issues: Set[str] = set()
    other_issues: Set[str] = set()

    for tr in compiled_trackers:
        matches = tr["regex"].findall(text)
        if not matches:
            continue
        name = tr["name"]
        kind = tr["kind"]
        label = tr["label"]

        for m in matches:
            formatted = _format_tracker_match(label, m)
            if tr["internal"]:
                internal_issues.add(formatted)
            elif kind == "cve" or name == "cve":
                canon = canonicalize_cve_id(formatted)
                if canon:
                    cves.add(canon)
            elif kind == "bugzilla" or name in {"bnc", "bsc", "boo"}:
                bscs.add(formatted)
            elif kind == "github" or name in {"gh", "github"}:
                ghs.add(formatted)
            elif kind == "fate" or name == "fate":
                fates.add(formatted)
            elif kind == "jira" or name == "jsc":
                jscs.add(formatted)
            else:
                prefix = f"{name}#"
                entry = formatted if formatted.lower().startswith(prefix) else f"{name}:{formatted}"
                other_issues.add(entry)

    hash_cves, _ = find_changes_hash_cves(text)
    cves.update(hash_cves)

    return {
        "cves": sorted(cves),
        "bscs": sorted(bscs),
        "ghs": sorted(ghs),
        "fates": sorted(fates),
        "jscs": sorted(jscs),
        "internal_issues": sorted(internal_issues),
        "other_issues": sorted(other_issues),
    }


def extract_added_changes(
    old_text: str,
    new_text: str,
    compiled_trackers: List[dict],
) -> Tuple[str, Dict[str, List[str]], List[dict]]:
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    added: List[str] = []
    for line in difflib.unified_diff(old_lines, new_lines, n=0, lineterm=""):
        if line.startswith("+++") or line.startswith("---") or line.startswith("@@"):
            continue
        if line.startswith("+"):
            added.append(line[1:])
    joined = "\n".join(added).strip()
    refs = extract_refs_from_text(joined, compiled_trackers)
    _, hash_findings = find_changes_hash_cves(joined)
    return joined, refs, hash_findings


# --- SPDX SBOM parsing & binary diff collectors -----------------------------


def _load_spdx_payload(path: Path) -> Optional[dict]:
    try:
        raw = path.read_bytes()
        if path.name.endswith(".gz"):
            raw = gzip.decompress(raw)
        return json.loads(raw.decode("utf-8", errors="replace"))
    except (OSError, gzip.BadGzipFile, json.JSONDecodeError):
        return None


def _parse_spdx_packages(doc: dict) -> Tuple[Dict[str, Dict[str, Optional[str]]], Dict[str, str]]:
    """Return (rpm_map, disturls_by_rpm) from an SPDX JSON SBOM document."""
    rpms: Dict[str, Dict[str, Optional[str]]] = {}
    disturls: Dict[str, str] = {}

    for pkg in doc.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = (pkg.get("name") or "").strip()
        version = (pkg.get("versionInfo") or "").strip()
        if not name:
            continue

        purl_source: Optional[str] = None
        disturl_val: Optional[str] = None
        for ref in pkg.get("externalRefs") or []:
            if not isinstance(ref, dict):
                continue
            ref_type = (ref.get("referenceType") or "").lower()
            locator = (ref.get("referenceLocator") or "").strip()
            if "purl" in ref_type and locator:
                purl_source = source_rpm_from_purl(locator)
            if "disturl" in ref_type and locator:
                disturl_val = locator

        for ann in pkg.get("annotations") or []:
            if isinstance(ann, dict):
                comment = (ann.get("comment") or "").strip()
                if comment.startswith("obs://") and not disturl_val:
                    disturl_val = comment

        if version:
            rpms[name] = {
                "version": version,
                "purl_source_pkg": purl_source,
                "disturl": disturl_val,
            }
        if disturl_val:
            disturls[name] = disturl_val

    return rpms, disturls


def collect_container_spdx(
    client: ObsClient,
    project: str,
    repos: List[str],
    arch: str,
    filter_re: Optional[re.Pattern],
    workers: int,
) -> Tuple[Dict[str, Dict[str, Dict[str, Optional[str]]]], Dict[str, Dict[str, str]]]:
    """Collect SPDX package maps for all container packages in a project/repo/arch."""
    spdx_by_container: Dict[str, Dict[str, Dict[str, Optional[str]]]] = {}
    disturls_by_container: Dict[str, Dict[str, str]] = {}

    tasks: List[Tuple[int, str, str, Optional[int]]] = []
    for repo_idx, repo in enumerate(repos):
        entries = client.list_build_package_entries(project, repo, arch)
        for ent in entries:
            pkg_name = ent.get("name", "")
            if not pkg_name or _is_patchinfo_or_product_pkg(pkg_name):
                continue
            _, incident, _ = parse_container_package_name(pkg_name)
            key = normalize_container_key(pkg_name)
            if filter_re and not filter_re.search(key):
                continue
            tasks.append((repo_idx, repo, pkg_name, incident))

    def _fetch_one(repo_idx: int, repo: str, pkg_name: str, incident: Optional[int]):
        bins = client.list_binary_entries(project, repo, arch, pkg_name)
        spdx_bins = [
            b for b in bins
            if b.get("filename", "").endswith((".spdx.json", ".spdx.json.gz"))
        ]
        if not spdx_bins:
            return None
        chosen = sorted(spdx_bins, key=lambda b: b["filename"])[-1]
        fp = _compute_listing_fingerprint(bins)
        local_path = client.download_binary(
            project=project,
            repo=repo,
            arch=arch,
            package=pkg_name,
            filename=chosen["filename"],
            remote_meta=chosen,
            listing_fingerprint=fp,
        )
        if not local_path:
            return None
        doc = _load_spdx_payload(local_path)
        if not doc:
            return None
        rpms, durls = _parse_spdx_packages(doc)
        key = normalize_container_key(pkg_name)
        rank = (incident if incident is not None else -1, -repo_idx, pkg_name)
        return rank, key, rpms, durls

    if not tasks:
        return spdx_by_container, disturls_by_container

    best_rank_by_key: Dict[str, Tuple[int, int, str]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(_fetch_one, repo_idx, repo, pkg, incident)
            for repo_idx, repo, pkg, incident in tasks
        ]
        for fut in as_completed(futures):
            res = fut.result()
            if not res:
                continue
            rank, key, rpms, durls = res
            prev = best_rank_by_key.get(key)
            if prev is not None and rank <= prev:
                continue
            best_rank_by_key[key] = rank
            if rpms:
                spdx_by_container[key] = rpms
            if durls:
                disturls_by_container[key] = durls

    return spdx_by_container, disturls_by_container


def collect_deb_binary_diffs(
    client: ObsClient,
    base_project: str,
    target_project: str,
    repos: List[str],
    packages: List[str],
    workers: int,
    base_repo_archs: Optional[Dict[str, List[str]]] = None,
    target_repo_archs: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, dict]:
    """Compare .deb binary artifacts across Debian/Ubuntu repos and archs using cached repo_archs."""
    results: Dict[str, dict] = {}
    if not repos or not packages:
        return results

    b_meta = base_repo_archs if base_repo_archs is not None else client.list_project_repo_archs(base_project)
    t_meta = target_repo_archs if target_repo_archs is not None else client.list_project_repo_archs(target_project)

    def _inspect_pkg(pkg: str):
        base_debs: Dict[str, Tuple[str, str]] = {}
        target_debs: Dict[str, Tuple[str, str]] = {}

        for proj, rmeta, dst in (
            (base_project, b_meta, base_debs),
            (target_project, t_meta, target_debs),
        ):
            for repo in repos:
                archs = rmeta.get(repo) or ["x86_64", "aarch64", "all"]
                for arch in archs:
                    for b in client.list_binary_entries(proj, repo, arch, pkg):
                        fn = b.get("filename", "")
                        m = _DEB_BINARY_RE.match(fn)
                        if not m:
                            continue
                        key = f"{m.group('name')} ({repo}/{arch})"
                        dst[key] = (m.group("ver"), fn)

        changed = {
            k: {"old": base_debs[k][0], "new": target_debs[k][0]}
            for k in sorted(base_debs.keys() & target_debs.keys())
            if base_debs[k][0] != target_debs[k][0]
        }
        added = {k: target_debs[k][0] for k in sorted(target_debs.keys() - base_debs.keys())}
        removed = {k: base_debs[k][0] for k in sorted(base_debs.keys() - target_debs.keys())}
        if changed or added or removed:
            return pkg, {"added": added, "removed": removed, "changed": changed}
        return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_inspect_pkg, p) for p in packages]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                results[res[0]] = res[1]
    return results


def render_cross_arch_drift(reports_by_arch: Dict[str, dict]) -> str:
    arches = list(reports_by_arch.keys())
    if len(arches) < 2:
        return ""

    lines = ["## 4. Cross-Architecture Drift (Divergences Only)", ""]
    for side, only_key in (
        ("Base", "base_only_containers"),
        ("Target", "target_only_containers"),
    ):
        sets_by_arch = {
            a: set(reports_by_arch[a]["containers_spdx"]["matched_containers"])
            | set(reports_by_arch[a]["containers_spdx"].get(only_key, []))
            for a in arches
        }
        union_containers = sorted(set().union(*sets_by_arch.values()))
        asym = [
            f"`{c}` (present in: {', '.join(a for a in arches if c in sets_by_arch[a])})"
            for c in union_containers
            if not all(c in sets_by_arch[a] for a in arches)
        ]
        if asym:
            lines.append(f"### {side} Container Presence Differences")
            for entry in asym:
                lines.append(f"- {entry}")
            lines.append("")
    return "\n".join(lines)


# --- AsciiDoc & Markdown rendering (deduplication & link hygiene) -----------


def _fmt_cve_link(cve: str) -> str:
    c = cve.strip().upper()
    return f"https://www.suse.com/security/cve/{c}.html[{c}]"


def _fmt_bsc_link(bsc: str) -> Optional[str]:
    token = bsc.strip()
    if not re.match(r"^(?:bsc|bnc)#\d+$", token, re.IGNORECASE):
        return None
    num = token.split("#", 1)[1]
    return f"https://bugzilla.suse.com/show_bug.cgi?id={num}[bsc#{num}]"


def _linkify_and_collect_bscs(text: str) -> Tuple[str, Set[str]]:
    found_nums: Set[str] = set()

    def _repl(match: re.Match) -> str:
        num = match.group(1)
        found_nums.add(num)
        return f"https://bugzilla.suse.com/show_bug.cgi?id={num}[bsc#{num}]"

    linked = _INLINE_BSC_RE.sub(_repl, text)
    linked = re.sub(r'\[(https?://[^\s\[]+\[[^\]]+\])\]', r'\1', linked)
    return linked, found_nums


def _format_highlight_refs(cves: Sequence[str], bscs: Sequence[str], detail_text: str) -> str:
    linked_detail, inline_nums = _linkify_and_collect_bscs(detail_text)
    for m in _INLINE_BSC_RE.finditer(linked_detail):
        inline_nums.add(m.group(1))
    remaining_bscs: List[str] = []
    for b in bscs:
        lnk = _fmt_bsc_link(b)
        if not lnk:
            continue
        m = re.search(r"id=(\d+)\[", lnk)
        if m and m.group(1) in inline_nums:
            continue
        if lnk not in remaining_bscs:
            remaining_bscs.append(lnk)

    cve_set = {c.strip().upper() for c in cves if c.strip()}
    if cve_set and linked_detail:
        cve_alt = "|".join(re.escape(c) for c in sorted(cve_set, key=len, reverse=True))
        linked_detail = re.sub(
            rf"^(?:{cve_alt})\s*:\s*",
            "",
            linked_detail,
            flags=re.IGNORECASE,
        )

    rendered_nums: Set[str] = set(inline_nums)
    for lnk in remaining_bscs:
        m = re.search(r"id=(\d+)\[", lnk)
        if m:
            rendered_nums.add(m.group(1))

    if rendered_nums and linked_detail:
        def _drop_echo(match: re.Match) -> str:
            num = match.group(1)
            return "" if num in rendered_nums else match.group(0)

        linked_detail = re.sub(
            r"(?:;\s*)?\s*\(\s*(?:bsc|bnc)#(\d+)\s*\)",
            _drop_echo,
            linked_detail,
            flags=re.IGNORECASE,
        )
        linked_detail = re.sub(
            r"(?<!\[)\s*;?\s*(?:bsc|bnc)#(\d+)\b(?!\])",
            _drop_echo,
            linked_detail,
            flags=re.IGNORECASE,
        )
        linked_detail = re.sub(r"\s{2,}", " ", linked_detail).strip(" ;")

    cve_part = ", ".join(_fmt_cve_link(c) for c in cves)
    tail_bsc_part = ", ".join(remaining_bscs)

    parts: List[str] = []
    if cve_part:
        parts.append(cve_part)
    if linked_detail:
        parts.append(f"— {linked_detail}.")
    if tail_bsc_part:
        parts.append(f"({tail_bsc_part})")
    return " ".join(parts)


def _filter_recent_cves(cves: Sequence[str], min_year: int) -> List[str]:
    if min_year <= 0:
        return list(cves)
    kept: List[str] = []
    for cve in cves:
        m = re.match(r"^CVE-(\d{4})-\d+$", cve.strip().upper())
        if m and int(m.group(1)) >= min_year:
            kept.append(cve)
    return kept


def _collapse_scope_items(items: List[dict]) -> List[dict]:
    # Preserve distinct source-package identities rather than collapsing by name prefix.
    return items


def _summarize_changes_diff(changes_diff: str, max_items: int = 2) -> List[str]:
    items: List[str] = []
    current: List[str] = []

    def _flush() -> None:
        if not current:
            return
        text = re.sub(r"\s+", " ", " ".join(current)).strip()
        text = re.sub(r"[:;,.]+$", "", text).strip()
        text = re.sub(r"(?:^|\s);?\s*\(?add(?:ed)?\)?$", "", text, flags=re.IGNORECASE).strip()
        text = re.sub(r"[:;,.]+$", "", text).strip()
        if not text or text.endswith(":"):
            return
        if text not in items:
            items.append(text)

    for raw_line in (changes_diff or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("---") or "faketagger@suse.inet" in line:
            continue
        if _CHANGES_SEP_RE.match(line) or _CHANGES_HEADER_RE.match(line) or _DEB_CHANGELOG_HEADER_RE.match(line):
            _flush()
            current = []
            continue
        if line.startswith(("- ", "* ")):
            _flush()
            current = [line[2:].strip()]
            if len(items) >= max_items:
                current = []
                break
        elif current:
            current.append(line)

    if len(items) < max_items:
        _flush()
    return items[:max_items]


def _extract_cve_change_lines(changes_diff: str, max_lines: int = 3) -> List[str]:
    """Pull concise changelog entries mentioning CVE- or CVE# for security highlights."""
    hits: List[str] = []
    for raw_line in (changes_diff or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("---") or "faketagger@suse.inet" in line:
            continue
        if re.search(r"\bCVE[-#]\d{4}-\d+\b", line, re.IGNORECASE):
            cleaned = re.sub(r"^[-*]\s*", "", line).strip().rstrip(".")
            if re.search(
                r"\b(?:via|by|for|of|to|the|and|or|to\s+fix|to\s+version)$",
                cleaned,
                re.IGNORECASE,
            ):
                continue
            if cleaned and cleaned not in hits:
                hits.append(cleaned)
                if len(hits) >= max_lines:
                    break
    return hits


def _extract_issue_change_lines(changes_diff: str, max_lines: int = 2) -> List[str]:
    """Generic fallback: pull changelog lines referencing any tracker ID when no CVE line matched."""
    hits: List[str] = []
    for raw_line in (changes_diff or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("---") or "faketagger@suse.inet" in line:
            continue
        if _ISSUE_LINE_RE.search(line):
            cleaned = re.sub(r"^[-*]\s*", "", line).strip().rstrip(".")
            if re.search(r"\b(?:via|by|for|of|to|the|and|or)$", cleaned, re.IGNORECASE):
                continue
            if cleaned and cleaned not in hits:
                hits.append(cleaned)
                if len(hits) >= max_lines:
                    break
    return hits


def _highlight_details(info: dict, diff_txt: str) -> List[str]:
    details = _extract_cve_change_lines(diff_txt)
    if details:
        return details
    issue_lines = _extract_issue_change_lines(diff_txt)
    if issue_lines:
        return issue_lines
    summary = info.get("changes_summary") or []
    if summary:
        return list(summary[:1])
    return _summarize_changes_diff(diff_txt, max_items=1)


def _split_refs_for_layout(
    cves: Sequence[str],
    bscs: Sequence[str],
    max_inline: int = 4,
) -> Tuple[List[str], List[str], List[str], List[str]]:
    cve_list = list(cves)
    bsc_list = list(bscs)
    return (
        cve_list[:max_inline],
        cve_list[max_inline:],
        bsc_list[:max_inline],
        bsc_list[max_inline:],
    )


def _safe_format_text(template: str, mapping: Dict[str, str]) -> str:
    try:
        return template.format_map(mapping)
    except (KeyError, ValueError):
        return template


def render_asciidoc(
    report: dict,
    release_title: str = "Security and dependency update",
    base_version: str = "",
    target_version: str = "",
    release_intro: str = "",
    update_note: str = "",
    section_title: str = "Container and Runtime Dependency Updates",
    section_lead: str = "",
    cve_min_year: int = DEFAULT_CVE_MIN_YEAR,
) -> str:
    meta = report["metadata"]
    spdx = report["containers_spdx"]
    grouped = spdx.get("grouped_updates", {})
    enr = spdx.get("parent_enrichment", {})
    findings = spdx.get("invalid_tracker_findings", [])
    direct_src = report.get("direct_sources", {})
    modified_src = direct_src.get("modified", {})
    patchinfo = meta.get("patchinfo") or {}

    base_ver = base_version.strip()
    target_ver = target_version.strip()
    if base_ver and target_ver:
        version_span = f"`{base_ver}` to `{target_ver}`"
    elif target_ver:
        version_span = f"`{target_ver}`"
    elif base_ver:
        version_span = f"`{base_ver}`"
    else:
        version_span = f"`{meta['base_project']}` to `{meta['target_project']}`"

    fmt_map = {
        "base_version": base_ver,
        "target_version": target_ver,
        "version_span": version_span,
        "arch": meta["arch"],
    }

    has_spdx_bullets = any(
        _collapse_scope_items(grouped.get(scope, {}).get("version_and_checkin", []))
        for scope in ("Server", "Proxy", "Server & Proxy", "Monitoring / Other")
    )

    default_intro = (
        f"This update reflects package and container dependency changes from {version_span}."
        if has_spdx_bullets
        else f"This update reflects package and client-tool changes from {version_span}."
    )
    default_section_title = (
        "Container and Runtime Dependency Updates"
        if has_spdx_bullets
        else "Client Tools and Package Updates"
    )
    default_lead = (
        "Refreshing the server, proxy, and monitoring container images brings security "
        "backports and bug fixes from the underlying packages:"
        if has_spdx_bullets
        else "Updated client tools, monitoring components, and supporting packages in this diff:"
    )

    intro_text = (
        _safe_format_text(release_intro.strip(), fmt_map)
        if release_intro.strip()
        else default_intro
    )
    resolved_section_title = (
        section_title.strip()
        if section_title.strip()
        else default_section_title
    )
    lead_text = (
        _safe_format_text(section_lead.strip(), fmt_map)
        if section_lead.strip()
        else default_lead
    )

    lines: List[str] = [
        f"==== {release_title} ({meta['arch']})",
        "",
        intro_text,
    ]
    if patchinfo.get("summary"):
        lines.extend(["", f"*Patch summary:* {patchinfo['summary']}"])
    if patchinfo.get("description"):
        lines.extend(["", patchinfo["description"]])
    if update_note.strip():
        lines.extend(["", _safe_format_text(update_note.strip(), fmt_map)])

    non_bsc_refs: List[str] = []
    surfaced_cves: Set[str] = {
        c.strip().upper() for c in spdx.get("enriched_issues", {}).get("cves", [])
    }
    surfaced_bscs: Set[str] = {
        b.strip().lower() for b in spdx.get("enriched_issues", {}).get("bscs", [])
    }

    # Collect 2025+ CVE highlights first, then splice them at highlight_insert_idx
    # once scope/client sections determine highlighted_pkgs (avoids duplicates).
    cve_highlight_entries: List[Tuple[str, str]] = []
    seen_cve_pkgs: Set[str] = set()
    for parent in sorted(enr.keys()):
        if parent not in modified_src:
            continue
        seen_cve_pkgs.add(parent)
        info = enr[parent]
        attrs = info.get("cve_attribution")
        source_cves = attrs.get("new_fix_cves", []) if isinstance(attrs, dict) else info.get("cves", [])
        cves = _filter_recent_cves(source_cves, cve_min_year)
        if not cves:
            continue
        surfaced_cves.update(c.strip().upper() for c in cves)
        surfaced_bscs.update(b.strip().lower() for b in info.get("bscs", []))
        for b in info.get("bscs", []):
            if _fmt_bsc_link(b) is None:
                non_bsc_refs.append(f"{parent}: {b}")
        diff_txt = (modified_src.get(parent) or {}).get("changes_diff", "")
        details = _highlight_details(info, diff_txt)
        detail_text = "; ".join(details) if details else ""
        body = _format_highlight_refs(cves, info.get("bscs", []), detail_text)
        containers = (spdx.get("aggregated_updates", {}).get(parent) or {}).get("containers", [])
        c_str = f" in {', '.join(f'`{c}`' for c in containers)}" if containers else ""
        sep = " " if body else ""
        cve_highlight_entries.append((parent, f"** `{parent}`{c_str}{sep}{body}"))

    for pkg in sorted(modified_src.keys()):
        if pkg in seen_cve_pkgs or pkg.endswith("-aggregate"):
            continue
        info = modified_src[pkg]
        attrs = info.get("cve_attribution")
        source_cves = attrs.get("new_fix_cves", []) if isinstance(attrs, dict) else info.get("cves", [])
        cves = _filter_recent_cves(source_cves, cve_min_year)
        if not cves:
            continue
        surfaced_cves.update(c.strip().upper() for c in cves)
        surfaced_bscs.update(b.strip().lower() for b in info.get("bscs", []))
        for b in info.get("bscs", []):
            if _fmt_bsc_link(b) is None:
                non_bsc_refs.append(f"{pkg}: {b}")
        diff_txt = info.get("changes_diff", "")
        details = _highlight_details(info, diff_txt)
        detail_text = "; ".join(details) if details else ""
        body = _format_highlight_refs(cves, info.get("bscs", []), detail_text)
        cve_highlight_entries.append((pkg, f"** `{pkg}`{(' ' + body) if body else ''}"))

    highlight_insert_idx = len(lines)
    highlighted_pkgs: Set[str] = {pkg for pkg, _ in cve_highlight_entries} if has_spdx_bullets else set()

    lines.extend([
        "",
        f"===== {resolved_section_title}",
        "",
        lead_text,
        "",
    ])

    rendered_scope_parents: Set[str] = set()
    for scope in ("Server", "Proxy", "Server & Proxy", "Monitoring / Other"):
        raw_items = grouped.get(scope, {}).get("version_and_checkin", [])
        items = [
            it for it in _collapse_scope_items(raw_items)
            if it["parent"] not in highlighted_pkgs
        ]
        if not items:
            continue
        has_spdx_bullets = True
        lines.append(f"- *{scope} container dependencies:*")
        for item in items:
            parent = item["parent"]
            rendered_scope_parents.add(parent)
            info = enr.get(parent, {})
            attrs = info.get("cve_attribution")
            cves = attrs.get("new_fix_cves", []) if isinstance(attrs, dict) else info.get("cves", [])
            raw_bscs = info.get("bscs", [])
            surfaced_cves.update(c.strip().upper() for c in cves)
            surfaced_bscs.update(b.strip().lower() for b in raw_bscs)
            for b in raw_bscs:
                if _fmt_bsc_link(b) is None:
                    non_bsc_refs.append(f"{parent}: {b}")

            evr_pairs = ", ".join(f"`{o}` -> `{n}`" for o, n in item.get("transitions", []))
            containers = ", ".join(f"`{c}`" for c in item.get("containers", []))

            notes = info.get("changes_summary") or _summarize_changes_diff(
                (modified_src.get(parent) or {}).get("changes_diff", ""), max_items=1
            )
            note_text = "; ".join(notes) if notes else ""

            if cves:
                inline_cves, extra_cves, inline_bscs, extra_bscs = _split_refs_for_layout(cves, raw_bscs)
                body = _format_highlight_refs(inline_cves, inline_bscs, note_text)
                lines.append(f"** Updated `{parent}` ({evr_pairs}) in {containers}{(' ' + body) if body else ''}")
                if extra_cves or extra_bscs:
                    overflow_parts: List[str] = []
                    if extra_cves:
                        overflow_parts.append(
                            f"Additional CVEs ({len(extra_cves)}): "
                            + ", ".join(_fmt_cve_link(c) for c in extra_cves)
                        )
                    if extra_bscs:
                        extra_links = [lnk for b in extra_bscs if (lnk := _fmt_bsc_link(b)) is not None]
                        if extra_links:
                            overflow_parts.append(
                                f"Additional bugs ({len(extra_bscs)}): " + ", ".join(extra_links)
                            )
                    if overflow_parts:
                        lines.append("*** " + "; ".join(overflow_parts) + ".")
            else:
                inline_bscs_raw = raw_bscs[:4]
                extra_bscs_raw = raw_bscs[4:]
                bsc_links = [lnk for b in inline_bscs_raw if (lnk := _fmt_bsc_link(b)) is not None]
                ref_suffix = f" ({', '.join(bsc_links)})" if bsc_links else ""
                note_suffix = f" — {note_text}." if note_text else "."
                lines.append(f"** Updated `{parent}` ({evr_pairs}) in {containers}{ref_suffix}{note_suffix}")
                if extra_bscs_raw:
                    extra_links = [lnk for b in extra_bscs_raw if (lnk := _fmt_bsc_link(b)) is not None]
                    if extra_links:
                        lines.append(f"*** Additional bugs ({len(extra_bscs_raw)}): {', '.join(extra_links)}.")
        lines.append("")

    # Client-tools/RPM-only fallback: exclude CVE-highlighted packages so they
    # are not emitted twice.
    if not has_spdx_bullets:
        added = direct_src.get("added", [])
        deb_diffs = direct_src.get("deb_binary_diffs", {})
        if modified_src or added or deb_diffs:
            client_highlighted_pkgs = {pkg for pkg, _ in cve_highlight_entries}
            lines.append("- *Client tools and monitoring packages:*")
            for pkg in sorted(modified_src.keys()):
                if pkg.endswith("-aggregate") or pkg in client_highlighted_pkgs:
                    continue
                info = modified_src[pkg]
                cves = info.get("cves", [])
                raw_bscs = info.get("bscs", [])
                surfaced_cves.update(c.strip().upper() for c in cves)
                surfaced_bscs.update(b.strip().lower() for b in raw_bscs)
                for b in raw_bscs:
                    if _fmt_bsc_link(b) is None:
                        non_bsc_refs.append(f"{pkg}: {b}")
                notes = _summarize_changes_diff(info.get("changes_diff", "")) or list(info.get("changes_summary") or [])[:2]
                note_text = "; ".join(notes) if notes else ""
                if cves:
                    body = _format_highlight_refs(cves, raw_bscs, note_text)
                    lines.append(f"** Updated `{pkg}`{(' ' + body) if body else ''}.")
                else:
                    bsc_links = [lnk for b in raw_bscs if (lnk := _fmt_bsc_link(b)) is not None]
                    ref_suffix = f" ({', '.join(bsc_links)})" if bsc_links else ""
                    if note_text:
                        lines.append(f"** Updated `{pkg}`{ref_suffix}: {note_text}.")
                    else:
                        lines.append(f"** Updated `{pkg}`{ref_suffix}.")
            for pkg in added:
                lines.append(f"** Added `{pkg}`.")
            for pkg, dinfo in sorted(deb_diffs.items()):
                chg_count = len(dinfo.get("changed", {}))
                add_count = len(dinfo.get("added", {}))
                lines.append(
                    f"** Debian/Ubuntu `.deb` changes in `{pkg}` "
                    f"({chg_count} updated, {add_count} added)."
                )
            lines.append("")

    # Surface direct source changes not already listed under highlights or SPDX container scopes.
    spdx_parents = {
        it["parent"]
        for scope in ("Server", "Proxy", "Server & Proxy", "Monitoring / Other")
        for it in _collapse_scope_items(grouped.get(scope, {}).get("version_and_checkin", []))
    }
    extra_direct_pkgs = [
        p for p in sorted(modified_src.keys())
        if p not in spdx_parents
        and p not in highlighted_pkgs
        and not p.endswith("-aggregate")
    ]
    added_direct_pkgs = [p for p in direct_src.get("added", []) if p not in highlighted_pkgs]
    if has_spdx_bullets and (extra_direct_pkgs or added_direct_pkgs):
        lines.append("- *Direct source / container-dependency updates:*")
        for pkg in extra_direct_pkgs:
            info = modified_src[pkg]
            cves = info.get("cves") or []
            raw_bscs = info.get("bscs") or []
            surfaced_cves.update(c.strip().upper() for c in cves)
            surfaced_bscs.update(b.strip().lower() for b in raw_bscs)
            for b in raw_bscs:
                if _fmt_bsc_link(b) is None:
                    non_bsc_refs.append(f"{pkg}: {b}")
            notes = _summarize_changes_diff(info.get("changes_diff", ""), max_items=2)
            if not notes:
                notes = list(info.get("changes_summary") or [])[:2]
            note_text = "; ".join(notes) if notes else ""
            if cves:
                body = _format_highlight_refs(cves, raw_bscs, note_text)
                lines.append(f"** Updated `{pkg}`{(' ' + body) if body else ''}.")
            else:
                bsc_links = [lnk for b in raw_bscs if (lnk := _fmt_bsc_link(b)) is not None]
                ref_suffix = f" ({', '.join(bsc_links)})" if bsc_links else ""
                note_suffix = f" — {note_text}." if note_text else "."
                lines.append(f"** Updated `{pkg}`{ref_suffix}{note_suffix}")
        for pkg in added_direct_pkgs:
            lines.append(f"** Added `{pkg}`.")
        lines.append("")

    # Surface rebuild-only container parent dependencies and container presence deltas.
    rebuild_items = [
        (scope, it)
        for scope in ("Server", "Proxy", "Server & Proxy", "Monitoring / Other")
        for it in _collapse_scope_items(grouped.get(scope, {}).get("rebuild_only", []))
    ]
    target_only_c = list(spdx.get("target_only_containers", []))
    base_only_c = list(spdx.get("base_only_containers", []))
    already_reported_pkgs = (
        highlighted_pkgs
        | rendered_scope_parents
        | set(extra_direct_pkgs)
        | set(added_direct_pkgs)
        | set(modified_src.keys())
    )
    filtered_rebuild_items = [
        (scope, item)
        for scope, item in rebuild_items
        if item.get("parent") not in already_reported_pkgs
    ]

    if filtered_rebuild_items or target_only_c or base_only_c:
        lines.append("- *Container rebuilds and image deltas:*")
        for scope, item in filtered_rebuild_items:
            containers = ", ".join(f"`{c}`" for c in item.get("containers", []))
            lines.append(f"** Rebuild `{item['parent']}` ({scope}) in {containers}.")
        if target_only_c:
            lines.append(f"** Added containers: {', '.join(f'`{c}`' for c in target_only_c)}.")
        if base_only_c:
            lines.append(f"** Removed/unmatched base containers: {', '.join(f'`{c}`' for c in base_only_c)}.")
        lines.append("")

    if cve_highlight_entries and (has_spdx_bullets or any(
        _filter_recent_cves((modified_src.get(p) or {}).get("cves", []), cve_min_year)
        for p in modified_src
        if not p.endswith("-aggregate")
    )):
        highlight_lines = [
            "",
            "===== Security and CVE Highlights",
            "",
            f"- *Packages addressing CVEs ({cve_min_year}+) in this diff:*",
            *(bullet for _, bullet in cve_highlight_entries),
        ]
        lines[highlight_insert_idx:highlight_insert_idx] = highlight_lines

    # Scan emitted non-comment AsciiDoc lines so CVEs and bugs already rendered in
    # bullet prose (including unchanged-parent fallback summaries) are not echoed.
    for ln in lines:
        if ln.lstrip().startswith("//"):
            continue
        for m in re.finditer(r"\bCVE[-#]\d{4}-\d+\b", ln, re.IGNORECASE):
            canon = canonicalize_cve_id(m.group(0))
            if canon:
                surfaced_cves.add(canon)
        for m in _INLINE_BSC_RE.finditer(ln):
            surfaced_bscs.add(f"bsc#{m.group(1)}")
        for m in _BUGZILLA_URL_ID_RE.finditer(ln):
            surfaced_bscs.add(f"bsc#{m.group(1)}")

    def _norm_bsc_key(raw: str) -> str:
        tok = raw.strip().lower()
        m = re.match(r"^(?:bsc|bnc)#(\d+)$", tok)
        return f"bsc#{m.group(1)}" if m else tok

    surfaced_bscs_norm = {_norm_bsc_key(b) for b in surfaced_bscs}

    cand = spdx.get("candidate_issues", {})
    cand_cves = [
        c for c in cand.get("cves", [])
        if (canonicalize_cve_id(c) or c.strip().upper()) not in surfaced_cves
    ]
    cand_bscs = [
        b for b in cand.get("bscs", [])
        if _norm_bsc_key(b) not in surfaced_bscs_norm
    ]
    retro_cves = spdx.get("enriched_issues", {}).get("retroactive_cves", [])
    direct_findings = direct_src.get("invalid_tracker_findings", [])

    reviewer_lines: List[str] = []
    if retro_cves:
        reviewer_lines.append("// Review retroactive/late CVEs: " + ", ".join(retro_cves))
    if cand_cves:
        reviewer_lines.append("// Review unverified incident candidate CVEs: " + ", ".join(cand_cves))
    if cand_bscs:
        reviewer_lines.append("// Review unverified incident candidate bugs: " + ", ".join(cand_bscs))
    if non_bsc_refs:
        reviewer_lines.append("// Review non-Bugzilla tracker IDs: " + ", ".join(sorted(set(non_bsc_refs))))
    for row in list(findings) + list(direct_findings):
        reviewer_lines.append(
            f"// Submitter audit ({row.get('source', '')} / {row.get('parent', '')}): "
            f"{row.get('raw', '')} -> {row.get('normalized_to', '')}"
        )

    if reviewer_lines:
        lines.append("// --- Editorial / Submitter Follow-up (do not publish as-is) ---")
        lines.extend(reviewer_lines)
        lines.append("")

    return "\n".join(lines)


def render_markdown(
    report: dict,
    show_base_only: bool = False,
    include_internal_issues: bool = False,
    cross_arch_drift: str = "",
) -> str:
    lines: List[str] = []
    meta = report["metadata"]
    lines.append(f"# OBS Diff Report: `{meta['base_project']}` -> `{meta['target_project']}`")
    lines.append("")
    lines.append(f"- **API Endpoint:** `{meta['api_url']}`")
    lines.append(
        f"- **Container Repo(s) / Arch:** "
        f"`{', '.join(meta['container_repos']) or 'none'}` / `{meta['arch']}`"
    )
    patchinfo = meta.get("patchinfo") or {}
    if patchinfo.get("summary"):
        lines.append(f"- **Patchinfo Summary:** {patchinfo['summary']}")
    lines.append("")

    src = report["direct_sources"]
    lines.append("## 1. Direct OBS Source Package Changes")
    lines.append(
        f"- **Modified:** {len(src['modified'])} | "
        f"**Added in Target:** {len(src['added'])} | "
        f"**Base-only (historical/unbranched in Base):** {len(src['base_only'])}"
    )
    if show_base_only and src.get("base_only"):
        lines.append(f"- **Base-only packages:** {', '.join(f'`{p}`' for p in src['base_only'])}")
    if src.get("modified"):
        for pkg in sorted(src["modified"].keys()):
            info = src["modified"][pkg]
            refs_list = list(info.get("cves", [])) + list(info.get("bscs", []))
            if include_internal_issues:
                refs_list.extend(info.get("internal_issues", []))
            refs = ", ".join(refs_list)
            notes = _summarize_changes_diff(info.get("changes_diff", ""), max_items=1)
            extra = f" — {notes[0]}" if notes else ""
            lines.append(f"- **`{pkg}`**{f' ({refs})' if refs else ''}{extra}")
    if src.get("deb_binary_diffs"):
        lines.append(f"- **Debian/Ubuntu `.deb` packages changed:** {len(src['deb_binary_diffs'])}")
    lines.append("")

    cont = report["containers_spdx"]
    lines.append("## 2. Container Runtime Dependency Changes (`spdx.json`)")
    lines.append(
        f"- **Matched Containers Compared ({len(cont['matched_containers'])}):** "
        f"{', '.join(f'`{c}`' for c in cont['matched_containers']) or 'None'}"
    )
    if cont.get("downgrade_or_mixed_summary"):
        lines.append("### Downgrade / Mixed Direction Warnings")
        for row in cont["downgrade_or_mixed_summary"]:
            lines.append(f"- {row}")
    grouped = cont.get("grouped_updates", {})
    for scope in ("Server", "Proxy", "Server & Proxy", "Monitoring / Other"):
        items = grouped.get(scope, {}).get("version_and_checkin", [])
        if not items:
            continue
        lines.append(f"### {scope}")
        for it in items:
            pairs = ", ".join(f"`{o}` -> `{n}`" for o, n in it.get("transitions", []))
            containers = ", ".join(f"`{c}`" for c in it.get("containers", []))
            lines.append(f"- **`{it['parent']}`** ({pairs}) in {containers}")
    lines.append("")

    findings = list(cont.get("invalid_tracker_findings", [])) + list(src.get("invalid_tracker_findings", []))
    if findings:
        lines.append("### Invalid / Non-Canonical Trackers (For Submitter Follow-up)")
        for row in findings:
            norm = row.get("normalized_to") or "unmapped"
            reason = row.get("reason") or "uses CVE# instead of CVE- in .changes"
            lines.append(
                f"- `{row.get('source', '')}` (`{row.get('parent', '')}`): "
                f"raw `{row.get('raw', '')}` -> `{norm}` ({reason})"
            )
        lines.append("")

    if cross_arch_drift:
        lines.append(cross_arch_drift)

    return "\n".join(lines)


# --- Diff orchestration & report assembly -----------------------------------


def _apply_internal_issue_filter(report: dict, include_internal: bool) -> dict:
    if include_internal:
        return report
    direct = report.get("direct_sources", {})
    direct["all_internal_issues"] = []
    for info in (direct.get("modified") or {}).values():
        if isinstance(info, dict):
            info["internal_issues"] = []

    cont = report.get("containers_spdx", {})
    for info in (cont.get("parent_enrichment") or {}).values():
        if isinstance(info, dict):
            info["internal_issues"] = []
    for bucket_name in ("enriched_issues", "candidate_issues"):
        bucket = cont.get(bucket_name)
        if isinstance(bucket, dict):
            bucket["internal_issues"] = []
    return report


def _build_spdx_analysis(
    client: ObsClient,
    base_project: str,
    target_project: str,
    matched_containers: List[str],
    base_spdx: Dict[str, Dict[str, Dict[str, Optional[str]]]],
    target_spdx: Dict[str, Dict[str, Dict[str, Optional[str]]]],
    target_disturls: Dict[str, Dict[str, str]],
    known_source_pkgs: Set[str],
    modified_details: dict,
    compiled_trackers: List[dict],
    workers: int,
) -> dict:
    per_container: Dict[str, dict] = {}
    added_rpms_by_container: Dict[str, List[str]] = {}
    removed_rpms_by_container: Dict[str, List[str]] = {}
    aggregated: Dict[str, dict] = {}
    downgrade_warnings: List[str] = []
    parent_enrichment: Dict[str, dict] = {}
    invalid_findings: List[dict] = []

    for cname in matched_containers:
        b_rpms = base_spdx[cname]
        t_rpms = target_spdx[cname]
        common = sorted(b_rpms.keys() & t_rpms.keys())
        added = sorted(t_rpms.keys() - b_rpms.keys())
        removed = sorted(b_rpms.keys() - t_rpms.keys())
        if added:
            added_rpms_by_container[cname] = added
        if removed:
            removed_rpms_by_container[cname] = removed

        changed_entries: List[dict] = []
        for rpm in common:
            old_v = b_rpms[rpm].get("version") or ""
            new_v = t_rpms[rpm].get("version") or ""
            if old_v == new_v:
                continue
            direction = compare_evr_direction(old_v, new_v)
            dist_info = parse_obs_disturl(
                t_rpms[rpm].get("disturl") or target_disturls.get(cname, {}).get(rpm, "")
            )
            parent = infer_source_package(
                rpm_name=rpm,
                purl_source_pkg=t_rpms[rpm].get("purl_source_pkg"),
                known_source_pkgs=known_source_pkgs,
                origin_source_pkg=dist_info.get("origin_source_pkg"),
            )
            changed_entries.append({
                "rpm": rpm,
                "parent": parent,
                "old_version": old_v,
                "new_version": new_v,
                "direction": direction,
                "disturl": dist_info.get("disturl"),
            })
            if direction in {"downgrade", "mixed"}:
                downgrade_warnings.append(f"`{cname}` / `{rpm}`: `{old_v}` -> `{new_v}` ({direction})")

            bucket = aggregated.setdefault(parent, {
                "parent": parent,
                "containers": set(),
                "transitions": [],
                "directions": set(),
                "rpms": [],
            })
            bucket["containers"].add(cname)
            pair = (old_v, new_v)
            if pair not in bucket["transitions"]:
                bucket["transitions"].append(pair)
            bucket["directions"].add(direction)
            bucket["rpms"].append(rpm)

        per_container[cname] = {
            "changed_rpms": changed_entries,
            "added_rpms_count": len(added),
            "removed_rpms_count": len(removed),
        }

    grouped_updates: Dict[str, dict] = {
        scope: {"version_and_checkin": [], "rebuild_only": []}
        for scope in ("Server", "Proxy", "Server & Proxy", "Monitoring / Other")
    }

    agg_serialized: Dict[str, dict] = {}
    for parent, data in sorted(aggregated.items()):
        containers = sorted(data["containers"])
        transitions = sorted(data["transitions"])
        kind = classify_transition_set(transitions)
        direction_summary = summarize_directions(data["directions"])
        scopes = {classify_container_scope(c) for c in containers}
        scope = _combine_scopes(scopes)

        agg_serialized[parent] = {
            "parent": parent,
            "scope": scope,
            "change_type": kind,
            "direction": direction_summary,
            "containers": containers,
            "transitions": [list(t) for t in transitions],
            "rpms": sorted(set(data["rpms"])),
        }

        item = {
            "parent": parent,
            "containers": containers,
            "transitions": transitions,
            "direction": direction_summary,
        }
        if kind == "rebuild":
            grouped_updates[scope]["rebuild_only"].append(item)
        else:
            grouped_updates[scope]["version_and_checkin"].append(item)

    all_cves: Set[str] = set()
    new_fix_cves: Set[str] = set()
    retro_cves: Set[str] = set()
    all_bscs: Set[str] = set()
    all_jscs: Set[str] = set()
    all_fates: Set[str] = set()
    all_ghs: Set[str] = set()
    all_internal: Set[str] = set()
    all_other: Set[str] = set()

    candidate_refs: Dict[str, Set[str]] = {
        k: set()
        for k in ("cves", "bscs", "jscs", "fates", "ghs", "internal_issues", "other_issues")
    }

    for parent in sorted(agg_serialized.keys()):
        direct = modified_details.get(parent)
        if direct:
            refs = {
                "cves": direct.get("cves", []),
                "bscs": direct.get("bscs", []),
                "jscs": direct.get("jscs", []),
                "fates": direct.get("fates", []),
                "ghs": direct.get("ghs", []),
                "internal_issues": direct.get("internal_issues", []),
                "other_issues": direct.get("other_issues", []),
            }
            diff_txt = direct.get("changes_diff", "")
            is_retro = bool(_RETRO_HINT_RE.search(diff_txt or ""))
            for c in refs["cves"]:
                all_cves.add(c)
                if is_retro:
                    retro_cves.add(c)
                else:
                    new_fix_cves.add(c)
            all_bscs.update(refs["bscs"])
            all_jscs.update(refs["jscs"])
            all_fates.update(refs["fates"])
            all_ghs.update(refs["ghs"])
            all_internal.update(refs["internal_issues"])
            all_other.update(refs["other_issues"])

            parent_enrichment[parent] = {
                **refs,
                "changes_summary": _summarize_changes_diff(diff_txt, max_items=1),
                "cve_attribution": {
                    "new_fix_cves": sorted(c for c in refs["cves"] if not is_retro),
                    "retroactive_cves": sorted(refs["cves"]) if is_retro else [],
                },
            }
        else:
            # Unchanged direct source: compare base vs target .changes if available,
            # otherwise treat fallback/full changelog matches as unverified candidates.
            base_ch = client.fetch_changes_file(base_project, parent)
            target_ch = client.fetch_changes_file(target_project, parent)
            if base_ch or target_ch:
                diff_txt, refs, hash_rows = extract_added_changes(base_ch, target_ch, compiled_trackers)
                for row in hash_rows:
                    invalid_findings.append({"parent": parent, "source": f"{target_project}/{parent}", **row})
                is_retro = bool(_RETRO_HINT_RE.search(diff_txt or ""))
                for c in refs["cves"]:
                    all_cves.add(c)
                    if is_retro:
                        retro_cves.add(c)
                    else:
                        new_fix_cves.add(c)
                all_bscs.update(refs["bscs"])
                all_jscs.update(refs["jscs"])
                all_fates.update(refs["fates"])
                all_ghs.update(refs["ghs"])
                all_internal.update(refs["internal_issues"])
                all_other.update(refs["other_issues"])
                parent_enrichment[parent] = {
                    **refs,
                    "changes_summary": _summarize_changes_diff(diff_txt, max_items=1),
                    "cve_attribution": {
                        "new_fix_cves": sorted(c for c in refs["cves"] if not is_retro),
                        "retroactive_cves": sorted(refs["cves"]) if is_retro else [],
                    },
                }
            else:
                # Fall back to the OBS/IBS maintenance project encoded in SPDX disturl
                # when product/CR projects do not host upstream SLE .changes directly.
                fallback_sources: List[Tuple[str, str]] = []
                seen_src: Set[Tuple[str, str]] = set()
                for cname in agg_serialized[parent]["containers"]:
                    for entry in per_container.get(cname, {}).get("changed_rpms", []):
                        if entry.get("parent") != parent:
                            continue
                        d_info = parse_obs_disturl(entry.get("disturl") or "")
                        m_proj = d_info.get("maintenance_project")
                        orig_pkg = d_info.get("origin_source_pkg") or parent
                        dist_repo = d_info.get("disturl_repo") or ""
                        candidate_pkgs = [
                            p for p in (
                                d_info.get("disturl_pkg"),
                                f"{parent}.{dist_repo}" if dist_repo else None,
                                orig_pkg,
                                parent if parent != orig_pkg else None,
                            )
                            if p
                        ]
                        if m_proj:
                            for cand_pkg in candidate_pkgs:
                                if (m_proj, cand_pkg) not in seen_src:
                                    seen_src.add((m_proj, cand_pkg))
                                    fallback_sources.append((m_proj, cand_pkg))
                ch_txt = ""
                for fb_proj, fb_pkg in fallback_sources:
                    raw_fb = client.fetch_changes_file(fb_proj, fb_pkg)
                    if raw_fb:
                        ch_txt = _latest_changes_block(raw_fb)
                        break
                refs = extract_refs_from_text(ch_txt, compiled_trackers)
                for k in candidate_refs:
                    candidate_refs[k].update(refs.get(k, []))
                _, hash_rows = find_changes_hash_cves(ch_txt)
                for row in hash_rows:
                    invalid_findings.append({"parent": parent, "source": f"{target_project}/{parent}", **row})
                parent_enrichment[parent] = {
                    "cves": [],
                    "bscs": [],
                    "jscs": [],
                    "fates": [],
                    "ghs": [],
                    "internal_issues": [],
                    "other_issues": [],
                    "candidate_refs": refs,
                    "changes_summary": _summarize_changes_diff(ch_txt, max_items=1),
                    "cve_attribution": {
                        "new_fix_cves": [],
                        "retroactive_cves": [],
                    },
                }

    return {
        "matched_containers": matched_containers,
        "target_only_containers": sorted(target_spdx.keys() - base_spdx.keys()),
        "base_only_containers": sorted(base_spdx.keys() - target_spdx.keys()),
        "downgrade_or_mixed_summary": downgrade_warnings,
        "grouped_updates": grouped_updates,
        "parent_enrichment": parent_enrichment,
        "enriched_issues": {
            "cves": sorted(all_cves),
            "new_fix_cves": sorted(new_fix_cves),
            "retroactive_cves": sorted(retro_cves),
            "bscs": sorted(all_bscs),
            "jscs": sorted(all_jscs),
            "fates": sorted(all_fates),
            "ghs": sorted(all_ghs),
            "internal_issues": sorted(all_internal),
            "other_issues": sorted(all_other),
        },
        "candidate_issues": {k: sorted(v) for k, v in candidate_refs.items()},
        "invalid_tracker_findings": invalid_findings,
        "per_container": per_container,
        "added_rpms_by_container": added_rpms_by_container,
        "removed_rpms_by_container": removed_rpms_by_container,
        "aggregated_updates": agg_serialized,
    }


def run_single_arch_diff(
    client: ObsClient,
    args: argparse.Namespace,
    arch: str,
    base_src: dict,
    target_src: dict,
    modified_names: List[str],
    modified_details: dict,
    added_pkgs: List[str],
    base_only_pkgs: List[str],
    all_refs: Dict[str, List[str]],
    known_source_pkgs: Set[str],
    repo_summary: dict,
    container_candidates: Sequence[str],
    non_rpm_repos: Set[str],
    build_repo_priority: Sequence[str],
    build_repo_fallback: Sequence[str],
    compiled_trackers: List[dict],
    direct_invalid_trackers: List[dict],
    deb_binary_diffs: Dict[str, dict],
    patchinfo: Optional[dict] = None,
) -> dict:
    base_proj_repos = [
        r for r, archs in repo_summary["base"].items() if not archs or arch in archs
    ]
    target_proj_repos = [
        r for r, archs in repo_summary["target"].items() if not archs or arch in archs
    ]

    container_repos: List[str] = []
    base_container_repos: List[str] = []
    target_container_repos: List[str] = []
    if args.container_repo.lower() != "none":
        asym_pair = _parse_asymmetric_container_repo_spec(
            args.container_repo, base_proj_repos, target_proj_repos, container_candidates
        )
        if asym_pair is not None:
            base_container_repos, target_container_repos = asym_pair
            container_repos = sorted(set(base_container_repos) | set(target_container_repos))
        else:
            base_container_repos = infer_side_container_repos(
                args.container_repo, base_proj_repos, container_candidates, allow_images_fallback=False
            )
            target_container_repos = infer_side_container_repos(
                args.container_repo, target_proj_repos, container_candidates, allow_images_fallback=False
            )
            if base_container_repos and target_container_repos:
                container_repos = sorted(set(base_container_repos) | set(target_container_repos))
            else:
                try:
                    shared_c = resolve_repos(
                        args.container_repo,
                        base_proj_repos,
                        target_proj_repos,
                        is_container=True,
                        container_candidates=container_candidates,
                        non_rpm_repos=non_rpm_repos,
                        priority_prefixes=build_repo_priority,
                        fallback_repos=build_repo_fallback,
                    )
                    base_container_repos = base_container_repos or shared_c
                    target_container_repos = target_container_repos or shared_c
                    container_repos = sorted(set(base_container_repos) | set(target_container_repos))
                except RuntimeError:
                    container_repos = []

    build_repos = resolve_repos(
        args.build_repo,
        base_proj_repos,
        target_proj_repos,
        is_container=False,
        container_candidates=container_candidates,
        non_rpm_repos=non_rpm_repos,
        priority_prefixes=build_repo_priority,
        fallback_repos=build_repo_fallback,
    )

    filter_re = re.compile(args.container_filter) if args.container_filter else None
    base_spdx: Dict[str, Dict[str, Dict[str, Optional[str]]]] = {}
    target_spdx: Dict[str, Dict[str, Dict[str, Optional[str]]]] = {}
    target_disturls: Dict[str, Dict[str, str]] = {}

    if base_container_repos:
        base_spdx, _ = collect_container_spdx(
            client, args.base_project, base_container_repos, arch, filter_re, args.workers
        )
    if target_container_repos:
        target_spdx, target_disturls = collect_container_spdx(
            client, args.target_project, target_container_repos, arch, filter_re, args.workers
        )

    matched_containers = sorted(base_spdx.keys() & target_spdx.keys())
    spdx_section = _build_spdx_analysis(
        client=client,
        base_project=args.base_project,
        target_project=args.target_project,
        matched_containers=matched_containers,
        base_spdx=base_spdx,
        target_spdx=target_spdx,
        target_disturls=target_disturls,
        known_source_pkgs=known_source_pkgs,
        modified_details=modified_details,
        compiled_trackers=compiled_trackers,
        workers=args.workers,
    )

    report = {
        "metadata": {
            "api_url": client.api_url,
            "base_project": args.base_project,
            "target_project": args.target_project,
            "container_repos": container_repos,
            "base_container_repos": base_container_repos,
            "target_container_repos": target_container_repos,
            "build_repos": build_repos,
            "project_repos": repo_summary,
            "arch": arch,
            "patchinfo": patchinfo,
        },
        "direct_sources": {
            "added": added_pkgs,
            "base_only": base_only_pkgs,
            "modified": modified_details,
            "deb_binary_diffs": deb_binary_diffs,
            "invalid_tracker_findings": direct_invalid_trackers,
            "all_cves": all_refs["cves"],
            "all_bscs": all_refs["bscs"],
            "all_jscs": all_refs["jscs"],
            "all_fates": all_refs["fates"],
            "all_ghs": all_refs["ghs"],
            "all_internal_issues": all_refs["internal_issues"],
            "all_other_issues": all_refs["other_issues"],
        },
        "containers_spdx": spdx_section,
    }
    return _apply_internal_issue_filter(report, args.include_internal_issues)


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="uyuni_obs_diff.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Compare two OBS/IBS projects for Uyuni and SUSE Multi-Linux Manager (MLM)\n"
            "release notes automation. Outputs raw JSON, Markdown, and an editorial\n"
            "AsciiDoc (.adoc) draft covering container SPDX diffs, direct source/RPM\n"
            "changes, and optional Debian/Ubuntu .deb binary diffs."
        ),
        epilog=(
            "Examples:\n"
            "  # MLM 5.2 Update vs CR:ToTest (asymmetric container/images repos, fresh IBS fetch)\n"
            "  ./bin/uyuni_obs_diff.py \\\n"
            "    --base-project SUSE:SLE-15-SP7:Update:Products:MultiLinuxManager52:Update \\\n"
            "    --target-project SUSE:SLE-15-SP7:Update:Products:MultiLinuxManager52:Update:CR:ToTest \\\n"
            "    --api-url https://api.suse.de --container-repo containerfile:images \\\n"
            "    --include-internal-issues --refresh-cache --workers 2 --request-delay 0.25 \\\n"
            "    --base-version Update --target-version CR:ToTest --run-id mlm52-cr-totest\n\n"
            "  # SLE15 Uyuni Client Tools (RPM/client-tools only, skip container SPDX probing)\n"
            "  ./bin/uyuni_obs_diff.py \\\n"
            "    --base-project systemsmanagement:Uyuni:Stable:SLE15-Uyuni-Client-Tools \\\n"
            "    --target-project systemsmanagement:Uyuni:Master:SLE15-Uyuni-Client-Tools \\\n"
            "    --container-repo none --build-repo auto --include-internal-issues \\\n"
            "    --base-version Stable --target-version Master --run-id uyuni-sle15-client-tools\n\n"
            "  # Uyuni Stable vs Master (shared containerfile/SPDX + direct sources)\n"
            "  ./bin/uyuni_obs_diff.py \\\n"
            "    --base-project systemsmanagement:Uyuni:Stable \\\n"
            "    --target-project systemsmanagement:Uyuni:Master \\\n"
            "    --container-repo auto --include-internal-issues \\\n"
            "    --base-version Stable --target-version Master --run-id uyuni-stable-master\n\n"
            "AsciiDoc copy placeholders: {base_version}, {target_version}, {version_span}, {arch}"
        ),
    )

    proj_grp = parser.add_argument_group("Projects & OBS/IBS connection")
    proj_grp.add_argument("--base-project", default="systemsmanagement:Uyuni:Stable", help="Baseline OBS/IBS project name (default: %(default)s).")
    proj_grp.add_argument("--target-project", default="systemsmanagement:Uyuni:Master", help="Target OBS/IBS project name to compare against base (default: %(default)s).")
    proj_grp.add_argument("--api-url", default=os.environ.get("OBS_API_URL", "https://api.opensuse.org"), help="OBS/IBS API URL passed to osc (default: $OBS_API_URL or %(default)s).")
    proj_grp.add_argument("--oscrc", default=os.environ.get("OSC_CONFIG", ""), help="Path to osc config file (default: $OSC_CONFIG or osc's standard config).")

    repo_grp = parser.add_argument_group("Repositories & artifact modes")
    repo_grp.add_argument("--container-repo", default="auto", help="Container SPDX repo(s): 'auto', comma-separated names, 'base:target' pair, or 'none' (default: %(default)s).")
    repo_grp.add_argument("--container-repo-candidates", default=",".join(DEFAULT_CONTAINER_REPO_CANDIDATES), help="Candidate container repo names probed in 'auto' mode (default: %(default)s).")
    repo_grp.add_argument("--build-repo", default="auto", help="Build/package repo(s) for RPM/client-tool diffs: 'auto', comma-separated names, or 'none' (default: %(default)s).")
    repo_grp.add_argument("--build-repo-priority", default=",".join(DEFAULT_BUILD_REPO_PRIORITY), help="Repo name prefixes preferred when --build-repo=auto (default: %(default)s).")
    repo_grp.add_argument("--build-repo-fallback", default=",".join(DEFAULT_BUILD_REPO_FALLBACK), help="Fallback repos if no shared/OS-matched repo is found (default: %(default)s).")
    repo_grp.add_argument("--non-rpm-repos", default=",".join(DEFAULT_NON_RPM_REPOS), help="Repo names excluded from default RPM repo selection (default: %(default)s).")
    repo_grp.add_argument("--include-deb", action="store_true", help="Compare .deb binary versions across shared repos/archs (slow on RPM-only projects).")
    repo_grp.add_argument("--arches", default="x86_64", help="Comma-separated architectures to inspect (default: %(default)s).")
    repo_grp.add_argument("--container-filter", default="", help="Regex filter applied to container/SPDX package names.")

    diff_grp = parser.add_argument_group("Diffing, trackers & cache")
    diff_grp.add_argument("--include-internal-issues", action="store_true", help="Include internal OBS issue trackers (e.g., ijsc, iptf) in report metadata.")
    diff_grp.add_argument("--show-base-only", action="store_true", help="Include base-only (unbranched/removed) source packages in Markdown output.")
    diff_grp.add_argument("--workers", type=int, default=4, help="Thread pool size for osc API fetches (default: %(default)s).")
    diff_grp.add_argument("--request-delay", type=float, default=0.05, help="Sleep seconds before uncached osc API calls to reduce throttling (default: %(default)s).")
    diff_grp.add_argument("--cache-root", default="", help="Directory for cached API responses, trackers, _meta, and binaries (default: $WORKSPACE/.cache/uyuni_obs_diff).")
    diff_grp.add_argument("--cache-ttl", type=int, default=900, help="TTL in seconds for cached API payloads (default: %(default)s).")
    diff_grp.add_argument("--meta-cache-ttl", type=int, default=3600, help="TTL in seconds for cached project _meta repo/arch listings (default: %(default)s).")
    diff_grp.add_argument("--tracker-cache-ttl", type=int, default=86400, help="TTL in seconds for cached /issue_trackers/ XML (default: %(default)s).")
    diff_grp.add_argument("--refresh-cache", action="store_true", help="Bypass cache reads and re-fetch fresh data from OBS/IBS.")

    out_grp = parser.add_argument_group("Output & AsciiDoc (.adoc) copy")
    out_grp.add_argument("--output-dir", default="./reports", help="Directory for .json, .md, and .adoc outputs (default: %(default)s).")
    out_grp.add_argument("--run-id", default=os.environ.get("BUILD_TAG", ""), help="Optional suffix appended to output filenames (default: $BUILD_TAG).")
    out_grp.add_argument("--release-title", default="Security and dependency update", help="Heading text for the .adoc draft (default: %(default)s).")
    out_grp.add_argument("--base-version", default="", help="Display base version for .adoc copy (falls back to --base-project).")
    out_grp.add_argument("--target-version", default="", help="Display target version for .adoc copy (falls back to --target-project).")
    out_grp.add_argument("--release-intro", default="", help="Override the .adoc intro paragraph (supports {base_version}, {target_version}, {version_span}, {arch}).")
    out_grp.add_argument("--update-note", default="", help="Optional update/pull instruction paragraph inserted after the .adoc intro.")
    out_grp.add_argument("--section-title", default="Container and Runtime Dependency Updates", help="Subheading for the main updates section in .adoc (default: %(default)s).")
    out_grp.add_argument("--section-lead", default="", help="Override the lead-in sentence above the .adoc package bullets.")
    out_grp.add_argument("--cve-min-year", type=int, default=DEFAULT_CVE_MIN_YEAR, help="Minimum CVE year included in .adoc Security and CVE Highlights (0 to disable, default: %(default)s).")
    args = parser.parse_args()

    arch_list = _parse_csv_list(args.arches) or ["x86_64"]
    container_candidates = _parse_csv_list(args.container_repo_candidates) or list(DEFAULT_CONTAINER_REPO_CANDIDATES)
    non_rpm_repos = set(_parse_csv_list(args.non_rpm_repos)) or set(DEFAULT_NON_RPM_REPOS)
    build_repo_priority = _parse_csv_list(args.build_repo_priority) or list(DEFAULT_BUILD_REPO_PRIORITY)
    build_repo_fallback = _parse_csv_list(args.build_repo_fallback) or list(DEFAULT_BUILD_REPO_FALLBACK)
    cache_root = Path(args.cache_root) if args.cache_root else _default_workspace_cache_root()

    try:
        client = ObsClient(
            api_url=args.api_url,
            oscrc_file=args.oscrc or None,
            cache_root=cache_root,
            cache_ttl=args.cache_ttl,
            refresh_cache=args.refresh_cache,
            request_delay=args.request_delay,
        )
        repo_summary = log_and_build_repo_summary(
            client=client,
            base_project=args.base_project,
            target_project=args.target_project,
            container_candidates=container_candidates,
            non_rpm_repos=non_rpm_repos,
            meta_cache_ttl=args.meta_cache_ttl,
            container_repo_spec=args.container_repo,
        )
        raw_trackers = client.fetch_issue_trackers(cache_ttl=args.tracker_cache_ttl)
        compiled_trackers = compile_issue_trackers(raw_trackers)
        base_src = client.list_source_infos(args.base_project)
        target_src = client.list_source_infos(args.target_project)
        patchinfo = client.fetch_patchinfo_summary(args.target_project)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if not base_src or not target_src:
        print("ERROR: Base or target project returned 0 packages.", file=sys.stderr)
        return 2

    added_pkgs = sorted(target_src.keys() - base_src.keys())
    base_only_pkgs = sorted(base_src.keys() - target_src.keys())
    # verifymd5 tracks source content changes without churning on metadata-only re-signs.
    modified_names = sorted(
        p for p in (base_src.keys() & target_src.keys())
        if base_src[p]["verifymd5"] != target_src[p]["verifymd5"]
    )
    known_source_pkgs = set(base_src.keys()) | set(target_src.keys())

    modified_details = {}
    direct_invalid_trackers: List[dict] = []
    agg_refs: Dict[str, Set[str]] = {
        "cves": set(),
        "bscs": set(),
        "jscs": set(),
        "fates": set(),
        "ghs": set(),
        "internal_issues": set(),
        "other_issues": set(),
    }

    def _diff_pkg_changes(pkg: str):
        old_ch = client.fetch_changes_file(args.base_project, pkg)
        new_ch = client.fetch_changes_file(args.target_project, pkg)
        return pkg, extract_added_changes(old_ch, new_ch, compiled_trackers=compiled_trackers)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(_diff_pkg_changes, pkg) for pkg in modified_names]
        fetched_changes = {}
        for fut in as_completed(futures):
            pkg, res = fut.result()
            fetched_changes[pkg] = res

    for pkg in modified_names:
        diff_txt, refs, hash_findings = fetched_changes[pkg]
        for k in agg_refs:
            agg_refs[k].update(refs[k])
        for row in hash_findings:
            direct_invalid_trackers.append({"parent": pkg, "source": f"{args.target_project}/{pkg}", **row})
        modified_details[pkg] = {
            "base_md5": base_src[pkg]["verifymd5"],
            "target_md5": target_src[pkg]["verifymd5"],
            "changes_diff": diff_txt,
            "invalid_trackers": hash_findings,
            **refs,
        }

    deb_binary_diffs: Dict[str, dict] = {}
    if args.include_deb:
        base_meta = repo_summary.get("base") or {}
        target_meta = repo_summary.get("target") or {}
        shared_repos = repo_summary.get("shared", [])
        if args.build_repo.lower() == "none":
            deb_repos = []
        elif args.build_repo.lower() != "auto":
            requested_build_repos = _parse_csv_list(args.build_repo)
            deb_repos = [
                r for r in requested_build_repos
                if r in base_meta and r in target_meta
            ]
        else:
            deb_repos = resolve_repos(
                args.build_repo,
                list(base_meta.keys()),
                list(target_meta.keys()),
                is_container=False,
                container_candidates=container_candidates,
                non_rpm_repos=non_rpm_repos,
                priority_prefixes=build_repo_priority,
                fallback_repos=build_repo_fallback,
            ) or shared_repos
        deb_binary_diffs = collect_deb_binary_diffs(
            client=client,
            base_project=args.base_project,
            target_project=args.target_project,
            repos=deb_repos,
            packages=sorted(known_source_pkgs),
            workers=args.workers,
            base_repo_archs=base_meta,
            target_repo_archs=target_meta,
        )

    all_refs_sorted = {k: sorted(v) for k, v in agg_refs.items()}

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report_stem = build_report_stem(
        api_url=client.api_url,
        base_project=args.base_project,
        target_project=args.target_project,
        run_id=args.run_id,
    )

    reports_by_arch: Dict[str, dict] = {}
    for arch in arch_list:
        rep = run_single_arch_diff(
            client=client,
            args=args,
            arch=arch,
            base_src=base_src,
            target_src=target_src,
            modified_names=modified_names,
            modified_details=modified_details,
            added_pkgs=added_pkgs,
            base_only_pkgs=base_only_pkgs,
            all_refs=all_refs_sorted,
            known_source_pkgs=known_source_pkgs,
            repo_summary=repo_summary,
            container_candidates=container_candidates,
            non_rpm_repos=non_rpm_repos,
            build_repo_priority=build_repo_priority,
            build_repo_fallback=build_repo_fallback,
            compiled_trackers=compiled_trackers,
            direct_invalid_trackers=direct_invalid_trackers,
            deb_binary_diffs=deb_binary_diffs,
            patchinfo=patchinfo,
        )
        reports_by_arch[arch] = rep
        (out_dir / f"{report_stem}.{arch}.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")

    primary_report = reports_by_arch[arch_list[0]]
    primary_report["metadata"]["issue_trackers_count"] = len(compiled_trackers)
    primary_report["metadata"]["report_stem"] = report_stem
    drift_md = render_cross_arch_drift(reports_by_arch)

    json_path = out_dir / f"{report_stem}.json"
    md_path = out_dir / f"{report_stem}.md"
    adoc_path = out_dir / f"{report_stem}.adoc"
    json_path.write_text(json.dumps(primary_report, indent=2), encoding="utf-8")
    md_path.write_text(
        render_markdown(
            primary_report,
            show_base_only=args.show_base_only,
            include_internal_issues=args.include_internal_issues,
            cross_arch_drift=drift_md,
        ),
        encoding="utf-8",
    )
    adoc_path.write_text(
        render_asciidoc(
            primary_report,
            release_title=args.release_title,
            base_version=args.base_version,
            target_version=args.target_version,
            release_intro=args.release_intro,
            update_note=args.update_note,
            # Pass empty string when default so render_asciidoc can pick SPDX vs client-tools title.
            section_title=(
                args.section_title
                if args.section_title != parser.get_default("section_title")
                else ""
            ),
            section_lead=args.section_lead,
            cve_min_year=args.cve_min_year,
        ),
        encoding="utf-8",
    )
    print(f"Done. Wrote:\n  - {md_path}\n  - {json_path}\n  - {adoc_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
