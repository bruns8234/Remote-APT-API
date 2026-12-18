# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 bruns8234
# Copyright (C) 2026 Grok 4.7
"""Gemeinsame APT-Auswertung für apt-check und die Remote-API.

Die Funktionen lesen den Cache nur im Speicher. `load_apt_snapshot` simuliert
ein normales Upgrade, schreibt aber nichts auf die Platte und ruft kein commit auf.
"""

import os
import socket
import time

import apt


LISTS_DIR = "/var/lib/apt/lists"
REBOOT_FLAG = "/var/run/reboot-required"
OS_RELEASE = "/etc/os-release"


def get_update_details(pkg):
    """
    Prüft, ob es sich um ein Security-Update handelt, und ermittelt die Details.
    """
    if not pkg.candidate or not pkg.candidate.origins:
        return False, "Keine Origins verfügbar"

    is_security = False
    details_list = []

    for origin in pkg.candidate.origins:
        origin_desc = (
            f"Origin: {origin.origin}, Archive: {origin.archive}, "
            f"Component: {origin.component}"
        )
        details_list.append(origin_desc)

        archive = origin.archive.lower() if origin.archive else ""
        origin_name = origin.origin.lower() if origin.origin else ""

        if "security" in archive or "security" in origin_name:
            is_security = True

    reason = " | ".join(details_list)
    return is_security, reason


def collect_upgradable(cache):
    """Installierte Pakete mit neuerer Kandidatenversion, in Cache-Reihenfolge."""
    records = []
    for pkg in cache:
        if pkg.is_installed and pkg.is_upgradable:
            current_version = pkg.installed.version if pkg.installed else "Unbekannt"
            candidate_version = pkg.candidate.version if pkg.candidate else "Unbekannt"
            is_sec, reason = get_update_details(pkg)
            records.append(
                {
                    "name": pkg.name,
                    "current": current_version,
                    "candidate": candidate_version,
                    "is_sec": is_sec,
                    "reason": reason,
                }
            )
    return records


def load_apt_snapshot():
    """Zähler und Paketliste. Die Upgrade-Simulation bleibt im Speicher."""
    cache = apt.Cache()
    try:
        packages = collect_upgradable(cache)
        security = sum(1 for item in packages if item["is_sec"])
        total = len(packages)
        autoremove_count = sum(1 for pkg in cache if pkg.is_auto_removable)
        upgradable_names = [item["name"] for item in packages]
        cache.upgrade(dist_upgrade=False)
        marked = {pkg.name for pkg in cache.get_changes() if pkg.marked_upgrade}
        kept_back = sum(1 for name in upgradable_names if name not in marked)
    finally:
        cache.close()

    return {
        "updates": total,
        "regular": total - security,
        "security": security,
        "autoremove": autoremove_count > 0,
        "autoremove_count": autoremove_count,
        "kept_back": kept_back,
        "packages": packages,
    }


def cache_age_seconds(lists_dir=LISTS_DIR, now=None):
    """Alter der neuesten Paketliste in Sekunden, oder None wenn keine vorliegt."""
    if now is None:
        now = time.time()
    latest = None
    try:
        with os.scandir(lists_dir) as entries:
            for entry in entries:
                if entry.name in ("lock", "partial"):
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                try:
                    mtime = entry.stat(follow_symlinks=False).st_mtime
                except OSError:
                    continue
                if latest is None or mtime > latest:
                    latest = mtime
    except OSError:
        return None
    if latest is None:
        return None
    return max(0, int(now - latest))


def reboot_required(path=REBOOT_FLAG):
    return os.path.isfile(path)


def read_os_version(path=OS_RELEASE):
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                if not line.startswith("PRETTY_NAME="):
                    continue
                value = line.split("=", 1)[1].strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    value = value[1:-1]
                return value or None
    except OSError:
        return None
    return None


def load_host_meta():
    return {
        "reboot_required": reboot_required(),
        "cache_age_seconds": cache_age_seconds(),
        "hostname": socket.gethostname(),
        "os_version": read_os_version(),
    }
