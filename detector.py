"""
KeyGuard detection engine
--------------------------
Read-only heuristic scanner for keylogger indicators on Windows.

Every check here only *reads* system state (processes, registry, the
filesystem, scheduled tasks, network sockets). Nothing is modified,
killed, deleted, or sent off the machine. That is intentional: a
detector should tell you what it found and let you decide what to do
about it, not take action on your behalf.

Several checks are guarded behind IS_WINDOWS because the data sources
(winreg, schtasks, Windows env vars) only exist there. On other
platforms those sections report as "unavailable" instead of failing,
which also lets this module be imported and exercised during
development on any OS.
"""

import ctypes
import csv
import datetime
import io
import json
import os
import platform
import subprocess

IS_WINDOWS = platform.system() == "Windows"

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

if IS_WINDOWS:
    import winreg
    HIVE_MAP = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
else:
    HIVE_MAP = {}

# ---------------------------------------------------------------------------
# Signature data
#
# These are publicly documented names of commercial / freeware keystroke
# monitoring products -- the same category of information any antivirus
# vendor's signature database contains. Matching is substring-based and
# intentionally broad, which means it will also flag legitimate parental
# control or employee monitoring software a user installed on purpose --
# that's surfaced as a finding to review, never silently removed.
# ---------------------------------------------------------------------------

KNOWN_KEYLOGGER_SIGNATURES = [
    "ardamax", "refog", "spyrix", "elite keylogger", "perfect keylogger",
    "actual keylogger", "softactivity", "all in one keylogger", "aioks",
    "revealer keylogger", "spytector", "wolfeye", "kidlogger",
    "award keylogger", "spyagent", "netbull", "hoverwatch", "iwantsoft",
    "invisible keylogger", "keyghost", "handy keylogger", "quick keylogger",
    "stealth keylogger", "keysnatch", "spytech", "keylogger",
]

SUSPICIOUS_TEMP_FRAGMENTS = ["\\temp\\", "\\appdata\\local\\temp\\", "/tmp/"]

AUTORUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]

UNINSTALL_KEYS = [
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
]

SECTION_LABELS = {
    "processes": "Running processes",
    "autorun_registry": "Autostart registry entries",
    "startup_folders": "Startup folder items",
    "scheduled_tasks": "Scheduled tasks",
    "installed_programs": "Installed programs",
    "network_connections": "Network connections",
    "loaded_modules": "Loaded modules (explorer.exe)",
}


def _unavailable(reason):
    return {"unavailable": True, "reason": reason}


def _match_signature(*texts):
    for text in texts:
        if not text:
            continue
        lowered = str(text).lower()
        for sig in KNOWN_KEYLOGGER_SIGNATURES:
            if sig in lowered:
                return sig
    return None


def _json_safe(value):
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return str(value)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_processes():
    if psutil is None:
        return _unavailable("psutil is not installed.")
    findings = []
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            name = info.get("name") or ""
            exe = info.get("exe") or ""
            sig = _match_signature(name, exe)
            if sig:
                findings.append({
                    "pid": info.get("pid"),
                    "name": name,
                    "path": exe,
                    "severity": "high",
                    "reason": f'Process name or path matches known keylogger signature "{sig}"',
                })
            elif exe and any(frag in exe.lower() for frag in SUSPICIOUS_TEMP_FRAGMENTS):
                findings.append({
                    "pid": info.get("pid"),
                    "name": name,
                    "path": exe,
                    "severity": "low",
                    "reason": "Running from a temporary directory. Weak signal on its own -- "
                              "many legitimate installers and updaters do this too.",
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return findings


def check_autorun_registry():
    if not IS_WINDOWS:
        return _unavailable("Registry checks require Windows.")
    findings = []

    for hive_name, path in AUTORUN_KEYS:
        try:
            key = winreg.OpenKey(HIVE_MAP[hive_name], path)
        except OSError:
            continue
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, i)
            except OSError:
                break
            i += 1
            value = _json_safe(value)
            sig = _match_signature(name, value)
            if sig:
                findings.append({
                    "location": f"{hive_name}\\{path}",
                    "name": name,
                    "value": value,
                    "severity": "high",
                    "reason": f'Matches known keylogger signature "{sig}"',
                })
        winreg.CloseKey(key)

    # AppInit_DLLs: legacy global DLL injection point, used by some
    # keyloggers. Should be empty on a modern, clean system.
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                              r"Software\Microsoft\Windows NT\CurrentVersion\Windows")
        val, _ = winreg.QueryValueEx(key, "AppInit_DLLs")
        if val and str(val).strip():
            findings.append({
                "location": r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows",
                "name": "AppInit_DLLs",
                "value": _json_safe(val),
                "severity": "medium",
                "reason": "AppInit_DLLs is a legacy global DLL injection point. A non-empty "
                          "value is unusual on a modern system and worth reviewing.",
            })
        winreg.CloseKey(key)
    except OSError:
        pass

    # Winlogon Shell: should always be explorer.exe. A different value is a
    # classic persistence hijack.
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                              r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon")
        val, _ = winreg.QueryValueEx(key, "Shell")
        if val and val.strip().lower() != "explorer.exe":
            findings.append({
                "location": r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "name": "Shell",
                "value": _json_safe(val),
                "severity": "high",
                "reason": 'The Winlogon "Shell" value should be "explorer.exe". A different '
                          "value can mean something else launches at every login.",
            })
        winreg.CloseKey(key)
    except OSError:
        pass

    return findings


def check_startup_folders():
    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("PROGRAMDATA")
    if not appdata and not programdata:
        return _unavailable("Startup folder checks require Windows environment variables.")

    folders = []
    if appdata:
        folders.append(os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
    if programdata:
        folders.append(os.path.join(programdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))

    findings = []
    for folder in folders:
        if not os.path.isdir(folder):
            continue
        for fname in os.listdir(folder):
            sig = _match_signature(fname)
            findings.append({
                "folder": folder,
                "file": fname,
                "severity": "high" if sig else "info",
                "reason": (f'Matches known keylogger signature "{sig}"' if sig
                           else "Launches automatically at login. Review if you don't recognize it."),
            })
    return findings


def check_scheduled_tasks():
    if not IS_WINDOWS:
        return _unavailable("Scheduled task checks require Windows.")
    try:
        result = subprocess.run(
            ["schtasks", "/query", "/fo", "CSV", "/v"],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _unavailable(f"Could not query scheduled tasks: {exc}")

    findings = []
    try:
        reader = csv.DictReader(io.StringIO(result.stdout))
        for row in reader:
            task_name = row.get("TaskName", "") or ""
            action = row.get("Task To Run", "") or ""
            sig = _match_signature(task_name, action)
            if sig:
                findings.append({
                    "task_name": task_name,
                    "action": action,
                    "severity": "high",
                    "reason": f'Matches known keylogger signature "{sig}"',
                })
    except csv.Error:
        pass
    return findings


def check_installed_programs():
    if not IS_WINDOWS:
        return _unavailable("Installed-program checks require Windows.")
    findings = []
    for hive_name, path in UNINSTALL_KEYS:
        try:
            key = winreg.OpenKey(HIVE_MAP[hive_name], path)
        except OSError:
            continue
        count = winreg.QueryInfoKey(key)[0]
        for i in range(count):
            try:
                subkey_name = winreg.EnumKey(key, i)
                subkey = winreg.OpenKey(key, subkey_name)
                try:
                    display_name, _ = winreg.QueryValueEx(subkey, "DisplayName")
                except OSError:
                    continue
                sig = _match_signature(display_name)
                if sig:
                    findings.append({
                        "name": display_name,
                        "registry_key": f"{hive_name}\\{path}\\{subkey_name}",
                        "severity": "high",
                        "reason": f'Matches known keylogger signature "{sig}"',
                    })
            except OSError:
                continue
    return findings


def check_network_connections():
    if psutil is None:
        return _unavailable("psutil is not installed.")
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return _unavailable("Run KeyGuard as Administrator to inspect network connections.")

    findings = []
    proc_cache = {}
    for c in conns:
        if c.status != psutil.CONN_ESTABLISHED or not c.pid:
            continue
        if c.pid not in proc_cache:
            try:
                p = psutil.Process(c.pid)
                proc_cache[c.pid] = (p.name(), p.exe() or "")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_cache[c.pid] = ("", "")
        name, exe = proc_cache[c.pid]
        sig = _match_signature(name, exe)
        if sig:
            findings.append({
                "process": name,
                "pid": c.pid,
                "remote_address": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                "severity": "high",
                "reason": f'Process matches known keylogger signature "{sig}" and has an '
                          "active outbound connection.",
            })
    return findings


def check_loaded_modules():
    """Heuristic: unusual DLLs loaded from temp/appdata into explorer.exe.

    Catches a narrow slice of DLL-injection based loggers. Requires admin
    rights on Windows for full visibility, and will not catch anything
    injected via more advanced techniques.
    """
    if psutil is None or not IS_WINDOWS:
        return _unavailable("Module checks require Windows + psutil.")
    findings = []
    for proc in psutil.process_iter(["pid", "name"]):
        if (proc.info.get("name") or "").lower() != "explorer.exe":
            continue
        try:
            for m in proc.memory_maps():
                path = (m.path or "").lower()
                if path.endswith(".dll") and any(frag in path for frag in SUSPICIOUS_TEMP_FRAGMENTS):
                    findings.append({
                        "process": "explorer.exe",
                        "pid": proc.info.get("pid"),
                        "module": m.path,
                        "severity": "medium",
                        "reason": "Unusual DLL loaded into explorer.exe from a temp directory.",
                    })
        except (psutil.AccessDenied, psutil.NoSuchProcess, NotImplementedError):
            continue
    return findings


def is_running_as_admin():
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------

def run_full_scan():
    started = datetime.datetime.now()
    sections = {
        "processes": check_processes(),
        "autorun_registry": check_autorun_registry(),
        "startup_folders": check_startup_folders(),
        "scheduled_tasks": check_scheduled_tasks(),
        "installed_programs": check_installed_programs(),
        "network_connections": check_network_connections(),
        "loaded_modules": check_loaded_modules(),
    }

    counts = {"high": 0, "medium": 0, "low": 0}
    for findings in sections.values():
        if isinstance(findings, dict) and findings.get("unavailable"):
            continue
        for f in findings:
            sev = f.get("severity", "low")
            if sev in counts:
                counts[sev] += 1

    if counts["high"]:
        overall = "high"
    elif counts["medium"]:
        overall = "medium"
    elif counts["low"]:
        overall = "low"
    else:
        overall = "clear"

    return {
        "scanned_at": started.isoformat(timespec="seconds"),
        "platform": platform.system(),
        "is_admin": is_running_as_admin(),
        "overall_risk": overall,
        "counts": counts,
        "section_labels": SECTION_LABELS,
        "sections": sections,
    }


# ---------------------------------------------------------------------------
# Report export
# ---------------------------------------------------------------------------

def build_text_report(data):
    lines = []
    lines.append("KeyGuard Scan Report")
    lines.append("=" * 21)
    lines.append(f"Generated:     {data.get('scanned_at')}")
    lines.append(f"Platform:      {data.get('platform')}")
    lines.append(f"Administrator: {'Yes' if data.get('is_admin') else 'No'}")
    lines.append(f"Overall risk:  {str(data.get('overall_risk', 'unknown')).upper()}")
    counts = data.get("counts", {})
    lines.append(f"Findings:      {counts.get('high', 0)} high, "
                 f"{counts.get('medium', 0)} medium, {counts.get('low', 0)} low")
    lines.append("")

    labels = data.get("section_labels", {})
    for key, findings in data.get("sections", {}).items():
        title = labels.get(key, key.replace("_", " ").title())
        lines.append(f"-- {title} --")
        if isinstance(findings, dict) and findings.get("unavailable"):
            lines.append(f"   Skipped: {findings.get('reason')}")
        elif not findings:
            lines.append("   No findings.")
        else:
            for f in findings:
                label = f.get("name") or f.get("process") or f.get("task_name") or f.get("file") or "Item"
                sev = str(f.get("severity", "")).upper()
                lines.append(f"   [{sev}] {label}")
                if f.get("reason"):
                    lines.append(f"          {f['reason']}")
                detail = f.get("path") or f.get("location") or f.get("registry_key") or f.get("module")
                if detail:
                    lines.append(f"          {detail}")
        lines.append("")

    lines.append("KeyGuard performs read-only checks only. It does not modify your system, "
                  "kill processes, or send any data off this device.")
    return "\n".join(lines)
