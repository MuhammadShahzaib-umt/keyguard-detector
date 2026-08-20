# KeyGuard — local keylogger detector for Windows

KeyGuard is a small local web app that scans your Windows PC for signs of
keylogger activity. It runs entirely on your machine: a local Python server
(bound to `127.0.0.1` only) does the scanning, and opens a dashboard in your
browser to show the results. **Nothing is ever sent over the network.**

## What it checks

| Check | What it looks for |
|---|---|
| Running processes | Process names/paths matching known keylogger products; processes launched from temp folders |
| Autostart registry keys | `Run`/`RunOnce` keys, `AppInit_DLLs`, and the Winlogon `Shell` value |
| Startup folder | Everything set to launch at sign-in |
| Scheduled tasks | Task Scheduler entries referencing known monitoring software |
| Installed programs | Your installed-software list, even for software that isn't currently running |
| Network connections | Active outbound connections tied to known monitoring software |
| Loaded modules | Unusual DLLs loaded into `explorer.exe` from temp directories |

It is a **detector only** — read-only. It never kills a process, deletes a
file, or changes the registry. If it finds something, remove it yourself via
**Settings → Apps**, or with a dedicated antivirus/anti-malware tool.

## Requirements

- Windows 10 or 11
- [Python 3.9+](https://www.python.org/downloads/) (check "Add python.exe to PATH" during install)

## Setup and run

1. Download/unzip this folder anywhere, e.g. `C:\Tools\keyguard`.
2. Double-click **`run.bat`** — it installs the two required packages
   (`flask`, `psutil`) and starts KeyGuard.
   - Or from a terminal:
     ```
     pip install -r requirements.txt
     python app.py
     ```
3. Your browser opens automatically to `http://127.0.0.1:7891`.
4. Click **Run Scan**.

### For full coverage, run as Administrator

Some checks (certain registry hives, network connection ownership, and the
`explorer.exe` module scan) need elevated privileges to see everything.
Right-click `run.bat` (or your terminal) and choose **Run as administrator**
for the most complete results. KeyGuard still works without it — it just
tells you which checks were limited.

## Exporting a report

After a scan, click **Export Report** to download a plain-text summary of
everything found, useful for sharing with IT/security support or keeping a
record.

## Limitations — please read

KeyGuard uses signature matching and known persistence/injection techniques
that are detectable from user mode, without installing a kernel driver. That
means:

- It can miss custom, brand-new, or kernel-level keyloggers that don't match
  known signatures or use more advanced hiding techniques.
- The "running from a temp folder" and "unrecognized startup item" flags are
  heuristics, not proof — legitimate installers and updaters use those
  locations too. Always review before assuming something is malicious.
- It is not a replacement for a full antivirus / anti-rootkit product. Use it
  as one extra signal, not your only line of defense.

## Project structure

```
keyguard/
├── app.py            # Flask server (routes: /, /api/scan, /api/export)
├── detector.py        # All detection logic — read-only checks
├── requirements.txt
├── run.bat             # Windows convenience launcher
├── static/
│   ├── style.css
│   └── app.js
└── templates/
    └── index.html
```
