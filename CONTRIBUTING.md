# Contributing to KeyGuard

Thanks for considering a contribution. This is a small, focused tool, so a
few ground rules keep it that way.

## Getting set up

```bash
git clone https://github.com/<you>/keyguard-detector.git
cd keyguard-detector
pip install -r requirements.txt
python app.py
```

Most of the detection logic in `detector.py` is guarded behind
`platform.system() == "Windows"` checks, so you can develop and test the web
layer on macOS/Linux too — Windows-only sections just report as
"unavailable" instead of crashing, which makes it easy to iterate on the UI
without a Windows box handy.

## Before opening a PR

- Run `python -m py_compile detector.py app.py` to catch syntax errors.
- If you're adding a new check to `detector.py`, follow the existing
  pattern: a `check_*()` function that returns a list of finding dicts (or
  `_unavailable(reason)` if the check can't run on this platform), with each
  finding including at least `severity` and `reason`.
- Keep checks **read-only**. KeyGuard's whole design principle is that it
  reports, and never modifies, kills, or deletes anything on the user's
  system. PRs that add remediation/auto-fix behavior need real discussion
  first, since a false positive that kills the wrong process is a much
  worse outcome than a missed detection.
- If you're adding to the signature list in `KNOWN_KEYLOGGER_SIGNATURES`,
  link a source (vendor site, writeup, etc.) in the PR description.

## Reporting bugs / false positives / false negatives

Open a regular issue. For false negatives (a real keylogger it missed),
include what made it evade detection if you know — that's the most useful
information for improving the heuristics.

For security issues in KeyGuard's own code, see [SECURITY.md](SECURITY.md)
instead of a public issue.
