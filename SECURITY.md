# Security Policy

KeyGuard is a local, read-only diagnostic tool. It doesn't collect telemetry,
phone home, or transmit data anywhere — but like any software that touches
process, registry, and filesystem internals, it deserves the same scrutiny
as anything else.

## Supported Versions

| Version       | Supported |
|---------------|-----------|
| main / latest | ✅        |

This project doesn't yet maintain multiple release branches. Security fixes
land on `main`.

## Reporting a Vulnerability

If you find a security issue in KeyGuard itself — for example, a way the app
could be tricked into executing unintended code, escalate privileges beyond
what its own checks need, or leak data it shouldn't — please report it
privately rather than opening a public issue:

- Use GitHub's private vulnerability reporting under the **Security** tab of
  this repository ("Report a vulnerability"), or
- Open a draft security advisory directly.

Please include:
- A description of the issue and its potential impact
- Steps to reproduce
- The affected file(s) or version

We'll acknowledge reports within a few days and aim to have a fix or
mitigation plan within two weeks for confirmed issues.

## What This Tool Is (and Isn't)

KeyGuard performs heuristic, user-mode checks — it does not run with kernel
privileges and cannot detect every possible keylogger. Please don't report
"it missed my keylogger" as a security vulnerability in the traditional
sense. Instead, open a regular issue describing what it missed and, if you
know, how it evaded detection — that's the most useful information for
improving the signatures and heuristics.
