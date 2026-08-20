# 🛡️ System Vulnerability Checklist Auditor

A lightweight, cross-platform **Python CLI tool** that audits a personal
computer (Windows or macOS) against a 4-step System Vulnerability
Checklist and auto-generates a risk-ranked, CVSS-style **Vulnerability
Report**.

Built for **DecodeLabs — Cyber Security Track, Project 4 (Optional
Mastery Phase): "The System Vulnerability Checklist."**

---

## 📌 Overview

Most vulnerability scanners tell you *what* is open — this tool follows
the **Auditor's Mindset**: it checks your own machine the way a Blue
Team analyst would, across four areas:

| Step | Area | What it checks |
|------|------|-----------------|
| 1 | Identity Front Door | Password / MFA hygiene notes (guidance) |
| 2 | Software Decay & Patch Management | Pending OS / software updates |
| 3 | Human Perimeter | Guest account status, admin group privilege creep, installed-app inventory (Shadow IT) |
| 4 | Network & Endpoint Hygiene | OS firewall status, full-disk encryption status |

Every finding is classified into a **CVSS-style severity band**
(Critical / High / Medium / Low), matching the risk funnel used by real
audit frameworks such as **ISO 27001:2022**, **SOC 2**, and the
**CIS Critical Security Controls v8**.

---

## ⚙️ How It Works

The tool never modifies your system. It only *reads* configuration
using the same native commands a human auditor would run by hand:

| Security Check | Windows (PowerShell) | macOS (Terminal) |
|-----------------|------------------------|--------------------|
| Verify Firewall | `Get-NetFirewallProfile` | `socketfilterfw --getglobalstate` |
| Check Encryption | `Get-BitLockerVolume` | `fdesetup status` |
| Audit Admin Rights | `Get-LocalGroupMember` | `dscl . -read /Groups/admin` |
| Find Shadow IT | `Get-ItemProperty` (Uninstall registry) | `ls /Applications` |
| Search for Updates | `Get-WUList` | `softwareupdate -l` |

Each check returns a **PASS** or a **severity-ranked finding**, which
is then compiled into `report.md` — a ready-to-submit, 1-page
Vulnerability Report with three sections:

1. **Flaws Found** — the diagnosis, with CVSS-style severity
2. **Remediation Actions** — exact steps to fix each flaw
3. **Hardened Verification** — proof (re-run output) that the system
   is now in a secure state

---

## 🖥️ Requirements

- Python 3.8+
- Windows 10/11 **or** macOS (Linux has best-effort fallback checks)
- No third-party packages required (standard library only)
- Some checks (e.g. `Get-WUList`) need the optional
  [`PSWindowsUpdate`](https://www.powershellgallery.com/packages/PSWindowsUpdate)
  PowerShell module on Windows — the tool degrades gracefully if it's
  missing.

---

## 🚀 Usage

```bash
# Clone the repo
git clone https://github.com/<your-username>/system-vulnerability-checklist.git
cd system-vulnerability-checklist

# Run the audit
python checklist.py
```

The tool will:
1. Print a color-coded summary straight to your terminal
2. Write a full report to `report.md` in the same folder

Fix whatever is flagged, then **run it again** — the new PASS lines
become your "Hardened Verification" proof for Section 3 of the report.

---

## 📄 Sample Output (console)

```
========================================================================
 SYSTEM VULNERABILITY CHECKLIST - DecodeLabs Project 4
 Host OS   : Windows 10
 Run time  : 2026-08-20 12:00:00
========================================================================

[HIGH] Step 4: Network Hygiene -> OS Firewall
    Detail : Firewall could not be confirmed as active.
    CVSS-ish range : 7.0 - 8.9

[PASS] Step 4: Network Hygiene -> Disk Encryption
    Detail : BitLocker Protection Status: On
```

A full sample `report.md` is included in [`sample_output/`](sample_output/).

---

## 🧭 Why This Matters

> "You cannot secure an asset that you do not know exists."
> — CIS Controls 1 & 2

This checklist is the foundation-level version of the exact audits
startups and enterprises run (in far more rigorous, legally binding
form) to prove their security posture to regulators and clients. Tools
can tell you a port is open — only a trained auditor's eye can tell you
whether that's a business necessity or a dangerous exception.

---

## ⚠️ Disclaimer

This tool is for **educational / personal self-audit use only** and
only inspects the machine it is run on using built-in OS utilities. It
performs no exploitation, no network scanning of other hosts, and no
automatic system changes.

---

## 🙌 Credits

Developed as part of the **DecodeLabs Cyber Security Internship /
Training Track**, Batch 2026.
🌐 [decodelabs.tech](https://decodelabs.tech)
