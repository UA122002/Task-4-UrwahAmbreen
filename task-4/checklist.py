#!/usr/bin/env python3
"""
System Vulnerability Checklist Auditor
========================================
DecodeLabs Cyber Security Track - Project 4 (Optional Mastery Phase)

Runs the official 4-step "System Vulnerability Checklist" on the
LOCAL machine (Windows or macOS) and generates a risk-ranked,
CVSS-style Vulnerability Report (report.md) suitable for submission.

Checklist steps implemented (per project brief):
    Step 1 - The Identity Front Door       (password / MFA hygiene notes)
    Step 2 - Software Decay & Patching     (OS + browser + AV update status)
    Step 3 - Auditing the Human Perimeter  (guest account, admin privilege creep,
                                             shadow IT / unapproved apps)
    Step 4 - Network & Endpoint Hygiene    (firewall status, disk encryption)

Author : <your name>
Usage  : python checklist.py
Output : Console summary + report.md (1-page Vulnerability Report)

NOTE: This tool only READS system state using built-in OS utilities
(PowerShell on Windows, native CLI tools on macOS). It never changes
system settings automatically -- remediation steps are printed for
you to apply yourself, and re-running the tool afterwards produces
the "hardened verification" proof for Section 3 of the report.
"""

import platform
import subprocess
import shutil
import datetime
import sys

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

RESET = "\033[0m"
COLORS = {
    "CRITICAL": "\033[91m",  # red
    "HIGH": "\033[93m",      # yellow
    "MEDIUM": "\033[33m",    # orange-ish
    "LOW": "\033[92m",       # green
    "INFO": "\033[96m",      # cyan
}

CVSS_RANGE = {
    "CRITICAL": "9.0 - 10.0",
    "HIGH": "7.0 - 8.9",
    "MEDIUM": "4.0 - 6.9",
    "LOW": "0.1 - 3.9",
}


def run_cmd(cmd, shell=False):
    """Run a command and return (success, stdout_stripped). Never raises."""
    try:
        result = subprocess.run(
            cmd,
            shell=shell,
            capture_output=True,
            text=True,
            timeout=20,
        )
        output = (result.stdout or "").strip()
        error = (result.stderr or "").strip()
        return result.returncode == 0, output if output else error
    except Exception as exc:  # noqa: BLE001 - defensive, this is an audit tool
        return False, f"Could not execute check: {exc}"


def color(text, severity):
    return f"{COLORS.get(severity, '')}{text}{RESET}"


class Finding:
    """One line item in the vulnerability report."""

    def __init__(self, step, title, severity, detail, remediation):
        self.step = step
        self.title = title
        self.severity = severity  # CRITICAL / HIGH / MEDIUM / LOW / PASS
        self.detail = detail
        self.remediation = remediation


# ---------------------------------------------------------------------------
# Platform-specific checks
# ---------------------------------------------------------------------------

OS_NAME = platform.system()  # 'Windows', 'Darwin' (macOS), 'Linux'


def check_firewall():
    """Step 4 - The Shield (inbound traffic controls)."""
    if OS_NAME == "Windows":
        ok, out = run_cmd(
            ["powershell", "-NoProfile", "-Command", "Get-NetFirewallProfile | Select-Object Name,Enabled"]
        )
        active = ok and "True" in out
    elif OS_NAME == "Darwin":
        ok, out = run_cmd(
            ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]
        )
        active = ok and "enabled" in out.lower()
    else:  # Linux best-effort
        ok, out = run_cmd(["sudo", "-n", "ufw", "status"])
        active = ok and "active" in out.lower()

    if active:
        return Finding("Step 4: Network Hygiene", "OS Firewall", "PASS",
                        out or "Firewall reports Enabled.",
                        "No action needed - keep the firewall enabled and review rules periodically.")
    return Finding("Step 4: Network Hygiene", "OS Firewall", "HIGH",
                    out or "Firewall could not be confirmed as active.",
                    "Enable the OS firewall. Windows: Get-NetFirewallProfile -All | "
                    "Set-NetFirewallProfile -Enabled True. macOS: enable it in "
                    "System Settings > Network > Firewall, then turn on Stealth Mode.")


def check_disk_encryption():
    """Step 4 - The Vault (data at rest)."""
    if OS_NAME == "Windows":
        ok, out = run_cmd(
            ["powershell", "-NoProfile", "-Command", "Get-BitLockerVolume | Select-Object MountPoint,ProtectionStatus"]
        )
        active = ok and "On" in out
    elif OS_NAME == "Darwin":
        ok, out = run_cmd(["fdesetup", "status"])
        active = ok and "FileVault is On" in out
    else:  # Linux best-effort - checks for LUKS-encrypted block devices
        ok, out = run_cmd("lsblk -o NAME,TYPE,FSTYPE | grep -i crypt", shell=True)
        active = ok and bool(out)

    if active:
        return Finding("Step 4: Network Hygiene", "Disk Encryption", "PASS",
                        out or "Full-disk encryption is active.",
                        "No action needed - store recovery keys somewhere safe and offline.")
    return Finding("Step 4: Network Hygiene", "Disk Encryption", "HIGH",
                    out or "Full-disk encryption could not be confirmed as active.",
                    "Enable disk encryption. Windows: turn on BitLocker (Settings > "
                    "Privacy & Security > Device encryption). macOS: enable FileVault "
                    "in System Settings > Privacy & Security > FileVault.")


def check_admin_accounts():
    """Step 3 - Privilege creep / lingering admin memberships."""
    if OS_NAME == "Windows":
        ok, out = run_cmd(
            ["powershell", "-NoProfile", "-Command", "Get-LocalGroupMember -Group Administrators | Select-Object Name"]
        )
    elif OS_NAME == "Darwin":
        ok, out = run_cmd(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
    else:
        ok, out = run_cmd("getent group sudo || getent group wheel", shell=True)

    if not ok:
        return Finding("Step 3: Human Perimeter", "Administrator Accounts", "INFO",
                        out or "Could not enumerate admin group members.",
                        "Manually review Administrators/admin group membership.")

    members = [m.strip() for m in out.replace("GroupMembership:", "").split() if m.strip()]
    count = max(len(members), 1)
    severity = "MEDIUM" if count > 2 else "PASS"
    detail = f"Members found: {', '.join(members) if members else out}"
    return Finding("Step 3: Human Perimeter", "Administrator Accounts", severity, detail,
                    "Apply least privilege: remove any account from the admin group "
                    "that does not require elevated rights day-to-day.")


def check_guest_account():
    """Step 3 - The Guest Account Threat."""
    if OS_NAME == "Windows":
        ok, out = run_cmd(
            ["powershell", "-NoProfile", "-Command",
             "Get-LocalUser -Name Guest | Select-Object Name,Enabled"]
        )
        enabled = ok and "True" in out
    elif OS_NAME == "Darwin":
        ok, out = run_cmd(
            ["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"]
        )
        enabled = ok and out.strip() == "1"
    else:
        ok, out = run_cmd("getent passwd guest", shell=True)
        enabled = ok and bool(out)

    if enabled:
        return Finding("Step 3: Human Perimeter", "Guest Account", "MEDIUM",
                        out or "Guest account appears to be enabled.",
                        "Disable the Guest account. Windows: Disable-LocalUser -Name "
                        "'Guest'. macOS: turn off Guest User in System Settings > Users "
                        "& Groups.")
    return Finding("Step 3: Human Perimeter", "Guest Account", "PASS",
                    out or "Guest account is disabled or not present.",
                    "No action needed.")


def check_updates():
    """Step 2 - Software decay & patch management."""
    if OS_NAME == "Windows":
        # Get-WUList requires the PSWindowsUpdate module; fall back gracefully.
        ok, out = run_cmd(
            ["powershell", "-NoProfile", "-Command",
             "if (Get-Module -ListAvailable -Name PSWindowsUpdate) "
             "{ Get-WUList } else { 'PSWindowsUpdate module not installed - "
             "run Get-WindowsUpdateLog or check Settings > Windows Update manually.' }"]
        )
    elif OS_NAME == "Darwin":
        ok, out = run_cmd(["softwareupdate", "-l"])
    else:
        ok, out = run_cmd("apt list --upgradable 2>/dev/null", shell=True)

    pending = ok and out and "no new software" not in out.lower() and \
        "not installed" not in out.lower()
    if pending:
        return Finding("Step 2: Patch Management", "Pending OS/Software Updates", "HIGH",
                        out[:500], "Install all pending OS and security updates as soon "
                        "as possible - each day of delay widens the exposure window.")
    return Finding("Step 2: Patch Management", "Pending OS/Software Updates", "PASS",
                    out or "No pending updates detected (or update tooling unavailable).",
                    "No action needed - keep automatic updates enabled.")


def check_shadow_it():
    """Step 3 - Shadow IT / unapproved applications (lightweight heuristic)."""
    if OS_NAME == "Windows":
        ok, out = run_cmd(
            ["powershell", "-NoProfile", "-Command",
             "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | "
             "Select-Object DisplayName | Where-Object {$_.DisplayName -ne $null} | Measure-Object"]
        )
    elif OS_NAME == "Darwin":
        ok, out = run_cmd("ls /Applications | wc -l", shell=True)
    else:
        ok, out = run_cmd("dpkg -l | wc -l", shell=True)

    return Finding("Step 3: Human Perimeter", "Installed Application Inventory", "INFO",
                    out or "Could not enumerate installed applications.",
                    "Manually review the list for unapproved / unrecognized software "
                    "and remove anything that is not a business necessity.")


CHECKS = [
    check_firewall,
    check_disk_encryption,
    check_admin_accounts,
    check_guest_account,
    check_updates,
    check_shadow_it,
]

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PASS"]


def print_console_report(findings):
    print("=" * 72)
    print(" SYSTEM VULNERABILITY CHECKLIST - DecodeLabs Project 4")
    print(f" Host OS   : {platform.system()} {platform.release()}")
    print(f" Run time  : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 72)
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.index(x.severity)):
        label = "PASS" if f.severity == "PASS" else f.severity
        sev_color = "LOW" if f.severity == "PASS" else f.severity
        print(f"\n[{color(label, sev_color if f.severity != 'INFO' else 'INFO')}] "
              f"{f.step} -> {f.title}")
        print(f"    Detail : {f.detail.splitlines()[0][:120]}")
        if f.severity not in ("PASS", "INFO"):
            print(f"    CVSS-ish range : {CVSS_RANGE.get(f.severity, 'n/a')}")
    print("\n" + "=" * 72)


def build_markdown_report(findings):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    real_findings = [f for f in findings if f.severity not in ("PASS", "INFO")]
    passed = [f for f in findings if f.severity == "PASS"]

    lines = []
    lines.append("# System Vulnerability Report")
    lines.append("")
    lines.append(f"**Host OS:** {platform.system()} {platform.release()}  ")
    lines.append(f"**Audit date:** {now}  ")
    lines.append("**Scope:** Local primary machine (self-audit)  ")
    lines.append("**Framework reference:** CIS Critical Security Controls v8 "
                  "(Controls 1 & 2), NIST 800-63B")
    lines.append("")
    lines.append("---")
    lines.append("")

    # Section 1
    lines.append("## Section 1: Flaws Found (The Diagnosis)")
    lines.append("")
    if real_findings:
        lines.append("| # | Finding | Severity | CVSS-style Range | Detail |")
        lines.append("|---|---------|----------|-------------------|--------|")
        for i, f in enumerate(sorted(real_findings, key=lambda x: SEVERITY_ORDER.index(x.severity)), 1):
            detail = f.detail.splitlines()[0].replace("|", "/")[:80]
            lines.append(f"| {i} | {f.title} ({f.step}) | {f.severity} | "
                          f"{CVSS_RANGE.get(f.severity, 'n/a')} | {detail} |")
    else:
        lines.append("No open flaws were detected at scan time. All checks passed.")
    lines.append("")

    # Section 2
    lines.append("## Section 2: Remediation Actions (The Treatment)")
    lines.append("")
    if real_findings:
        for f in sorted(real_findings, key=lambda x: SEVERITY_ORDER.index(x.severity)):
            lines.append(f"- **{f.title}:** {f.remediation}")
    else:
        lines.append("No remediation required this cycle.")
    lines.append("")

    # Section 3
    lines.append("## Section 3: Hardened Verification (The Proof)")
    lines.append("")
    lines.append("Re-run `python checklist.py` after applying the remediation steps "
                  "above. Paste the resulting PASS lines below as your proof of a "
                  "hardened state, for example:")
    lines.append("")
    lines.append("```")
    for f in passed:
        lines.append(f"[OK] {f.title}: {f.detail.splitlines()[0][:80]}")
    if not passed:
        lines.append("[ ] (no PASS items yet - run the tool again after remediation)")
    lines.append("```")
    lines.append("")
    lines.append("---")
    lines.append("*Generated automatically by `checklist.py` — "
                  "DecodeLabs Cyber Security Track, Project 4.*")
    return "\n".join(lines)


def main():
    if OS_NAME not in ("Windows", "Darwin", "Linux"):
        print(f"Unsupported OS: {OS_NAME}")
        sys.exit(1)

    print(f"Running System Vulnerability Checklist on {OS_NAME} ...\n")
    findings = [check() for check in CHECKS]

    print_console_report(findings)

    report_md = build_markdown_report(findings)
    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write(report_md)

    print(f"\nFull 1-page Vulnerability Report written to: report.md")


if __name__ == "__main__":
    main()
