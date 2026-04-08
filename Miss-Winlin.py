#!/usr/bin/env python3
"""
Miss-Winlin - Cross-Platform Misconfiguration Checker for Privilege Escalation
=======================================================================

A Python 3 tool to enumerate common Windows and Linux misconfigurations
that can be abused for local privilege escalation (priv esc).

Features (as exhaustive as possible with stdlib + subprocess):
- OS detection and tailored checks
- Linux: SUID/SGID, capabilities, sudo/sudoers, cron, world-writable files/dirs,
         PATH issues, NFS, Docker/LXD, readable sensitive files, env vars, etc.
- Windows: Unquoted service paths, AlwaysInstallElevated, service enumeration,
           scheduled tasks, whoami /priv, unattend/sysprep files, autoruns registry,
           token privileges, etc.
- Color-coded output: GREEN = info, YELLOW = potential issue, RED = high risk
- No external dependencies (pure stdlib + built-in commands)
- Safe read-only enumeration (no modifications)

Usage:
    python3 miss_winlin.py

License: MIT - For educational / defensive use only. Do not use for unauthorized access.
"""

import os
import platform
import subprocess
import sys
import re
from datetime import datetime

# ANSI colors for terminal output
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

def print_colored(text, color=Colors.GREEN):
    print(f"{color}{text}{Colors.ENDC}")

def run_cmd(cmd, shell=True, timeout=30):
    """Run a command and return output or error string."""
    try:
        if platform.system() == "Windows":
            # Use PowerShell for better Windows support where needed
            if "powershell" not in cmd.lower():
                cmd = f'powershell -NoProfile -ExecutionPolicy Bypass -Command "{cmd}"' if shell else cmd
        result = subprocess.run(
            cmd if shell else cmd.split(),
            shell=shell,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors='ignore'
        )
        return result.stdout.strip() if result.returncode == 0 else f"[ERROR] {result.stderr.strip()}"
    except subprocess.TimeoutExpired:
        return "[TIMEOUT] Command took too long"
    except Exception as e:
        return f"[EXCEPTION] {str(e)}"

class MissWinlin:
    def __init__(self):
        self.os_type = platform.system()
        self.start_time = datetime.now()
        print_colored(f"\n=== Miss-Winlin Starting on {self.os_type} at {self.start_time} ===\n", Colors.HEADER)
        print_colored(f"Python version: {sys.version.split()[0]} | Host: {platform.node()}\n", Colors.BLUE)

    def check_linux(self):
        print_colored("\n=== LINUX PRIVILEGE ESCALATION MISCONFIG CHECKS ===", Colors.HEADER)

        # 1. System & Kernel Info
        print_colored("[INFO] System & Kernel Information", Colors.BLUE)
        print(run_cmd("uname -a"))
        print(run_cmd("cat /etc/*release* 2>/dev/null || cat /proc/version"))
        kernel = run_cmd("uname -r")
        print_colored(f"Kernel: {kernel} (check for known exploits like DirtyCOW, CVE-2021-4034, etc.)", Colors.YELLOW)

        # 2. User & Group Info
        print_colored("\n[INFO] Current User & Groups", Colors.BLUE)
        print(run_cmd("id"))
        print(run_cmd("whoami"))
        print(run_cmd("cat /etc/passwd | grep -E ':(0|sudo|wheel|admin):' || echo 'No privileged users found in passwd'"))

        # 3. Sudo Rights
        print_colored("\n[INFO] Sudo Rights (sudo -l)", Colors.BLUE)
        sudo_l = run_cmd("sudo -l 2>/dev/null || echo 'No sudo rights or sudo not installed'")
        print(sudo_l)
        if "NOPASSWD" in sudo_l or "(ALL)" in sudo_l:
            print_colored("!!! POTENTIAL PRIV ESC: NOPASSWD sudo rights found !!!", Colors.RED)

        # 4. SUID/SGID Binaries (common vectors)
        print_colored("\n[INFO] SUID/SGID Binaries (potential abuse if vulnerable binaries)", Colors.BLUE)
        suid = run_cmd("find / -type f \\( -perm -4000 -o -perm -2000 \\) -ls 2>/dev/null | head -30")
        print(suid)
        if suid and "python" in suid.lower() or "perl" in suid.lower() or "bash" in suid.lower():
            print_colored("!!! HIGH RISK: Common interpreters with SUID found - potential easy priv esc !!!", Colors.RED)

        # 5. File Capabilities
        print_colored("\n[INFO] File Capabilities (getcap)", Colors.BLUE)
        caps = run_cmd("getcap -r / 2>/dev/null | head -20 || echo 'getcap not found'")
        print(caps)
        if "cap_setuid" in caps or "cap_sys_admin" in caps:
            print_colored("!!! POTENTIAL PRIV ESC: Dangerous capabilities (e.g. cap_setuid) found !!!", Colors.RED)

        # 6. World-Writable Files/Dirs (critical paths)
        print_colored("\n[INFO] World-Writable Files & Directories", Colors.BLUE)
        ww_files = run_cmd("find / -type f -perm -o+w 2>/dev/null | grep -E '/etc|/var|/home|/tmp' | head -15 || echo 'None in critical paths'")
        ww_dirs = run_cmd("find / -type d -perm -o+w 2>/dev/null | grep -E '/etc|/var|/home|/tmp' | head -15 || echo 'None in critical paths'")
        print("World-writable FILES:", ww_files)
        print("World-writable DIRS:", ww_dirs)
        if ww_files or "critical" in ww_dirs:
            print_colored("!!! POTENTIAL PRIV ESC: World-writable files/dirs in sensitive locations !!!", Colors.RED)

        # 7. PATH & Writable PATH folders
        print_colored("\n[INFO] PATH Environment & Writable Directories in PATH", Colors.BLUE)
        path = run_cmd("echo $PATH")
        print(f"PATH: {path}")
        writable_path = []
        for p in path.split(':'):
            if p and os.path.isdir(p) and os.access(p, os.W_OK):
                writable_path.append(p)
        if writable_path:
            print_colored(f"!!! POTENTIAL PRIV ESC: Writable dirs in PATH: {writable_path} !!!", Colors.RED)
        else:
            print("No writable dirs in PATH (good)")

        # 8. Cron Jobs & Scheduled Tasks
        print_colored("\n[INFO] Cron Jobs & Timers", Colors.BLUE)
        print("System crons:", run_cmd("ls -la /etc/cron* 2>/dev/null || echo 'None'"))
        print("User crons:", run_cmd("crontab -l 2>/dev/null || echo 'None'"))
        print("Systemd timers:", run_cmd("systemctl list-timers 2>/dev/null || echo 'No systemd'"))

        # 9. NFS Shares
        print_colored("\n[INFO] NFS Exports (no_root_squash = high risk)", Colors.BLUE)
        nfs = run_cmd("cat /etc/exports 2>/dev/null || echo 'No NFS'")
        print(nfs)
        if "no_root_squash" in nfs or "no_all_squash" in nfs:
            print_colored("!!! HIGH RISK: NFS with no_root_squash/no_all_squash !!!", Colors.RED)

        # 10. Docker / Container Misconfigs
        print_colored("\n[INFO] Docker / LXD / Container Checks", Colors.BLUE)
        print("Docker group:", run_cmd("groups | grep -o docker || echo 'Not in docker group'"))
        print("Docker running:", run_cmd("docker ps 2>/dev/null || echo 'Docker not running or not accessible'"))
        print("LXD:", run_cmd("lxc list 2>/dev/null || echo 'No LXD'"))

        # 11. Sensitive Files Permissions
        print_colored("\n[INFO] Sensitive File Permissions", Colors.BLUE)
        sensitive = ["/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/crontab"]
        for f in sensitive:
            if os.path.exists(f):
                perm = run_cmd(f"ls -la {f}")
                print(perm)
                if "rw-r--r--" in perm or "r--r--r--" in perm:  # too permissive
                    print_colored(f"!!! POTENTIAL ISSUE: {f} has weak permissions !!!", Colors.YELLOW)

        print_colored("\n=== LINUX CHECKS COMPLETE ===\n", Colors.GREEN)

    def check_windows(self):
        print_colored("\n=== WINDOWS PRIVILEGE ESCALATION MISCONFIG CHECKS ===", Colors.HEADER)

        # 1. System & User Info
        print_colored("[INFO] System Information", Colors.BLUE)
        print(run_cmd("systeminfo | findstr /B /C:'OS Name' /C:'OS Version' /C:'System Type'"))
        print(run_cmd("whoami /all"))

        # 2. Privileges (SeImpersonate, SeDebug, etc.)
        print_colored("\n[INFO] Token Privileges (whoami /priv)", Colors.BLUE)
        privs = run_cmd("whoami /priv")
        print(privs)
        high_privs = ["SeImpersonatePrivilege", "SeDebugPrivilege", "SeTakeOwnershipPrivilege", "SeBackupPrivilege"]
        for p in high_privs:
            if p in privs and "Enabled" in privs:
                print_colored(f"!!! HIGH RISK: {p} enabled - potential token impersonation / JuicyPotato etc. !!!", Colors.RED)

        # 3. Services & Unquoted Paths
        print_colored("\n[INFO] Services (Auto-start + Unquoted Paths)", Colors.BLUE)
        services = run_cmd(r"Get-WmiObject Win32_Service | Where-Object {$_.StartMode -eq 'Auto'} | Select Name, DisplayName, PathName, StartName | Format-Table -AutoSize")
        print(services)

        # Detect unquoted service paths
        unquoted = run_cmd(r"""Get-WmiObject Win32_Service | Where-Object { $_.PathName -notmatch '^".*"' -and $_.PathName -match ' ' } | Select Name, PathName""")
        print("Unquoted Service Paths:", unquoted)
        if "Name" in unquoted and len(unquoted.splitlines()) > 2:
            print_colored("!!! POTENTIAL PRIV ESC: Unquoted service paths found (DLL hijacking / path injection) !!!", Colors.RED)

        # 4. Service Permissions (basic check via sc)
        print_colored("\n[INFO] Service Permissions (sample check - use accesschk for full)", Colors.BLUE)
        print(run_cmd("sc query | findstr SERVICE_NAME"))

        # 5. AlwaysInstallElevated
        print_colored("\n[INFO] AlwaysInstallElevated Registry Key (MSI priv esc)", Colors.BLUE)
        aie_hkcu = run_cmd(r"reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated 2>nul || echo 'Not set'")
        aie_hklm = run_cmd(r"reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated 2>nul || echo 'Not set'")
        print("HKCU:", aie_hkcu)
        print("HKLM:", aie_hklm)
        if "0x1" in aie_hkcu or "0x1" in aie_hklm:
            print_colored("!!! CRITICAL PRIV ESC: AlwaysInstallElevated enabled - any user can run MSI as SYSTEM !!!", Colors.RED)

        # 6. Scheduled Tasks
        print_colored("\n[INFO] Scheduled Tasks (check for writable tasks/binaries)", Colors.BLUE)
        tasks = run_cmd("schtasks /query /fo LIST /v | findstr /i 'TaskName Path'")
        print(tasks)
        # Note: Full writable check requires more perms, but flag for manual review

        # 7. Unattend / Sysprep Files (often contain creds)
        print_colored("\n[INFO] Unattend / Sysprep Files (potential plaintext creds)", Colors.BLUE)
        unattend_paths = [
            r"C:\Windows\Panther\unattend.xml",
            r"C:\Windows\Panther\UnattendGC\unattend.xml",
            r"C:\Windows\system32\sysprep\unattend.xml",
            r"C:\sysprep\sysprep.xml"
        ]
        for p in unattend_paths:
            if os.path.exists(p):
                print_colored(f"FOUND: {p} - CHECK FOR PASSWORDS!", Colors.RED)
                print(run_cmd(f"type {p} | findstr /i password || echo 'No password strings found'"))
            else:
                print(f"{p} not found (good)")

        # 8. Autorun / Startup Registry (writable keys)
        print_colored("\n[INFO] Autorun / Startup Registry Keys", Colors.BLUE)
        autorun = run_cmd(r"reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /s 2>nul || echo 'No output'")
        print(autorun)
        print("Check above for writable paths or weak perms manually.")

        # 9. Interesting Files (passwords, etc.)
        print_colored("\n[INFO] Quick Search for Common Cred Files", Colors.BLUE)
        cred_search = run_cmd(r"dir /s /b C:\*unattend* C:\*sysprep* C:\*password* C:\*.kdbx 2>nul || echo 'None found'")
        print(cred_search)

        print_colored("\n=== WINDOWS CHECKS COMPLETE ===\n", Colors.GREEN)

    def run(self):
        if self.os_type == "Linux":
            self.check_linux()
        elif self.os_type == "Windows":
            self.check_windows()
        else:
            print_colored(f"Unsupported OS: {self.os_type}. Only Windows and Linux supported.", Colors.RED)
            return

        end_time = datetime.now()
        duration = end_time - self.start_time
        print_colored(f"\n=== Miss-Winlin Finished in {duration} ===\n", Colors.HEADER)
        print_colored("REMINDER: This is enumeration only. Manually verify and test any RED/YELLOW findings.", Colors.YELLOW)
        print_colored("For deeper analysis: LinPEAS (Linux) / WinPEAS (Windows) recommended.", Colors.BLUE)

if __name__ == "__main__":
    if os.geteuid() != 0 and platform.system() == "Linux":
        print_colored("Warning: Running as non-root on Linux. Some checks (e.g., full find /) may be limited.", Colors.YELLOW)
    elif platform.system() == "Windows" and not os.environ.get("USERNAME", "").lower() == "administrator":
        print_colored("Warning: Running as non-admin on Windows. Some registry/service checks may fail.", Colors.YELLOW)

    tool = MissWinlin()
    tool.run()