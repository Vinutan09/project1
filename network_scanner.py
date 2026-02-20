import subprocess
import re
import getpass
from datetime import datetime


# -----------------------------
# 1. Run Nmap Scan
# -----------------------------
def run_nmap_scan(target):
    print(f"\n[+] Running Nmap Scan on {target}...\n")

    command = ["nmap", "-sS", "-sV", "--script", "vuln", target]

    try:
        result = subprocess.run(command, capture_output=True, text=True)
        return result.stdout
    except Exception as e:
        return f"Error running Nmap: {e}"


# -----------------------------
# 2. Analyze Scan Results
# -----------------------------
def analyze_scan(scan_output):
    print("\n[+] Analyzing Scan Results...\n")

    high_risk_ports = ["21", "23", "445"]
    findings = []

    for port in high_risk_ports:
        if f"{port}/tcp" in scan_output:
            findings.append(f"High Risk Service Detected on Port {port}")

    if "anonymous ftp login allowed" in scan_output.lower():
        findings.append("FTP Anonymous Login Enabled (High Risk)")

    if "vulnerable" in scan_output.lower():
        findings.append("Potential Vulnerabilities Found")

    if not findings:
        findings.append("No critical high-risk services detected.")

    return findings


# -----------------------------
# 3. Password Strength Checker
# -----------------------------
def check_password_strength():
    print("\n[+] Password Strength Analysis")
    password = getpass.getpass("Enter password to test: ")

    strength = 0

    if len(password) >= 8:
        strength += 1
    if re.search(r"[A-Z]", password):
        strength += 1
    if re.search(r"[a-z]", password):
        strength += 1
    if re.search(r"[0-9]", password):
        strength += 1
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        strength += 1

    if strength <= 2:
        return "Weak Password"
    elif strength == 3 or strength == 4:
        return "Moderate Password"
    else:
        return "Strong Password"


# -----------------------------
# 4. Hardening Suggestions
# -----------------------------
def hardening_suggestions():
    suggestions = [
        "Close unused ports.",
        "Disable insecure services like FTP and Telnet.",
        "Update outdated software.",
        "Use strong password policy.",
        "Enable firewall and intrusion detection.",
        "Use SSH instead of Telnet.",
    ]
    return suggestions


# -----------------------------
# 5. Generate Report
# -----------------------------
def generate_report(target, scan_output, findings, password_strength):
    report_name = f"Security_Report_{target}.txt"

    with open(report_name, "w") as file:
        file.write("Practical Network Security & Vulnerability Scanning Report\n")
        file.write("=" * 60 + "\n")
        file.write(f"Target: {target}\n")
        file.write(f"Date: {datetime.now()}\n\n")

        file.write("Nmap Scan Output:\n")
        file.write("-" * 60 + "\n")
        file.write(scan_output + "\n")

        file.write("\nAnalysis Findings:\n")
        file.write("-" * 60 + "\n")
        for finding in findings:
            file.write(f"- {finding}\n")

        file.write("\nPassword Strength Result:\n")
        file.write("-" * 60 + "\n")
        file.write(password_strength + "\n")

        file.write("\nSystem Hardening Recommendations:\n")
        file.write("-" * 60 + "\n")
        for suggestion in hardening_suggestions():
            file.write(f"- {suggestion}\n")

    print(f"\n[+] Report saved as {report_name}")


# -----------------------------
# 6. Main Program
# -----------------------------
def main():
    print("=== Practical Network Security & Vulnerability Scanner ===")

    target = input("Enter Target IP Address: ")

    scan_output = run_nmap_scan(target)
    findings = analyze_scan(scan_output)
    password_strength = check_password_strength()

    generate_report(target, scan_output, findings, password_strength)


if __name__ == "__main__":
    main()