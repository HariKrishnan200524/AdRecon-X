from colorama import Fore, Style

def evaluate_risks(asrep, spns, privileged_groups):
    score = 0
    findings = []

    if asrep:
        score += 40
        findings.append({
            "issue": "AS-REP Roastable Accounts",
            "impact": "Attackers can request Kerberos tickets without authentication",
            "severity": "High"
        })

    if spns:
        score += 40
        findings.append({
            "issue": "Kerberoastable Service Accounts",
            "impact": "Service account passwords can be cracked offline",
            "severity": "High"
        })

    if "Domain Admins" in privileged_groups:
        score += 20
        findings.append({
            "issue": "Privileged Groups Present",
            "impact": "Compromise of these groups leads to full domain takeover",
            "severity": "Critical"
        })

    print(Fore.MAGENTA + "\n=== Risk Assessment Summary ===" + Style.RESET_ALL)
    print(f"Overall Risk Score: {score}/100")

    if score >= 70:
        print(Fore.RED + "Risk Level: HIGH" + Style.RESET_ALL)
    elif score >= 40:
        print(Fore.YELLOW + "Risk Level: MEDIUM" + Style.RESET_ALL)
    else:
        print(Fore.GREEN + "Risk Level: LOW" + Style.RESET_ALL)

    return score, findings
