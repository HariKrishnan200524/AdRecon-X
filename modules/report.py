import json
from datetime import datetime

def generate_report(domain, users, groups, asrep, spns, risk_score, findings):
    report = {
        "domain": domain,
        "timestamp": str(datetime.now()),
        "users_count": len(users),
        "groups_count": len(groups),
        "asrep_accounts": asrep,
        "spn_accounts": spns,
        "risk_score": risk_score,
        "findings": findings
    }

    with open("reports/adreconx_report.json", "w") as f:
        json.dump(report, f, indent=4)

    with open("reports/adreconx_report.txt", "w") as f:
        f.write("ADReconX Security Assessment Report\n")
        f.write(f"Domain: {domain}\n")
        f.write(f"Risk Score: {risk_score}/100\n\n")

        for item in findings:
            f.write(f"Issue: {item['issue']}\n")
            f.write(f"Impact: {item['impact']}\n")
            f.write(f"Severity: {item['severity']}\n\n")
