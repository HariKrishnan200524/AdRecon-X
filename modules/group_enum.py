from ldap3 import SUBTREE
from colorama import Fore, Style
from tabulate import tabulate

PRIV_GROUPS = [
    "Domain Admins",
    "Enterprise Admins",
    "Administrators",
    "Schema Admins"
]

def enumerate_groups(conn, base_dn):
    conn.search(
        search_base=base_dn,
        search_filter='(objectClass=group)',
        search_scope=SUBTREE,
        attributes=['cn']
    )

    groups = []
    privileged = []

    for entry in conn.entries:
        group_name = str(entry.cn)
        groups.append([group_name])

        if group_name in PRIV_GROUPS:
            privileged.append(group_name)

    print(Fore.CYAN + "\n[+] Domain Groups Discovered" + Style.RESET_ALL)
    print(tabulate(groups, headers=["Group Name"], tablefmt="grid"))

    print(Fore.RED + "\n[!] Privileged Groups Identified" + Style.RESET_ALL)
    for g in privileged:
        print(f" - {g}")

    return groups, privileged
