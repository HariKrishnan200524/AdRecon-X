from ldap3 import SUBTREE
from colorama import Fore, Style
from tabulate import tabulate

def enumerate_spns(conn, base_dn):
    conn.search(
        search_base=base_dn,
        search_filter='(servicePrincipalName=*)',
        search_scope=SUBTREE,
        attributes=['sAMAccountName', 'servicePrincipalName']
    )

    spn_accounts = []
    for entry in conn.entries:
        spn_accounts.append([str(entry.sAMAccountName)])

    if spn_accounts:
        print(Fore.RED + "\n[!] Kerberoastable Service Accounts Found" + Style.RESET_ALL)
        print(tabulate(spn_accounts, headers=["Account"], tablefmt="grid"))
        print(Fore.YELLOW + "Risk: Service tickets can be cracked to recover passwords." + Style.RESET_ALL)
    else:
        print(Fore.GREEN + "\n[+] No Kerberoastable Accounts Found" + Style.RESET_ALL)

    return spn_accounts
