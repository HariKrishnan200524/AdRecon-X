from ldap3 import SUBTREE
from colorama import Fore, Style
from tabulate import tabulate

ASREP_FLAG = 4194304  # DONT_REQ_PREAUTH

def enumerate_asrep(conn, base_dn):
    conn.search(
        search_base=base_dn,
        search_filter='(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=%d))' % ASREP_FLAG,
        search_scope=SUBTREE,
        attributes=['sAMAccountName']
    )

    accounts = []
    for entry in conn.entries:
        accounts.append([str(entry.sAMAccountName)])

    if accounts:
        print(Fore.RED + "\n[!] AS-REP Roastable Accounts Found" + Style.RESET_ALL)
        print(tabulate(accounts, headers=["Username"], tablefmt="grid"))
        print(Fore.YELLOW + "Risk: Kerberos tickets can be requested without authentication." + Style.RESET_ALL)
    else:
        print(Fore.GREEN + "\n[+] No AS-REP Roastable Accounts Found" + Style.RESET_ALL)

    return accounts
