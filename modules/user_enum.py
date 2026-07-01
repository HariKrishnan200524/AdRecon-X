from ldap3 import SUBTREE
from colorama import Fore, Style
from tabulate import tabulate

def enumerate_users(conn, base_dn):
    conn.search(
        search_base=base_dn,
        search_filter='(objectClass=user)',
        search_scope=SUBTREE,
        attributes=['sAMAccountName', 'memberOf']
    )

    users = []
    for entry in conn.entries:
        if 'sAMAccountName' in entry:
            users.append([str(entry.sAMAccountName)])

    print(Fore.CYAN + "\n[+] Domain Users Discovered" + Style.RESET_ALL)
    print(tabulate(users, headers=["Username"], tablefmt="grid"))

    return users
