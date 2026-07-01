from ldap3 import Server, Connection, ALL
from colorama import Fore, Style

def discover_root_domain(dc_ip, username, password):
    server = Server(dc_ip, get_info=ALL)
    conn = Connection(server, user=username, password=password, auto_bind=True)

    info = conn.server.info.other

    forest = info.get('rootDomainNamingContext', [''])[0]
    domain = info.get('defaultNamingContext', [''])[0]

    print(Fore.GREEN + "\n[+] Active Directory Root Discovery" + Style.RESET_ALL)
    print(f" Forest Root Naming Context : {forest}")
    print(f" Domain Naming Context      : {domain}")

    return conn, domain
