
import argparse
import json

from ldap3 import Server, Connection, SIMPLE, SUBTREE, BASE
from rich.console import Console
from rich.table import Table

console = Console()

# ARGUMENTS

parser = argparse.ArgumentParser(description="AD Security Audit Tool")

parser.add_argument("--server", required=True)
parser.add_argument("--domain", required=True)
parser.add_argument("-u", "--username", required=True)
parser.add_argument("-p", "--password", required=True)
parser.add_argument("-o", "--output", help="JSON output file")

args = parser.parse_args()

base_dn = ",".join("DC=" + part for part in args.domain.split("."))

username = args.username

if "\\" in username:
    username = username.split("\\", 1)[1]

if "@" not in username:
    username += "@" + args.domain

# LDAP CONNECTION

server = Server(args.server)

conn = Connection(
    server,
    user=username,
    password=args.password,
    authentication=SIMPLE
)

if not conn.bind():
    console.print("[red]Authentication failed![/red]")
    raise SystemExit

console.print("[green]LDAP connection successful![/green]")

# RESULTS

table = Table(title="AD Security Audit Findings")
table.add_column("Check", style="cyan")
table.add_column("Severity")
table.add_column("Affected")

findings = []
total_users = 0

def add_finding(check, severity, affected):
    findings.append({
        "check": check,
        "severity": severity,
        "affected": affected
    })

    color = "red" if severity == "High" else "yellow"
    table.add_row(check, f"[{color}]{severity}[/{color}]", affected)

# ENUMERATE USERS

conn.search(
    search_base=base_dn,
    search_filter="(&(objectCategory=person)(objectClass=user))",
    search_scope=SUBTREE,
    attributes=[
        "sAMAccountName",
        "userAccountControl",
        "servicePrincipalName",
        "description"
    ]
)

for entry in conn.entries:

    total_users += 1

    username = str(entry.sAMAccountName)
    uac = int(entry.userAccountControl.value or 0)
    spns = entry.servicePrincipalName.values
    description = str(entry.description.value or "")

    disabled = bool(uac & 0x0002)
    no_preauth = bool(uac & 0x400000)
    no_expiry = bool(uac & 0x10000)

    is_krbtgt = username.lower() == "krbtgt"

    if not disabled and not is_krbtgt and spns:
        add_finding("Potential Kerberoasting target", "High", username)

    if not disabled and no_preauth:
        add_finding("Potential AS-REP target", "High", username)

    if not disabled and no_expiry:
        add_finding("Password never expires", "Medium", username)

    if not disabled and any(
        word in description.lower()
        for word in ["password=", "password:", "passwd=", "pwd=", "secret="]
    ):
        add_finding(
            "Possible exposed credentials",
            "Medium",
            username + " - " + description
        )

# PASSWORD POLICY

conn.search(
    search_base=base_dn,
    search_filter="(objectClass=*)",
    search_scope=BASE,
    attributes=["minPwdLength", "lockoutThreshold"]
)

if conn.entries:

    policy = conn.entries[0]

    min_length = int(policy.minPwdLength.value or 0)
    lockout = int(policy.lockoutThreshold.value or 0)

    if min_length < 12:
        add_finding("Weak minimum password length", "High", args.domain)

    if lockout == 0:
        add_finding("Account lockout disabled", "High", args.domain)

# DISPLAY RESULTS

console.print(table)

console.print("\n[bold]========== SUMMARY ==========[/bold]")
console.print("Domain:", args.domain)
console.print("Total users:", total_users)
console.print("Total findings:", len(findings))

# JSON REPORT

if args.output:

    with open(args.output, "w") as file:
        json.dump({
            "domain": args.domain,
            "total_users": total_users,
            "total_findings": len(findings),
            "findings": findings
        }, file, indent=4)

    console.print("[green]Report saved:[/green]", args.output)

conn.unbind()

console.print("\n[green]Audit completed![/green]")
