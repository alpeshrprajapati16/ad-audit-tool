# AD Security Audit Tool

A read-only Python command-line tool that connects to an Active Directory domain
over LDAP and reports common misconfigurations, with a severity rating for each
finding.

## What it checks

- **Kerberoastable accounts** — user accounts with a Service Principal Name (SPN) set
- **AS-REP roastable users** — accounts with Kerberos pre-authentication disabled
- **Password policy weaknesses** — minimum length, lockout threshold, and password
  age settings below recommended baselines
- **Exposed credentials** — passwords or password hints left in account description fields

## Why this matters

Each of these is a well-known entry point into a Windows domain: Kerberoasting and
AS-REP roasting allow offline password cracking against exposed service tickets,
weak password policy enables password-spraying attacks, and descriptions sometimes
leak plaintext passwords directly.

## Requirements

- Python 3.9+
- An Active Directory domain you are authorized to test (lab or client-approved scope)

## Installation

```bash
git clone https://github.com/alpeshrprajapati16/ad-audit-tool.git
cd ad-audit-tool
python3 -m venv venv
source venv/bin/activate      # on Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
python ad_audit.py --server dc01.lab.local --domain lab.local -u lowpriv -p '********'
```

| Flag | Description |
|---|---|
| `--server` | Domain controller hostname or IP |
| `--domain` | Domain name (e.g. `lab.local`) |
| `-u` | Username to bind with (a standard domain user is enough) |
| `-p` | Password |
| `-o` | Optional: output file for findings (JSON) |

## Example output

```
AD Audit Findings
┌─────────────────────────────┬──────────┬──────────────────┐
│ Check                       │ Severity │ Affected          │
├─────────────────────────────┼──────────┼──────────────────┤
│ Kerberoastable accounts     │ High     │ svc_sql           │
│ AS-REP roastable users      │ High     │ asrep_user        │
│ Password never expires      │ Medium   │ svc_backup        │
│ Exposed credentials in desc │ Medium   │ helpdesk1         │
└─────────────────────────────┴──────────┴──────────────────┘
```

## How it works

The tool queries Active Directory over LDAP using standard attribute filters —
no exploitation, no modification of any object, and no credential dumping. It is
built on:

- [`ldap3`](https://ldap3.readthedocs.io/) — LDAP queries
- [`rich`](https://rich.readthedocs.io/) — terminal output formatting

## Scope and disclaimer

> This tool is read-only and intended strictly for authorized lab environments
> or engagements you have explicit permission to test. It performs no attacks
> against any system — it only reads AD object attributes and reports on them.
> Running this against a domain you are not authorized to assess is illegal.

## Roadmap

- [ ] Privileged group membership enumeration
- [ ] Machine account quota check
- [ ] HTML report export
