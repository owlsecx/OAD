from __future__ import annotations

import json
from pathlib import Path
from typing import List

from .util import ref_now

# ═══════════════════════════════════════════════════════════════
# DEMO DATASET — realistic insecure AD for self-test
# ═══════════════════════════════════════════════════════════════

def _demo_epoch(days_ago: int) -> int:
    return int(ref_now() - days_ago * 86400)

def generate_demo_dataset(out_dir: Path) -> List[Path]:
    """Write BloodHound-style JSON files for CORP.LOCAL into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dom = "CORP.LOCAL"
    base_sid = "S-1-5-21-1000000001-2000000002-3000000003"
    files: List[Path] = []

    def sid(rid: int) -> str:
        return f"{base_sid}-{rid}"

    users = [
        {"ObjectIdentifier": sid(500), "Properties": {
            "name": f"ADMINISTRATOR@{dom}", "samaccountname": "Administrator",
            "domain": dom, "enabled": True, "admincount": True,
            "pwdlastset": _demo_epoch(800), "lastlogontimestamp": _demo_epoch(1),
            "distinguishedname": f"CN=Administrator,CN=Users,DC=corp,DC=local",
            "description": "Built-in admin", "dontreqpreauth": False,
            "passwordnotreqd": False, "pwdneverexpires": True,
            "unconstraineddelegation": False, "sensitive": False,
            "serviceprincipalnames": []},
         "Aces": [{"PrincipalSID": sid(512), "PrincipalType": "Group",
                   "RightName": "GenericAll", "IsInherited": False}]},
        {"ObjectIdentifier": sid(1001), "Properties": {
            "name": f"JDOE@{dom}", "samaccountname": "jdoe", "domain": dom,
            "enabled": True, "admincount": False, "pwdlastset": _demo_epoch(40),
            "lastlogontimestamp": _demo_epoch(2),
            "distinguishedname": f"CN=John Doe,OU=Users,DC=corp,DC=local",
            "description": "Helpdesk — password: Summer2024!",
            "serviceprincipalnames": [], "dontreqpreauth": False,
            "passwordnotreqd": False, "pwdneverexpires": False}},
        {"ObjectIdentifier": sid(1002), "Properties": {
            "name": f"SVC_SQL@{dom}", "samaccountname": "svc_sql", "domain": dom,
            "enabled": True, "admincount": False, "pwdlastset": _demo_epoch(600),
            "lastlogontimestamp": _demo_epoch(1),
            "distinguishedname": f"CN=svc_sql,OU=Service Accounts,DC=corp,DC=local",
            "description": "SQL service account",
            "serviceprincipalnames": ["MSSQLSvc/sql01.corp.local:1433",
                                      "MSSQLSvc/sql01.corp.local"],
            "dontreqpreauth": False, "passwordnotreqd": False,
            "pwdneverexpires": True}},
        {"ObjectIdentifier": sid(1003), "Properties": {
            "name": f"SVC_BACKUP@{dom}", "samaccountname": "svc_backup",
            "domain": dom, "enabled": True, "admincount": False,
            "pwdlastset": _demo_epoch(400), "lastlogontimestamp": None,
            "distinguishedname": f"CN=svc_backup,OU=Service Accounts,DC=corp,DC=local",
            "description": "Backup agent", "serviceprincipalnames": [],
            "dontreqpreauth": True, "passwordnotreqd": False,
            "pwdneverexpires": True}},
        {"ObjectIdentifier": sid(1004), "Properties": {
            "name": f"TEMPHIRE@{dom}", "samaccountname": "temphire", "domain": dom,
            "enabled": True, "admincount": False, "pwdlastset": _demo_epoch(200),
            "lastlogontimestamp": _demo_epoch(200),
            "distinguishedname": f"CN=Temp Hire,OU=Users,DC=corp,DC=local",
            "description": "Contractor", "serviceprincipalnames": [],
            "dontreqpreauth": False, "passwordnotreqd": True,
            "pwdneverexpires": False}},
        {"ObjectIdentifier": sid(1005), "Properties": {
            "name": f"OLDADMIN@{dom}", "samaccountname": "oldadmin", "domain": dom,
            "enabled": False, "admincount": True, "pwdlastset": _demo_epoch(900),
            "lastlogontimestamp": _demo_epoch(400),
            "distinguishedname": f"CN=Old Admin,OU=Users,DC=corp,DC=local",
            "description": "Former DA — left company",
            "serviceprincipalnames": [], "dontreqpreauth": False,
            "passwordnotreqd": False, "pwdneverexpires": True}},
        {"ObjectIdentifier": sid(1006), "Properties": {
            "name": f"HELP@{dom}", "samaccountname": "help", "domain": dom,
            "enabled": True, "admincount": False, "pwdlastset": _demo_epoch(30),
            "lastlogontimestamp": _demo_epoch(1),
            "distinguishedname": f"CN=Help Desk,OU=Users,DC=corp,DC=local",
            "description": "Helpdesk shared", "serviceprincipalnames": [],
            "dontreqpreauth": False, "passwordnotreqd": False,
            "pwdneverexpires": False}},
        {"ObjectIdentifier": sid(1007), "Properties": {
            "name": f"DEVOPS@{dom}", "samaccountname": "devops", "domain": dom,
            "enabled": True, "admincount": False, "pwdlastset": _demo_epoch(10),
            "lastlogontimestamp": _demo_epoch(0),
            "distinguishedname": f"CN=DevOps,OU=Users,DC=corp,DC=local",
            "description": "CI runner",
            "serviceprincipalnames": ["HTTP/jenkins.corp.local"],
            "dontreqpreauth": False, "passwordnotreqd": False,
            "pwdneverexpires": False, "trustedtoauth": True,
            "allowedtodelegate": ["HOST/dc01.corp.local", "CIFS/dc01.corp.local"]},
         "AllowedToDelegate": ["HOST/dc01.corp.local", "CIFS/dc01.corp.local"]},
        {"ObjectIdentifier": sid(502), "Properties": {
            "name": f"KRBTGT@{dom}", "samaccountname": "krbtgt", "domain": dom,
            "enabled": True, "admincount": True, "pwdlastset": _demo_epoch(900),
            "lastlogontimestamp": None,
            "distinguishedname": f"CN=krbtgt,CN=Users,DC=corp,DC=local",
            "description": "Key Distribution Center Service Account",
            "serviceprincipalnames": [], "dontreqpreauth": False,
            "passwordnotreqd": False, "pwdneverexpires": True}},
        {"ObjectIdentifier": sid(1008), "Properties": {
            "name": f"MIGUSER@{dom}", "samaccountname": "miguser", "domain": dom,
            "enabled": True, "admincount": False, "pwdlastset": _demo_epoch(50),
            "lastlogontimestamp": _demo_epoch(5),
            "distinguishedname": f"CN=Mig User,OU=Users,DC=corp,DC=local",
            "description": "Migration account", "sidhistory": ["S-1-5-21-9-9-9-1111"],
            "serviceprincipalnames": [], "dontreqpreauth": False,
            "passwordnotreqd": False, "pwdneverexpires": False}},
        {"ObjectIdentifier": sid(1009), "Properties": {
            "name": f"DA2@{dom}", "samaccountname": "da2", "domain": dom,
            "enabled": True, "admincount": True, "pwdlastset": _demo_epoch(500),
            "lastlogontimestamp": _demo_epoch(1),
            "distinguishedname": f"CN=DA2,OU=Admins,DC=corp,DC=local",
            "description": "Second Domain Admin", "serviceprincipalnames": [],
            "dontreqpreauth": False, "passwordnotreqd": False,
            "pwdneverexpires": False, "sensitive": False}},
        {"ObjectIdentifier": sid(1010), "Properties": {
            "name": f"DA3@{dom}", "samaccountname": "da3", "domain": dom,
            "enabled": True, "admincount": True, "pwdlastset": _demo_epoch(20),
            "lastlogontimestamp": _demo_epoch(1),
            "distinguishedname": f"CN=DA3,OU=Admins,DC=corp,DC=local",
            "description": "Third Domain Admin", "serviceprincipalnames": [],
            "dontreqpreauth": False, "passwordnotreqd": False,
            "pwdneverexpires": False, "sensitive": False}},
        {"ObjectIdentifier": sid(1011), "Properties": {
            "name": f"DA4@{dom}", "samaccountname": "da4", "domain": dom,
            "enabled": True, "admincount": True, "pwdlastset": _demo_epoch(15),
            "lastlogontimestamp": _demo_epoch(1),
            "distinguishedname": f"CN=DA4,OU=Admins,DC=corp,DC=local",
            "description": "Fourth Domain Admin", "serviceprincipalnames": [],
            "dontreqpreauth": False, "passwordnotreqd": False,
            "pwdneverexpires": False, "sensitive": False}},
        {"ObjectIdentifier": sid(1012), "Properties": {
            "name": f"DA5@{dom}", "samaccountname": "da5", "domain": dom,
            "enabled": True, "admincount": True, "pwdlastset": _demo_epoch(12),
            "lastlogontimestamp": _demo_epoch(1),
            "distinguishedname": f"CN=DA5,OU=Admins,DC=corp,DC=local",
            "description": "Fifth Domain Admin", "serviceprincipalnames": [],
            "dontreqpreauth": False, "passwordnotreqd": False,
            "pwdneverexpires": False, "sensitive": False}},
        {"ObjectIdentifier": sid(1013), "Properties": {
            "name": f"DA6@{dom}", "samaccountname": "da6", "domain": dom,
            "enabled": True, "admincount": True, "pwdlastset": _demo_epoch(8),
            "lastlogontimestamp": _demo_epoch(1),
            "distinguishedname": f"CN=DA6,OU=Admins,DC=corp,DC=local",
            "description": "Sixth Domain Admin — too many!",
            "serviceprincipalnames": [], "dontreqpreauth": False,
            "passwordnotreqd": False, "pwdneverexpires": False, "sensitive": False}},
        {"ObjectIdentifier": sid(1014), "Properties": {
            "name": f"ORPHAN@{dom}", "samaccountname": "orphan", "domain": dom,
            "enabled": True, "admincount": True, "pwdlastset": _demo_epoch(700),
            "lastlogontimestamp": _demo_epoch(300),
            "distinguishedname": f"CN=Orphan,OU=Users,DC=corp,DC=local",
            "description": "adminCount orphan", "serviceprincipalnames": [],
            "dontreqpreauth": False, "passwordnotreqd": False,
            "pwdneverexpires": False}},
        {"ObjectIdentifier": sid(1015), "Properties": {
            "name": f"DESUSER@{dom}", "samaccountname": "desuser", "domain": dom,
            "enabled": True, "admincount": False, "pwdlastset": _demo_epoch(100),
            "lastlogontimestamp": _demo_epoch(3),
            "distinguishedname": f"CN=DES User,OU=Users,DC=corp,DC=local",
            "description": "Legacy DES", "useraccountcontrol": 0x200200,
            "serviceprincipalnames": [], "dontreqpreauth": False,
            "passwordnotreqd": False, "pwdneverexpires": False}},
    ]

    computers = [
        {"ObjectIdentifier": sid(2001), "Properties": {
            "name": f"DC01.{dom}", "samaccountname": "DC01$", "domain": dom,
            "enabled": True, "operatingsystem": "Windows Server 2019 Standard",
            "pwdlastset": _demo_epoch(20), "lastlogontimestamp": _demo_epoch(0),
            "distinguishedname": f"CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
            "unconstraineddelegation": True, "isdc": True, "haslaps": False},
         "LocalAdmins": {"Results": [{"ObjectIdentifier": sid(512)}]},
         "Sessions": {"Results": [{"UserSID": sid(500)}]}},
        {"ObjectIdentifier": sid(2002), "Properties": {
            "name": f"SQL01.{dom}", "samaccountname": "SQL01$", "domain": dom,
            "enabled": True, "operatingsystem": "Windows Server 2016 Standard",
            "pwdlastset": _demo_epoch(25), "lastlogontimestamp": _demo_epoch(0),
            "distinguishedname": f"CN=SQL01,OU=Servers,DC=corp,DC=local",
            "unconstraineddelegation": False, "haslaps": False},
         "LocalAdmins": {"Results": [{"ObjectIdentifier": sid(1002)},
                                     {"ObjectIdentifier": sid(512)}]},
         "Sessions": {"Results": [{"UserSID": sid(1002)}]},
         "AllowedToAct": [{"ObjectIdentifier": sid(1007)}]},
        {"ObjectIdentifier": sid(2003), "Properties": {
            "name": f"WS01.{dom}", "samaccountname": "WS01$", "domain": dom,
            "enabled": True, "operatingsystem": "Windows 7 Professional",
            "pwdlastset": _demo_epoch(200), "lastlogontimestamp": _demo_epoch(150),
            "distinguishedname": f"CN=WS01,OU=Workstations,DC=corp,DC=local",
            "unconstraineddelegation": False, "haslaps": False},
         "LocalAdmins": {"Results": [{"ObjectIdentifier": sid(1001)}]},
         "Sessions": {"Results": [{"UserSID": sid(1001)}]}},
        {"ObjectIdentifier": sid(2004), "Properties": {
            "name": f"FILE01.{dom}", "samaccountname": "FILE01$", "domain": dom,
            "enabled": True, "operatingsystem": "Windows Server 2008 R2 Standard",
            "pwdlastset": _demo_epoch(400), "lastlogontimestamp": _demo_epoch(1),
            "distinguishedname": f"CN=FILE01,OU=Servers,DC=corp,DC=local",
            "unconstraineddelegation": True, "haslaps": False},
         "LocalAdmins": {"Results": [{"ObjectIdentifier": sid(1003)}]},
         "Sessions": {"Results": []}},
        {"ObjectIdentifier": sid(2005), "Properties": {
            "name": f"WS02.{dom}", "samaccountname": "WS02$", "domain": dom,
            "enabled": True, "operatingsystem": "Windows 10 Enterprise",
            "pwdlastset": _demo_epoch(15), "lastlogontimestamp": _demo_epoch(0),
            "distinguishedname": f"CN=WS02,OU=Workstations,DC=corp,DC=local",
            "unconstraineddelegation": False, "haslaps": True},
         "LocalAdmins": {"Results": [{"ObjectIdentifier": sid(512)}]},
         "Sessions": {"Results": [{"UserSID": sid(1009)}]}},
        {"ObjectIdentifier": sid(2006), "Properties": {
            "name": f"LEGACY.{dom}", "samaccountname": "LEGACY$", "domain": dom,
            "enabled": True, "operatingsystem": "Windows Server 2003",
            "pwdlastset": _demo_epoch(900), "lastlogontimestamp": _demo_epoch(500),
            "distinguishedname": f"CN=LEGACY,OU=Servers,DC=corp,DC=local",
            "unconstraineddelegation": False, "haslaps": False}},
    ]

    groups = [
        {"ObjectIdentifier": sid(512), "Properties": {
            "name": f"DOMAIN ADMINS@{dom}", "samaccountname": "Domain Admins",
            "domain": dom, "distinguishedname":
            f"CN=Domain Admins,CN=Users,DC=corp,DC=local", "admincount": True},
         "Members": [{"ObjectIdentifier": sid(500)}, {"ObjectIdentifier": sid(1009)},
                     {"ObjectIdentifier": sid(1010)}, {"ObjectIdentifier": sid(1011)},
                     {"ObjectIdentifier": sid(1012)}, {"ObjectIdentifier": sid(1013)},
                     {"ObjectIdentifier": sid(1005)}],
         "Aces": [{"PrincipalSID": sid(1006), "PrincipalType": "User",
                   "RightName": "GenericAll", "IsInherited": False},
                  {"PrincipalSID": sid(512), "PrincipalType": "Group",
                   "RightName": "Owns", "IsInherited": False}]},
        {"ObjectIdentifier": sid(519), "Properties": {
            "name": f"ENTERPRISE ADMINS@{dom}", "samaccountname": "Enterprise Admins",
            "domain": dom, "admincount": True,
            "distinguishedname": f"CN=Enterprise Admins,CN=Users,DC=corp,DC=local"},
         "Members": [{"ObjectIdentifier": sid(500)}]},
        {"ObjectIdentifier": sid(518), "Properties": {
            "name": f"SCHEMA ADMINS@{dom}", "samaccountname": "Schema Admins",
            "domain": dom, "admincount": True,
            "distinguishedname": f"CN=Schema Admins,CN=Users,DC=corp,DC=local"},
         "Members": [{"ObjectIdentifier": sid(500)}]},
        {"ObjectIdentifier": "S-1-5-32-544", "Properties": {
            "name": f"ADMINISTRATORS@{dom}", "samaccountname": "Administrators",
            "domain": dom, "admincount": True,
            "distinguishedname": f"CN=Administrators,CN=Builtin,DC=corp,DC=local"},
         "Members": [{"ObjectIdentifier": sid(512)}, {"ObjectIdentifier": sid(500)}]},
        {"ObjectIdentifier": sid(548), "Properties": {
            "name": f"ACCOUNT OPERATORS@{dom}", "samaccountname": "Account Operators",
            "domain": dom,
            "distinguishedname": f"CN=Account Operators,CN=Builtin,DC=corp,DC=local"},
         "Members": [{"ObjectIdentifier": sid(1006)}]},
        {"ObjectIdentifier": sid(551), "Properties": {
            "name": f"BACKUP OPERATORS@{dom}", "samaccountname": "Backup Operators",
            "domain": dom,
            "distinguishedname": f"CN=Backup Operators,CN=Builtin,DC=corp,DC=local"},
         "Members": [{"ObjectIdentifier": sid(1003)}]},
        {"ObjectIdentifier": sid(516), "Properties": {
            "name": f"DOMAIN CONTROLLERS@{dom}", "samaccountname": "Domain Controllers",
            "domain": dom,
            "distinguishedname": f"CN=Domain Controllers,CN=Users,DC=corp,DC=local"},
         "Members": [{"ObjectIdentifier": sid(2001)}]},
        {"ObjectIdentifier": sid(525), "Properties": {
            "name": f"PROTECTED USERS@{dom}", "samaccountname": "Protected Users",
            "domain": dom,
            "distinguishedname": f"CN=Protected Users,CN=Users,DC=corp,DC=local"},
         "Members": []},
        {"ObjectIdentifier": sid(1101), "Properties": {
            "name": f"DNSADMINS@{dom}", "samaccountname": "DnsAdmins", "domain": dom,
            "distinguishedname": f"CN=DnsAdmins,CN=Users,DC=corp,DC=local"},
         "Members": [{"ObjectIdentifier": sid(1007)}]},
        {"ObjectIdentifier": sid(3001), "Properties": {
            "name": f"HELPDESK@{dom}", "samaccountname": "Helpdesk", "domain": dom,
            "distinguishedname": f"CN=Helpdesk,OU=Groups,DC=corp,DC=local"},
         "Members": [{"ObjectIdentifier": sid(1001)}, {"ObjectIdentifier": sid(1006)}],
         "Aces": [{"PrincipalSID": sid(1001), "PrincipalType": "User",
                   "RightName": "GenericWrite", "IsInherited": False}]},
    ]

    domains = [{
        "ObjectIdentifier": sid(1000),
        "Properties": {
            "name": dom, "domain": dom, "functionallevel": "2012",
            "machineaccountquota": 10, "minpwdlength": 8, "lockoutthreshold": 0,
            "pwdhistorylength": 5, "distinguishedname": "DC=corp,DC=local",
        },
        "Trusts": [{
            "TargetDomainName": "PARTNER.LOCAL", "TrustDirection": "Bidirectional",
            "TrustType": "Forest", "IsTransitive": True,
            "SidFilteringEnabled": False, "TGTDelegationEnabled": False,
        }],
        "Aces": [{"PrincipalSID": "S-1-5-11", "PrincipalType": "Group",
                  "RightName": "GetChangesAll", "IsInherited": False}],
    }]

    gpos = [
        {"ObjectIdentifier": "BAAAAAAAAAAAAAAAAAAAAA==", "Properties": {
            "name": "DEFAULT DOMAIN POLICY", "domain": dom,
            "gpcpath": f"\\\\{dom}\\SysVol\\{dom}\\Policies\\{{31B2F340-016D-11D2-945F-00C04FB984F9}}",
            "distinguishedname":
            f"CN={{31B2F340-016D-11D2-945F-00C04FB984F9}},CN=Policies,CN=System,DC=corp,DC=local"}},
        {"ObjectIdentifier": "BBBBBBBBBBBBBBBBBBBBBB==", "Properties": {
            "name": "DISABLE UAC WORKSTATIONS", "domain": dom,
            "gpcpath": f"\\\\{dom}\\SysVol\\{dom}\\Policies\\{{AAAA-BBBB}}",
            "description": "Disables UAC on workstations — risky",
            "distinguishedname":
            "CN={AAAA-BBBB},CN=Policies,CN=System,DC=corp,DC=local"}},
        {"ObjectIdentifier": "CCCCCCCCCCCCCCCCCCCCCC==", "Properties": {
            "name": "LOGON SCRIPT DEPLOY", "domain": dom,
            "gpcpath": f"\\\\{dom}\\SysVol\\{dom}\\Policies\\{{CCCC-DDDD}}\\USER\\SCRIPTS\\LOGON",
            "description": "Deploys login scripts",
            "distinguishedname":
            "CN={CCCC-DDDD},CN=Policies,CN=System,DC=corp,DC=local"}},
        {"ObjectIdentifier": "DDDDDDDDDDDDDDDDDDDDDD==", "Properties": {
            "name": "ENABLE WDIGEST", "domain": dom,
            "gpcpath": f"\\\\{dom}\\SysVol\\{dom}\\Policies\\{{EEEE-FFFF}}",
            "description": "Re-enables WDigest cleartext creds",
            "distinguishedname":
            "CN={EEEE-FFFF},CN=Policies,CN=System,DC=corp,DC=local"}},
    ]

    ous = [
        {"ObjectIdentifier": "OU1", "Properties": {
            "name": f"USERS@{dom}", "domain": dom, "blocksinheritance": False,
            "distinguishedname": "OU=Users,DC=corp,DC=local"}},
        {"ObjectIdentifier": "OU2", "Properties": {
            "name": f"SERVERS@{dom}", "domain": dom, "blocksinheritance": False,
            "distinguishedname": "OU=Servers,DC=corp,DC=local"}},
    ]

    meta_base = {"version": 5, "collector": "OAD-demo", "count": 0}
    payloads = {
        "users.json":     ("users", users),
        "computers.json": ("computers", computers),
        "groups.json":    ("groups", groups),
        "domains.json":   ("domains", domains),
        "gpos.json":      ("gpos", gpos),
        "ous.json":       ("ous", ous),
    }
    for fname, (typ, data) in payloads.items():
        doc = {"data": data, "meta": {**meta_base, "type": typ, "count": len(data)}}
        p = out_dir / fname
        p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        files.append(p)

    # also drop a small LDIF + CSV for multi-format coverage
    ldif = f"""# OAD demo LDIF fragment
dn: CN=ldaponly,OU=Users,DC=corp,DC=local
objectClass: user
objectClass: person
sAMAccountName: ldaponly
userAccountControl: 66048
description: password = Welcome1
pwdLastSet: 0
memberOf: CN=Helpdesk,OU=Groups,DC=corp,DC=local

dn: CN=WS03,OU=Workstations,DC=corp,DC=local
objectClass: computer
sAMAccountName: WS03$
dNSHostName: WS03.corp.local
operatingSystem: Windows 8.1 Enterprise
userAccountControl: 4096
"""
    lp = out_dir / "extra.ldif"
    lp.write_text(ldif, encoding="utf-8"); files.append(lp)

    csv_txt = ("SamAccountName,Enabled,PasswordNeverExpires,LastLogonDate,Description\n"
               "csvuser,True,True,2019-01-01,Imported via CSV\n"
               "csvadmin,True,False,2020-06-15,password: P@ssw0rd!\n")
    cp = out_dir / "extra_users.csv"
    cp.write_text(csv_txt, encoding="utf-8"); files.append(cp)
    return files

