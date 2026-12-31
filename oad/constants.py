from __future__ import annotations

from typing import Dict, List, Tuple

# ═══════════════════════════════════════════════════════════════
# USER ACCOUNT CONTROL FLAGS
# ═══════════════════════════════════════════════════════════════

UAC = {
    "SCRIPT":                         0x0001,
    "ACCOUNTDISABLE":                 0x0002,
    "HOMEDIR_REQUIRED":               0x0008,
    "LOCKOUT":                        0x0010,
    "PASSWD_NOTREQD":                 0x0020,
    "PASSWD_CANT_CHANGE":             0x0040,
    "ENCRYPTED_TEXT_PWD_ALLOWED":     0x0080,
    "NORMAL_ACCOUNT":                 0x0200,
    "INTERDOMAIN_TRUST_ACCOUNT":      0x0800,
    "WORKSTATION_TRUST_ACCOUNT":      0x1000,
    "SERVER_TRUST_ACCOUNT":           0x2000,
    "DONT_EXPIRE_PASSWORD":           0x10000,
    "SMARTCARD_REQUIRED":             0x40000,
    "TRUSTED_FOR_DELEGATION":         0x80000,
    "NOT_DELEGATED":                  0x100000,
    "USE_DES_KEY_ONLY":               0x200000,
    "DONT_REQ_PREAUTH":               0x400000,
    "PASSWORD_EXPIRED":               0x800000,
    "TRUSTED_TO_AUTH_FOR_DELEGATION": 0x1000000,
    "PARTIAL_SECRETS_ACCOUNT":        0x4000000,
}

def uac_flags(v: int) -> List[str]:
    return [k for k, bit in UAC.items() if v & bit]

# Well-known privileged group RIDs / SIDs
PRIV_GROUP_RIDS: Dict[int, Tuple[str, str]] = {
    512: ("Domain Admins",               "critical"),
    518: ("Schema Admins",               "critical"),
    519: ("Enterprise Admins",           "critical"),
    544: ("Administrators",              "critical"),
    548: ("Account Operators",           "high"),
    549: ("Server Operators",            "high"),
    550: ("Print Operators",             "high"),
    551: ("Backup Operators",            "high"),
    520: ("Group Policy Creator Owners", "medium"),
    526: ("Key Admins",                  "high"),
    527: ("Enterprise Key Admins",       "high"),
    1101: ("DnsAdmins",                  "high"),
}
PRIV_GROUP_NAMES: Dict[str, str] = {
    "DOMAIN ADMINS": "critical", "ENTERPRISE ADMINS": "critical",
    "SCHEMA ADMINS": "critical", "ADMINISTRATORS": "critical",
    "ACCOUNT OPERATORS": "high", "SERVER OPERATORS": "high",
    "PRINT OPERATORS": "high", "BACKUP OPERATORS": "high",
    "DNSADMINS": "high", "KEY ADMINS": "high", "ENTERPRISE KEY ADMINS": "high",
    "GROUP POLICY CREATOR OWNERS": "medium", "CERT PUBLISHERS": "medium",
    "REMOTE DESKTOP USERS": "low", "EXCHANGE TRUSTED SUBSYSTEM": "high",
    "EXCHANGE WINDOWS PERMISSIONS": "high", "ORGANIZATION MANAGEMENT": "high",
}
TIER0_NAMES = ("DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS", "ADMINISTRATORS")

DANGEROUS_RIGHTS = {
    "GenericAll", "GenericWrite", "WriteOwner", "WriteDacl", "Owns", "AllExtendedRights",
    "ForceChangePassword", "AddMember", "AddSelf", "WriteSPN", "AddKeyCredentialLink",
    "AddAllowedToAct", "WriteAccountRestrictions", "DCSync", "GetChangesAll",
    "ReadLAPSPassword", "ReadGMSAPassword", "AllowedToAct", "SyncLAPSPassword",
}

# Built-in principals whose dangerous ACEs on tier-0 are expected
EXPECTED_ACE_PRINCIPALS = ("DOMAIN ADMINS", "ENTERPRISE ADMINS", "ADMINISTRATORS",
                           "SYSTEM", "LOCAL SYSTEM", "DOMAIN CONTROLLERS",
                           "ENTERPRISE DOMAIN CONTROLLERS", "SCHEMA ADMINS",
                           "KEY ADMINS", "ENTERPRISE KEY ADMINS", "CREATOR OWNER",
                           "ENTERPRISE READ-ONLY DOMAIN CONTROLLERS")
# Same principals by SID, for data where the group itself was not collected
EXPECTED_ACE_SIDS = ("S-1-5-18", "S-1-5-9", "S-1-5-10", "S-1-3-0", "S-1-5-32-544")
EXPECTED_ACE_RIDS = (498, 512, 516, 518, 519, 526, 527)

LEGACY_OS_PATTERNS: List[Tuple[str, str, str]] = [
    (r"windows\s*(nt|2000)",                      "critical", "Windows NT/2000"),
    (r"windows\s*xp",                             "critical", "Windows XP"),
    (r"server\s*2003",                            "critical", "Windows Server 2003"),
    (r"windows\s*vista",                          "high",     "Windows Vista"),
    (r"server\s*2008(?!\s*r2)",                   "high",     "Windows Server 2008"),
    (r"server\s*2008\s*r2",                       "high",     "Windows Server 2008 R2"),
    (r"windows\s*7",                              "high",     "Windows 7"),
    (r"windows\s*8(?!\.1)",                       "high",     "Windows 8"),
    (r"windows\s*8\.1",                           "medium",   "Windows 8.1"),
    (r"server\s*2012",                            "medium",   "Windows Server 2012/R2"),
    (r"windows\s*10(?!.*ltsc)",                   "medium",   "Windows 10 (support ended Oct 2025)"),
]

