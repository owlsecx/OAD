"""Rule registry. Importing this package registers every rule, in order."""

from .base import RULES, Rule, _enabled, _user_list, finding_for, rule

# order matters: it is the order rules run and are listed in
from . import kerberos, delegation, accounts, privilege, hosts, stale, domain  # noqa: F401,E402

__all__ = ["RULES", "Rule", "rule", "finding_for"]
