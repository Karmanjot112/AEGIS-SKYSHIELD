"""Safe-by-default mitigation planning. This module never executes firewall commands."""
from dataclasses import dataclass
import ipaddress

@dataclass
class MitigationDecision:
    action: str
    reason: str
    enforced: bool = False

def recommend(level: str, source: str = "unknown") -> MitigationDecision:
    if level == "critical":
        return MitigationDecision("operator_review", f"Critical anomaly from {source}; preserve management access.")
    if level == "warning":
        return MitigationDecision("rate_limit_review", f"Rate-limit review suggested for {source}.")
    return MitigationDecision("observe", "No mitigation recommended.")

def plan_nftables_rate_limit(*, interface: str, management_port: int, allowlist: list[str], dry_run: bool = True) -> dict:
    """Return a validated, non-executable policy plan. No shell or nft invocation occurs."""
    if not interface or len(interface) > 15 or not interface.replace("_", "").replace("-", "").isalnum():
        raise ValueError("Invalid network interface")
    if not 1 <= int(management_port) <= 65535:
        raise ValueError("Invalid management port")
    networks = [str(ipaddress.ip_network(item, strict=False)) for item in allowlist]
    return {
        "mode": "dry-run" if dry_run else "plan-only",
        "enforced": False,
        "interface": interface,
        "management_port_preserved": int(management_port),
        "allowlist": networks,
        "policy": "rate-limit-new-connections",
        "rollback_required_before_enforcement": True,
        "commands_executed": False,
    }
