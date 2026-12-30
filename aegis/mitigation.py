from dataclasses import dataclass

@dataclass
class MitigationDecision:
    action: str
    reason: str
    enforced: bool = False

def recommend(level: str, source: str = 'unknown') -> MitigationDecision:
    """Safe-by-default advisory policy. No firewall mutation is performed."""
    if level == 'critical': return MitigationDecision('operator_review', f'Critical anomaly from {source}; preserve management access.')
    if level == 'warning': return MitigationDecision('rate_limit_review', f'Rate-limit review suggested for {source}.')
    return MitigationDecision('observe', 'No mitigation recommended.')
