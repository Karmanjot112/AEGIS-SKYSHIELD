# Security model

- Never commit production credentials, license keys, API tokens, or private keys.
- Master/Slave enrollment and authentication are not yet implemented in this scaffold.
- Future node communication must use mutual TLS, replay protection, short-lived enrollment, and credential revocation.
- Ghost Files™ detects tampering and records evidence; it must never damage the host.
- Firewall enforcement remains disabled until safe policies and management-access safeguards are implemented.
- Do not expose an unfinished API or dashboard to the public internet.
