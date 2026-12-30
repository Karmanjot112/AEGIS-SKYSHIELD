# AEGIS SKYSHIELD™ — optional Master/Slave mutual TLS

**MADE BY SKYKING™**

The Slave heartbeat client now supports optional client-certificate authentication in addition to the existing HMAC request signature. Server certificate verification remains enabled by default.

## Slave environment settings

Add these settings to the Slave's protected environment file:

```dotenv
AEGIS_MASTER_URL=https://master.example.com
AEGIS_MASTER_CA_BUNDLE=/etc/aegis-skyshield/ca/master-ca.pem
AEGIS_CLIENT_CERT=/etc/aegis-skyshield/tls/slave-01.crt
AEGIS_CLIENT_KEY=/etc/aegis-skyshield/tls/slave-01.key
```

- `AEGIS_MASTER_CA_BUNDLE` is optional. When omitted, the system trust store is used.
- `AEGIS_CLIENT_CERT` and `AEGIS_CLIENT_KEY` must either both be set or both be absent.
- The certificate and key files must exist and be readable by the `aegis` service account.
- Keep private keys outside the repository and restrict their permissions. Never distribute the same client private key to multiple Slaves.
- HMAC shared-secret authentication remains required. mTLS adds transport peer authentication; it does not yet implement AEGIS per-node enrollment, revocation or certificate lifecycle management.

## Master Nginx example

Use a dedicated Master heartbeat hostname or TLS virtual host. The following directives belong in that heartbeat server's TLS configuration, not in an unrelated public website vhost:

```nginx
server {
    listen 443 ssl;
    server_name master.example.com;

    ssl_certificate     /etc/letsencrypt/live/master.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/master.example.com/privkey.pem;

    # CA that issued trusted Slave client certificates.
    ssl_client_certificate /etc/nginx/mtls/aegis-slave-ca.pem;
    ssl_verify_client on;
    ssl_verify_depth 2;

    location = /api/nodes/heartbeat {
        limit_except POST { deny all; }
        proxy_pass http://127.0.0.1:8787/api/nodes/heartbeat;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_connect_timeout 5s;
        proxy_read_timeout 10s;
    }

    location / { return 404; }
}
```

The certificate paths and CA must be provisioned by your PKI administrator. Do not use a public CA certificate as a client CA unless that is deliberately your trust model. Test the TLS virtual host from an authorized Slave before enabling it in production.

## Validation and rotation

1. Provision a unique client certificate/key for each Slave from a private CA.
2. Verify the Master server certificate and hostname from the Slave.
3. Confirm that a request without a trusted client certificate is rejected by the Master TLS endpoint.
4. Confirm that a valid certificate with an invalid HMAC is still rejected by the AEGIS API.
5. Back up and rotate certificates before expiry; revoke compromised client certificates at the CA and update the Master trust configuration.
6. Keep the HMAC secret private and rotate it separately.

**Limitations:** the current node API still uses a shared HMAC secret. It does not yet map client certificate identities to registered node IDs, implement automated certificate enrollment/revocation, or distribute signed defense policies.

© 2026 SKYKING™ · ALL RIGHTS RESERVED
