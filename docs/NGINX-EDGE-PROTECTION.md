# AEGIS SKYSHIELD™ — Nginx edge protection template

**MADE BY SKYKING™**

This is an example reverse-proxy baseline for an HTTP/HTTPS origin. It is not a substitute for upstream DDoS scrubbing and must be adapted to your application. Validate with `nginx -t` before reload. Do not replace a working production vhost without a backup.

## 1. Add rate-limit zones inside the Nginx http context

Place these directives inside the main `http { ... }` block (for example, a dedicated file included from http context):

```nginx
limit_req_zone $binary_remote_addr zone=aegis_per_ip:20m rate=10r/s;
limit_conn_zone $binary_remote_addr zone=aegis_conn_per_ip:20m;
```

The sample rate is deliberately conservative and may need tuning for APIs, game panels, login endpoints and shared NAT users.

## 2. Add protection inside the relevant TLS server block

Merge the following directives into your existing HTTPS `server { ... }` block. Keep your existing certificate, hostname and upstream settings.

```nginx
client_max_body_size 10m;
client_header_timeout 10s;
client_body_timeout 15s;
send_timeout 15s;

limit_req zone=aegis_per_ip burst=30 nodelay;
limit_conn aegis_conn_per_ip 40;
limit_req_status 429;

location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_connect_timeout 5s;
    proxy_read_timeout 60s;
    proxy_send_timeout 60s;
}
```

Replace the upstream address with your real application. If Nginx is behind a CDN or load balancer, configure trusted real-IP ranges first; otherwise per-IP limits may see the proxy address and affect every visitor. Never trust arbitrary client-supplied `X-Forwarded-For`.

## 3. Full request inspection

For stronger Layer 7 inspection, deploy ModSecurity v3 with the OWASP Core Rule Set (CRS) at the edge and test in DetectionOnly mode before switching to blocking. Tune exclusions for your application and review false positives. AEGIS's built-in starter URL checks are intentionally small and are not a full WAF engine.

## 4. Validate and reload

```bash
sudo nginx -t
sudo systemctl reload nginx
sudo journalctl -u nginx --since "10 minutes ago"
```

Keep an out-of-band console or provider rescue access available. Do not apply new limits to SSH, Minecraft, Wings or other non-HTTP services; this template is only for HTTP reverse-proxy traffic.

© 2026 SKYKING™ · ALL RIGHTS RESERVED
