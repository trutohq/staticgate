StaticGate - Static IP Reverse Proxy

Overview

- Standalone Go server to proxy requests through a droplet with a static IP.
- Auth via token in `Truto-StaticGate-Token` header.
- Target URL is provided via `Truto-Target-URL` header.
- Health endpoint: `GET /up` returns `{ "status": "up" }` without auth.

Environment Variables

- `STATICGATE_API_KEY`: a token to accept in `Truto-StaticGate-Token`.
- `STATICGATE_API_KEYS`: more tokens to accept, separated by commas
  (for example `key-one,key-two`). Spaces around each token are removed and
  empty entries are ignored. Use it to give each caller its own key, or to
  add a new key before you remove an old one.
- A request is accepted when its token matches any key from either variable.
  You can set one variable or both. If neither gives a key, the server still
  starts but refuses every request with 401 (`/up` excepted).
- The startup log shows each key masked (first and last 4 characters only).
- `PORT` (default `80`): server port.

Build & Run

```bash
go build -o staticgate
STATICGATE_API_KEY=your-secret-key ./staticgate
```

Test

```bash
# Health
curl http://localhost:80/up

# Proxy request (replace TOKEN and URL)
curl -i \
  -H "Truto-StaticGate-Token: TOKEN" \
  -H "Truto-Target-URL: https://api.github.com/users/octocat" \
  http://localhost:80
```

Redirects

By default the gate follows redirects itself (up to 10) and returns the final
response.

To get the redirect back instead, send `Truto-Redirect: manual` or
`Truto-Follow-Redirects: false` (header names and values are not
case-sensitive). The gate then makes one upstream request and returns that
response as it came: a 3xx keeps its status, `Location` header and body. Every
response to such a request carries `Truto-Redirect: manual`, so the caller can
see that the gate did not follow anything. The 401 for a bad token does not
carry it.

```bash
curl -i \
  -H "Truto-StaticGate-Token: TOKEN" \
  -H "Truto-Target-URL: https://httpbin.org/redirect-to?url=/get" \
  -H "Truto-Redirect: manual" \
  http://localhost:80
```

Deployment

Use the provided deploy script for easy deployment:

```bash
./deploy.sh root <server_ip>
```

Systemd Service Management

```bash
# Service control
sudo systemctl start staticgate
sudo systemctl stop staticgate
sudo systemctl restart staticgate
sudo systemctl status staticgate
sudo systemctl enable staticgate
sudo systemctl disable staticgate

# View logs
sudo journalctl -u staticgate -f                    # Follow logs in real-time
sudo journalctl -u staticgate --lines=50            # Show last 50 log entries
sudo journalctl -u staticgate --since="1 hour ago"  # Show logs from last hour

# Service file location
/etc/systemd/system/staticgate.service
```

Common Commands

```bash
# Check if service is running
sudo systemctl is-active staticgate

# View service configuration
sudo systemctl cat staticgate

# Reload service after config changes
sudo systemctl daemon-reload
sudo systemctl restart staticgate

# Check service logs for errors
sudo journalctl -u staticgate --priority=err

# View live logs (follow in real-time)
sudo journalctl -u staticgate -f

# Test the service locally
curl http://localhost/up

# Test with authentication
curl -H "Truto-StaticGate-Token: YOUR_TOKEN" \
     -H "Truto-Target-URL: https://httpbin.org/get" \
     http://localhost
```

Environment Setup

Create a `.env` file for deployment:

```bash
echo "STATICGATE_API_KEY=your-secret-key-here" > .env
# Optional: more keys
echo "STATICGATE_API_KEYS=second-key,third-key" >> .env
```

Notes

- Removes hop-by-hop headers; forwards all headers except `Truto-*` prefixed headers (so `Truto-Redirect` and `Truto-Follow-Redirects` never reach the target).
- Logs requests in JSON with timing and status.
- Service runs on port 80 by default (requires root or CAP_NET_BIND_SERVICE capability).
- Environment file location: `/etc/staticgate/.env`
