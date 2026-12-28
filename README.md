# RouteTrace

[לספר הפרויקט המלא בעברית](./PROJECT_BOOK_HE.md).

RouteTrace is a Flask app with a manually implemented IPv4 traceroute. On
Windows it sends ICMP Echo probes with a different TTL for each hop through the
Windows IP Helper API. On other platforms it sends UDP probes and receives
ICMP responses through Python sockets. It does not call the operating system's
`traceroute` or `tracert` command.

## Run the web app

1. Install the packages with `python -m pip install -r requirements.txt`.
2. Make sure PostgreSQL is running and the database connection settings near
   the top of `app.py` match your local database, or set `DB_HOST`, `DB_NAME`,
   `DB_USER`, and `DB_PASS` in `.env`.
3. Copy `.env.example` to `.env`. Set the SMTP values from your email provider,
   including its verified sender address. Set `APP_BASE_URL` to your public
   HTTPS URL when deployed. Keep `.env` private.
   Set `ADMIN_USERNAME` and `ADMIN_PASSWORD` before using `/admin`; admin access
   is disabled until `ADMIN_PASSWORD` is configured.
4. Start the app with `python app.py`, then open `http://127.0.0.1:5000`.
5. Register an account and confirm the email link before logging in.

The dashboard adds an approximate city/region/country beside each responding
public hop using the [ipwho.is API](https://ipwho.is/). Each unique public hop
IP is sent to that provider over HTTPS; private and non-public addresses are
identified locally and are not sent. Their displayed locations are estimated
from the nearest public hop with a known location. The free endpoint is limited
to 1,000 requests per day per server IP, and locations may be unavailable if
the provider cannot be reached. IP geolocation is approximate and may not
identify the router's exact physical location.

Verification links expire after 24 hours. Resend requests are limited to one
per account per minute. Existing accounts remain verified when this feature is
added.

## Run a trace from the terminal

From the project directory, run:

```text
python route_trace.py example.com
```

The optional `--max-hops` and `--timeout` arguments let you customize the
trace, for example `python route_trace.py example.com --max-hops 12 --timeout 1`.
The terminal command uses the same traceroute implementation as the dashboard
and does not require the Flask server or PostgreSQL to be running.

Asterisks in the results mean that no ICMP response arrived before that hop's
timeout.

## Run the encrypted G1/G2 socket protocol

G1 is the TCP server and G2 is the TCP client. Both use ephemeral X25519 key
agreement and ChaCha20-Poly1305 encryption. The implementation is protocol
layering for learning and is not a replacement for certificate-authenticated TLS.

1. Start G1:

```text
python socket_server.py --host 127.0.0.1 --port 8765
```

2. In another terminal, start G2:

```text
python socket_client.py --host 127.0.0.1 --port 8765 example.com
```

Frames contain a 4-byte big-endian length followed by UTF-8 JSON. The handshake
uses ephemeral X25519 keys; application messages are encrypted JSON inside
protocol frames.
