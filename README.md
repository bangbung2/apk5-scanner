# BugScanner Pro Android — Python v2.9 structure adaptation

This project ports the application structure and reporting workflow of the supplied Python v2.9 scanner to Android.

## Default configuration
- CF Host: `d37bawnvqx75hf.cloudfront.net`
- Bridge Host: `sg-1.stunnel.cc`
- SNI Host: `sg-1.stunnel.cc`
- Port: `80`
- SSL Port: `443`
- Timeout: 5 seconds
- Retry: 1
- Threads: 12 (Android UI caps this at 32)

## Five method profiles
The five original method labels and ordering are preserved:
1. `CF-SSH`
2. `SNI-SSH`
3. `WS`
4. `WS-ENH`
5. `WS-SSL`

Safety/accuracy note: this Android build uses standard connectivity diagnostics under those profile labels. It does not implement SSH key exchange, SSH host-key fingerprint extraction, or the original custom tunnel payloads. Each row states what was actually checked; a TCP/TLS result must not be interpreted as proof of SSH or tunnel operation.

- CF-SSH profile: TCP reachability to target:80.
- SNI-SSH profile: TLS handshake to target:443 using configured SNI.
- WS profile: standard WebSocket upgrade request over target:80.
- WS-ENH profile: HTTP response preflight over target:80 with configured CF Host header.
- WS-SSL profile: TLS handshake and standard WebSocket upgrade over target:443 using configured SNI and Bridge Host as HTTP Host.

## Python v2.9 workflow elements ported
- Method selection and ordering.
- Configurable CF Host, Bridge Host, SNI, ports, timeout, retry, thread count and User-Agent.
- Parallel task runner with progress and per-method results.
- `CheckResult`-style result rows (target, method, verdict, RTT).
- ACTIVE diagnostic result summary and per-method counts.
- `build_domain_groups`-style grouping by exact set of successful methods, no domain duplicated between groups.
- Copy active domain-to-method mapping.
- Five Downloads exports: active TXT, detailed CSV, grouped summary TXT, unique targets TXT, domain/method map TXT.

## Build
Push to `main`/`master` or run the GitHub Actions workflow manually to build the APK. A `v*` tag also publishes a GitHub Release. The local environment used to prepare this ZIP did not run Gradle, so APK compilation has not been independently verified.
