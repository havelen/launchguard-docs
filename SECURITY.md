# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in LaunchGuard, ExitArk, or any Havelen tool, please email **havelenhq@gmail.com** directly rather than opening a public issue.

Include:
- Product and version (e.g., `havelen.launchguard 0.1.0`)
- Minimal reproduction steps or fixture
- Impact assessment

We acknowledge reports within 48 hours and coordinate a fix before public disclosure.

## Privacy & Local Execution Guarantee

LaunchGuard performs static scans, PostgREST RLS probes, and loopback webhook stress tests strictly on your local machine. The only outbound network calls are optional Polar.sh license key activation/validation calls (`api.polar.sh`) when activating or refreshing a Pro license key.
