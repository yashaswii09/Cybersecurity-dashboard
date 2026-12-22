# AegisSec — Cybersecurity Dashboard & Learning Lab

A responsive, modern SOC-style cybersecurity workbench and hands-on learning hub built with React 19, TypeScript, Vite, Tailwind CSS, and Recharts.

## Features

- **Threat Dashboard**: Simulated live SOC telemetry with KPI cards, traffic/blocked area chart, top attack vectors bar chart, geographic origin breakdown, alert search/filtering, and triage acknowledgment.
- **Password Strength Analyzer**: 100% local entropy calculation, common-password detection, sequence/keyboard pattern checks, crack-time estimates across four threat models, and a CSPRNG random/passphrase generator.
- **Port Scanner**:
  - **Lab Simulation Mode**: Practice inspecting realistic target profiles (`prod-web-01`, `legacy-erp-02`, `dev-k8s-node`) with risk levels and remediation advice.
  - **Live Loopback Mode**: Uses the bundled zero-dependency Node.js server (`server.mjs`) to perform real TCP connect checks strictly restricted to `127.0.0.1`, `localhost`, and `::1`.
- **Log Analyzer**: Local multi-format log parser (Nginx/Apache, SSH auth, UFW/Firewall, JSON) flagging SQL injection, command injection/RCE, path traversal, XSS, brute-force bursts, privilege escalation, and scanner signatures.
- **Vulnerability Checker**: Offline dependency CVE matcher (`package.json` or `name@version` lists), HTTP security headers grader (`A+`–`F`), and interactive CVSS v3.1 base score estimator.
- **Learn Hub** (with persistent lesson progress in `localStorage` and knowledge checks):
  - **Networking**: TCP 3-way handshake stepper & IPv4 CIDR subnet calculator.
  - **Security**: Interactive Base64 vs SHA-256 (Web Crypto API) hashing lab & OWASP Top 10 lessons.
  - **Linux**: Interactive `chmod` octal/symbolic permission builder & host hardening snippets.
  - **APIs**: Local JWT header/payload inspector (`alg:"none"` warning) & BOLA/rate-limit guides.

## Getting Started

```bash
# Install dependencies
npm install

# Build production bundle
npm run build

# Start bundled server (serves UI + safe localhost /api/scan endpoint)
npm run start
```

Open `http://127.0.0.1:4173`.

For frontend development with hot reload:

```bash
npm run dev
```

*(Optionally run `npm run start` in a second terminal so Vite's `/api` proxy connects to the local loopback scanner.)*
