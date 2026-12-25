# AegisSec v2.0 — Cybersecurity Workbench & Learning Lab

A responsive, any-device (mobile, tablet, desktop, installable PWA) SOC-style cybersecurity workbench, daily utility toolkit, and interactive learning hub built with React 19, TypeScript, Vite, Tailwind CSS, and Recharts.

## What's Inside

### Overview & Operations
- **Threat Dashboard**: Simulated live SOC telemetry (pause/resume), KPI cards, Recharts traffic & attack-vector visualizations, origin breakdown, **click-to-inspect alert detail modal** (with copyable IP & UFW block rule), **Ack All**, CSV export, and stacked mobile cards.
- **Hardening & IR Checklist**: Persistent `localStorage` security checklists across Personal, Web & API, Linux Server, and Incident Response categories with readiness score, critical baseline tracking, reset, and **Markdown report export**.

### Security Tools
- **Password Strength Analyzer**: 100% local entropy calculation, breach-list/pattern warnings, crack-time estimates, policy checklist, and CSPRNG password/passphrase generator.
- **Port Scanner**:
  - **Lab Simulation Mode**: Realistic training profiles (`prod-web-01`, `legacy-erp-02`, `dev-k8s-node`).
  - **Live Loopback Mode**: Safe TCP connect checks via bundled `server.mjs` (`/api/scan`), strictly restricted to `127.0.0.1`, `localhost`, and `::1`, with responsive mobile cards and JSON/CSV export.
- **Log Analyzer**: Multi-format parser (Nginx/Apache, SSH auth, UFW/Firewall, JSON) detecting SQLi, RCE/JNDI, path traversal, XSS, brute force, privilege escalation, and scanner signatures, plus **one-click UFW block rules** and CSV export.
- **Vulnerability Checker**: Offline dependency CVE matcher (`package.json` or `name@version`), HTTP security headers grader (`A+`–`F`), and CVSS v3.1 base score calculator.
- **Crypto & Encoding Toolkit** *(v2.0)*: Live Web Crypto SHA-1/256/384/512 & HMAC-SHA256 hashing with checksum verifier, Base64/Base64URL/URL/Hex/HTML encoder-decoder, JWT risk auditor (`alg:"none"`, missing `exp`, sensitive keys), and CSPRNG UUID/API secret generator.
- **URL & Phishing Inspector** *(v2.0)*: Safe local heuristic analyzer detecting IP hosts, punycode/IDN homographs, typosquats, suspicious TLDs, `@` trickery, shorteners, dangerous schemes, plus standalone **IOC Defang / Refang** converter.

### Learn Hub
Four interactive tracks with persistent lesson progress, cheat sheets, copyable commands, knowledge checks, and interactive mini-labs:
- **Networking**: TCP 3-way handshake stepper & IPv4 CIDR subnet calculator.
- **Security**: Base64 vs live Web Crypto `SHA-256` hashing lab & OWASP Top 10 lessons.
- **Linux**: Interactive `chmod` octal/symbolic builder & host hardening snippets.
- **APIs**: Local JWT header/payload inspector & BOLA/rate-limit guides.

### Any-Device UX
- Mobile bottom navigation bar with safe-area support + collapsible desktop sidebar icon rail (`localStorage`-persisted).
- URL hash routing (`#dashboard`, `#toolkit`, `#phishing`, `#checklist`, etc.) for bookmarks & browser Back/Forward.
- `Ctrl+K` quick-jump palette, persistent Dark/Light theme, global toast feedback, and installable PWA manifest.
- Hardened `server.mjs` shipping CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.

## Running

```powershell
cd "C:\Users\hamsh_d7k3r9d\.gemini\antigravity\scratch\cybersecurity-dashboard"
npm run build
npm run start
```
Open `http://127.0.0.1:4173`.

For development with hot reload:
```powershell
npm run dev
```

From claude
```powershell
node upgrade-aegissec.mjs
npm install
npm run build
npm start
```
