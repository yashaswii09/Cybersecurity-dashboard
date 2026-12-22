export interface Lesson {
  id: string;
  title: string;
  level: 'Beginner' | 'Intermediate' | 'Core';
  duration: string;
  summary: string;
  keyPoints: string[];
  codeExample?: {
    label: string;
    language: string;
    code: string;
  };
}

export interface QuizQuestion {
  id: string;
  question: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export interface LearnTrack {
  id: 'networking' | 'security' | 'linux' | 'apis';
  title: string;
  subtitle: string;
  description: string;
  accent: string;
  lessons: Lesson[];
  cheatSheet: { term: string; detail: string }[];
  quiz: QuizQuestion[];
}

export const LEARN_TRACKS: Record<LearnTrack['id'], LearnTrack> = {
  networking: {
    id: 'networking',
    title: 'Networking Fundamentals',
    subtitle: 'Packets, protocols, ports, DNS, TLS, and subnetting',
    description:
      'Build rock-solid intuition for how data traverses networks, how firewalls filter traffic, and how to diagnose connections from the terminal.',
    accent: '#38bdf8',
    lessons: [
      {
        id: 'net-osi',
        title: 'OSI Model & TCP/IP Encapsulation',
        level: 'Core',
        duration: '6 min',
        summary:
          'Every request wraps data through layered headers: Application (HTTP/DNS), Transport (TCP/UDP ports), Network (IP routing), and Link (Ethernet/MAC).',
        keyPoints: [
          'Layer 7 (Application): HTTP, HTTPS, DNS, SSH, SMTP — where most app vulnerabilities live.',
          'Layer 4 (Transport): TCP guarantees ordered delivery via ports; UDP prioritizes low latency.',
          'Layer 3 (Network): IPv4/IPv6 logical addressing, routers, CIDR subnets, ICMP.',
          'Troubleshooting rule: verify bottom-up (link → IP → DNS → TCP port → TLS → HTTP).',
        ],
        codeExample: {
          label: 'Trace a packet path & inspect listening sockets',
          language: 'bash',
          code: `# Verify DNS resolution
dig +short example.com A

# Trace Layer 3 hops to destination
traceroute -n 1.1.1.1

# Test if a TCP port is reachable
nc -zv -w 2 127.0.0.1 443`,
        },
      },
      {
        id: 'net-tcp',
        title: 'TCP 3-Way Handshake & Connection States',
        level: 'Beginner',
        duration: '5 min',
        summary:
          'Before sending HTTP bytes, TCP synchronizes sequence numbers with SYN, SYN-ACK, and ACK. Port scanners infer open/closed/filtered states from these replies.',
        keyPoints: [
          'Open port: host replies with SYN-ACK, completing the handshake.',
          'Closed port: host replies immediately with RST (Reset).',
          'Filtered port: firewall silently drops the packet, causing a timeout.',
          'SYN floods abuse half-open connections by exhausting server backlog queues.',
        ],
      },
      {
        id: 'net-dns-tls',
        title: 'DNS Records & TLS 1.3 Encryption',
        level: 'Intermediate',
        duration: '7 min',
        summary:
          'DNS translates names to IP addresses while TLS authenticates the server via X.509 certificates and negotiates ephemeral symmetric keys.',
        keyPoints: [
          'Key DNS records: A/AAAA (IP), CNAME (alias), MX (mail), TXT (SPF/DKIM/DMARC).',
          'TLS 1.3 reduces handshake latency to 1-RTT and removes obsolete ciphers like RC4 and SHA-1.',
          'Always enforce HSTS so browsers refuse insecure HTTP downgrades.',
        ],
        codeExample: {
          label: 'Inspect a server TLS certificate & protocol',
          language: 'bash',
          code: `openssl s_client -connect example.com:443 -tls1_3 </dev/null 2>/dev/null | \
  openssl x509 -noout -issuer -dates -subject`,
        },
      },
    ],
    cheatSheet: [
      { term: 'TCP 22', detail: 'SSH — encrypted remote shell & SFTP' },
      { term: 'UDP/TCP 53', detail: 'DNS — domain name resolution' },
      { term: 'TCP 80 / 443', detail: 'HTTP / HTTPS web traffic' },
      { term: 'TCP 3306 / 5432', detail: 'MySQL / PostgreSQL (never expose publicly)' },
      { term: 'TCP 6379', detail: 'Redis cache (require auth + bind private)' },
      { term: 'RFC 1918', detail: '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16' },
    ],
    quiz: [
      {
        id: 'net-q1',
        question: 'When a firewall silently drops a TCP SYN packet with no reply, how does a port scanner classify the port?',
        options: ['Open', 'Closed', 'Filtered', 'Established'],
        correctIndex: 2,
        explanation: 'Closed ports actively respond with RST; open ports send SYN-ACK; silent timeouts indicate a firewall is filtering the packet.',
      },
      {
        id: 'net-q2',
        question: 'How many usable host IPv4 addresses are in a /24 subnet (e.g., 192.168.1.0/24)?',
        options: ['256', '254', '252', '126'],
        correctIndex: 1,
        explanation: 'A /24 has 2^(32-24) = 256 total addresses, minus 2 reserved (network and broadcast) = 254 usable hosts.',
      },
      {
        id: 'net-q3',
        question: 'Which DNS record type is commonly used to publish SPF email authentication policies?',
        options: ['A', 'PTR', 'TXT', 'NS'],
        correctIndex: 2,
        explanation: 'SPF, DKIM, and DMARC policies are stored in DNS TXT records.',
      },
    ],
  },

  security: {
    id: 'security',
    title: 'Security Engineering',
    subtitle: 'Defense in depth, OWASP Top 10, cryptography, and zero trust',
    description:
      'Learn how defenders model threats, eliminate injection flaws, store passwords securely, and harden applications from code to cloud.',
    accent: '#f43f5e',
    lessons: [
      {
        id: 'sec-owasp',
        title: 'OWASP Top 10 Essentials',
        level: 'Core',
        duration: '8 min',
        summary:
          'Most real-world breaches stem from a small cluster of preventable weaknesses: broken access control, injection, misconfiguration, and vulnerable dependencies.',
        keyPoints: [
          'Broken Access Control (#1): Always authorize every object/action server-side (prevent IDOR).',
          'Injection: Use parameterized queries — never concatenate user input into SQL or shell commands.',
          'XSS: Escape output by context, avoid raw HTML sinks, and deploy strict CSP headers.',
          'SSRF: Allowlist outbound hosts and block access to cloud metadata IPs (169.254.169.254).',
        ],
        codeExample: {
          label: 'Parameterized SQL vs vulnerable concatenation',
          language: 'javascript',
          code: `// VULNERABLE: attacker can inject "' OR '1'='1"
const bad = \`SELECT * FROM users WHERE email = '\${email}'\`;

// SAFE: database driver separates SQL code from user data
const good = await db.query(
  'SELECT id, email, role FROM users WHERE email = $1',
  [email]
);`,
        },
      },
      {
        id: 'sec-crypto',
        title: 'Hashing vs Encryption vs Encoding',
        level: 'Beginner',
        duration: '6 min',
        summary:
          'Confusing Base64, SHA-256, and AES is one of the most common mistakes in application security.',
        keyPoints: [
          'Encoding (Base64/Hex): Reversible representation — provides ZERO confidentiality.',
          'Hashing (SHA-256): One-way fingerprint for integrity verification, NOT for fast password storage alone.',
          'Password Hashing (Argon2id / bcrypt / scrypt): Intentionally slow + unique salt per user.',
          'Encryption (AES-256-GCM / ChaCha20): Reversible with a secret key; provides confidentiality & integrity.',
        ],
      },
      {
        id: 'sec-hardening',
        title: 'Zero Trust & Least Privilege',
        level: 'Intermediate',
        duration: '6 min',
        summary:
          'Assume the perimeter will eventually be bypassed: verify explicitly, enforce minimal permissions, and log security-relevant events centrally.',
        keyPoints: [
          'Issue short-lived tokens/certificates instead of static long-lived API keys.',
          'Enforce phishing-resistant MFA (WebAuthn / passkeys) on admin and SSH bastions.',
          'Pin dependencies, scan SBOMs continuously, and automate security patches.',
        ],
      },
    ],
    cheatSheet: [
      { term: 'CIA Triad', detail: 'Confidentiality, Integrity, Availability' },
      { term: 'Argon2id', detail: 'Modern recommended algorithm for password hashing' },
      { term: 'CSP Header', detail: 'Blocks unauthorized inline & third-party scripts' },
      { term: 'IDOR', detail: 'Insecure Direct Object Reference (missing authz check)' },
      { term: 'CSRF', detail: 'Mitigated with SameSite cookies + anti-CSRF tokens' },
      { term: 'Least Privilege', detail: 'Grant only the exact access needed to perform a task' },
    ],
    quiz: [
      {
        id: 'sec-q1',
        question: 'Which approach is the strongest defense against SQL injection?',
        options: [
          'Stripping the word "SELECT" from input',
          'Base64 encoding the SQL query',
          'Parameterized queries (prepared statements)',
          'Hiding database errors from the client',
        ],
        correctIndex: 2,
        explanation: 'Parameterized queries strictly separate SQL syntax from untrusted data values so input can never alter the query AST.',
      },
      {
        id: 'sec-q2',
        question: 'Which statement about Base64 is TRUE?',
        options: [
          'It securely encrypts JWT payloads',
          'It is an encoding scheme providing no secrecy',
          'It is a one-way cryptographic hash',
          'It protects passwords from GPU cracking',
        ],
        correctIndex: 1,
        explanation: 'Base64 is trivial to reverse without any key. It only encodes binary data into ASCII characters.',
      },
      {
        id: 'sec-q3',
        question: 'What is the primary purpose of Argon2id or bcrypt compared to SHA-256?',
        options: [
          'Shorter output length for databases',
          'Intentional memory/CPU slowness with salting to resist brute force',
          'Allowing admins to decrypt forgotten passwords',
          'Compressing large log files',
        ],
        correctIndex: 1,
        explanation: 'Fast hashes like SHA-256 can be tried billions of times per second on GPUs. Password KDFs add per-user salts and high work factors.',
      },
    ],
  },

  linux: {
    id: 'linux',
    title: 'Linux Administration & Hardening',
    subtitle: 'Permissions, processes, systemd, logs, and shell defense',
    description:
      'Master the core Linux CLI skills used every day in SOC triage, server hardening, incident response, and cloud engineering.',
    accent: '#10b981',
    lessons: [
      {
        id: 'lin-perms',
        title: 'Users, Groups & POSIX Permissions',
        level: 'Beginner',
        duration: '5 min',
        summary:
          'Linux enforces file access across Owner, Group, and Others using Read (4), Write (2), and Execute (1) bits.',
        keyPoints: [
          '755 (rwxr-xr-x): Standard for directories and public executables.',
          '644 (rw-r--r--): Standard for readable config files.',
          '600 (rw-------): Required for private SSH keys (~/.ssh/id_ed25519) and .env secrets.',
          'Avoid chmod 777 — it grants every local user full write and execute access.',
        ],
        codeExample: {
          label: 'Lock down SSH keys & find world-writable files',
          language: 'bash',
          code: `# Correct permissions for SSH private key
chmod 700 ~/.ssh
chmod 600 ~/.ssh/id_ed25519

# Audit SUID binaries on the host
find / -perm -4000 -type f 2>/dev/null | head -n 20`,
        },
      },
      {
        id: 'lin-proc-net',
        title: 'Inspecting Processes, Ports & Logs',
        level: 'Core',
        duration: '7 min',
        summary:
          'During incident response, quickly verify what is running, which sockets are listening, and what authentication logs record.',
        keyPoints: [
          'ss -tulpn replaces netstat to show listening TCP/UDP sockets and owning PIDs.',
          'journalctl -u ssh -f tails real-time systemd SSH logs.',
          'grep/awk/sort/uniq let you rank abusive source IPs in seconds without external tools.',
        ],
        codeExample: {
          label: 'Rank top failed SSH source IPs from auth log',
          language: 'bash',
          code: `# List all listening TCP/UDP sockets with process names
ss -tulpn

# Top 10 IPs failing SSH auth
grep "Failed password" /var/log/auth.log | \
  awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' | \
  sort | uniq -c | sort -rn | head -n 10`,
        },
      },
      {
        id: 'lin-hardening',
        title: 'Baseline Host Hardening (SSH & UFW)',
        level: 'Intermediate',
        duration: '6 min',
        summary:
          'Reduce blast radius with default-deny host firewalls, key-only SSH, and automatic security updates.',
        keyPoints: [
          'Set PermitRootLogin no and PasswordAuthentication no in /etc/ssh/sshd_config.',
          'Enable UFW with default deny incoming and explicitly allow only needed ports.',
          'Enable unattended-upgrades for timely kernel and package patches.',
        ],
        codeExample: {
          label: 'Minimal UFW default-deny firewall rules',
          language: 'bash',
          code: `sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment 'SSH (prefer VPN IP)'
sudo ufw allow 443/tcp comment 'HTTPS'
sudo ufw enable && sudo ufw status verbose`,
        },
      },
    ],
    cheatSheet: [
      { term: 'ss -tulpn', detail: 'Show listening TCP/UDP ports & PIDs' },
      { term: 'ps auxf', detail: 'Inspect full process tree' },
      { term: 'journalctl -xe', detail: 'Inspect recent systemd errors' },
      { term: 'chmod 600', detail: 'Owner read/write only (secrets & keys)' },
      { term: 'lsof -i :8080', detail: 'Find which process holds port 8080' },
      { term: 'sha256sum file', detail: 'Compute file integrity hash' },
    ],
    quiz: [
      {
        id: 'lin-q1',
        question: 'Which numeric permission mode matches `-rw-------` (owner read/write only, ideal for SSH keys)?',
        options: ['644', '600', '755', '700'],
        correctIndex: 1,
        explanation: 'Read (4) + Write (2) = 6 for owner; 0 for group; 0 for others → 600.',
      },
      {
        id: 'lin-q2',
        question: 'Which modern command displays listening TCP/UDP sockets along with their owning process?',
        options: ['ss -tulpn', 'ls -la /proc', 'chmod -R', 'cat /etc/hosts'],
        correctIndex: 0,
        explanation: 'ss -tulpn lists TCP (-t), UDP (-u), listening (-l), owning process (-p), and numeric ports (-n).',
      },
      {
        id: 'lin-q3',
        question: 'Which SSH configuration setting prevents attackers from brute-forcing passwords over SSH?',
        options: ['AllowTcpForwarding yes', 'PasswordAuthentication no', 'PermitEmptyPasswords yes', 'LogLevel QUIET'],
        correctIndex: 1,
        explanation: 'Disabling password authentication forces key-based or certificate-based authentication.',
      },
    ],
  },

  apis: {
    id: 'apis',
    title: 'API Security & Architecture',
    subtitle: 'REST, HTTP methods, OAuth 2.0, JWTs, and rate limiting',
    description:
      'Design and audit resilient APIs: avoid broken object-level auth, verify JWTs safely, enforce strict schemas, and throttle abuse.',
    accent: '#a855f7',
    lessons: [
      {
        id: 'api-rest',
        title: 'REST Semantics, Status Codes & Headers',
        level: 'Beginner',
        duration: '5 min',
        summary:
          'Clean APIs communicate intent with proper HTTP verbs and unambiguous status codes while stripping sensitive internal metadata.',
        keyPoints: [
          '401 Unauthorized means unauthenticated (missing/invalid credentials).',
          '403 Forbidden means authenticated, but lacking permission for that resource.',
          '429 Too Many Requests signals rate limiting with a Retry-After header.',
          'Never place secrets, API keys, or session tokens in URL query parameters (logged by proxies).',
        ],
        codeExample: {
          label: 'Send a properly authenticated curl request',
          language: 'bash',
          code: `curl -sS -X POST https://api.example.com/v2/alerts \\
  -H "Authorization: Bearer $ACCESS_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"severity":"high","source":"waf"}' | jq .`,
        },
      },
      {
        id: 'api-jwt',
        title: 'JWT Structure & Common Pitfalls',
        level: 'Intermediate',
        duration: '7 min',
        summary:
          'JSON Web Tokens contain three dot-separated Base64URL segments: Header, Payload, and Signature. The payload is readable by anyone — never put secrets inside.',
        keyPoints: [
          'Always pin the allowed signing algorithm server-side (reject alg:"none" and RS256→HS256 confusion).',
          'Validate exp (expiry), nbf (not before), iss (issuer), and aud (audience) on every request.',
          'Keep access tokens short-lived (5–15 min) and rotate refresh tokens in HttpOnly Secure cookies.',
        ],
      },
      {
        id: 'api-owasp',
        title: 'OWASP API Security Top Risks',
        level: 'Core',
        duration: '7 min',
        summary:
          'BOLA (Broken Object Level Authorization) is the #1 API vulnerability — verifying ownership on every ID lookup prevents mass data leaks.',
        keyPoints: [
          'BOLA: Check `WHERE id = $1 AND owner_id = $2`, not just `WHERE id = $1`.',
          'Mass Assignment: Explicitly allowlist updatable fields via DTO/schema validation (Zod/Pydantic).',
          'Rate Limiting: Apply per-IP and per-account limits on login, OTP, and expensive search routes.',
          'CORS: Never combine Access-Control-Allow-Origin: * with credentials or reflect arbitrary Origin headers.',
        ],
      },
    ],
    cheatSheet: [
      { term: '401 vs 403', detail: '401 = Who are you? / 403 = Not allowed.' },
      { term: 'BOLA / IDOR', detail: 'Changing /invoices/101 to /invoices/102' },
      { term: 'HttpOnly + Secure', detail: 'Protects session cookies from JS/XSS & HTTP' },
      { term: 'CORS', detail: 'Browser same-origin relaxation — NOT auth!' },
      { term: 'Rate Limit', detail: '429 Too Many Requests (token bucket / sliding)' },
      { term: 'Idempotency-Key', detail: 'Prevents duplicate charges on retried POSTs' },
    ],
    quiz: [
      {
        id: 'api-q1',
        question: 'A logged-in user requests /api/orders/9002 (belonging to someone else) and receives the order JSON. Which flaw is this?',
        options: ['Clickjacking', 'Broken Object Level Authorization (BOLA)', 'DNS Cache Poisoning', 'Weak TLS Cipher'],
        correctIndex: 1,
        explanation: 'The API verified authentication (logged in) but failed to verify object ownership (authorization).',
      },
      {
        id: 'api-q2',
        question: 'Why should you NEVER store a user’s password or private API key inside a standard JWT payload?',
        options: [
          'JWTs are limited to 16 bytes',
          'JWT payloads are only Base64URL-encoded, not encrypted',
          'Browsers refuse to send JSON headers',
          'HTTPS strips JWT signatures',
        ],
        correctIndex: 1,
        explanation: 'Standard signed JWTs (JWS) ensure integrity via signature, but anyone can decode and read the header and payload.',
      },
      {
        id: 'api-q3',
        question: 'Which HTTP status code should an API return when a client exceeds its rate limit?',
        options: ['404 Not Found', '418 I’m a Teapot', '429 Too Many Requests', '502 Bad Gateway'],
        correctIndex: 2,
        explanation: '429 Too Many Requests explicitly instructs clients to back off, ideally alongside a Retry-After header.',
      },
    ],
  },
};

export const SAMPLE_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0yMDI2LTAxIn0.eyJzdWIiOiJ1c3JfODQyOTFiIiwibmFtZSI6IkFsZXggQ2hlbiIsInJvbGUiOiJzZWMtYW5hbHlzdCIsImlzcyI6Imh0dHBzOi8vYXV0aC5hZWdpc3NlYy5sb2NhbCIsImF1ZCI6ImFlZ2lzc2VjLWFwaSIsImlhdCI6MTc2NjA3MDEwMCwiZXhwIjoxNzY2MDczNzAwfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
