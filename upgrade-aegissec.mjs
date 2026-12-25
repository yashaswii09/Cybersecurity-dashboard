// Run from the project root: node upgrade-aegissec.mjs
import fs from 'node:fs';
import path from 'node:path';
const s = String.raw;
const out = new Map();
const read = (f) => out.get(f) ?? fs.readFileSync(f, 'utf8').replace(/\r\n/g, '\n');
function edit(file, find, replace) {
  const text = read(file);
  if (!text.includes(find)) throw new Error(file + ': could not find "' + find.trim().slice(0, 60) + '". Nothing was changed.');
  out.set(file, text.replace(find, () => replace));
}
const C = 'src/components/';
const BTN = 'rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)]';

out.set('src/utils/download.ts', s`export function downloadFile(name: string, text: string, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function toCsv(rows: object[]) {
  if (!rows.length) return '';
  const cell = (v: unknown) => {
    let t = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(t)) t = "'" + t; // block spreadsheet formula injection
    return '"' + t.replace(/"/g, '""') + '"';
  };
  const keys = Object.keys(rows[0]);
  return [keys, ...rows.map((r) => keys.map((k) => (r as Record<string, unknown>)[k]))]
    .map((r) => r.map(cell).join(','))
    .join('\n');
}
`);

// Phones and tablets
out.set('src/index.css', read('src/index.css') + s`
@media (max-width: 1023px) {
  button, select, input[type='text'] { min-height: 36px; }
  input, select, textarea { font-size: 16px !important; } /* stops iOS zoom */
}
@media (max-width: 640px) {
  main table, main tbody, main tr, main td { display: block; width: 100%; }
  main thead { display: none; }
  main tr { padding: 8px 0; }
  main td { max-width: none !important; white-space: normal !important; text-align: left !important; padding-block: 4px !important; }
}
`);
edit(C + 'Layout.tsx', 'flex h-screen w-full', 'flex h-[100dvh] w-full');
edit(C + 'Layout.tsx', '        </main>\n', s`        </main>

        <nav aria-label="Quick tools" className="grid shrink-0 grid-cols-5 border-t border-[var(--border-subtle)] bg-[var(--bg-sidebar)] pb-[env(safe-area-inset-bottom)] lg:hidden">
          {NAV_ITEMS.slice(0, 5).map((item) => (
            <button key={item.id} onClick={() => handleSelect(item.id)} aria-current={activeRoute === item.id ? 'page' : undefined}
              className={'flex min-h-14 flex-col items-center justify-center gap-1 text-[10px] ' + (activeRoute === item.id ? 'text-sky-500' : 'text-[var(--text-muted)]')}>
              {item.icon}
              {item.label.split(' ')[0]}
            </button>
          ))}
        </nav>
`);

// Remember theme, follow the system on first visit
edit('src/App.tsx', 'const [isDark, setIsDark] = useState(true);', s`const [isDark, setIsDark] = useState(() => {
    try {
      const saved = localStorage.getItem('aegis_theme');
      if (saved) return saved === 'dark';
    } catch { /* storage blocked */ }
    return window.matchMedia('(prefers-color-scheme: dark)').matches;
  });`);
edit('src/App.tsx', "document.documentElement.classList.toggle('dark', isDark);", s`document.documentElement.classList.toggle('dark', isDark);
    try { localStorage.setItem('aegis_theme', isDark ? 'dark' : 'light'); } catch { /* ignore */ }`);

// Alert export
const imp = "import { downloadFile, toCsv } from '../utils/download';\n";
const TD = C + 'ThreatDashboard.tsx';
edit(TD, "import { KpiCard", imp + "import { KpiCard");
edit(TD, '          <button\n            onClick={onToggleLive}\n', s`          <button
            onClick={() => downloadFile('alerts.csv', toCsv(filteredEvents), 'text/csv')}
            className="` + BTN + s`"
          >
            Export CSV
          </button>
          <button
            onClick={onToggleLive}
`);

// Log report, firewall rules, drag and drop
const LA = C + 'LogAnalyzer.tsx';
edit(LA, "import { SeverityBadge", imp + "import { SeverityBadge");
edit(LA, '  return (\n    <div className="space-y-6">', s`  const isPrivate = (ip: string) => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
  const blockIps = [...new Set(result.findings
    .filter((f) => (f.severity === 'critical' || f.severity === 'high') && f.sourceIp !== 'unknown' && !isPrivate(f.sourceIp))
    .map((f) => f.sourceIp))];

  return (
    <div className="space-y-6">`);
edit(LA, '          <button\n            onClick={() => fileRef.current?.click()}', s`          <button
            disabled={!result.findings.length}
            onClick={() => downloadFile('log-findings.csv', toCsv(result.findings), 'text/csv')}
            className="` + BTN + s` disabled:opacity-50"
          >
            Export findings
          </button>
          <button
            disabled={!blockIps.length}
            onClick={() => downloadFile('block-rules.sh', '# Review before running\n' + blockIps.map((ip) => 'sudo ufw insert 1 deny from ' + ip).join('\n') + '\n')}
            className="` + BTN + s` disabled:opacity-50"
          >
            Firewall rules ({blockIps.length})
          </button>
          <button
            onClick={() => fileRef.current?.click()}`);
edit(LA, '<div className="surface-card p-4">\n        <div className="mb-2', s`<div className="surface-card p-4" onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); handleUpload(e.dataTransfer.files[0]); }}>
        <div className="mb-2`);

// Bug fixes
edit('src/utils/vulnChecker.ts', s`!/max-age=\d{7,}/i.test(hsts)`, s`Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0) < 31536000`);
edit(C + 'PortScanner.tsx', '.then((res) => (res.ok ? setApiAvailable(true) : setApiAvailable(false)))', '.then(async (res) => setApiAvailable(res.ok && (await res.json()).ok === true))');
edit('server.mjs', "  if (url.pathname.startsWith('/api/')) {\n", s`  if (url.pathname.startsWith('/api/')) {
    // Block DNS rebinding: only accept loopback Host headers
    if (!/^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(req.headers.host || '')) {
      sendJson(res, 403, { error: 'Forbidden host' });
      return;
    }
`);
edit('server.mjs', '  let reqPath = decodeURIComponent(url.pathname);\n', s`  let reqPath;
  try {
    reqPath = decodeURIComponent(url.pathname);
  } catch {
    res.writeHead(400);
    res.end('Bad request');
    return;
  }
`);

for (const [file, text] of out) {
  if (fs.existsSync(file)) fs.copyFileSync(file, file + '.bak');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  console.log('updated', file);
}
console.log('Done. Now run: npm run build && npm start');
