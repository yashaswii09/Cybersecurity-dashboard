import React, { useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  Code2,
  FileSearch,
  KeyRound,
  Menu,
  Moon,
  Network,
  Radar,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Terminal,
  X,
} from 'lucide-react';
import type { NavRoute } from '../types';

interface NavItem {
  id: NavRoute;
  label: string;
  section: 'Overview' | 'Security Tools' | 'Learn';
  icon: React.ReactNode;
  description: string;
}

export const NAV_ITEMS: NavItem[] = [
  {
    id: 'dashboard',
    label: 'Threat Dashboard',
    section: 'Overview',
    icon: <Activity className="h-4 w-4" />,
    description: 'Live SOC metrics, attack trends & alert triage',
  },
  {
    id: 'password',
    label: 'Password Analyzer',
    section: 'Security Tools',
    icon: <KeyRound className="h-4 w-4" />,
    description: 'Entropy, crack-time estimation & generator',
  },
  {
    id: 'ports',
    label: 'Port Scanner',
    section: 'Security Tools',
    icon: <Radar className="h-4 w-4" />,
    description: 'Safe localhost TCP scanner & lab profiles',
  },
  {
    id: 'logs',
    label: 'Log Analyzer',
    section: 'Security Tools',
    icon: <FileSearch className="h-4 w-4" />,
    description: 'Detect SQLi, brute force, XSS & recon in logs',
  },
  {
    id: 'vulns',
    label: 'Vulnerability Checker',
    section: 'Security Tools',
    icon: <ShieldAlert className="h-4 w-4" />,
    description: 'Dependency CVE check, headers audit & CVSS',
  },
  {
    id: 'learn-networking',
    label: 'Networking',
    section: 'Learn',
    icon: <Network className="h-4 w-4" />,
    description: 'OSI, TCP handshake, DNS, TLS & subnetting',
  },
  {
    id: 'learn-security',
    label: 'Security',
    section: 'Learn',
    icon: <ShieldCheck className="h-4 w-4" />,
    description: 'OWASP Top 10, cryptography & zero trust',
  },
  {
    id: 'learn-linux',
    label: 'Linux',
    section: 'Learn',
    icon: <Terminal className="h-4 w-4" />,
    description: 'Permissions, ss, logs, SSH & firewalling',
  },
  {
    id: 'learn-apis',
    label: 'APIs',
    section: 'Learn',
    icon: <Code2 className="h-4 w-4" />,
    description: 'REST auth, JWT decoding, BOLA & rate limits',
  },
];

interface LayoutProps {
  activeRoute: NavRoute;
  onNavigate: (route: NavRoute) => void;
  isDark: boolean;
  onToggleTheme: () => void;
  liveEnabled: boolean;
  onToggleLive: () => void;
  openAlertsCount: number;
  children: React.ReactNode;
}

export function Layout({
  activeRoute,
  onNavigate,
  isDark,
  onToggleTheme,
  liveEnabled,
  onToggleLive,
  openAlertsCount,
  children,
}: LayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [query, setQuery] = useState('');

  const currentItem = NAV_ITEMS.find((i) => i.id === activeRoute) || NAV_ITEMS[0];

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((v) => !v);
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const filteredItems = NAV_ITEMS.filter(
    (item) =>
      item.label.toLowerCase().includes(query.toLowerCase()) ||
      item.description.toLowerCase().includes(query.toLowerCase()) ||
      item.section.toLowerCase().includes(query.toLowerCase())
  );

  const sections: NavItem['section'][] = ['Overview', 'Security Tools', 'Learn'];

  const handleSelect = (id: NavRoute) => {
    onNavigate(id);
    setMobileOpen(false);
    setCmdOpen(false);
    setQuery('');
  };

  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex h-15 items-center justify-between border-b border-[var(--border-subtle)] px-4">
        <button
          onClick={() => handleSelect('dashboard')}
          className="flex items-center gap-2.5 text-left"
        >
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-500 ring-1 ring-sky-500/30">
            <Shield className="h-4 w-4" />
          </div>
          <div>
            <p className="text-sm font-bold tracking-tight text-[var(--text-primary)]">AegisSec</p>
            <p className="text-[10px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
              Security Workbench
            </p>
          </div>
        </button>
        <button
          className="rounded-md p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation menu"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
        {sections.map((section) => {
          const items = NAV_ITEMS.filter((i) => i.section === section);
          return (
            <div key={section}>
              <p className="mb-1.5 flex items-center gap-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-widest text-[var(--text-muted)]">
                {section === 'Learn' && <BookOpen className="h-3 w-3" />}
                {section}
              </p>
              <div className="space-y-0.5">
                {items.map((item) => {
                  const active = activeRoute === item.id;
                  return (
                    <button
                      key={item.id}
                      onClick={() => handleSelect(item.id)}
                      className={`group flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-[13px] font-medium transition-colors ${
                        active
                          ? 'bg-sky-500/12 text-sky-600 ring-1 ring-sky-500/25 dark:text-sky-400'
                          : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
                      }`}
                    >
                      <span className="flex items-center gap-2.5">
                        <span className={active ? 'text-sky-500' : 'text-[var(--text-muted)] group-hover:text-[var(--text-primary)]'}>
                          {item.icon}
                        </span>
                        {item.label}
                      </span>
                      {item.id === 'dashboard' && openAlertsCount > 0 && (
                        <span className="rounded-full bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-bold text-rose-500 tabular-nums">
                          {openAlertsCount}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}
      </nav>

      <div className="border-t border-[var(--border-subtle)] p-3">
        <div className="surface-elevated flex items-center justify-between px-3 py-2 text-xs">
          <div className="flex items-center gap-2">
            <span className={`h-2 w-2 rounded-full ${liveEnabled ? 'live-dot bg-emerald-500' : 'bg-slate-400'}`} />
            <span className="font-medium text-[var(--text-secondary)]">
              {liveEnabled ? 'Telemetry Live' : 'Feed Paused'}
            </span>
          </div>
          <button
            onClick={onToggleLive}
            className="text-[11px] font-semibold text-sky-500 hover:underline"
          >
            {liveEnabled ? 'Pause' : 'Resume'}
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex h-screen w-full overflow-hidden bg-[var(--bg-app)]">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] lg:block">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-[1px]"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 h-full w-68 border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] shadow-2xl">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-15 shrink-0 items-center justify-between gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-sidebar)] px-4 sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              className="rounded-md p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] lg:hidden"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
                <span>{currentItem.section}</span>
                <span>/</span>
                <span className="truncate font-medium text-[var(--text-primary)]">{currentItem.label}</span>
              </div>
              <p className="hidden truncate text-[11px] text-[var(--text-muted)] sm:block">
                {currentItem.description}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setCmdOpen(true)}
              className="surface-elevated hidden items-center gap-2 px-3 py-1.5 text-xs text-[var(--text-muted)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] sm:flex"
            >
              <Search className="h-3.5 w-3.5" />
              <span>Quick jump...</span>
              <kbd className="rounded border border-[var(--border-subtle)] bg-[var(--bg-card)] px-1.5 py-0.5 text-[10px] font-semibold">
                Ctrl K
              </kbd>
            </button>
            <button
              onClick={() => setCmdOpen(true)}
              className="surface-elevated flex h-8 w-8 items-center justify-center text-[var(--text-secondary)] sm:hidden"
              aria-label="Search tools and lessons"
            >
              <Search className="h-4 w-4" />
            </button>
            <button
              onClick={onToggleTheme}
              className="surface-elevated flex h-8 w-8 items-center justify-center text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
              aria-label="Toggle color theme"
              title={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
            >
              {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto px-4 py-5 sm:px-6 sm:py-6">
          <div className="mx-auto max-w-7xl">{children}</div>
        </main>
      </div>

      {/* Quick Command Palette */}
      {cmdOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/55 px-4 pt-20 backdrop-blur-[2px]"
          onClick={() => setCmdOpen(false)}
        >
          <div
            className="surface-card w-full max-w-lg overflow-hidden shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] px-4 py-3">
              <Search className="h-4 w-4 text-[var(--text-muted)]" />
              <input
                autoFocus
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Jump to tool or learning module..."
                className="w-full bg-transparent text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none"
              />
              <button
                onClick={() => setCmdOpen(false)}
                className="text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                ESC
              </button>
            </div>
            <div className="max-h-80 overflow-y-auto p-2">
              {filteredItems.length === 0 ? (
                <p className="px-3 py-6 text-center text-xs text-[var(--text-muted)]">
                  No matching modules found.
                </p>
              ) : (
                filteredItems.map((item) => (
                  <button
                    key={item.id}
                    onClick={() => handleSelect(item.id)}
                    className="flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left transition-colors hover:bg-[var(--bg-elevated)]"
                  >
                    <span className="text-sky-500">{item.icon}</span>
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-medium text-[var(--text-primary)]">{item.label}</p>
                      <p className="truncate text-xs text-[var(--text-muted)]">{item.description}</p>
                    </div>
                    <span className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                      {item.section}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
