import React, { useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  CheckCircle2,
  ClipboardCheck,
  Code2,
  Download,
  FileSearch,
  KeyRound,
  Link2,
  LockKeyhole,
  Menu,
  Moon,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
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
  shortLabel?: string;
  section: 'Overview' | 'Security Tools' | 'Learn';
  icon: React.ReactNode;
  description: string;
}

export const NAV_ITEMS: NavItem[] = [
  {
    id: 'dashboard',
    label: 'Threat Dashboard',
    shortLabel: 'Home',
    section: 'Overview',
    icon: <Activity className="h-4 w-4 shrink-0" />,
    description: 'Live SOC metrics, attack trends & alert triage',
  },
  {
    id: 'checklist',
    label: 'Hardening Checklist',
    shortLabel: 'Checklist',
    section: 'Overview',
    icon: <ClipboardCheck className="h-4 w-4 shrink-0" />,
    description: 'Actionable personal, web, Linux & IR checklists',
  },
  {
    id: 'password',
    label: 'Password Analyzer',
    shortLabel: 'Password',
    section: 'Security Tools',
    icon: <KeyRound className="h-4 w-4 shrink-0" />,
    description: 'Entropy, crack-time estimation & generator',
  },
  {
    id: 'ports',
    label: 'Port Scanner',
    shortLabel: 'Ports',
    section: 'Security Tools',
    icon: <Radar className="h-4 w-4 shrink-0" />,
    description: 'Safe localhost TCP scanner & lab profiles',
  },
  {
    id: 'logs',
    label: 'Log Analyzer',
    shortLabel: 'Logs',
    section: 'Security Tools',
    icon: <FileSearch className="h-4 w-4 shrink-0" />,
    description: 'Detect SQLi, brute force, XSS & generate UFW rules',
  },
  {
    id: 'vulns',
    label: 'Vulnerability Checker',
    shortLabel: 'Vulns',
    section: 'Security Tools',
    icon: <ShieldAlert className="h-4 w-4 shrink-0" />,
    description: 'Dependency CVE check, headers audit & CVSS',
  },
  {
    id: 'toolkit',
    label: 'Crypto Toolkit',
    shortLabel: 'Toolkit',
    section: 'Security Tools',
    icon: <LockKeyhole className="h-4 w-4 shrink-0" />,
    description: 'SHA-256/512, HMAC, Base64/URL/Hex, JWT & secrets',
  },
  {
    id: 'phishing',
    label: 'URL & Phishing Check',
    shortLabel: 'Phishing',
    section: 'Security Tools',
    icon: <Link2 className="h-4 w-4 shrink-0" />,
    description: 'Inspect suspicious URLs, homographs & defang IOCs',
  },
  {
    id: 'learn-networking',
    label: 'Networking',
    section: 'Learn',
    icon: <Network className="h-4 w-4 shrink-0" />,
    description: 'OSI, TCP handshake, DNS, TLS & subnetting',
  },
  {
    id: 'learn-security',
    label: 'Security',
    section: 'Learn',
    icon: <ShieldCheck className="h-4 w-4 shrink-0" />,
    description: 'OWASP Top 10, cryptography & zero trust',
  },
  {
    id: 'learn-linux',
    label: 'Linux',
    section: 'Learn',
    icon: <Terminal className="h-4 w-4 shrink-0" />,
    description: 'Permissions, ss, logs, SSH & firewalling',
  },
  {
    id: 'learn-apis',
    label: 'APIs',
    section: 'Learn',
    icon: <Code2 className="h-4 w-4 shrink-0" />,
    description: 'REST auth, JWT decoding, BOLA & rate limits',
  },
];

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

interface LayoutProps {
  activeRoute: NavRoute;
  onNavigate: (route: NavRoute) => void;
  isDark: boolean;
  onToggleTheme: () => void;
  liveEnabled: boolean;
  onToggleLive: () => void;
  openAlertsCount: number;
  toastMessage: string | null;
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
  toastMessage,
  children,
}: LayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('aegissec_sidebar_collapsed') === '1';
    } catch {
      return false;
    }
  });
  const [installPrompt, setInstallPrompt] = useState<BeforeInstallPromptEvent | null>(null);

  const currentItem = NAV_ITEMS.find((i) => i.id === activeRoute) || NAV_ITEMS[0];

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((v) => !v);
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
        setMobileOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    const handler = (e: Event) => {
      e.preventDefault();
      setInstallPrompt(e as BeforeInstallPromptEvent);
    };
    window.addEventListener('beforeinstallprompt', handler);
    return () => window.removeEventListener('beforeinstallprompt', handler);
  }, []);

  const toggleCollapse = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('aegissec_sidebar_collapsed', next ? '1' : '0');
      } catch {
        // ignore
      }
      return next;
    });
  };

  const handleInstall = async () => {
    if (!installPrompt) return;
    await installPrompt.prompt();
    setInstallPrompt(null);
  };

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

  const renderSidebar = (isMobile = false) => {
    const mini = !isMobile && collapsed;
    return (
      <div className="flex h-full flex-col">
        <div
          className={`flex h-15 items-center border-b border-[var(--border-subtle)] ${
            mini ? 'justify-center px-2' : 'justify-between px-4'
          }`}
        >
          <button
            onClick={() => handleSelect('dashboard')}
            className="flex items-center gap-2.5 text-left"
            title="AegisSec Home"
          >
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-sky-500/15 text-sky-500 ring-1 ring-sky-500/30">
              <Shield className="h-4 w-4" />
            </div>
            {!mini && (
              <div>
                <p className="text-sm font-bold tracking-tight text-[var(--text-primary)]">AegisSec</p>
                <p className="text-[10px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
                  Workbench v2.0
                </p>
              </div>
            )}
          </button>
          {isMobile && (
            <button
              className="rounded-md p-1.5 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation menu"
            >
              <X className="h-5 w-5" />
            </button>
          )}
        </div>

        <nav className={`flex-1 space-y-5 overflow-y-auto py-4 ${mini ? 'px-2' : 'px-3'}`}>
          {sections.map((section) => {
            const items = NAV_ITEMS.filter((i) => i.section === section);
            return (
              <div key={section}>
                {!mini ? (
                  <p className="mb-1.5 flex items-center gap-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-widest text-[var(--text-muted)]">
                    {section === 'Learn' && <BookOpen className="h-3 w-3" />}
                    {section}
                  </p>
                ) : (
                  <div className="mx-auto mb-2 h-px w-6 bg-[var(--border-subtle)]" />
                )}
                <div className="space-y-0.5">
                  {items.map((item) => {
                    const active = activeRoute === item.id;
                    return (
                      <button
                        key={item.id}
                        onClick={() => handleSelect(item.id)}
                        title={mini ? `${item.label} — ${item.description}` : undefined}
                        className={`group relative flex w-full items-center rounded-lg text-left text-[13px] font-medium transition-colors ${
                          mini ? 'justify-center px-2 py-2.5' : 'justify-between px-2.5 py-2'
                        } ${
                          active
                            ? 'bg-sky-500/12 text-sky-600 ring-1 ring-sky-500/25 dark:text-sky-400'
                            : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
                        }`}
                      >
                        <span className="flex items-center gap-2.5">
                          <span
                            className={
                              active
                                ? 'text-sky-500'
                                : 'text-[var(--text-muted)] group-hover:text-[var(--text-primary)]'
                            }
                          >
                            {item.icon}
                          </span>
                          {!mini && <span className="truncate">{item.label}</span>}
                        </span>
                        {!mini && item.id === 'dashboard' && openAlertsCount > 0 && (
                          <span className="rounded-full bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-bold text-rose-500 tabular-nums">
                            {openAlertsCount}
                          </span>
                        )}
                        {mini && item.id === 'dashboard' && openAlertsCount > 0 && (
                          <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-rose-500" />
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </nav>

        <div className={`border-t border-[var(--border-subtle)] p-3 ${mini ? 'space-y-2' : 'space-y-2'}`}>
          {!mini ? (
            <div className="surface-elevated flex items-center justify-between px-3 py-2 text-xs">
              <div className="flex items-center gap-2">
                <span
                  className={`h-2 w-2 rounded-full ${liveEnabled ? 'live-dot bg-emerald-500' : 'bg-slate-400'}`}
                />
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
          ) : (
            <button
              onClick={onToggleLive}
              title={liveEnabled ? 'Pause telemetry feed' : 'Resume telemetry feed'}
              className="surface-elevated flex w-full items-center justify-center py-2"
            >
              <span
                className={`h-2.5 w-2.5 rounded-full ${liveEnabled ? 'live-dot bg-emerald-500' : 'bg-slate-400'}`}
              />
            </button>
          )}
          {!isMobile && (
            <button
              onClick={toggleCollapse}
              className="flex w-full items-center justify-center gap-2 rounded-lg py-1.5 text-[11px] font-medium text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
              title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {collapsed ? (
                <PanelLeftOpen className="h-4 w-4" />
              ) : (
                <>
                  <PanelLeftClose className="h-4 w-4" />
                  <span>Collapse Sidebar</span>
                </>
              )}
            </button>
          )}
        </div>
      </div>
    );
  };

  const mobileTabs: { id: NavRoute | 'menu'; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: 'dashboard', label: 'Home', icon: <Activity className="h-4 w-4" />, badge: openAlertsCount },
    { id: 'password', label: 'Pass', icon: <KeyRound className="h-4 w-4" /> },
    { id: 'ports', label: 'Ports', icon: <Radar className="h-4 w-4" /> },
    { id: 'toolkit', label: 'Tools', icon: <LockKeyhole className="h-4 w-4" /> },
    { id: 'menu', label: 'More', icon: <Menu className="h-4 w-4" /> },
  ];

  return (
    <div className="flex h-dvh w-full overflow-hidden bg-[var(--bg-app)]">
      {/* Desktop Sidebar (collapsible icon rail) */}
      <aside
        className={`hidden shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] transition-[width] duration-200 lg:block ${
          collapsed ? 'w-[68px]' : 'w-64'
        }`}
      >
        {renderSidebar(false)}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-[1px]"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 h-full w-72 max-w-[85vw] border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] shadow-2xl">
            {renderSidebar(true)}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-15 shrink-0 items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-sidebar)] px-3.5 sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              className="rounded-md p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] lg:hidden"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-xs text-[var(--text-muted)]">
                <span className="hidden sm:inline">{currentItem.section}</span>
                <span className="hidden sm:inline">/</span>
                <span className="truncate font-semibold text-[var(--text-primary)]">{currentItem.label}</span>
              </div>
              <p className="hidden truncate text-[11px] text-[var(--text-muted)] sm:block">
                {currentItem.description}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {installPrompt && (
              <button
                onClick={handleInstall}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500/15 px-2.5 py-1.5 text-xs font-semibold text-sky-500 ring-1 ring-sky-500/30 hover:bg-sky-500/25"
              >
                <Download className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">Install App</span>
              </button>
            )}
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
              className="surface-elevated flex h-9 w-9 items-center justify-center text-[var(--text-secondary)] sm:hidden"
              aria-label="Search tools and lessons"
            >
              <Search className="h-4 w-4" />
            </button>
            <button
              onClick={onToggleTheme}
              className="surface-elevated flex h-9 w-9 items-center justify-center text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] sm:h-8 sm:w-8"
              aria-label="Toggle color theme"
              title={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
            >
              {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto px-3.5 py-4 pb-24 sm:px-6 sm:py-6 lg:pb-6">
          <div className="mx-auto max-w-7xl">{children}</div>
        </main>

        {/* Mobile Bottom Navigation Bar */}
        <nav
          aria-label="Mobile navigation"
          className="safe-pb fixed bottom-0 left-0 right-0 z-30 flex items-center justify-around border-t border-[var(--border-subtle)] bg-[var(--bg-sidebar)]/95 px-1 pt-1.5 backdrop-blur-md lg:hidden"
        >
          {mobileTabs.map((tab) => {
            const isActive = tab.id !== 'menu' && activeRoute === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => {
                  if (tab.id === 'menu') setMobileOpen(true);
                  else handleSelect(tab.id);
                }}
                className={`relative flex min-w-[56px] flex-col items-center gap-0.5 rounded-lg px-2 py-1 text-[10px] font-semibold transition-colors ${
                  isActive ? 'text-sky-500' : 'text-[var(--text-muted)]'
                }`}
              >
                <span className="relative">
                  {tab.icon}
                  {tab.badge && tab.badge > 0 ? (
                    <span className="absolute -right-2 -top-1 rounded-full bg-rose-500 px-1 text-[9px] font-bold leading-tight text-white">
                      {tab.badge > 9 ? '9+' : tab.badge}
                    </span>
                  ) : null}
                </span>
                <span>{tab.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Quick Command Palette */}
      {cmdOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/55 px-4 pt-16 backdrop-blur-[2px] sm:pt-20"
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
                placeholder="Jump to any tool or learning track..."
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
                    <span className="hidden text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)] sm:inline">
                      {item.section}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Global Toast */}
      {toastMessage && (
        <div
          role="status"
          className="animate-slide-in fixed bottom-20 left-1/2 z-50 flex -translate-x-1/2 items-center gap-2 rounded-full border border-emerald-500/35 bg-[#0f172a] px-4 py-2 text-xs font-semibold text-white shadow-xl lg:bottom-6"
        >
          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
          {toastMessage}
        </div>
      )}
    </div>
  );
}
