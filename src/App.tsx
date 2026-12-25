import { useCallback, useEffect, useRef, useState } from 'react';
import type { NavRoute, ThreatEvent, TrafficPoint } from './types';
import {
  INITIAL_THREAT_EVENTS,
  INITIAL_TRAFFIC_SERIES,
  SIMULATED_EVENT_POOL,
} from './data/mockData';
import { Layout, NAV_ITEMS } from './components/Layout';
import { ThreatDashboard } from './components/ThreatDashboard';
import { PasswordAnalyzer } from './components/PasswordAnalyzer';
import { PortScanner } from './components/PortScanner';
import { LogAnalyzer } from './components/LogAnalyzer';
import { VulnerabilityChecker } from './components/VulnerabilityChecker';
import { CryptoToolkit } from './components/CryptoToolkit';
import { PhishingChecker } from './components/PhishingChecker';
import { SecurityChecklist } from './components/SecurityChecklist';
import { LearnHub } from './components/LearnHub';

const VALID_ROUTES = new Set<string>(NAV_ITEMS.map((i) => i.id));

function readHashRoute(): NavRoute {
  const hash = window.location.hash.replace(/^#\/?/, '').trim();
  return VALID_ROUTES.has(hash) ? (hash as NavRoute) : 'dashboard';
}

function formatNowTime() {
  return new Date().toLocaleTimeString('en-GB', { hour12: false });
}

export function App() {
  const [activeRoute, setActiveRoute] = useState<NavRoute>(() => readHashRoute());
  const [isDark, setIsDark] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('aegissec_theme');
      if (saved === 'light') return false;
      if (saved === 'dark') return true;
      return true;
    } catch {
      return true;
    }
  });
  const [liveEnabled, setLiveEnabled] = useState(true);
  const [events, setEvents] = useState<ThreatEvent[]>(INITIAL_THREAT_EVENTS);
  const [trafficSeries, setTrafficSeries] = useState<TrafficPoint[]>(INITIAL_TRAFFIC_SERIES);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const toastTimer = useRef<number | null>(null);

  const notify = useCallback((msg: string) => {
    setToastMessage(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToastMessage(null), 2200);
  }, []);

  const navigate = useCallback((route: NavRoute) => {
    setActiveRoute(route);
    if (window.location.hash !== `#${route}`) {
      window.location.hash = `#${route}`;
    }
  }, []);

  useEffect(() => {
    const onHash = () => setActiveRoute(readHashRoute());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
    try {
      localStorage.setItem('aegissec_theme', isDark ? 'dark' : 'light');
    } catch {
      // ignore
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', isDark ? '#0a0f18' : '#f4f6f9');
  }, [isDark]);

  // Simulated real-time SOC feed updates
  useEffect(() => {
    if (!liveEnabled) return;
    const timer = window.setInterval(() => {
      const template = SIMULATED_EVENT_POOL[Math.floor(Math.random() * SIMULATED_EVENT_POOL.length)];
      const nextEvent: ThreatEvent = {
        ...template,
        id: `evt-${Date.now()}`,
        timestamp: formatNowTime(),
      };
      setEvents((prev) => [nextEvent, ...prev].slice(0, 28));

      setTrafficSeries((prev) => {
        const last = prev[prev.length - 1];
        const total = Math.max(900, Math.min(4200, last.total + Math.round((Math.random() - 0.45) * 420)));
        const suspicious = Math.round(total * (0.14 + Math.random() * 0.09));
        const blocked = Math.round(suspicious * (0.62 + Math.random() * 0.2));
        const label = formatNowTime().slice(0, 5);
        return [...prev.slice(1), { time: label, total, suspicious, blocked }];
      });
    }, 6000);
    return () => window.clearInterval(timer);
  }, [liveEnabled]);

  const handleAcknowledge = (id: string) => {
    setEvents((prev) => prev.map((e) => (e.id === id ? { ...e, acknowledged: true } : e)));
  };

  const handleAcknowledgeAll = () => {
    setEvents((prev) => prev.map((e) => ({ ...e, acknowledged: true })));
    notify('All visible alerts acknowledged');
  };

  const openAlertsCount = events.filter((e) => !e.acknowledged).length;

  return (
    <Layout
      activeRoute={activeRoute}
      onNavigate={navigate}
      isDark={isDark}
      onToggleTheme={() => setIsDark((d) => !d)}
      liveEnabled={liveEnabled}
      onToggleLive={() => setLiveEnabled((l) => !l)}
      openAlertsCount={openAlertsCount}
      toastMessage={toastMessage}
    >
      {activeRoute === 'dashboard' && (
        <ThreatDashboard
          events={events}
          trafficSeries={trafficSeries}
          liveEnabled={liveEnabled}
          onToggleLive={() => setLiveEnabled((l) => !l)}
          onAcknowledge={handleAcknowledge}
          onAcknowledgeAll={handleAcknowledgeAll}
          onNavigate={navigate}
          onNotify={notify}
          isDark={isDark}
        />
      )}
      {activeRoute === 'checklist' && <SecurityChecklist onNotify={notify} />}
      {activeRoute === 'password' && <PasswordAnalyzer />}
      {activeRoute === 'ports' && <PortScanner onNotify={notify} />}
      {activeRoute === 'logs' && <LogAnalyzer isDark={isDark} onNotify={notify} />}
      {activeRoute === 'vulns' && <VulnerabilityChecker />}
      {activeRoute === 'toolkit' && <CryptoToolkit onNotify={notify} />}
      {activeRoute === 'phishing' && <PhishingChecker onNotify={notify} />}
      {activeRoute === 'learn-networking' && <LearnHub trackId="networking" />}
      {activeRoute === 'learn-security' && <LearnHub trackId="security" />}
      {activeRoute === 'learn-linux' && <LearnHub trackId="linux" />}
      {activeRoute === 'learn-apis' && <LearnHub trackId="apis" />}
    </Layout>
  );
}

export default App;
