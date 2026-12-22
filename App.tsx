import { useEffect, useState } from 'react';
import type { NavRoute, ThreatEvent, TrafficPoint } from './types';
import {
  INITIAL_THREAT_EVENTS,
  INITIAL_TRAFFIC_SERIES,
  SIMULATED_EVENT_POOL,
} from './data/mockData';
import { Layout } from './components/Layout';
import { ThreatDashboard } from './components/ThreatDashboard';
import { PasswordAnalyzer } from './components/PasswordAnalyzer';
import { PortScanner } from './components/PortScanner';
import { LogAnalyzer } from './components/LogAnalyzer';
import { VulnerabilityChecker } from './components/VulnerabilityChecker';
import { LearnHub } from './components/LearnHub';

function formatNowTime() {
  return new Date().toLocaleTimeString('en-GB', { hour12: false });
}

export function App() {
  const [activeRoute, setActiveRoute] = useState<NavRoute>('dashboard');
  const [isDark, setIsDark] = useState(true);
  const [liveEnabled, setLiveEnabled] = useState(true);
  const [events, setEvents] = useState<ThreatEvent[]>(INITIAL_THREAT_EVENTS);
  const [trafficSeries, setTrafficSeries] = useState<TrafficPoint[]>(INITIAL_TRAFFIC_SERIES);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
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
      setEvents((prev) => [nextEvent, ...prev].slice(0, 24));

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

  const openAlertsCount = events.filter((e) => !e.acknowledged).length;

  return (
    <Layout
      activeRoute={activeRoute}
      onNavigate={setActiveRoute}
      isDark={isDark}
      onToggleTheme={() => setIsDark((d) => !d)}
      liveEnabled={liveEnabled}
      onToggleLive={() => setLiveEnabled((l) => !l)}
      openAlertsCount={openAlertsCount}
    >
      {activeRoute === 'dashboard' && (
        <ThreatDashboard
          events={events}
          trafficSeries={trafficSeries}
          liveEnabled={liveEnabled}
          onToggleLive={() => setLiveEnabled((l) => !l)}
          onAcknowledge={handleAcknowledge}
          onNavigate={setActiveRoute}
          isDark={isDark}
        />
      )}
      {activeRoute === 'password' && <PasswordAnalyzer />}
      {activeRoute === 'ports' && <PortScanner />}
      {activeRoute === 'logs' && <LogAnalyzer isDark={isDark} />}
      {activeRoute === 'vulns' && <VulnerabilityChecker />}
      {activeRoute === 'learn-networking' && <LearnHub trackId="networking" />}
      {activeRoute === 'learn-security' && <LearnHub trackId="security" />}
      {activeRoute === 'learn-linux' && <LearnHub trackId="linux" />}
      {activeRoute === 'learn-apis' && <LearnHub trackId="apis" />}
    </Layout>
  );
}

export default App;
