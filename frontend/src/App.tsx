import React, { useContext, useEffect, useState } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { ThemeProvider } from './context/ThemeContext';
import Layout from './components/Layout/Layout';
import Dashboard from './pages/Dashboard';
import Events from './pages/Events';
import EventDetailPage from './pages/EventDetailPage';
import Alerts from './pages/Alerts';
import Rules from './pages/Rules';
import Search from './pages/Search';
import SavedSearches from './pages/SavedSearches';
import ThreatIntel from './pages/ThreatIntel';
import MitreMatrix from './pages/MitreMatrix';
import Watchlist from './pages/Watchlist';
import Settings from './pages/Settings';
import Cases from './pages/Cases';
import Compliance from './pages/Compliance';
import UEBA from './pages/UEBA';
import Connectors from './pages/Connectors';
import Onboarding from './pages/Onboarding';
import Packs from './pages/Packs';
import Endpoints from './pages/Endpoints';
import Dashboards from './pages/Dashboards';
import Playbooks from './pages/Playbooks';
import Assets from './pages/Assets';
import DetectionMetrics from './pages/DetectionMetrics';
import AgentActivity from './pages/AgentActivity';
import Login from './pages/Login';
import { getSession } from './api/auth';
import { setReadOnlySession } from './api/client';
import { AuthContext, type SessionScope } from './context/AuthContext';

export { AuthContext } from './context/AuthContext';

const PrivateRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { username, authChecked } = useContext(AuthContext);
  if (!authChecked) return <div className="min-h-screen bg-[#0f1117]" />;
  return username ? <>{children}</> : <Navigate to="/login" replace />;
};

const App: React.FC = () => {
  const [username, setUsername] = useState<string | null>(null);
  const [scope, setScopeState] = useState<SessionScope>('full');
  const [authChecked, setAuthChecked] = useState(false);

  const setScope = (s: SessionScope) => {
    setReadOnlySession(s === 'readonly');
    setScopeState(s);
  };

  useEffect(() => {
    getSession().then((session) => {
      setUsername(session?.username ?? null);
      setScope(session?.scope ?? 'full');
      setAuthChecked(true);
    });
  }, []);

  return (
    <ThemeProvider>
      <AuthContext.Provider value={{ username, scope, authChecked, setUsername, setScope }}>
        <Routes>
          <Route
            path="/login"
            element={<Login onSuccess={(u, s) => { setScope(s); setUsername(u); }} />}
          />
          <Route
            path="/*"
            element={
              <PrivateRoute>
                <Layout>
                  <Routes>
                    <Route path="/" element={<Dashboard />} />
                    <Route path="/events" element={<Events />} />
                    <Route path="/events/:id" element={<EventDetailPage />} />
                    <Route path="/alerts" element={<Alerts />} />
                    <Route path="/rules" element={<Rules />} />
                    <Route path="/detections/metrics" element={<DetectionMetrics />} />
                    <Route path="/agent" element={<AgentActivity />} />
                    <Route path="/search" element={<Search />} />
                    <Route path="/saved-searches" element={<SavedSearches />} />
                    <Route path="/threat-intel" element={<ThreatIntel />} />
                    <Route path="/mitre" element={<MitreMatrix />} />
                    <Route path="/watchlist" element={<Watchlist />} />
                    <Route path="/cases" element={<Cases />} />
                    <Route path="/compliance" element={<Compliance />} />
                    <Route path="/ueba" element={<UEBA />} />
                    <Route path="/connectors" element={<Connectors />} />
                    <Route path="/onboarding" element={<Onboarding />} />
                    <Route path="/packs" element={<Packs />} />
                    <Route path="/endpoints" element={<Endpoints />} />
                    <Route path="/dashboards" element={<Dashboards />} />
                    <Route path="/playbooks" element={<Playbooks />} />
                    <Route path="/assets" element={<Assets />} />
                    <Route path="/settings" element={<Settings />} />
                    <Route path="*" element={<Navigate to="/" replace />} />
                  </Routes>
                </Layout>
              </PrivateRoute>
            }
          />
        </Routes>
      </AuthContext.Provider>
    </ThemeProvider>
  );
};

export default App;
