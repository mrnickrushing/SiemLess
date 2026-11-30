import React, { lazy, Suspense, useContext, useEffect, useState } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { ThemeProvider } from './context/ThemeContext';
import Layout from './components/Layout/Layout';
const Dashboard = lazy(() => import('./pages/Dashboard'));
const Events = lazy(() => import('./pages/Events'));
const EventDetailPage = lazy(() => import('./pages/EventDetailPage'));
const Alerts = lazy(() => import('./pages/Alerts'));
const Rules = lazy(() => import('./pages/Rules'));
const Search = lazy(() => import('./pages/Search'));
const SavedSearches = lazy(() => import('./pages/SavedSearches'));
const ThreatIntel = lazy(() => import('./pages/ThreatIntel'));
const MitreMatrix = lazy(() => import('./pages/MitreMatrix'));
const Watchlist = lazy(() => import('./pages/Watchlist'));
const Settings = lazy(() => import('./pages/Settings'));
const Cases = lazy(() => import('./pages/Cases'));
const Compliance = lazy(() => import('./pages/Compliance'));
const UEBA = lazy(() => import('./pages/UEBA'));
const Connectors = lazy(() => import('./pages/Connectors'));
const Onboarding = lazy(() => import('./pages/Onboarding'));
const Packs = lazy(() => import('./pages/Packs'));
const Network = lazy(() => import('./pages/Network'));
const Endpoints = lazy(() => import('./pages/Endpoints'));
const Dashboards = lazy(() => import('./pages/Dashboards'));
const Playbooks = lazy(() => import('./pages/Playbooks'));
const Assets = lazy(() => import('./pages/Assets'));
const DetectionMetrics = lazy(() => import('./pages/DetectionMetrics'));
const AgentActivity = lazy(() => import('./pages/AgentActivity'));
const Login = lazy(() => import('./pages/Login'));
import { getSession } from './api/auth';
import { setReadOnlySession } from './api/client';
import { AuthContext, type SessionScope } from './context/AuthContext';

export { AuthContext } from './context/AuthContext';

const PageLoading: React.FC = () => (
  <div role="status" aria-live="polite" className="flex min-h-48 items-center justify-center text-sm text-cyber-muted">
    Loading workspace…
  </div>
);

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
            element={<Suspense fallback={<PageLoading />}><Login onSuccess={(u, s) => { setScope(s); setUsername(u); }} /></Suspense>}
          />
          <Route
            path="/*"
            element={
              <PrivateRoute>
                <Layout>
                  <Suspense fallback={<PageLoading />}><Routes>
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
                    <Route path="/network" element={<Network />} />
                    <Route path="/endpoints" element={<Endpoints />} />
                    <Route path="/dashboards" element={<Dashboards />} />
                    <Route path="/playbooks" element={<Playbooks />} />
                    <Route path="/assets" element={<Assets />} />
                    <Route path="/settings" element={<Settings />} />
                    <Route path="*" element={<Navigate to="/" replace />} />
                  </Routes></Suspense>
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
