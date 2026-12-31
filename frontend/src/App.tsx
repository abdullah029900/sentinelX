import { lazy, Suspense } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { useAuth } from './context/AuthContext';
import Layout from './components/layout/Layout';
import { Spinner } from './components/ui/primitives';

const Login = lazy(() => import('./pages/Login'));
const Register = lazy(() => import('./pages/Register'));
const Dashboard = lazy(() => import('./pages/Dashboard'));
const Overview = lazy(() => import('./pages/Overview'));
const LogMonitoring = lazy(() => import('./pages/LogMonitoring'));
const ThreatDetection = lazy(() => import('./pages/ThreatDetection'));
const FileIntegrity = lazy(() => import('./pages/FileIntegrity'));
const Incidents = lazy(() => import('./pages/Incidents'));
const Recon = lazy(() => import('./pages/Recon'));
const NetworkScan = lazy(() => import('./pages/NetworkScan'));
const WebSecurity = lazy(() => import('./pages/WebSecurity'));
const ThreatIntel = lazy(() => import('./pages/ThreatIntel'));
const IndicatorInvestigation = lazy(() => import('./pages/IndicatorInvestigation'));
const Automation = lazy(() => import('./pages/Automation'));
const AutomationHistory = lazy(() => import('./pages/AutomationHistory'));
const Reports = lazy(() => import('./pages/Reports'));
const AuditLogs = lazy(() => import('./pages/AuditLogs'));
const Settings = lazy(() => import('./pages/Settings'));

function Private() {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) {
    return <div className="flex min-h-screen items-center justify-center bg-bg"><Spinner label="Authenticating…" /></div>;
  }
  if (!user) return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  return (
    <Suspense fallback={<div className="flex min-h-[60vh] items-center justify-center"><Spinner /></div>}>
      <Layout />
    </Suspense>
  );
}

export default function App() {
  return (
    <Suspense fallback={<div className="flex min-h-screen items-center justify-center bg-bg"><Spinner /></div>}>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />
        <Route element={<Private />}>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/overview" element={<Overview />} />
          <Route path="/logs" element={<LogMonitoring />} />
          <Route path="/detection" element={<ThreatDetection />} />
          <Route path="/integrity" element={<FileIntegrity />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/recon" element={<Recon />} />
          <Route path="/scan" element={<NetworkScan />} />
          <Route path="/websec" element={<WebSecurity />} />
          <Route path="/intel" element={<ThreatIntel />} />
          <Route path="/investigate" element={<IndicatorInvestigation />} />
          <Route path="/automation" element={<Automation />} />
          <Route path="/automation/history" element={<AutomationHistory />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/audit" element={<AuditLogs />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Route>
      </Routes>
    </Suspense>
  );
}
