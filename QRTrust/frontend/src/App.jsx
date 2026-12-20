import React, { Suspense } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import Navbar from './components/Navbar';
import { AppErrorBoundary } from './components/AppErrorBoundary';
import { Global3DScene } from './components/3d';
import { Cinematic3DIntro } from './components/intro';

// Eager load critical routes
import Home from './pages/Home';
import Login from './pages/Login';
import Register from './pages/Register';

// Lazy load heavy routes
const Scanner = React.lazy(() => import('./pages/Scanner'));
const Analysis = React.lazy(() => import('./pages/Analysis'));
const Result = React.lazy(() => import('./pages/Result'));
const History = React.lazy(() => import('./pages/History'));
const Reports = React.lazy(() => import('./pages/Reports'));
const Dashboard = React.lazy(() => import('./pages/Dashboard'));
const AdminDashboard = React.lazy(() => import('./pages/AdminDashboard'));
const AdminReports = React.lazy(() => import('./pages/AdminReports'));
const AdminThreats = React.lazy(() => import('./pages/AdminThreats'));
const AdminHealth = React.lazy(() => import('./pages/AdminHealth'));
const Profile = React.lazy(() => import('./pages/Profile'));
const NotFound = React.lazy(() => import('./pages/NotFound'));
const Unauthorized = React.lazy(() => import('./pages/Unauthorized'));

const ProtectedRoute = ({ children, requireAdmin = false }) => {
  const { user, isAuthenticated } = useAuth();
  
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  if (requireAdmin && user?.role !== 'ADMIN') return <Navigate to="/unauthorized" replace />;
  
  return children;
};

const LoadingFallback = () => (
  <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100vh', width: '100%' }}>
    <div className="spinner" style={{ width: '40px', height: '40px', borderTopColor: 'var(--color-brand)' }}></div>
  </div>
);

const AppRoutes = () => {
  return (
    <div className="app-container">
      <Navbar />
      <Global3DScene />
      <main className="main-content">
        <Suspense fallback={<LoadingFallback />}>
          <Routes>
            <Route path="/" element={<Home />} />
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Register />} />
            <Route path="/scanner" element={<Scanner />} />
            <Route path="/analysis/:id" element={<Analysis />} />
            <Route path="/result" element={<Result />} />
            <Route path="/history" element={
              <ProtectedRoute>
                <History />
              </ProtectedRoute>
            } />
            <Route path="/reports" element={
              <ProtectedRoute>
                <Reports />
              </ProtectedRoute>
            } />
            <Route path="/dashboard" element={
              <ProtectedRoute>
                <Dashboard />
              </ProtectedRoute>
            } />
            <Route path="/admin" element={
              <ProtectedRoute requireAdmin={true}>
                <AdminDashboard />
              </ProtectedRoute>
            } />
            <Route path="/admin/reports" element={
              <ProtectedRoute requireAdmin={true}>
                <AdminReports />
              </ProtectedRoute>
            } />
            <Route path="/admin/threats" element={
              <ProtectedRoute requireAdmin={true}>
                <AdminThreats />
              </ProtectedRoute>
            } />
            <Route path="/admin/health" element={
              <ProtectedRoute requireAdmin={true}>
                <AdminHealth />
              </ProtectedRoute>
            } />
            <Route path="/profile" element={
              <ProtectedRoute>
                <Profile />
              </ProtectedRoute>
            } />
            <Route path="/unauthorized" element={<Unauthorized />} />
            <Route path="*" element={<NotFound />} />
          </Routes>
        </Suspense>
      </main>
    </div>
  );
};

const App = () => {
  const [showIntro, setShowIntro] = React.useState(() => {
    try {
      const urlParams = new URLSearchParams(window.location.search);
      if (urlParams.get('intro') === 'true') return true;
      return !sessionStorage.getItem('qrtrust_intro_played');
    } catch {
      return false;
    }
  });

  return (
    <AppErrorBoundary>
      {showIntro && (
        <Cinematic3DIntro onComplete={() => setShowIntro(false)} />
      )}
      <BrowserRouter>
        <AuthProvider>
          <ToastProvider>
            <AppRoutes />
          </ToastProvider>
        </AuthProvider>
      </BrowserRouter>
    </AppErrorBoundary>
  );
};

export default App;
