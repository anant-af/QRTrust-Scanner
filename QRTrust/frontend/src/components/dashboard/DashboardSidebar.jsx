import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { 
  Shield, LayoutDashboard, Scan, History, ShieldAlert, FileText, 
  Activity, Zap, User, Lock, Settings, Bell, Server, Users, 
  Database, ShieldCheck
} from 'lucide-react';

const NavItem = ({ to, icon: Icon, label, isActive }) => (
  <Link 
    to={to} 
    style={{ 
      display: 'flex', 
      alignItems: 'center', 
      gap: 'var(--space-3)', 
      padding: 'var(--space-2) var(--space-4)', 
      borderRadius: 'var(--radius-md)',
      color: isActive ? 'var(--color-brand)' : 'var(--color-text-secondary)',
      background: isActive ? 'var(--color-brand-glow)' : 'transparent',
      textDecoration: 'none',
      fontWeight: isActive ? 600 : 500,
      fontSize: '0.9rem',
      transition: 'all 0.2s',
      marginBottom: '2px'
    }}
    onMouseOver={(e) => {
      if (!isActive) {
        e.currentTarget.style.background = 'var(--color-bg-surface-hover)';
        e.currentTarget.style.color = 'var(--color-text-primary)';
      }
    }}
    onMouseOut={(e) => {
      if (!isActive) {
        e.currentTarget.style.background = 'transparent';
        e.currentTarget.style.color = 'var(--color-text-secondary)';
      }
    }}
  >
    <Icon size={18} />
    {label}
  </Link>
);

const NavSection = ({ title, children }) => (
  <div style={{ marginBottom: 'var(--space-6)' }}>
    <div style={{ 
      fontSize: '0.75rem', 
      textTransform: 'uppercase', 
      letterSpacing: '0.05em', 
      color: 'var(--color-text-tertiary)',
      fontWeight: 700,
      padding: '0 var(--space-4)',
      marginBottom: 'var(--space-2)'
    }}>
      {title}
    </div>
    {children}
  </div>
);

const DashboardSidebar = () => {
  const { user } = useAuth();
  const location = useLocation();

  return (
    <aside style={{
      width: '260px',
      height: '100vh',
      position: 'fixed',
      left: 0,
      top: 0,
      background: 'rgba(11, 14, 20, 0.85)',
      backdropFilter: 'var(--blur-glass)',
      borderRight: '1px solid var(--color-border-subtle)',
      display: 'flex',
      flexDirection: 'column',
      zIndex: 40,
      overflowY: 'auto'
    }}>
      <div style={{ padding: 'var(--space-6) var(--space-6)' }}>
        <Link to="/" style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', color: 'var(--color-text-primary)', fontWeight: 800, fontSize: '1.25rem', letterSpacing: '0.05em', textDecoration: 'none', marginBottom: '4px' }}>
          <Shield size={24} color="var(--color-brand)" />
          <span>QRTRUST</span>
        </Link>
        <div style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', fontWeight: 500 }}>
          Context-Aware QR Security
        </div>
      </div>

      <div style={{ padding: '0 var(--space-2)', flex: 1 }}>
        <NavSection title="Overview">
          <NavItem to="/dashboard" icon={LayoutDashboard} label="Dashboard" isActive={location.pathname === '/dashboard'} />
        </NavSection>

        <NavSection title="Security">
          <NavItem to="/scanner" icon={Scan} label="Scan QR" isActive={location.pathname === '/scanner'} />
          <NavItem to="/history" icon={History} label="Scan History" isActive={location.pathname === '/history'} />
          <NavItem to="/dashboard" icon={ShieldAlert} label="Risk Analysis" isActive={false} />
          <NavItem to="/reports" icon={FileText} label="Reports" isActive={location.pathname === '/reports'} />
        </NavSection>

        <NavSection title="Intelligence">
          <NavItem to="/dashboard" icon={Activity} label="Threat Indicators" isActive={false} />
          <NavItem to="/dashboard" icon={Zap} label="Security Insights" isActive={false} />
        </NavSection>

        <NavSection title="Account">
          <NavItem to="/profile" icon={User} label="Profile" isActive={location.pathname === '/profile'} />
          <NavItem to="/profile" icon={Lock} label="Privacy" isActive={false} />
          <NavItem to="/profile" icon={Settings} label="Settings" isActive={false} />
          <NavItem to="/profile" icon={Bell} label="Notifications" isActive={false} />
        </NavSection>

        {user?.role === 'ADMIN' && (
          <NavSection title="Admin">
            <NavItem to="/admin" icon={ShieldCheck} label="Admin Dashboard" isActive={location.pathname === '/admin'} />
            <NavItem to="/admin/reports" icon={FileText} label="Reports" isActive={location.pathname === '/admin/reports'} />
            <NavItem to="/admin/threats" icon={ShieldAlert} label="Threat Management" isActive={location.pathname === '/admin/threats'} />
            <NavItem to="/admin" icon={Users} label="User Management" isActive={false} />
            <NavItem to="/admin" icon={Database} label="Audit Logs" isActive={false} />
            <NavItem to="/admin/health" icon={Server} label="System Health" isActive={location.pathname === '/admin/health'} />
          </NavSection>
        )}
      </div>
    </aside>
  );
};

export default DashboardSidebar;
