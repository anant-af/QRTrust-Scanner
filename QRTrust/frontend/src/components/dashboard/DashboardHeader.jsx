import React from 'react';
import { useAuth } from '../../context/AuthContext';
import { Bell, RefreshCw, ChevronDown, User } from 'lucide-react';
import { Button } from '../ui';

const DashboardHeader = ({ title = "Security Overview", subtitle = "Your QR security activity and risk intelligence", onRefresh }) => {
  const { user } = useAuth();
  
  // Create a relatively static "Last updated" time that updates when the component mounts or refreshes
  const [lastUpdated, setLastUpdated] = React.useState(new Date());

  const handleRefresh = () => {
    setLastUpdated(new Date());
    if (onRefresh) onRefresh();
  };

  return (
    <header style={{
      display: 'flex',
      justifyContent: 'space-between',
      alignItems: 'flex-start',
      paddingBottom: 'var(--space-6)',
      marginBottom: 'var(--space-6)',
      borderBottom: '1px solid var(--color-border-subtle)',
    }}>
      <div>
        <h1 className="heading-cyber" style={{ fontSize: '2rem', marginBottom: 'var(--space-1)' }}>
          {title}
        </h1>
        <p style={{ color: 'var(--color-text-secondary)', fontSize: '1rem', marginBottom: 'var(--space-2)' }}>
          {subtitle}
        </p>
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', fontSize: '0.75rem', color: 'var(--color-text-tertiary)' }}>
          <div style={{ width: '6px', height: '6px', borderRadius: '50%', background: 'var(--color-safe)' }}></div>
          Last updated: Today, {lastUpdated.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
        </div>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-4)' }}>
        {/* Filters - Visual Only per prompt instruction unless backend supports. We will just render the UI */}
        <div style={{ display: 'flex', background: 'var(--color-bg-surface)', border: '1px solid var(--color-border-strong)', borderRadius: 'var(--radius-md)', padding: '2px' }}>
          <button style={{ padding: 'var(--space-2) var(--space-4)', background: 'var(--color-border-strong)', color: 'var(--color-text-primary)', border: 'none', borderRadius: 'var(--radius-sm)', fontSize: '0.875rem', fontWeight: 500 }}>
            30 Days
          </button>
          <button style={{ padding: 'var(--space-2) var(--space-4)', background: 'transparent', color: 'var(--color-text-secondary)', border: 'none', borderRadius: 'var(--radius-sm)', fontSize: '0.875rem', fontWeight: 500 }}>
            All Time
          </button>
        </div>

        <Button variant="ghost" size="icon" onClick={handleRefresh} title="Refresh Dashboard">
          <RefreshCw size={18} />
        </Button>

        <Button variant="ghost" size="icon" style={{ position: 'relative' }}>
          <Bell size={18} />
          <span style={{ position: 'absolute', top: '8px', right: '8px', width: '8px', height: '8px', background: 'var(--color-brand)', borderRadius: '50%', border: '2px solid var(--color-bg-base)' }}></span>
        </Button>

        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', paddingLeft: 'var(--space-4)', borderLeft: '1px solid var(--color-border-strong)' }}>
          <div style={{ width: '32px', height: '32px', borderRadius: '50%', background: 'var(--color-brand-glow)', display: 'flex', justifyContent: 'center', alignItems: 'center', color: 'var(--color-brand)' }}>
            <User size={16} />
          </div>
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <span style={{ fontSize: '0.875rem', fontWeight: 600 }}>{user?.name || user?.email?.split('@')[0] || 'Agent'}</span>
            <span style={{ fontSize: '0.7rem', color: 'var(--color-text-tertiary)' }}>{user?.role === 'ADMIN' ? 'Administrator' : 'Standard User'}</span>
          </div>
          <ChevronDown size={14} color="var(--color-text-secondary)" style={{ marginLeft: 'var(--space-1)' }} />
        </div>
      </div>
    </header>
  );
};

export default DashboardHeader;
