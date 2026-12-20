import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Card, Badge, Button } from '../ui';
import { History, ArrowRight, ExternalLink, ShieldCheck, AlertTriangle, AlertOctagon, HelpCircle } from 'lucide-react';

const getRiskColor = (riskLevel) => {
  switch (riskLevel) {
    case 'SAFE': 
    case 'LOW': return 'var(--color-safe)';
    case 'WARNING': return 'var(--color-warning)';
    case 'HIGH': 
    case 'CRITICAL': return 'var(--color-danger)';
    default: return 'var(--color-unknown)';
  }
};

const getRiskIcon = (riskLevel) => {
  switch (riskLevel) {
    case 'SAFE': 
    case 'LOW': return <ShieldCheck size={16} color="var(--color-safe)" />;
    case 'WARNING': return <AlertTriangle size={16} color="var(--color-warning)" />;
    case 'HIGH': 
    case 'CRITICAL': return <AlertOctagon size={16} color="var(--color-danger)" />;
    default: return <HelpCircle size={16} color="var(--color-unknown)" />;
  }
};

const formatTimeAgo = (dateString) => {
  const date = new Date(dateString);
  const now = new Date();
  const seconds = Math.floor((now - date) / 1000);
  
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 7) return `${days}d ago`;
  return date.toLocaleDateString();
};

const RecentSecurityActivity = ({ recentScans = [], isLoading }) => {
  const navigate = useNavigate();

  return (
    <Card variant="glass" style={{ padding: '0', overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: 'var(--space-6)', borderBottom: '1px solid var(--color-border-subtle)' }}>
        <h2 style={{ fontSize: '1.25rem', margin: 0, display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
          <History size={20} color="var(--color-brand)" />
          Recent Security Activity
        </h2>
        <Button variant="ghost" size="sm" onClick={() => navigate('/history')} style={{ color: 'var(--color-brand)' }}>
          View All <ArrowRight size={16} style={{ marginLeft: 'var(--space-1)' }} />
        </Button>
      </div>
      
      {isLoading ? (
        <div style={{ padding: 'var(--space-8)', textAlign: 'center' }}>
          <div className="spinner" style={{ width: '30px', height: '30px', margin: '0 auto var(--space-4)', borderTopColor: 'var(--color-brand)' }}></div>
          <p style={{ color: 'var(--color-text-secondary)' }}>Loading security activity...</p>
        </div>
      ) : recentScans.length === 0 ? (
        <div style={{ padding: 'var(--space-12) var(--space-6)', textAlign: 'center' }}>
          <History size={40} color="var(--color-text-tertiary)" style={{ marginBottom: 'var(--space-4)', opacity: 0.5 }} />
          <h4 style={{ fontSize: '1.125rem', marginBottom: 'var(--space-2)', color: 'var(--color-text-secondary)' }}>No recent activity</h4>
          <p style={{ color: 'var(--color-text-tertiary)', fontSize: '0.875rem' }}>
            Your recent scans and security analyses will appear here.
          </p>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column' }}>
          {recentScans.map((scan, index) => {
            const riskColor = getRiskColor(scan.riskLevel);
            const isUnknown = !scan.riskLevel || scan.riskLevel === 'UNKNOWN';
            
            return (
              <div 
                key={scan.id || index} 
                style={{ 
                  display: 'flex', 
                  alignItems: 'center', 
                  padding: 'var(--space-4) var(--space-6)', 
                  borderBottom: index < recentScans.length - 1 ? '1px solid var(--color-border-subtle)' : 'none',
                  gap: 'var(--space-4)',
                  transition: 'background 0.2s',
                  cursor: 'pointer'
                }}
                onMouseOver={(e) => e.currentTarget.style.background = 'var(--color-bg-surface-hover)'}
                onMouseOut={(e) => e.currentTarget.style.background = 'transparent'}
                onClick={() => navigate('/analysis', { state: { payload: scan.payload } })}
              >
                <div style={{ 
                  width: '40px', 
                  height: '40px', 
                  borderRadius: '50%', 
                  background: `rgba(${riskColor === 'var(--color-safe)' ? '16, 185, 129' : riskColor === 'var(--color-warning)' ? '245, 158, 11' : riskColor === 'var(--color-danger)' ? '239, 68, 68' : '100, 116, 139'}, 0.1)`, 
                  display: 'flex', 
                  justifyContent: 'center', 
                  alignItems: 'center',
                  flexShrink: 0
                }}>
                  {getRiskIcon(scan.riskLevel)}
                </div>
                
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: '4px' }}>
                    <span style={{ fontWeight: 600, color: riskColor, fontSize: '0.85rem' }}>
                      {isUnknown ? 'UNKNOWN' : scan.riskLevel}
                    </span>
                    <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.85rem' }}>•</span>
                    <span style={{ color: 'var(--color-text-secondary)', fontSize: '0.85rem' }}>
                      {formatTimeAgo(scan.date)}
                    </span>
                  </div>
                  <div style={{ 
                    whiteSpace: 'nowrap', 
                    overflow: 'hidden', 
                    textOverflow: 'ellipsis',
                    fontSize: '1rem',
                    fontFamily: 'var(--font-mono)'
                  }}>
                    {scan.destination || scan.payee || scan.payload}
                  </div>
                </div>
                
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '4px' }}>
                  <Badge variant="outline" style={{ fontSize: '0.7rem' }}>{scan.type || 'UNKNOWN'}</Badge>
                  <span style={{ fontSize: '0.75rem', color: 'var(--color-brand)', display: 'flex', alignItems: 'center', gap: '4px' }}>
                    View Analysis <ExternalLink size={12} />
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
};

export default RecentSecurityActivity;
