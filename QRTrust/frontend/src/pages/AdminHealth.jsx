import React, { useState, useEffect, useCallback } from 'react';
import { adminService } from '../services/adminService';
import { Activity, Server, AlertCircle, Clock, RefreshCw, AlertTriangle } from 'lucide-react';
import { Card, Badge, Button } from '../components/ui';
import { useNavigate } from 'react-router-dom';

const getStatusColor = (status) => {
  switch (status) {
    case 'HEALTHY': return 'var(--color-safe)';
    case 'DEGRADED': return 'var(--color-warning)';
    case 'UNAVAILABLE': return 'var(--color-danger)';
    default: return 'var(--color-text-muted)';
  }
};

const AdminHealth = () => {
  const navigate = useNavigate();
  const [healthData, setHealthData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchHealth = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await adminService.getDetailedSystemHealth();
      setHealthData(data);
    } catch (err) {
      console.error(err);
      setError('Failed to fetch system health telemetry.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchHealth();
  }, [fetchHealth]);

  return (
    <div style={{ padding: '0 var(--space-4)', maxWidth: '1200px', margin: '0 auto' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: 'var(--space-8)' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', marginBottom: 'var(--space-2)' }}>
            <Activity size={32} color="var(--color-brand)" />
            <h2 className="heading-cyber" style={{ margin: 0, fontSize: '1.8rem' }}>System Health Monitor</h2>
          </div>
          <p style={{ color: 'var(--color-text-secondary)', margin: 0 }}>Real-time telemetry and service status</p>
        </div>
        <div style={{ display: 'flex', gap: 'var(--space-4)' }}>
          <Button variant="outline" onClick={() => navigate('/admin')}>Dashboard</Button>
          <Button variant="primary" onClick={fetchHealth} disabled={loading} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <RefreshCw size={16} className={loading ? 'spin' : ''} />
            Refresh Telemetry
          </Button>
        </div>
      </div>

      {error && (
        <Card variant="glass" style={{ padding: 'var(--space-6)', marginBottom: 'var(--space-6)', borderLeft: '4px solid var(--color-danger)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
            <AlertCircle color="var(--color-danger)" size={24} />
            <h3 style={{ margin: 0, color: 'var(--color-danger)' }}>Telemetry Error</h3>
          </div>
          <p style={{ margin: 'var(--space-2) 0 0 0', color: 'var(--color-text-secondary)' }}>{error}</p>
        </Card>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
        {loading && healthData.length === 0 ? (
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', padding: 'var(--space-8)' }}>
            <div className="spinner"></div>
            <p style={{ color: 'var(--color-text-secondary)', marginTop: 'var(--space-4)' }}>Establishing diagnostic connection...</p>
          </div>
        ) : (
          healthData.map(node => (
            <Card 
              key={node.id} 
              variant="glass" 
              style={{ 
                padding: 'var(--space-6)', 
                borderLeft: `4px solid ${getStatusColor(node.status)}`,
                display: 'flex',
                flexDirection: 'column',
                gap: 'var(--space-4)'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 'var(--space-4)' }}>
                <div style={{ display: 'flex', gap: 'var(--space-4)', alignItems: 'center' }}>
                  <div style={{ 
                    padding: 'var(--space-3)', 
                    background: 'var(--color-bg-surface-hover)', 
                    borderRadius: 'var(--radius-md)' 
                  }}>
                    <Server size={24} color={getStatusColor(node.status)} />
                  </div>
                  <div>
                    <h3 style={{ margin: '0 0 var(--space-1) 0', color: 'var(--color-text-primary)' }}>{node.service}</h3>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
                      <Badge variant={node.status === 'HEALTHY' ? 'safe' : node.status === 'DEGRADED' ? 'warning' : node.status === 'UNAVAILABLE' ? 'danger' : 'default'}>
                        {node.status}
                      </Badge>
                      <span style={{ fontSize: '0.85rem', color: 'var(--color-text-tertiary)', display: 'flex', alignItems: 'center', gap: 'var(--space-1)', fontFamily: 'var(--font-mono)' }}>
                        <Clock size={12} /> {node.lastChecked ? new Date(node.lastChecked).toLocaleTimeString() : 'N/A'}
                      </span>
                    </div>
                  </div>
                </div>

                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: '0.85rem', color: 'var(--color-text-secondary)', textTransform: 'uppercase', marginBottom: 'var(--space-1)' }}>Latency</div>
                  {node.status === 'UNKNOWN' || node.latency === null ? (
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: '1.2rem', color: 'var(--color-text-muted)' }}>---</span>
                  ) : (
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: '1.2rem', color: parseInt(node.latency) > 500 ? 'var(--color-warning)' : 'var(--color-safe)' }}>
                      {node.latency}
                    </span>
                  )}
                </div>
              </div>

              {(node.error || node.recovery) && (
                <div style={{ 
                  marginTop: 'var(--space-2)', 
                  background: 'var(--color-bg-base)', 
                  padding: 'var(--space-4)', 
                  borderRadius: 'var(--radius-md)',
                  border: `1px solid ${node.status === 'UNAVAILABLE' ? 'var(--color-danger)' : node.status === 'DEGRADED' ? 'var(--color-warning)' : 'var(--color-border-subtle)'}`
                }}>
                  {node.error && (
                    <div style={{ marginBottom: node.recovery ? 'var(--space-4)' : 0 }}>
                      <h4 style={{ margin: '0 0 var(--space-1) 0', fontSize: '0.875rem', color: 'var(--color-danger)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
                        <AlertTriangle size={14} /> Detected Anomaly
                      </h4>
                      <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--color-text-primary)' }}>{node.error}</p>
                    </div>
                  )}
                  {node.recovery && (
                    <div>
                      <h4 style={{ margin: '0 0 var(--space-1) 0', fontSize: '0.875rem', color: 'var(--color-safe)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
                        <RefreshCw size={14} /> Recovery Guidance
                      </h4>
                      <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>{node.recovery}</p>
                    </div>
                  )}
                </div>
              )}
            </Card>
          ))
        )}
      </div>
    </div>
  );
};

export default AdminHealth;
