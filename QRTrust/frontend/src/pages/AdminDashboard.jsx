import React, { useState, useEffect } from 'react';
import { ShieldCheck, AlertOctagon, Activity, Users, ShieldAlert, FileWarning } from 'lucide-react';
import { Card, Badge, Button } from '../components/ui';
import { adminService } from '../services/adminService';
import { TrustLensScene } from '../components/3d/TrustLensScene';
import { setSceneState } from '../context/sceneStore';
import { useNavigate } from 'react-router-dom';

const StatCard = ({ icon: Icon, title, value, color }) => {
  const glowColor = color === 'var(--color-safe)' ? 'var(--color-safe-glow)' : 
                    color === 'var(--color-danger)' ? 'var(--color-danger-glow)' : 
                    color === 'var(--color-brand)' ? 'var(--color-brand-glow)' : 
                    color === 'var(--color-warning)' ? 'var(--color-warning-glow)' : 'transparent';
                    
  return (
    <Card variant="glass" glowColor={glowColor} style={{ padding: 'var(--space-6)', display: 'flex', alignItems: 'center', gap: 'var(--space-6)', borderLeft: `4px solid ${color}` }}>
      <div style={{ padding: 'var(--space-4)', borderRadius: 'var(--radius-md)', backgroundColor: 'var(--color-bg-surface-hover)' }}>
        <Icon size={32} color={color} />
      </div>
      <div>
        <h3 style={{ margin: 0, fontSize: '2rem', color: 'var(--color-text-primary)' }}>{value !== undefined ? value.toLocaleString() : '---'}</h3>
        <p style={{ margin: 'var(--space-1) 0 0 0', color: 'var(--color-text-secondary)', textTransform: 'uppercase', fontSize: '0.85rem', letterSpacing: '0.05em' }}>{title}</p>
      </div>
    </Card>
  );
};

const TrendBar = ({ label, count, maxCount, color = 'var(--color-danger)' }) => {
  const percentage = maxCount > 0 ? (count / maxCount) * 100 : 0;
  return (
    <div style={{ marginBottom: 'var(--space-3)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.875rem', fontFamily: 'var(--font-mono)', marginBottom: 'var(--space-1)', color: 'var(--color-text-secondary)' }}>
        <span>{label}</span>
        <span style={{ color }}>{count.toLocaleString()}</span>
      </div>
      <div style={{ width: '100%', height: '6px', background: 'var(--color-bg-surface-hover)', borderRadius: '3px', overflow: 'hidden' }}>
        <div style={{ width: `${percentage}%`, height: '100%', background: color, boxShadow: `0 0 8px ${color}` }}></div>
      </div>
    </div>
  );
};

const DistributionCircle = ({ items }) => {
  if (!items || items.length === 0) return null;
  // A simple representation instead of an actual pie chart for now
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
      {items.map((item, i) => (
        <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
          <div style={{ width: '12px', height: '12px', borderRadius: '50%', backgroundColor: ['#10B981', '#F59E0B', '#EF4444', '#8B5CF6'][i % 4] }}></div>
          <div style={{ flex: 1, display: 'flex', justifyContent: 'space-between', fontSize: '0.875rem' }}>
            <span style={{ color: 'var(--color-text-primary)' }}>{item.label}</span>
            <span style={{ color: 'var(--color-text-secondary)', fontFamily: 'var(--font-mono)' }}>{item.value}%</span>
          </div>
        </div>
      ))}
    </div>
  );
};

const AdminDashboard = () => {
  const navigate = useNavigate();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const result = await adminService.getDashboardStats();
        setData(result);
      } catch (err) {
        setError('Failed to load dashboard data.');
        console.error(err);
      } finally {
        setLoading(false);
      }
    };
    fetchData();

    setSceneState({
      cameraPosition: [0, 0, 10],
      parallaxEnabled: true,
      showGrid: true,
      showParticles: true,
      gridColor: '#10B981', // green grid for admin
      particleColor: '#10B981',
      coreStatus: null,
      showBeam: false,
      showDataLayer: true // Optional: a special data layer for admin? Let's just set false
    });
  }, []);

  if (loading) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: '60vh' }}>
        <div className="spinner"></div>
        <p style={{ color: 'var(--color-text-secondary)', marginTop: 'var(--space-4)' }}>Establishing secure connection to SOC...</p>
      </div>
    );
  }

  if (error) {
    return (
      <div style={{ padding: '0 var(--space-4)', textAlign: 'center' }}>
        <ShieldAlert size={48} color="var(--color-danger)" style={{ marginBottom: 'var(--space-4)' }} />
        <h3 style={{ color: 'var(--color-danger)' }}>Connection Interrupted</h3>
        <p style={{ color: 'var(--color-text-secondary)' }}>{error}</p>
      </div>
    );
  }

  const { kpis, systemHealth, recentThreats, threatTrends, riskDistribution, qrTypeDistribution } = data;
  const maxTrend = Math.max(...(threatTrends?.map(t => t.count) || [0]));

  return (
    <div style={{ padding: '0 var(--space-4)', maxWidth: '1400px', margin: '0 auto' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: 'var(--space-8)' }}>
        <div>
          <h2 className="heading-cyber" style={{ margin: 0 }}>Security Operations Center</h2>
          <p style={{ color: 'var(--color-text-secondary)', margin: 'var(--space-2) 0 0 0' }}>Real-time Global Intelligence Overview</p>
        </div>
        <div style={{ display: 'flex', gap: 'var(--space-4)' }}>
          <Button variant="outline" onClick={() => navigate('/admin/threats')}>
            Manage Threats
          </Button>
          <Button variant="primary" onClick={() => navigate('/admin/reports')}>
            Investigate Reports
          </Button>
        </div>
      </div>
      
      {/* KPI Row */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 'var(--space-6)', marginBottom: 'var(--space-8)' }}>
        <StatCard icon={Activity} title="Total Scans" value={kpis?.totalScans} color="var(--color-brand)" />
        <StatCard icon={ShieldCheck} title="Safe Payloads" value={kpis?.safePayloads} color="var(--color-safe)" />
        <StatCard icon={AlertOctagon} title="High-Risk Scans" value={kpis?.threatsPrevented} color="var(--color-danger)" />
        <StatCard icon={FileWarning} title="Pending Reports" value={kpis?.pendingReports} color="var(--color-warning)" />
        <StatCard icon={Users} title="Active Users" value={kpis?.activeAgents} color="var(--color-text-muted)" />
      </div>
      
      <div className="admin-layout" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-6)', marginBottom: 'var(--space-6)' }}>
        {/* Spatial Analytics (3D Threat Cluster) */}
        <Card variant="glass" style={{ padding: 0, height: '400px', position: 'relative', overflow: 'hidden' }}>
          <div style={{ position: 'absolute', top: 'var(--space-4)', left: 'var(--space-4)', zIndex: 10 }}>
            <h3 style={{ margin: 0, color: 'var(--color-text-primary)' }}>Global Threat Clusters</h3>
            <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--color-text-secondary)', fontFamily: 'var(--font-mono)' }}>LIVE SPATIAL MAPPING</p>
          </div>
          <TrustLensScene cameraPosition={[0, 4, 8]}>
            {/* Simple mock of threat clusters in space */}
            <mesh position={[-2, 0, 0]}>
              <sphereGeometry args={[1, 16, 16]} />
              <meshBasicMaterial color="#EF4444" wireframe={true} />
            </mesh>
            <mesh position={[2, 1, -2]}>
              <sphereGeometry args={[0.8, 16, 16]} />
              <meshBasicMaterial color="#F59E0B" wireframe={true} />
            </mesh>
            <mesh position={[0, -1, 2]}>
              <sphereGeometry args={[1.2, 16, 16]} />
              <meshBasicMaterial color="#10B981" wireframe={true} />
            </mesh>
          </TrustLensScene>
        </Card>

        {/* Threat Trends & System Health */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-6)' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-6)' }}>
            <Card variant="glass" style={{ padding: 'var(--space-6)', flex: 1 }}>
              <h3 style={{ margin: '0 0 var(--space-6) 0', color: 'var(--color-text-primary)', fontSize: '1.2rem' }}>Risk Distribution</h3>
              <DistributionCircle items={riskDistribution} />
            </Card>
            <Card variant="glass" style={{ padding: 'var(--space-6)', flex: 1 }}>
              <h3 style={{ margin: '0 0 var(--space-6) 0', color: 'var(--color-text-primary)', fontSize: '1.2rem' }}>Payload Types</h3>
              <DistributionCircle items={qrTypeDistribution} />
            </Card>
          </div>

          <Card variant="glass" style={{ padding: 'var(--space-6)', flex: 1 }}>
            <h3 style={{ margin: '0 0 var(--space-6) 0', color: 'var(--color-text-primary)' }}>Threat Trend Analysis</h3>
            {threatTrends?.length > 0 ? (
              threatTrends.map((trend, i) => (
                <TrendBar key={i} label={trend.label} count={trend.count} maxCount={maxTrend} />
              ))
            ) : (
              <p style={{ color: 'var(--color-text-secondary)' }}>No active threat trends detected.</p>
            )}
          </Card>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 300px', gap: 'var(--space-6)' }}>
        {/* Recent Threat Vectors Table */}
        <Card variant="glass" style={{ padding: 'var(--space-6)' }}>
          <h3 style={{ marginBottom: 'var(--space-6)', color: 'var(--color-text-primary)' }}>Active Threat Vectors</h3>
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid var(--color-border-strong)' }}>
                  <th style={{ padding: 'var(--space-4) 0', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Target Payload</th>
                  <th style={{ padding: 'var(--space-4) 0', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Threat Type</th>
                  <th style={{ padding: 'var(--space-4) 0', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Risk Level</th>
                  <th style={{ padding: 'var(--space-4) 0', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Action Taken</th>
                </tr>
              </thead>
              <tbody>
                {recentThreats?.length > 0 ? (
                  recentThreats.map((threat, i) => (
                    <tr key={i} className="table-row-hover" style={{ borderBottom: '1px solid var(--color-border-subtle)', transition: 'background var(--transition-fast)' }}>
                      <td style={{ padding: 'var(--space-4) 0', fontFamily: 'var(--font-mono)', fontSize: '0.875rem', color: 'var(--color-text-primary)', maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{threat.payload}</td>
                      <td style={{ padding: 'var(--space-4) 0', color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>{threat.type}</td>
                      <td style={{ padding: 'var(--space-4) 0' }}>
                        <Badge variant={threat.riskLevel === 'CRITICAL' || threat.riskLevel === 'HIGH' ? 'danger' : 'warning'}>{threat.riskLevel}</Badge>
                      </td>
                      <td style={{ padding: 'var(--space-4) 0' }}>
                        <span style={{ fontSize: '0.875rem', color: threat.action === 'BLOCKED' ? 'var(--color-safe)' : 'var(--color-warning)' }}>{threat.action}</span>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan="4" style={{ padding: 'var(--space-6) 0', textAlign: 'center', color: 'var(--color-text-secondary)' }}>No active threats logged.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>

        {/* System Health */}
        <Card variant="glass" style={{ padding: 'var(--space-6)', display: 'flex', flexDirection: 'column' }}>
          <h3 style={{ margin: '0 0 var(--space-6) 0', color: 'var(--color-brand)' }}>Service Health</h3>
          <ul style={{ listStyleType: 'none', padding: 0, display: 'grid', gap: 'var(--space-4)', margin: '0 0 var(--space-6) 0', flex: 1 }}>
            {systemHealth?.map((sys, i) => {
              const isHealthy = sys.status === 'HEALTHY';
              const isWarning = sys.status === 'DEGRADED';
              const isUnknown = sys.status === 'UNKNOWN';
              const color = isHealthy ? 'var(--color-safe)' : isWarning ? 'var(--color-warning)' : isUnknown ? 'var(--color-text-muted)' : 'var(--color-danger)';
              const glow = isHealthy ? 'var(--color-safe-glow)' : isWarning ? 'var(--color-warning-glow)' : isUnknown ? 'transparent' : 'var(--color-danger-glow)';
              const width = isHealthy ? '100%' : isWarning ? '75%' : isUnknown ? '0%' : '30%';
              
              return (
                <li key={i}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 'var(--space-2)' }}>
                    <span style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>{sys.service}</span>
                    <span style={{ color, fontWeight: 'bold', fontSize: '0.875rem' }}>{sys.status}</span>
                  </div>
                  <div style={{ width: '100%', height: '4px', background: 'var(--color-bg-surface-hover)', borderRadius: '2px', overflow: 'hidden' }}>
                    <div style={{ width, height: '100%', background: color, boxShadow: `0 0 8px ${glow}` }}></div>
                  </div>
                </li>
              );
            })}
          </ul>
          <Button variant="outline" onClick={() => navigate('/admin/health')} style={{ width: '100%' }}>
            View Detailed Telemetry
          </Button>
        </Card>
      </div>
    </div>
  );
};

export default AdminDashboard;
