import React, { useState, useEffect } from 'react';
import { Database, Clock, ArrowRight, Search, Filter } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { Card, Badge, Button, Input } from '../components/ui';
import { historyService } from '../services/historyService';
import { TrustLensScene } from '../components/3d/TrustLensScene';
import { setSceneState } from '../context/sceneStore';

const RiskBar = ({ label, count, color, total }) => {
  const percentage = total > 0 ? (count / total) * 100 : 0;
  return (
    <div style={{ marginBottom: 'var(--space-2)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', fontFamily: 'var(--font-mono)', marginBottom: 'var(--space-1)', color: 'var(--color-text-secondary)' }}>
        <span>{label}</span>
        <span>{count}</span>
      </div>
      <div style={{ width: '100%', height: '4px', background: 'var(--color-bg-surface-hover)', borderRadius: '2px', overflow: 'hidden' }}>
        <div style={{ width: `${percentage}%`, height: '100%', background: color, transition: 'width 1s ease-out' }}></div>
      </div>
    </div>
  );
};

const HistoryTimeline = ({ history, onInspect }) => {
  return (
    <div style={{ position: 'relative', paddingLeft: 'var(--space-6)', marginTop: 'var(--space-8)' }}>
      {/* Vertical line connecting nodes */}
      <div style={{ position: 'absolute', left: '0', top: '0', bottom: '0', width: '2px', background: 'var(--color-border-subtle)', marginLeft: '11px' }}></div>
      
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-6)' }}>
        {history.map((record) => {
          const isDanger = record.riskLevel === 'CRITICAL' || record.riskLevel === 'HIGH' || record.riskLevel === 'DANGER';
          const isWarning = record.riskLevel === 'WARNING' || record.riskLevel === 'LOW';
          const color = isDanger ? 'var(--color-danger)' : isWarning ? 'var(--color-warning)' : 'var(--color-safe)';
          const glowColor = isDanger ? 'var(--color-danger-glow)' : isWarning ? 'var(--color-warning-glow)' : 'var(--color-safe-glow)';

          return (
            <div key={record.id} style={{ position: 'relative', perspective: '1000px' }}>
              {/* Timeline Node */}
              <div style={{ 
                position: 'absolute', 
                left: '-24px', 
                top: '20px',
                width: '12px', 
                height: '12px', 
                borderRadius: '50%', 
                background: color, 
                boxShadow: `0 0 10px ${color}`,
                border: '2px solid var(--color-bg-base)',
                zIndex: 2
              }}></div>
              
              <Card variant="glass" glowColor={glowColor} style={{ 
                padding: 'var(--space-5)', 
                display: 'grid', 
                gridTemplateColumns: '1fr auto',
                gap: 'var(--space-4)',
                alignItems: 'center',
                transition: 'all 0.3s ease',
                transformStyle: 'preserve-3d',
                transform: 'translateZ(0)',
                cursor: 'pointer'
              }}
              className="hover-lift"
              onClick={() => onInspect(record.payload)}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') onInspect(record.payload); }}
              aria-label={`Inspect ${record.riskLevel} record for ${record.type}`}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', marginBottom: 'var(--space-2)' }}>
                    <Badge variant={isDanger ? 'danger' : isWarning ? 'warning' : 'safe'}>{record.riskLevel}</Badge>
                    <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.8rem', fontFamily: 'var(--font-mono)', display: 'flex', alignItems: 'center', gap: '4px' }}>
                      <Clock size={12} aria-hidden="true" /> {new Date(record.date).toLocaleString()}
                    </span>
                    <Badge variant="outline">{record.type}</Badge>
                  </div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.9rem', color: 'var(--color-text-primary)', wordBreak: 'break-all' }}>
                    {record.payload}
                  </div>
                  {record.destination && (
                    <div style={{ color: 'var(--color-text-secondary)', fontSize: '0.85rem', marginTop: 'var(--space-2)' }}>
                      Dest: {record.destination}
                    </div>
                  )}
                </div>
                <div>
                  <Button variant="secondary" size="sm" onClick={(e) => { e.stopPropagation(); onInspect(record.payload); }} aria-label={`Inspect details`}>
                    Inspect <ArrowRight size={14} style={{ marginLeft: 4 }} aria-hidden="true" />
                  </Button>
                </div>
              </Card>
            </div>
          );
        })}
      </div>
    </div>
  );
};

const History = () => {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(true);
  const [history, setHistory] = useState([]);
  const [stats, setStats] = useState(null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('ALL');

  const fetchHistory = React.useCallback(async (searchQuery = query) => {
    setLoading(true);
    try {
      const result = await historyService.getUserHistory({ query: searchQuery, riskLevel: filter });
      setHistory(result.data);
      if (!stats) setStats(result.distribution); // Keep global stats static for empty searches
    } catch (error) {
      console.error('Failed to load history', error);
    } finally {
      setLoading(false);
    }
  }, [filter, query, stats]);

  useEffect(() => {
    fetchHistory();
    setSceneState({
      cameraPosition: [0, 0, 5],
      parallaxEnabled: true,
      showGrid: true,
      showParticles: true,
      gridColor: '#3B82F6',
      particleColor: '#60A5FA',
      coreStatus: null,
      showBeam: false,
      showDataLayer: false
    });
  }, [fetchHistory]);

  const handleSearch = (e) => {
    e.preventDefault();
    fetchHistory(query);
  };

  return (
    <div style={{ padding: '0 var(--space-4)', maxWidth: '1200px', margin: '0 auto' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 'var(--space-8)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
          <Database size={32} color="var(--color-brand)" aria-hidden="true" />
          <h2 className="heading-cyber" style={{ margin: 0, fontSize: '1.8rem' }}>Scan Intelligence History</h2>
        </div>
      </div>
      
      <div className="history-layout" style={{ display: 'grid', gridTemplateColumns: '1fr 300px', gap: 'var(--space-6)', alignItems: 'start' }}>
        {/* Main Content: Search and Timeline */}
        <div>
          <Card variant="glass" style={{ padding: 'var(--space-4)', marginBottom: 'var(--space-6)', display: 'flex', gap: 'var(--space-4)' }}>
            <form onSubmit={handleSearch} style={{ display: 'flex', gap: 'var(--space-4)', flex: 1 }}>
              <div style={{ position: 'relative', flex: 1 }}>
                <Search size={18} style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: 'var(--color-text-secondary)' }} />
                <Input 
                  placeholder="Search domains, IPs, or content..." 
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  style={{ paddingLeft: '40px' }}
                />
              </div>
              <Button type="submit">Search</Button>
            </form>
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
              <Filter size={18} color="var(--color-text-secondary)" />
              <select 
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                style={{
                  background: 'var(--color-bg-surface)',
                  border: '1px solid var(--color-border-subtle)',
                  color: 'var(--color-text-primary)',
                  padding: 'var(--space-2)',
                  borderRadius: 'var(--radius-md)',
                  outline: 'none',
                  fontFamily: 'var(--font-mono)'
                }}
              >
                <option value="ALL">ALL RISK LEVELS</option>
                <option value="CRITICAL">CRITICAL ONLY</option>
                <option value="HIGH">HIGH ONLY</option>
                <option value="WARNING">WARNING ONLY</option>
                <option value="LOW">LOW ONLY</option>
                <option value="SAFE">SAFE ONLY</option>
              </select>
            </div>
          </Card>

          {loading ? (
            <div style={{ textAlign: 'center', padding: 'var(--space-8)' }}>
              <div className="spinner"></div>
              <p style={{ color: 'var(--color-text-secondary)', marginTop: 'var(--space-4)' }}>Retrieving scan history...</p>
            </div>
          ) : history.length === 0 ? (
            <Card variant="glass" style={{ textAlign: 'center', padding: 'var(--space-10)' }}>
              <Database size={48} color="var(--color-text-muted)" style={{ marginBottom: 'var(--space-4)' }} />
              <h3>No Scan Records Found</h3>
              <p style={{ color: 'var(--color-text-secondary)', marginBottom: 'var(--space-6)' }}>{query || filter !== 'ALL' ? 'No records match your criteria.' : 'You have not scanned any QR codes yet.'}</p>
              <Button onClick={() => navigate('/scanner')}>Scan a QR Code</Button>
            </Card>
          ) : (
            <HistoryTimeline history={history} onInspect={(payload) => navigate('/analysis', { state: { payload } })} />
          )}
        </div>
        
        {/* Sidebar: Analytics */}
        <div style={{ position: 'sticky', top: '100px' }}>
          <Card variant="glass" glowColor="var(--color-brand-glow)" style={{ padding: 'var(--space-5)' }}>
            <h3 style={{ margin: '0 0 var(--space-4) 0', fontSize: '1rem', color: 'var(--color-text-primary)' }}>Risk Distribution</h3>
            {stats && (
              <div>
                <RiskBar label="SAFE" count={stats.SAFE} total={stats.SAFE + stats.LOW + stats.WARNING + stats.HIGH + stats.CRITICAL} color="var(--color-safe)" />
                <RiskBar label="LOW" count={stats.LOW} total={stats.SAFE + stats.LOW + stats.WARNING + stats.HIGH + stats.CRITICAL} color="var(--color-warning)" />
                <RiskBar label="WARNING" count={stats.WARNING} total={stats.SAFE + stats.LOW + stats.WARNING + stats.HIGH + stats.CRITICAL} color="var(--color-warning)" />
                <RiskBar label="HIGH" count={stats.HIGH} total={stats.SAFE + stats.LOW + stats.WARNING + stats.HIGH + stats.CRITICAL} color="var(--color-danger)" />
                <RiskBar label="CRITICAL" count={stats.CRITICAL} total={stats.SAFE + stats.LOW + stats.WARNING + stats.HIGH + stats.CRITICAL} color="var(--color-danger)" />
              </div>
            )}
            
            <div style={{ marginTop: 'var(--space-6)', height: '150px', position: 'relative', borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
               <TrustLensScene cameraPosition={[0, 0, 5]}>
                 <mesh>
                   <boxGeometry args={[2, 2, 2]} />
                   <meshBasicMaterial color="#1a202c" wireframe={true} />
                 </mesh>
               </TrustLensScene>
               <div style={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', pointerEvents: 'none' }}>
                 <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', color: 'var(--color-text-secondary)', background: 'rgba(0,0,0,0.5)', padding: '2px 6px' }}>SPATIAL OVERVIEW</span>
               </div>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
};

export default History;
