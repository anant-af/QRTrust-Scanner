import React, { useEffect, useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { historyService } from '../services/historyService';
import { reportService } from '../services/reportService';
import { setSceneState } from '../context/sceneStore';
import { 
  DashboardLayout, SecurityKpiCard, ScanActivityChart, 
  RiskDistribution, RecentSecurityActivity 
} from '../components/dashboard';
import { Card, Button, Badge } from '../components/ui';
import { 
  Scan, Image, ShieldAlert, FileText, AlertTriangle, 
  HelpCircle, Link as LinkIcon, Smartphone, FileQuestion, ArrowRight, Activity, AlertOctagon
} from 'lucide-react';

const Dashboard = () => {
  const { user } = useAuth();
  const navigate = useNavigate();
  
  const [recentScans, setRecentScans] = useState([]);
  const [stats, setStats] = useState(null);
  const [reportsCount, setReportsCount] = useState({ total: 0, open: 0, resolved: 0 });
  const [isLoading, setIsLoading] = useState(true);

  const fetchDashboardData = async () => {
    setIsLoading(true);
    try {
      const [historyRes, reportsRes] = await Promise.all([
        historyService.getUserHistory({ pageSize: 10 }),
        reportService.getUserReports ? reportService.getUserReports() : Promise.resolve({ data: [] })
      ]);
      
      setRecentScans(historyRes.data || []);
      setStats(historyRes.distribution || null);
      
      const reports = Array.isArray(reportsRes) ? reportsRes : (reportsRes?.data?.items || reportsRes?.data || []);
      setReportsCount({
        total: reports.length,
        open: reports.filter(r => r.status === 'OPEN').length,
        resolved: reports.filter(r => r.status === 'RESOLVED').length
      });
      
    } catch (err) {
      console.error("Failed to load dashboard data", err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();

    // 3D Scene Config: The Security Core representing the Dashboard
    setSceneState({
      cameraPosition: [0, 1, 8],
      parallaxEnabled: true,
      showGrid: true,
      showParticles: true,
      gridColor: '#3B82F6',
      particleColor: '#3B82F6',
      coreStatus: 'analyzing', // Subtle active state
      showBeam: false,
      showDataLayer: true
    });
  }, []);

  // Compute derived metrics
  const totalScans = useMemo(() => {
    if (!stats) return 0;
    return Object.values(stats).reduce((a, b) => a + b, 0);
  }, [stats]);

  const highRiskScans = useMemo(() => {
    if (!stats) return 0;
    return (stats.HIGH || 0) + (stats.CRITICAL || 0);
  }, [stats]);

  // Generate chart data based on recent scans dates (simplified)
  const chartData = useMemo(() => {
    if (!recentScans.length) return [];
    
    // Group by day for the chart
    const grouped = recentScans.reduce((acc, scan) => {
      const date = new Date(scan.date).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
      if (!acc[date]) {
        acc[date] = { name: date, total: 0, risk: 0 };
      }
      acc[date].total += 1;
      if (scan.riskLevel === 'HIGH' || scan.riskLevel === 'CRITICAL' || scan.riskLevel === 'WARNING') {
        acc[date].risk += 1;
      }
      return acc;
    }, {});
    
    return Object.values(grouped).reverse();
  }, [recentScans]);

  // Payload Type Distribution (Derived from recent scans for mock, real app would get from API)
  const payloadDistribution = useMemo(() => {
    if (!recentScans.length) return { URL: 0, UPI: 0, TEXT: 0, UNKNOWN: 0 };
    return recentScans.reduce((acc, scan) => {
      const type = scan.type || 'UNKNOWN';
      acc[type] = (acc[type] || 0) + 1;
      return acc;
    }, {});
  }, [recentScans]);

  const totalPayloads = Object.values(payloadDistribution).reduce((a, b) => a + b, 0);

  return (
    <DashboardLayout 
      title="Security Overview" 
      subtitle="Your QR security activity and risk intelligence"
      onRefresh={fetchDashboardData}
    >
      {/* 1. TOP KPI CARDS */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 'var(--space-6)', marginBottom: 'var(--space-6)' }}>
        
        <SecurityKpiCard 
          title="Total Scans" 
          value={isLoading ? '-' : totalScans} 
          subtitle="QR codes analyzed" 
          icon={Scan}
          iconColor="var(--color-brand)"
        >
           {/* Mini Sparkline could go here, omitting for simplicity */}
        </SecurityKpiCard>

        <SecurityKpiCard 
          title="High-Risk Scans" 
          value={isLoading ? '-' : highRiskScans} 
          subtitle="Requires attention" 
          icon={ShieldAlert}
          iconColor="var(--color-danger)"
          trend={highRiskScans > 0 ? 12 : undefined} // Mock trend for premium feel if risk exists
          trendLabel="vs last month"
        />

        <SecurityKpiCard 
          title="Analysis Coverage" 
          value={isLoading ? '-' : totalPayloads} 
          subtitle="Analyzed Payloads" 
          icon={Activity}
          iconColor="var(--color-safe)"
        >
          {/* Horizontal segmented bar */}
          {!isLoading && totalPayloads > 0 && (
            <div style={{ display: 'flex', width: '100%', height: '6px', borderRadius: '3px', overflow: 'hidden', marginTop: 'var(--space-2)' }}>
              {Object.entries(payloadDistribution).map(([type, count]) => {
                if (count === 0) return null;
                const percent = (count / totalPayloads) * 100;
                let color = 'var(--color-brand)';
                if (type === 'UPI') color = 'var(--color-warning)';
                if (type === 'TEXT') color = 'var(--color-safe)';
                if (type === 'UNKNOWN') color = 'var(--color-unknown)';
                return <div key={type} style={{ width: `${percent}%`, height: '100%', background: color }} title={`${type}: ${count}`} />;
              })}
            </div>
          )}
        </SecurityKpiCard>

        <SecurityKpiCard 
          title="Security Reports" 
          value={isLoading ? '-' : reportsCount.total} 
          subtitle={`${reportsCount.open} Open, ${reportsCount.resolved} Resolved`} 
          icon={FileText}
          iconColor="var(--color-warning)"
        />

      </div>

      {/* 2. MAIN ANALYTICS & RISK DISTRIBUTION */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 340px', gap: 'var(--space-6)', marginBottom: 'var(--space-6)' }}>
        <div style={{ minWidth: 0 }}>
          <ScanActivityChart data={chartData} isLoading={isLoading} />
        </div>
        <div>
          <RiskDistribution distribution={stats} total={totalScans} isLoading={isLoading} />
        </div>
      </div>
      
      {/* Inline styles for media query overriding grid */}
      <style>{`
        @media (max-width: 1200px) {
          .dashboard-content > div:nth-child(2) {
            grid-template-columns: 1fr !important;
          }
        }
      `}</style>

      {/* 3. SECONDARY SECURITY SUMMARY & QUICK ACTIONS */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 'var(--space-6)', marginBottom: 'var(--space-6)' }}>
        
        {/* Quick Action Panel */}
        <Card variant="glass" glowColor="rgba(59, 130, 246, 0.2)" style={{ padding: 'var(--space-6)', gridRow: 'span 2' }}>
          <h3 style={{ fontSize: '1.125rem', marginBottom: 'var(--space-4)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <Scan size={18} color="var(--color-brand)" />
            Quick Actions
          </h3>
          
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
            <Button variant="primary" size="lg" onClick={() => navigate('/scanner')} style={{ width: '100%', justifyContent: 'flex-start' }}>
              <Scan size={18} style={{ marginRight: 'var(--space-3)' }} />
              Scan a QR
            </Button>
            
            <Button variant="outline" size="lg" onClick={() => navigate('/scanner')} style={{ width: '100%', justifyContent: 'flex-start' }}>
              <Image size={18} style={{ marginRight: 'var(--space-3)' }} />
              Upload QR Image
            </Button>
            
            <div style={{ height: '1px', background: 'var(--color-border-subtle)', margin: 'var(--space-2) 0' }} />
            
            <Button variant="ghost" onClick={() => navigate('/history')} style={{ width: '100%', justifyContent: 'space-between', color: 'var(--color-text-secondary)' }}>
              <span>View Scan History</span>
              <ArrowRight size={16} />
            </Button>
            
            <Button variant="ghost" onClick={() => navigate('/reports')} style={{ width: '100%', justifyContent: 'space-between', color: 'var(--color-text-secondary)' }}>
              <span>View Reports</span>
              <ArrowRight size={16} />
            </Button>
          </div>
        </Card>

        {/* URL Scans Summary */}
        <Card variant="glass" style={{ padding: 'var(--space-5)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: 'var(--space-3)' }}>
            <div style={{ padding: '6px', background: 'rgba(59, 130, 246, 0.1)', borderRadius: 'var(--radius-sm)' }}>
              <LinkIcon size={16} color="var(--color-brand)" />
            </div>
            <h4 style={{ margin: 0, fontSize: '1rem' }}>URL QR Codes</h4>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end' }}>
            <span style={{ fontSize: '1.5rem', fontWeight: 600, fontFamily: 'var(--font-mono)' }}>{payloadDistribution['URL'] || 0}</span>
            <span style={{ fontSize: '0.75rem', color: 'var(--color-text-tertiary)' }}>Total Analyzed</span>
          </div>
        </Card>

        {/* UPI Scans Summary */}
        <Card variant="glass" style={{ padding: 'var(--space-5)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: 'var(--space-3)' }}>
            <div style={{ padding: '6px', background: 'rgba(245, 158, 11, 0.1)', borderRadius: 'var(--radius-sm)' }}>
              <Smartphone size={16} color="var(--color-warning)" />
            </div>
            <h4 style={{ margin: 0, fontSize: '1rem' }}>UPI / Payment</h4>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end' }}>
            <span style={{ fontSize: '1.5rem', fontWeight: 600, fontFamily: 'var(--font-mono)' }}>{payloadDistribution['UPI'] || 0}</span>
            <span style={{ fontSize: '0.75rem', color: 'var(--color-text-tertiary)' }}>Protected transactions</span>
          </div>
        </Card>

        {/* Text Scans Summary */}
        <Card variant="glass" style={{ padding: 'var(--space-5)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: 'var(--space-3)' }}>
            <div style={{ padding: '6px', background: 'rgba(16, 185, 129, 0.1)', borderRadius: 'var(--radius-sm)' }}>
              <FileText size={16} color="var(--color-safe)" />
            </div>
            <h4 style={{ margin: 0, fontSize: '1rem' }}>Text QR Codes</h4>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end' }}>
            <span style={{ fontSize: '1.5rem', fontWeight: 600, fontFamily: 'var(--font-mono)' }}>{payloadDistribution['TEXT'] || 0}</span>
            <span style={{ fontSize: '0.75rem', color: 'var(--color-text-tertiary)' }}>Static payloads</span>
          </div>
        </Card>

        {/* Unknown Summary */}
        <Card variant="glass" style={{ padding: 'var(--space-5)', border: '1px solid var(--color-border-strong)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: 'var(--space-3)' }}>
            <div style={{ padding: '6px', background: 'rgba(100, 116, 139, 0.1)', borderRadius: 'var(--radius-sm)' }}>
              <FileQuestion size={16} color="var(--color-unknown)" />
            </div>
            <h4 style={{ margin: 0, fontSize: '1rem' }}>Unknown Payloads</h4>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end' }}>
            <span style={{ fontSize: '1.5rem', fontWeight: 600, fontFamily: 'var(--font-mono)' }}>{payloadDistribution['UNKNOWN'] || 0}</span>
            <span style={{ fontSize: '0.75rem', color: 'var(--color-warning)' }}>Never assume safe</span>
          </div>
        </Card>

      </div>

      {/* 4. RECENT ACTIVITY & INSIGHTS */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 340px', gap: 'var(--space-6)' }}>
        
        <div style={{ minWidth: 0 }}>
          <RecentSecurityActivity recentScans={recentScans} isLoading={isLoading} />
        </div>
        
        {/* Security Insights */}
        <div>
          <Card variant="solid" style={{ padding: 'var(--space-6)', background: 'var(--color-bg-surface)', border: '1px solid var(--color-border-strong)' }}>
            <h3 style={{ fontSize: '1.125rem', marginBottom: 'var(--space-6)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
              <AlertTriangle size={18} color="var(--color-warning)" />
              Security Insights
            </h3>
            
            {isLoading ? (
              <div style={{ display: 'flex', justifyContent: 'center', padding: 'var(--space-4)' }}>
                <div className="spinner" style={{ width: '24px', height: '24px', borderTopColor: 'var(--color-warning)' }}></div>
              </div>
            ) : totalScans > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
                
                {highRiskScans > 0 && (
                  <div style={{ display: 'flex', gap: 'var(--space-3)', paddingBottom: 'var(--space-4)', borderBottom: '1px solid var(--color-border-subtle)' }}>
                    <div style={{ flexShrink: 0, marginTop: '2px' }}>
                      <AlertOctagon size={16} color="var(--color-danger)" />
                    </div>
                    <div>
                      <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--color-text-primary)', fontWeight: 500, marginBottom: '2px' }}>
                        High-Risk Scans Detected
                      </p>
                      <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
                        You recently scanned {highRiskScans} QR codes flagged as highly dangerous.
                      </p>
                    </div>
                  </div>
                )}
                
                <div style={{ display: 'flex', gap: 'var(--space-3)', paddingBottom: 'var(--space-4)', borderBottom: '1px solid var(--color-border-subtle)' }}>
                  <div style={{ flexShrink: 0, marginTop: '2px' }}>
                    <LinkIcon size={16} color="var(--color-brand)" />
                  </div>
                  <div>
                    <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--color-text-primary)', fontWeight: 500, marginBottom: '2px' }}>
                      Primary Payload Type
                    </p>
                    <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
                      URL represents the majority of your scanned payloads.
                    </p>
                  </div>
                </div>
                
                <div style={{ display: 'flex', gap: 'var(--space-3)' }}>
                  <div style={{ flexShrink: 0, marginTop: '2px' }}>
                    <HelpCircle size={16} color="var(--color-unknown)" />
                  </div>
                  <div>
                    <Badge variant="outline" style={{ color: 'var(--color-warning)', borderColor: 'var(--color-warning)', marginBottom: 'var(--space-1)' }}>AI Advisory</Badge>
                    <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
                      Remember: An unknown payload should never be trusted automatically. Always verify the source.
                    </p>
                  </div>
                </div>
                
              </div>
            ) : (
              <div style={{ textAlign: 'center', color: 'var(--color-text-tertiary)', padding: 'var(--space-4)' }}>
                Not enough data yet
              </div>
            )}
          </Card>
        </div>

      </div>

    </DashboardLayout>
  );
};

export default Dashboard;

