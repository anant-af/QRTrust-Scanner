import React from 'react';
import { Card } from '../ui';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip } from 'recharts';
import { ShieldAlert, ShieldCheck, AlertTriangle, AlertOctagon, HelpCircle } from 'lucide-react';

const COLORS = {
  SAFE: 'var(--color-safe)',
  LOW: 'var(--color-safe)',
  MEDIUM: 'var(--color-warning)',
  HIGH: 'var(--color-danger)',
  CRITICAL: 'var(--color-danger)',
  UNKNOWN: 'var(--color-unknown)'
};

const ICONS = {
  SAFE: ShieldCheck,
  LOW: ShieldCheck,
  MEDIUM: AlertTriangle,
  HIGH: AlertOctagon,
  CRITICAL: AlertOctagon,
  UNKNOWN: HelpCircle
};

const LABELS = {
  SAFE: 'Safe',
  LOW: 'Low Risk',
  MEDIUM: 'Medium Risk',
  HIGH: 'High Risk',
  CRITICAL: 'Critical',
  UNKNOWN: 'Unknown'
};

const RiskDistribution = ({ distribution, total, isLoading }) => {
  if (!isLoading && (!distribution || total === 0)) {
    return (
      <Card variant="glass" style={{ padding: 'var(--space-6)', height: '400px', display: 'flex', flexDirection: 'column' }}>
        <h2 style={{ fontSize: '1.25rem', margin: '0 0 var(--space-6) 0' }}>Risk Distribution</h2>
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'center', alignItems: 'center', color: 'var(--color-text-tertiary)' }}>
          <ShieldAlert size={48} style={{ opacity: 0.2, marginBottom: 'var(--space-4)' }} />
          <p>No risk data available.</p>
        </div>
      </Card>
    );
  }

  // Transform backend distribution object into Recharts format
  // Example distribution: { SAFE: 10, LOW: 5, WARNING: 2, HIGH: 1, CRITICAL: 0 }
  // Note: Backend uses 'WARNING' instead of 'MEDIUM', so we map it.
  const chartData = [];
  const rows = [];
  
  if (distribution) {
    const keys = ['SAFE', 'LOW', 'WARNING', 'HIGH', 'CRITICAL', 'UNKNOWN'];
    keys.forEach(key => {
      const count = distribution[key] || 0;
      if (count > 0) {
        const displayKey = key === 'WARNING' ? 'MEDIUM' : key;
        chartData.push({
          name: LABELS[displayKey],
          value: count,
          color: COLORS[displayKey],
          rawKey: displayKey
        });
        
        rows.push({
          key: displayKey,
          label: LABELS[displayKey],
          count,
          percentage: ((count / total) * 100).toFixed(1),
          color: COLORS[displayKey],
          Icon: ICONS[displayKey]
        });
      }
    });
  }

  const CustomTooltip = ({ active, payload }) => {
    if (active && payload && payload.length) {
      const data = payload[0].payload;
      return (
        <div style={{
          background: 'rgba(18, 24, 34, 0.95)',
          border: '1px solid var(--color-border-strong)',
          borderRadius: 'var(--radius-sm)',
          padding: 'var(--space-2) var(--space-3)',
          boxShadow: 'var(--shadow-md)',
          display: 'flex',
          alignItems: 'center',
          gap: 'var(--space-2)'
        }}>
          <div style={{ width: '10px', height: '10px', borderRadius: '50%', background: data.color }} />
          <span style={{ color: 'var(--color-text-primary)', fontWeight: 500, fontSize: '0.875rem' }}>{data.name}:</span>
          <span style={{ color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>{data.value}</span>
        </div>
      );
    }
    return null;
  };

  return (
    <Card variant="glass" style={{ padding: 'var(--space-6)', height: '400px', display: 'flex', flexDirection: 'column' }}>
      <h2 style={{ fontSize: '1.25rem', margin: '0 0 var(--space-2) 0' }}>Risk Distribution</h2>
      
      {isLoading ? (
        <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', flex: 1 }}>
          <div className="spinner" style={{ width: '30px', height: '30px', borderTopColor: 'var(--color-brand)' }}></div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
          <div style={{ height: '180px', position: 'relative' }}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={chartData}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={80}
                  paddingAngle={2}
                  dataKey="value"
                  stroke="none"
                >
                  {chartData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip content={<CustomTooltip />} />
              </PieChart>
            </ResponsiveContainer>
            
            {/* Center Label */}
            <div style={{
              position: 'absolute',
              top: 0, left: 0, right: 0, bottom: 0,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'center',
              alignItems: 'center',
              pointerEvents: 'none'
            }}>
              <span style={{ fontSize: '1.5rem', fontWeight: 700, fontFamily: 'var(--font-mono)', lineHeight: 1, color: 'var(--color-text-primary)' }}>
                {total}
              </span>
              <span style={{ fontSize: '0.75rem', color: 'var(--color-text-tertiary)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                Scans
              </span>
            </div>
          </div>

          <div style={{ flex: 1, overflowY: 'auto', paddingRight: 'var(--space-2)', marginTop: 'var(--space-2)' }}>
            {rows.map((row) => {
              const Icon = row.Icon;
              return (
                <div key={row.key} style={{ 
                  display: 'flex', 
                  alignItems: 'center', 
                  padding: 'var(--space-2) 0',
                  borderBottom: '1px solid var(--color-border-subtle)'
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', flex: 1 }}>
                    <div style={{ 
                      width: '8px', 
                      height: '8px', 
                      borderRadius: '50%', 
                      background: row.color,
                      boxShadow: `0 0 8px ${row.color}`
                    }} />
                    <Icon size={14} color={row.color} />
                    <span style={{ fontSize: '0.875rem', color: 'var(--color-text-secondary)', fontWeight: 500 }}>{row.label}</span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-4)' }}>
                    <span style={{ fontSize: '0.875rem', fontFamily: 'var(--font-mono)', color: 'var(--color-text-primary)', fontWeight: 600 }}>
                      {row.count}
                    </span>
                    <span style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--color-text-tertiary)', width: '36px', textAlign: 'right' }}>
                      {row.percentage}%
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </Card>
  );
};

export default RiskDistribution;
