import React from 'react';
import { Card } from '../ui';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { Activity } from 'lucide-react';

const ScanActivityChart = ({ data, isLoading }) => {
  // If no data, render empty state
  if (!isLoading && (!data || data.length === 0)) {
    return (
      <Card variant="glass" style={{ padding: 'var(--space-6)', height: '400px', display: 'flex', flexDirection: 'column' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-6)' }}>
          <h2 style={{ fontSize: '1.25rem', margin: 0, display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <Activity size={20} color="var(--color-brand)" />
            Scan Activity
          </h2>
        </div>
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'center', alignItems: 'center', color: 'var(--color-text-tertiary)' }}>
          <Activity size={48} style={{ opacity: 0.2, marginBottom: 'var(--space-4)' }} />
          <p>No scanning activity recorded yet.</p>
        </div>
      </Card>
    );
  }

  const CustomTooltip = ({ active, payload, label }) => {
    if (active && payload && payload.length) {
      return (
        <div style={{
          background: 'rgba(18, 24, 34, 0.95)',
          border: '1px solid var(--color-border-strong)',
          borderRadius: 'var(--radius-md)',
          padding: 'var(--space-3)',
          boxShadow: 'var(--shadow-lg)',
          backdropFilter: 'var(--blur-glass)'
        }}>
          <p style={{ margin: '0 0 8px 0', color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>{label}</p>
          {payload.map((entry, index) => (
            <div key={index} style={{ display: 'flex', alignItems: 'center', gap: '8px', margin: '4px 0' }}>
              <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: entry.color }} />
              <span style={{ color: 'var(--color-text-primary)', fontWeight: 600 }}>{entry.value}</span>
              <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.875rem' }}>{entry.name}</span>
            </div>
          ))}
        </div>
      );
    }
    return null;
  };

  return (
    <Card variant="glass" style={{ padding: 'var(--space-6)', height: '400px', display: 'flex', flexDirection: 'column' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-6)' }}>
        <div>
          <h2 style={{ fontSize: '1.25rem', margin: 0, display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: '4px' }}>
            <Activity size={20} color="var(--color-brand)" />
            Scan Activity
          </h2>
          <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.875rem' }}>Volume and risk over time</span>
        </div>
        
        {/* Chart Controls (Visual) */}
        <div style={{ display: 'flex', gap: 'var(--space-2)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem', color: 'var(--color-text-secondary)' }}>
            <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: 'var(--color-brand)' }} />
            Total Scans
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem', color: 'var(--color-text-secondary)', marginLeft: 'var(--space-3)' }}>
            <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: 'var(--color-danger)' }} />
            High Risk
          </div>
        </div>
      </div>

      <div style={{ flex: 1, minHeight: 0 }}>
        {isLoading ? (
          <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100%' }}>
            <div className="spinner" style={{ width: '30px', height: '30px', borderTopColor: 'var(--color-brand)' }}></div>
          </div>
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="colorTotal" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="var(--color-brand)" stopOpacity={0.3}/>
                  <stop offset="95%" stopColor="var(--color-brand)" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="colorRisk" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="var(--color-danger)" stopOpacity={0.3}/>
                  <stop offset="95%" stopColor="var(--color-danger)" stopOpacity={0}/>
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-subtle)" vertical={false} />
              <XAxis dataKey="name" stroke="var(--color-text-tertiary)" fontSize={12} tickLine={false} axisLine={false} dy={10} />
              <YAxis stroke="var(--color-text-tertiary)" fontSize={12} tickLine={false} axisLine={false} dx={-10} />
              <Tooltip content={<CustomTooltip />} />
              <Area type="monotone" dataKey="total" name="Total Scans" stroke="var(--color-brand)" strokeWidth={2} fillOpacity={1} fill="url(#colorTotal)" />
              <Area type="monotone" dataKey="risk" name="High Risk" stroke="var(--color-danger)" strokeWidth={2} fillOpacity={1} fill="url(#colorRisk)" />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </Card>
  );
};

export default ScanActivityChart;
