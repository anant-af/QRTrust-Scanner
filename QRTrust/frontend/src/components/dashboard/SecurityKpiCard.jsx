import React from 'react';
import { Card } from '../ui';
import { TrendingUp, TrendingDown, Minus } from 'lucide-react';

const SecurityKpiCard = ({ title, value, subtitle, trend, trendLabel, icon: Icon, iconColor, children }) => {
  return (
    <Card variant="glass" style={{ 
      padding: 'var(--space-6)', 
      display: 'flex', 
      flexDirection: 'column',
      height: '100%',
      position: 'relative',
      overflow: 'hidden'
    }}>
      {/* Background Icon Glow */}
      <div style={{
        position: 'absolute',
        top: '-10px',
        right: '-10px',
        opacity: 0.05,
        transform: 'scale(2.5)',
        pointerEvents: 'none'
      }}>
        {Icon && <Icon size={64} color={iconColor} />}
      </div>

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 'var(--space-4)', position: 'relative', zIndex: 2 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
          <div style={{ 
            width: '32px', 
            height: '32px', 
            borderRadius: 'var(--radius-sm)', 
            background: `rgba(${iconColor === 'var(--color-brand)' ? '59, 130, 246' : iconColor === 'var(--color-danger)' ? '239, 68, 68' : iconColor === 'var(--color-safe)' ? '16, 185, 129' : '100, 116, 139'}, 0.1)`, 
            display: 'flex', 
            justifyContent: 'center', 
            alignItems: 'center',
            color: iconColor
          }}>
            {Icon && <Icon size={16} />}
          </div>
          <h3 style={{ fontSize: '0.875rem', fontWeight: 600, color: 'var(--color-text-secondary)', margin: 0, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            {title}
          </h3>
        </div>
      </div>

      <div style={{ position: 'relative', zIndex: 2, flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
        <div style={{ fontSize: '2.5rem', fontWeight: 700, fontFamily: 'var(--font-mono)', lineHeight: 1, marginBottom: 'var(--space-2)' }}>
          {value}
        </div>
        
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: 'auto' }}>
          <span style={{ fontSize: '0.875rem', color: 'var(--color-text-tertiary)' }}>
            {subtitle}
          </span>
          
          {trend !== undefined && (
            <div style={{ 
              display: 'flex', 
              alignItems: 'center', 
              gap: '4px',
              fontSize: '0.75rem', 
              fontWeight: 600,
              color: trend > 0 ? (title.includes('Risk') ? 'var(--color-danger)' : 'var(--color-safe)') : trend < 0 ? (title.includes('Risk') ? 'var(--color-safe)' : 'var(--color-danger)') : 'var(--color-text-tertiary)'
            }}>
              {trend > 0 ? <TrendingUp size={14} /> : trend < 0 ? <TrendingDown size={14} /> : <Minus size={14} />}
              {Math.abs(trend)}% {trendLabel}
            </div>
          )}
        </div>
        
        {children && (
          <div style={{ marginTop: 'var(--space-4)' }}>
            {children}
          </div>
        )}
      </div>
    </Card>
  );
};

export default SecurityKpiCard;
