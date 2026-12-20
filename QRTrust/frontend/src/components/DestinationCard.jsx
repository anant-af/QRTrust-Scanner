import React from 'react';
import { Globe } from 'lucide-react';
import { Badge } from './ui';
import { SecurityBadge } from './result/SecurityComponents';

export const DestinationCard = ({ finalUrl, finalDomain, isHttps }) => {
  if (!finalUrl) return null;
  return (
    <div style={{ marginBottom: 'var(--space-6)' }}>
      <h4 style={{ fontSize: '0.75rem', textTransform: 'uppercase', color: 'var(--color-text-secondary)', marginBottom: 'var(--space-2)' }}>
        Final Destination
      </h4>
      <div style={{ 
        background: 'var(--color-bg-base)', 
        border: '1px solid var(--color-border-strong)', 
        borderRadius: 'var(--radius-md)', 
        padding: 'var(--space-4)', 
        display: 'flex', 
        alignItems: 'center', 
        gap: 'var(--space-3)' 
      }}>
        <Globe size={20} color={isHttps ? 'var(--color-success)' : 'var(--color-danger)'} />
        <div style={{ wordBreak: 'break-all', fontFamily: 'var(--font-mono)', fontSize: '0.875rem', color: 'var(--color-text-primary)' }}>
          {finalUrl}
        </div>
      </div>
      <div style={{ display: 'flex', gap: 'var(--space-2)', marginTop: 'var(--space-2)' }}>
        <SecurityBadge 
          status={isHttps ? 'secure' : 'insecure'} 
          label={isHttps ? 'HTTPS SECURE' : 'HTTP INSECURE'} 
        />
        <Badge variant="outline">
          Domain: {finalDomain}
        </Badge>
      </div>
    </div>
  );
};

export default DestinationCard;
