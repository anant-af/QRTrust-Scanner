import React from 'react';
import { ResultShell, PayloadCard, RecommendationPanel } from './ResultComponents';
import { RiskIndicator, EvidenceList, ActionPolicy } from './SecurityComponents';
import RiskCard from '../RiskCard';


export const UnknownResult = ({ result, handleOpenPayload, onReport }) => {
  return (
    <ResultShell analyzing={false} riskLevel={result.riskLevel} type="UNKNOWN">
      <RiskCard riskLevel={result.riskLevel}>
        <RiskIndicator riskLevel={result.riskLevel} />
        
        <PayloadCard payload={result.payload} label="UNRECOGNIZED PAYLOAD" />
        
        <p style={{ fontSize: '1rem', marginBottom: 'var(--space-6)', color: 'var(--color-text-primary)', lineHeight: 1.6 }}>{result.explanation}</p>
        
        <EvidenceList evidence={result.evidence} riskLevel={result.riskLevel} />
        <RecommendationPanel recommendation={result.recommendation} riskLevel={result.riskLevel} />
        
        <div style={{ padding: 'var(--space-4)', background: 'rgba(245, 158, 11, 0.1)', border: '1px solid var(--color-warning)', borderRadius: 'var(--radius-md)', marginBottom: 'var(--space-6)', display: 'flex', gap: 'var(--space-3)' }}>
          <div style={{ color: 'var(--color-warning)' }}>⚠️</div>
          <div style={{ color: 'var(--color-text-primary)', fontSize: '0.875rem', lineHeight: 1.5 }}>
            <strong>Action Required:</strong> This payload could not be categorized. It is recommended that you DO NOT execute it. If you believe this is malicious, please report it.
          </div>
        </div>

        <ActionPolicy riskLevel={result.riskLevel} onReport={onReport} />
      </RiskCard>
    </ResultShell>
  );
};
