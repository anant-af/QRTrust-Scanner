import React from 'react';
import { ResultShell, PayloadCard, RecommendationPanel, SecuritySignals } from './ResultComponents';
import { RiskIndicator, EvidenceList, ActionPolicy, RedirectTimeline, ContextMismatchCard } from './SecurityComponents';
import RiskCard from '../RiskCard';
import DestinationCard from '../DestinationCard';
import { FileText, Server } from 'lucide-react';

export const UrlResult = ({ result, handleOpenPayload, onReport }) => {
  const { 
    riskLevel, recommendation, payload, finalUrl, finalDomain, redirectChain, 
    evidence, signals, explanation, contextMismatch 
  } = result;

  const isHttps = finalUrl?.startsWith('https://') || payload.startsWith('https://');

  return (
    <ResultShell analyzing={false} riskLevel={riskLevel} type="URL">
      <RiskCard riskLevel={riskLevel}>
        
        {/* 1. Risk Summary */}
        <RiskIndicator riskLevel={riskLevel} />
        
        {/* 2. Recommendation */}
        <RecommendationPanel recommendation={recommendation} riskLevel={riskLevel} />

        {/* 3. Original Payload */}
        <PayloadCard payload={payload} label="ORIGINAL URL" />

        {/* 4. Final Destination */}
        <DestinationCard finalUrl={finalUrl} finalDomain={finalDomain} isHttps={isHttps} />

        {/* 5. Redirect Chain */}
        <RedirectTimeline redirectChain={redirectChain} riskLevel={riskLevel} />

        {/* 6. Threat/Reputation Evidence */}
        <EvidenceList evidence={evidence} riskLevel={riskLevel} />

        {/* 7. Context Comparison */}
        {contextMismatch && <ContextMismatchCard expected={contextMismatch.expected} actual={contextMismatch.actual} />}
        <SecuritySignals signals={signals} />

        {/* 8. Human Explanation */}
        <div style={{ marginBottom: 'var(--space-6)' }}>
          <h4 style={{ fontSize: '0.75rem', textTransform: 'uppercase', color: 'var(--color-text-secondary)', marginBottom: 'var(--space-2)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <FileText size={16} /> Analysis Explanation
          </h4>
          <p style={{ fontSize: '1rem', color: 'var(--color-text-primary)', lineHeight: 1.6 }}>
            {explanation}
          </p>
        </div>

        {/* 9. Technical Details */}
        <div style={{ marginBottom: 'var(--space-8)' }}>
           <h4 style={{ fontSize: '0.75rem', textTransform: 'uppercase', color: 'var(--color-text-secondary)', marginBottom: 'var(--space-2)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <Server size={16} /> Technical Details
          </h4>
          <div style={{ background: 'var(--color-bg-base)', borderRadius: 'var(--radius-md)', padding: 'var(--space-4)', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-4)' }}>
            <div>
              <div style={{ fontSize: '0.75rem', color: 'var(--color-text-secondary)' }}>Protocol</div>
              <div style={{ fontSize: '0.875rem', fontWeight: 600 }}>{isHttps ? 'HTTPS (Port 443)' : 'HTTP (Port 80)'}</div>
            </div>
            <div>
              <div style={{ fontSize: '0.75rem', color: 'var(--color-text-secondary)' }}>Verification Status</div>
              <div style={{ fontSize: '0.875rem', fontWeight: 600, color: riskLevel === 'UNKNOWN' ? 'var(--color-warning)' : 'inherit' }}>
                {riskLevel === 'UNKNOWN' ? 'Verification could not be completed' : 'Analysis Complete'}
              </div>
            </div>
          </div>
        </div>

        {/* 10. Action Policy */}
        <ActionPolicy 
           riskLevel={riskLevel} 
           handleOpenPayload={handleOpenPayload} 
           safeActionText={riskLevel === 'UNKNOWN' ? 'Open at your own risk' : 'Open Link (Not Guaranteed Safe)'} 
           onReport={onReport}
        />
      </RiskCard>
    </ResultShell>
  );
};
