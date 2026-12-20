import React from 'react';
import { ResultShell, PayloadCard, RecommendationPanel } from './ResultComponents';
import { RiskIndicator, EvidenceList, ActionPolicy } from './SecurityComponents';
import RiskCard from '../RiskCard';

import { useToast } from '../../context/ToastContext';

export const TextResult = ({ result, onReport }) => {
  const { addToast } = useToast();
  
  const handleCopyText = () => {
    navigator.clipboard.writeText(result.payload).then(() => {
      addToast({ type: 'success', message: 'Text copied to clipboard!' });
    });
  };

  return (
    <ResultShell analyzing={false} riskLevel={result.riskLevel} type="TEXT">
      <RiskCard riskLevel={result.riskLevel}>
        <RiskIndicator riskLevel={result.riskLevel} />
        
        <PayloadCard payload={result.payload} label="PLAIN TEXT CONTENT" />
        
        <p style={{ fontSize: '1rem', marginBottom: 'var(--space-6)', color: 'var(--color-text-primary)', lineHeight: 1.6 }}>{result.explanation}</p>
        
        <EvidenceList evidence={result.evidence} riskLevel={result.riskLevel} />
        <RecommendationPanel recommendation={result.recommendation} riskLevel={result.riskLevel} />
        
        <ActionPolicy riskLevel={result.riskLevel} handleOpenPayload={handleCopyText} safeActionText="Copy Text (Not Guaranteed Safe)" onReport={onReport} />
      </RiskCard>
    </ResultShell>
  );
};
