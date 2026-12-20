import React from 'react';
import { ResultShell, PayloadCard, RecommendationPanel } from './ResultComponents';
import { RiskIndicator, EvidenceList, ActionPolicy } from './SecurityComponents';
import RiskCard from '../RiskCard';

import { useToast } from '../../context/ToastContext';

export const WifiResult = ({ result, onReport }) => {
  const { addToast } = useToast();
  
  const handleCopyPassword = () => {
    // Extract password from WIFI:T:WPA;S:MyNetwork;P:MyPassword;;
    const match = result.payload.match(/P:(.*?);/);
    const pwd = match ? match[1] : '';
    if (pwd) {
      navigator.clipboard.writeText(pwd).then(() => {
        addToast({ type: 'success', message: 'Wi-Fi Password copied to clipboard!' });
      });
    } else {
      addToast({ type: 'error', message: 'No password found in this Wi-Fi QR code.' });
    }
  };

  return (
    <ResultShell analyzing={false} riskLevel={result.riskLevel} type="WIFI">
      <RiskCard riskLevel={result.riskLevel}>
        <RiskIndicator riskLevel={result.riskLevel} />
        
        <PayloadCard payload={result.payload} label="WI-FI CONFIGURATION" />
        
        <p style={{ fontSize: '1rem', marginBottom: 'var(--space-6)', color: 'var(--color-text-primary)', lineHeight: 1.6 }}>{result.explanation}</p>
        
        <EvidenceList evidence={result.evidence} riskLevel={result.riskLevel} />
        <RecommendationPanel recommendation={result.recommendation} riskLevel={result.riskLevel} />
        
        <ActionPolicy riskLevel={result.riskLevel} handleOpenPayload={handleCopyPassword} safeActionText="Copy Password (Not Guaranteed Safe)" onReport={onReport} />
      </RiskCard>
    </ResultShell>
  );
};
