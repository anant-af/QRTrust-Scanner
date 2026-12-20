import React from 'react';
import { ResultShell, PayloadCard, RecommendationPanel, SecuritySignals } from './ResultComponents';
import { RiskIndicator, EvidenceList, ActionPolicy, UPIPayeeCard, ContextMismatchCard } from './SecurityComponents';
import RiskCard from '../RiskCard';


export const UpiResult = ({ result, handleOpenPayload, onReport }) => {
  return (
    <ResultShell analyzing={false} riskLevel={result.riskLevel} type="UPI">
      <RiskCard riskLevel={result.riskLevel}>
        <RiskIndicator riskLevel={result.riskLevel} />
        
        <UPIPayeeCard paymentData={result.paymentData} />


        <PayloadCard payload={result.payload} />
        <p style={{ fontSize: '1rem', marginBottom: 'var(--space-6)', color: 'var(--color-text-primary)', lineHeight: 1.6 }}>{result.explanation}</p>
        
        {result.contextMismatch && <ContextMismatchCard expected={result.contextMismatch.expected} actual={result.contextMismatch.actual} />}
        <SecuritySignals signals={result.signals} />
        <EvidenceList evidence={result.evidence} riskLevel={result.riskLevel} />
        <RecommendationPanel recommendation={result.recommendation} riskLevel={result.riskLevel} />
        
        <ActionPolicy riskLevel={result.riskLevel} handleOpenPayload={handleOpenPayload} safeActionText="Open Payment App (Not Guaranteed Safe)" onReport={onReport} />
      </RiskCard>
    </ResultShell>
  );
};
