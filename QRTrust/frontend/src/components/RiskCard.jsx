/* eslint-disable react-refresh/only-export-components */
import React from 'react';
import { Card } from './ui';
import { getRiskProps } from './result/SecurityComponents';

export const RiskCard = ({ riskLevel, children }) => {
  const { colorCss, glowColor } = getRiskProps(riskLevel);
  return (
    <Card variant="glass" glowColor={glowColor} style={{ padding: 'var(--space-8)', width: '100%', maxWidth: '700px', borderTop: `4px solid ${colorCss}`, zIndex: 10 }}>
      {children}
    </Card>
  );
};

export default RiskCard;
