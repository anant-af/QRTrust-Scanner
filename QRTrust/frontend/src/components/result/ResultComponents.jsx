/* eslint-disable react-refresh/only-export-components */
import React from 'react';
import { Badge } from '../ui';
import { TrustLensScene, SecurityCore, ScanBeam } from '../3d';
import { setSceneState } from '../../context/sceneStore';

export { 
  getRiskProps, RiskIndicator, SecurityBadge, EvidenceList, 
  ContextMismatchCard, ActionPolicy, RedirectTimeline, UPIPayeeCard 
} from './SecurityComponents';
export { RiskCard } from '../RiskCard';
export { DestinationCard } from '../DestinationCard';
export { AnalysisTimeline } from '../LoadingAnalysis';
import { AnalysisTimeline } from '../LoadingAnalysis';

export const ResultShell = ({ analyzing, progressStage, riskLevel, type, children }) => {
  React.useEffect(() => {
    if (analyzing) {
      setSceneState({
        cameraPosition: [0, -1, 7],
        parallaxEnabled: true,
        showGrid: true,
        showParticles: true,
        gridColor: '#3B82F6',
        particleColor: '#8B5CF6',
        coreStatus: 'analyzing',
        corePosition: [0, 0, 0],
        coreScale: 1.8,
        showBeam: true,
        beamActive: true,
        beamStatus: 'analyzing',
        beamRadius: 3.5,
        beamSpeed: 2,
        showDataLayer: false
      });
    } else {
      const { colorHex } = getRiskProps(riskLevel);
      setSceneState({
        cameraPosition: [0, 0, 8],
        parallaxEnabled: true,
        showGrid: true,
        showParticles: true,
        gridColor: colorHex,
        particleColor: colorHex,
        coreStatus: riskLevel ? riskLevel.toLowerCase() : 'analyzing',
        corePosition: [0, 2, 0],
        coreScale: 1.5,
        showBeam: false,
        showDataLayer: false
      });
    }
  }, [analyzing, riskLevel]);

  if (analyzing) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: '70vh', position: 'relative', overflow: 'hidden' }}>
        {/* 3D Background is handled globally by Global3DScene via sceneStore */}
        
        <AnalysisTimeline currentStage={progressStage} />
        
        <div style={{ position: 'absolute', bottom: '5%', zIndex: 10, textAlign: 'center', pointerEvents: 'none' }}>
          <h2 className="heading-cyber" style={{ color: 'var(--color-brand)', margin: 0, letterSpacing: '0.1em' }}>INTELLIGENCE UPLINK</h2>
          <p style={{ color: 'var(--color-text-secondary)', fontFamily: 'var(--font-mono)', fontSize: '0.875rem', marginTop: 'var(--space-2)' }}>Synchronizing global threat intelligence...</p>
        </div>
      </div>
    );
  }

  const { colorHex } = getRiskProps(riskLevel);

  return (
    <div style={{ display: 'flex', justifyContent: 'center', marginTop: 'var(--space-8)', flexDirection: 'column', alignItems: 'center', position: 'relative' }}>
      {/* 3D Background is handled globally by Global3DScene via sceneStore */}
      
      <div style={{ width: '100%', height: '180px', pointerEvents: 'none' }} />
      
      {children}
    </div>
  );
};

import { getRiskProps } from './SecurityComponents';

export const PayloadCard = ({ payload, label = "CAPTURED PAYLOAD" }) => (
  <div style={{ background: 'var(--color-bg-base)', padding: 'var(--space-4)', borderRadius: 'var(--radius-md)', marginBottom: 'var(--space-6)', border: '1px solid var(--color-border-subtle)', fontFamily: 'var(--font-mono)' }}>
    <span style={{ color: 'var(--color-text-secondary)', fontSize: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{label}:</span>
    <div style={{ wordBreak: 'break-all', marginTop: 'var(--space-2)', fontSize: '1rem', color: 'var(--color-text-primary)' }}>
      {payload}
    </div>
  </div>
);



export const RecommendationPanel = ({ recommendation, riskLevel }) => {
  if (!recommendation) return null;
  const { colorCss } = getRiskProps(riskLevel);
  return (
    <div style={{ marginBottom: 'var(--space-8)', padding: 'var(--space-4)', background: 'var(--color-bg-base)', borderLeft: `4px solid ${colorCss}`, borderRadius: '0 var(--radius-sm) var(--radius-sm) 0' }}>
      <h4 style={{ color: 'var(--color-text-tertiary)', textTransform: 'uppercase', fontSize: '0.75rem', letterSpacing: '0.05em', marginBottom: 'var(--space-2)' }}>Recommendation</h4>
      <p style={{ color: 'var(--color-text-primary)', margin: 0 }}>{recommendation}</p>
    </div>
  );
};

export const SecuritySignals = ({ signals }) => {
  if (!signals || signals.length === 0) return null;
  return (
    <div style={{ marginBottom: 'var(--space-6)' }}>
      <h4 style={{ color: 'var(--color-text-tertiary)', textTransform: 'uppercase', fontSize: '0.75rem', letterSpacing: '0.05em', marginBottom: 'var(--space-3)' }}>Security Signals</h4>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-2)' }}>
        {signals.map((sig, i) => (
          <Badge key={i} variant={sig.status === 'Checked' || sig.status === 'Present' ? 'brand' : sig.status.includes('Flagged') ? 'danger' : 'outline'}>
            {sig.name}: {sig.status}
          </Badge>
        ))}
      </div>
    </div>
  );
};

