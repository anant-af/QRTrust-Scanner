import React from 'react';

export const AnalysisTimeline = ({ currentStage }) => {
  const steps = [
    { step: 1, label: 'QR Decoded' },
    { step: 2, label: 'Payload Classified' },
    { step: 3, label: 'Content Inspected' },
    { step: 4, label: 'Reputation Checked' },
    { step: 5, label: 'Context Evaluated' },
    { step: 6, label: 'Risk Calculated' },
    { step: 7, label: 'Evidence Assembled' },
    { step: 8, label: 'Recommendation Prepared' },
  ];

  const currentStepNum = currentStage ? currentStage.step : 0;
  
  return (
    <div style={{
      position: 'absolute',
      inset: 0,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      perspective: '1200px',
      pointerEvents: 'none',
      zIndex: 10
    }}>
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(2, 1fr)',
        gap: 'var(--space-4)',
        width: '100%',
        maxWidth: '800px',
        transform: 'rotateX(25deg) translateY(-20px)',
        transformStyle: 'preserve-3d'
      }}>
        {steps.map(s => {
          const isPast = s.step < currentStepNum;
          const isCurrent = s.step === currentStepNum;
          
          let borderColor = 'var(--color-border-subtle)';
          let bgColor = 'rgba(10, 11, 14, 0.4)';
          let textColor = 'var(--color-text-tertiary)';
          let transform = 'translateZ(0)';
          let boxShadow = 'none';

          if (isCurrent) {
            borderColor = 'var(--color-brand)';
            bgColor = 'rgba(59, 130, 246, 0.15)';
            textColor = 'var(--color-brand)';
            transform = 'translateZ(50px) scale(1.05)';
            boxShadow = '0 0 30px var(--color-brand-glow)';
          } else if (isPast) {
            borderColor = 'var(--color-safe)';
            textColor = 'var(--color-safe)';
            transform = 'translateZ(15px)';
            boxShadow = '0 0 10px var(--color-safe-glow)';
          }

          return (
            <div key={s.step} style={{
              background: bgColor,
              border: `1px solid ${borderColor}`,
              borderRadius: 'var(--radius-md)',
              padding: 'var(--space-4)',
              backdropFilter: 'blur(8px)',
              transition: 'all 0.6s cubic-bezier(0.175, 0.885, 0.32, 1.275)',
              transform,
              boxShadow,
              display: 'flex',
              alignItems: 'center',
              gap: 'var(--space-3)'
            }}>
              <div style={{
                width: '12px', height: '12px', borderRadius: '50%',
                backgroundColor: isCurrent ? 'var(--color-brand)' : isPast ? 'var(--color-safe)' : 'var(--color-bg-surface)',
                boxShadow: isCurrent ? '0 0 12px var(--color-brand)' : isPast ? '0 0 8px var(--color-safe)' : 'none'
              }} />
              <span style={{ color: textColor, fontFamily: 'var(--font-mono)', fontSize: '0.875rem', textTransform: 'uppercase', letterSpacing: '0.05em', fontWeight: isCurrent ? 600 : 400 }}>
                {isCurrent && currentStage?.label ? currentStage.label : s.label}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export const LoadingAnalysis = AnalysisTimeline;

export default LoadingAnalysis;
