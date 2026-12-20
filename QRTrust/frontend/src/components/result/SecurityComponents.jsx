/* eslint-disable react-refresh/only-export-components */
import React from 'react';
import { ShieldCheck, ShieldAlert, AlertOctagon, ArrowLeft, Globe, Lock, Unlock, AlertTriangle, Info, ShieldQuestion } from 'lucide-react';
import { Card, Button, Badge } from '../ui';
import { useNavigate } from 'react-router-dom';

export const getRiskProps = (riskLevel) => {
  const level = (riskLevel || 'UNKNOWN').toUpperCase();
  const isSafe = level === 'SAFE' || level === 'LOW' || level === 'NO_KNOWN_INDICATORS';
  const isDanger = level === 'DANGER' || level === 'HIGH' || level === 'CONFIRMED_THREAT' || level === 'CRITICAL';
  const isWarning = level === 'MEDIUM' || level === 'SUSPICIOUS' || level === 'WARNING';
  const isUnknown = level === 'UNKNOWN' || level === 'UNAVAILABLE' || level === 'INVALID';
  
  return {
    isSafe,
    isDanger,
    isWarning,
    isUnknown,
    colorCss: isSafe ? 'var(--color-safe)' : isDanger ? 'var(--color-danger)' : isUnknown ? 'var(--color-text-secondary)' : 'var(--color-warning)',
    colorHex: isSafe ? '#10B981' : isDanger ? '#EF4444' : isUnknown ? '#9CA3AF' : '#F59E0B',
    glowColor: isSafe ? 'var(--color-safe-glow)' : isDanger ? 'var(--color-danger-glow)' : isUnknown ? 'rgba(156, 163, 175, 0.2)' : 'var(--color-warning-glow)',
    variantStr: isSafe ? 'safe' : isDanger ? 'danger' : isUnknown ? 'secondary' : 'warning',
    Icon: isSafe ? ShieldCheck : isDanger ? AlertOctagon : isUnknown ? ShieldQuestion : ShieldAlert
  };
};

export const RiskIndicator = ({ riskLevel }) => {
  const { colorCss, variantStr, Icon } = getRiskProps(riskLevel);
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-4)', marginBottom: 'var(--space-6)' }}>
      <Icon size={40} color={colorCss} />
      <h2 className="heading-cyber" style={{ margin: 0, color: colorCss, background: 'none', WebkitTextFillColor: colorCss }}>
        {riskLevel || 'UNKNOWN'}
      </h2>
      <Badge variant={variantStr} style={{ marginLeft: 'auto' }}>
        {riskLevel === 'UNKNOWN' ? 'CONFIDENCE: LOW' : 'CONFIDENCE: HIGH'}
      </Badge>
    </div>
  );
};

export const SecurityBadge = ({ status, label, icon: CustomIcon }) => {
  let variant = 'outline';
  let IconToUse = Info;
  if (status === 'secure' || status === 'safe') {
    variant = 'success';
    IconToUse = Lock;
  } else if (status === 'insecure' || status === 'danger') {
    variant = 'danger';
    IconToUse = Unlock;
  } else if (status === 'warning') {
    variant = 'warning';
    IconToUse = AlertTriangle;
  }

  const FinalIcon = CustomIcon || IconToUse;

  return (
    <Badge variant={variant}>
      <FinalIcon size={12} style={{ marginRight: '4px' }} />
      {label}
    </Badge>
  );
};

export const EvidenceList = ({ evidence, riskLevel }) => {
  if (!evidence || evidence.length === 0) return null;
  const { colorCss, glowColor } = getRiskProps(riskLevel);
  return (
    <div style={{ marginBottom: 'var(--space-8)' }}>
      <h4 style={{ color: 'var(--color-text-tertiary)', textTransform: 'uppercase', fontSize: '0.75rem', letterSpacing: '0.05em', marginBottom: 'var(--space-3)' }}>Evidence Logs</h4>
      <ul style={{ listStyleType: 'none', padding: 0, display: 'grid', gap: 'var(--space-2)' }}>
        {evidence.map((ev, i) => {
          // If evidence is an object { message, details }, handle it
          const message = typeof ev === 'object' ? ev.message : ev;
          const details = typeof ev === 'object' ? ev.details : null;
          
          return (
            <li key={i} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)', background: 'var(--color-bg-surface)', border: '1px solid var(--color-border-subtle)', padding: 'var(--space-3) var(--space-4)', borderRadius: 'var(--radius-sm)', fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
              <div style={{ display: 'flex', gap: 'var(--space-3)', alignItems: 'center' }}>
                <span style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: colorCss, boxShadow: `0 0 8px ${glowColor}`, flexShrink: 0 }}></span>
                <span>{message}</span>
              </div>
              {details && (
                <details style={{ marginLeft: 'var(--space-5)', marginTop: 'var(--space-1)', cursor: 'pointer' }}>
                  <summary style={{ fontSize: '0.75rem', color: 'var(--color-text-tertiary)' }}>Technical Metadata</summary>
                  <div style={{ marginTop: 'var(--space-2)', padding: 'var(--space-2)', background: 'var(--color-bg-base)', borderRadius: 'var(--radius-sm)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', overflowX: 'auto' }}>
                    {typeof details === 'string' ? details : JSON.stringify(details, null, 2)}
                  </div>
                </details>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
};

export const ContextMismatchCard = ({ expected, actual }) => {
  if (!expected && !actual) return null;
  return (
    <div style={{ marginBottom: 'var(--space-6)', background: 'var(--color-bg-surface)', borderRadius: 'var(--radius-md)', padding: 'var(--space-4)', border: '1px dashed var(--color-warning)' }}>
      <h4 style={{ color: 'var(--color-warning)', textTransform: 'uppercase', fontSize: '0.75rem', letterSpacing: '0.05em', marginBottom: 'var(--space-3)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
        <AlertTriangle size={16} /> Context Mismatch Detected
      </h4>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 'var(--space-4)' }}>
        <div>
          <div style={{ fontSize: '0.75rem', color: 'var(--color-text-tertiary)', textTransform: 'uppercase' }}>Expected Context</div>
          <div style={{ color: 'var(--color-safe)', fontSize: '0.875rem', marginTop: 'var(--space-1)', fontWeight: 600 }}>{expected || 'N/A'}</div>
        </div>
        <div>
          <div style={{ fontSize: '0.75rem', color: 'var(--color-text-tertiary)', textTransform: 'uppercase' }}>Actual Context</div>
          <div style={{ color: 'var(--color-danger)', fontSize: '0.875rem', marginTop: 'var(--space-1)', fontWeight: 600 }}>{actual || 'N/A'}</div>
        </div>
      </div>
    </div>
  );
};

export const ActionPolicy = ({ riskLevel, handleOpenPayload, safeActionText, onReport }) => {
  const navigate = useNavigate();
  const { isSafe, isDanger, isUnknown } = getRiskProps(riskLevel);

  return (
    <div style={{ display: 'flex', gap: 'var(--space-4)', borderTop: '1px solid var(--color-border-strong)', paddingTop: 'var(--space-6)', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap' }}>
      <Button variant="ghost" onClick={() => navigate('/scanner')}>
        <ArrowLeft size={16} /> RE-SCAN
      </Button>
      <div style={{ display: 'flex', gap: 'var(--space-4)', flexWrap: 'wrap' }}>
        <Button variant="secondary" onClick={() => navigate('/history')}>SAVE TO HISTORY</Button>
        {onReport && (
          <Button variant="secondary" onClick={onReport}>REPORT THREAT</Button>
        )}
        {isDanger ? (
          <Button variant="danger" onClick={() => navigate('/scanner')} style={{ fontWeight: 'bold' }}>
            BLOCK / STOP PAYLOAD
          </Button>
        ) : (
          handleOpenPayload && (
            <Button variant={isSafe ? "primary" : "warning"} onClick={handleOpenPayload}>
              {isSafe ? (safeActionText || "ALLOW / CONTINUE") : isUnknown ? "PROCEED WITH CAUTION (UNKNOWN)" : "ALLOW (RISK ACCEPTED)"}
            </Button>
          )
        )}
      </div>
    </div>
  );
};

export const RedirectTimeline = ({ redirectChain, riskLevel }) => {
  if (!redirectChain || redirectChain.length === 0) return null;
  const { isSafe } = getRiskProps(riskLevel);
  
  return (
    <div style={{ marginBottom: 'var(--space-6)' }}>
      <h4 style={{ fontSize: '0.75rem', textTransform: 'uppercase', color: 'var(--color-text-secondary)', marginBottom: 'var(--space-2)' }}>
        Redirect Chain ({redirectChain.length - 1} hops)
      </h4>
      <Card variant="glass" style={{ padding: 'var(--space-4)', display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
        {redirectChain.map((url, index) => (
          <div key={index} style={{ display: 'flex', alignItems: 'flex-start', gap: 'var(--space-3)' }}>
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', minWidth: '24px' }}>
              <div style={{ 
                width: '24px', height: '24px', borderRadius: '50%', 
                background: index === 0 ? 'var(--color-surface)' : index === redirectChain.length - 1 ? (isSafe ? 'rgba(16, 185, 129, 0.2)' : 'rgba(239, 68, 68, 0.2)') : 'var(--color-border-strong)', 
                display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '0.75rem', fontWeight: 'bold' 
              }}>
                {index + 1}
              </div>
              {index < redirectChain.length - 1 && (
                <div style={{ width: '2px', height: '20px', background: 'var(--color-border-strong)', margin: '4px 0' }} />
              )}
            </div>
            <div style={{ paddingTop: '4px', wordBreak: 'break-all', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: index === redirectChain.length - 1 ? 'var(--color-text-primary)' : 'var(--color-text-secondary)' }}>
              {url}
            </div>
          </div>
        ))}
      </Card>
    </div>
  );
};

export const UPIPayeeCard = ({ paymentData }) => {
  if (!paymentData) return null;
  return (
    <div style={{ marginBottom: 'var(--space-6)', display: 'grid', gap: 'var(--space-4)', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))' }}>
      <div style={{ background: 'var(--color-bg-surface)', padding: 'var(--space-4)', borderRadius: 'var(--radius-md)', border: '1px solid var(--color-border-subtle)' }}>
        <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase' }}>Payee / Merchant</span>
        <div style={{ color: 'var(--color-text-primary)', fontSize: '1.125rem', fontWeight: 600, marginTop: 'var(--space-1)' }}>
          {paymentData.pn || <span style={{ color: 'var(--color-text-tertiary)', fontStyle: 'italic' }}>Unavailable</span>}
        </div>
      </div>
      
      <div style={{ background: 'var(--color-bg-surface)', padding: 'var(--space-4)', borderRadius: 'var(--radius-md)', border: '1px solid var(--color-border-subtle)' }}>
        <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase' }}>UPI ID / VPA</span>
        <div style={{ color: 'var(--color-text-primary)', fontSize: '1rem', marginTop: 'var(--space-1)', wordBreak: 'break-all' }}>
          {paymentData.pa || <span style={{ color: 'var(--color-danger)', fontWeight: 600 }}>Missing (High Risk)</span>}
        </div>
      </div>

      {(paymentData.am || paymentData.cu) && (
        <div style={{ background: 'var(--color-bg-surface)', padding: 'var(--space-4)', borderRadius: 'var(--radius-md)', border: '1px solid var(--color-border-subtle)' }}>
          <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase' }}>Requested Amount</span>
          <div style={{ color: 'var(--color-text-primary)', fontSize: '1.25rem', fontWeight: 700, marginTop: 'var(--space-1)' }}>
            {paymentData.cu || 'INR'} {paymentData.am || 'Not specified'}
          </div>
        </div>
      )}
      
      {paymentData.tr && (
        <div style={{ background: 'var(--color-bg-surface)', padding: 'var(--space-4)', borderRadius: 'var(--radius-md)', border: '1px solid var(--color-border-subtle)' }}>
          <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase' }}>Reference ID</span>
          <div style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', marginTop: 'var(--space-1)', fontFamily: 'var(--font-mono)' }}>
            {paymentData.tr}
          </div>
        </div>
      )}
    </div>
  );
};
