import React, { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useToast } from '../context/ToastContext';
import { UpiResult, UrlResult, TextResult, UnknownResult, WifiResult } from '../components/result';
import ReportModal from '../components/ReportModal';
import { SecurityXRay } from '../components/3d/SecurityXRay';
import { Maximize } from 'lucide-react';

const Result = () => {
  const { addToast } = useToast();
  const location = useLocation();
  const navigate = useNavigate();
  const [isReportModalOpen, setIsReportModalOpen] = useState(false);
  const [isXRayMode, setIsXRayMode] = useState(false);
  const payload = location.state?.payload;
  const result = location.state?.result;

  useEffect(() => {
    if (!payload || !result) {
      navigate('/scanner', { replace: true });
    }
  }, [payload, result, navigate]);

  if (!result) return null;

  const isSafe = result.riskLevel === 'SAFE';

  const handleOpenPayload = () => {
    try {
      const url = new URL(result.payload);
      const protocol = url.protocol.toLowerCase();
      if (['javascript:', 'vbscript:', 'data:'].includes(protocol)) {
        console.error('Security Block: Attempted execution of malicious payload prevented.');
        addToast({ type: 'error', message: 'Security Block: Execution of this payload was prevented to protect your security.' });
        return;
      }
      window.open(url.href, '_blank', 'noopener,noreferrer');
    } catch {
      console.error('Invalid URL format');
      addToast({ type: 'error', message: 'This payload cannot be opened as a direct link.' });
    }
  };

  const renderResult = () => {
    switch (result.type) {
      case 'UPI':
        return <UpiResult result={result} isSafe={isSafe} handleOpenPayload={handleOpenPayload} onReport={() => setIsReportModalOpen(true)} />;
      case 'URL':
        return <UrlResult result={result} isSafe={isSafe} handleOpenPayload={handleOpenPayload} onReport={() => setIsReportModalOpen(true)} />;
      case 'TEXT':
        return <TextResult result={result} isSafe={isSafe} onReport={() => setIsReportModalOpen(true)} />;
      case 'WIFI':
        return <WifiResult result={result} isSafe={isSafe} onReport={() => setIsReportModalOpen(true)} />;
      case 'UNKNOWN':
      default:
        return <UnknownResult result={result} isSafe={isSafe} handleOpenPayload={handleOpenPayload} onReport={() => setIsReportModalOpen(true)} />;
    }
  };

  return (
    <>
      <div style={{ position: 'fixed', top: '120px', right: 'var(--space-6)', zIndex: 40 }}>
        <button 
          onClick={() => setIsXRayMode(true)} 
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 'var(--space-2)',
            background: '#080808',
            border: '1px solid var(--color-brand)',
            color: 'var(--color-brand)',
            padding: 'var(--space-2) var(--space-4)',
            borderRadius: '4px',
            fontFamily: 'var(--font-mono)',
            fontSize: '0.8125rem',
            letterSpacing: '0.06em',
            cursor: 'pointer',
            backdropFilter: 'blur(8px)',
            boxShadow: '0 0 15px var(--color-brand-glow)'
          }}
        >
          <Maximize size={16} />
          X-RAY MODE
        </button>
      </div>
      {renderResult()}
      <ReportModal isOpen={isReportModalOpen} onClose={() => setIsReportModalOpen(false)} scanResult={result} />
      {isXRayMode && <SecurityXRay result={result} onClose={() => setIsXRayMode(false)} />}
    </>
  );
};

export default Result;
