import React, { useRef } from 'react';
import { CameraOff, UploadCloud, RefreshCw, CheckCircle } from 'lucide-react';
import { Button, Card } from './ui';

/**
 * QRReader — camera / image QR scanning interface (viewfinder, overlays, controls).
 */
const QRReader = ({
  videoRef,
  scannerState,
  states,
  errorMessage,
  cameras,
  onRetry,
  onSwitchCamera,
  onFileUpload,
}) => {
  const fileInputRef = useRef(null);
  const isScanning = scannerState === states.SCANNING || scannerState === states.READY;
  const isDetected = scannerState === states.DETECTED;
  const isError = scannerState === states.ERROR;

  const borderColor = isError
    ? 'rgba(239, 68, 68, 0.6)'
    : isDetected
      ? 'rgba(16, 185, 129, 0.7)'
      : 'rgba(152, 227, 0, 0.25)';

  return (
    <>
      <div style={{ width: '100%', maxWidth: '400px', zIndex: 5, position: 'relative', padding: 'var(--space-4)' }}>
        <Card
          variant="surface"
          corners={true}
          style={{
            padding: 0,
            overflow: 'hidden',
            position: 'relative',
            aspectRatio: '1/1',
            minHeight: '280px',
            background: '#050505',
            borderColor,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          {/* Target Reticle Overlay + Animated Laser */}
          {isScanning && (
            <div
              style={{
                position: 'absolute',
                inset: '12%',
                border: '1px dashed rgba(152, 227, 0, 0.45)',
                borderRadius: 'var(--radius-sm)',
                pointerEvents: 'none',
                zIndex: 20,
                overflow: 'hidden',
              }}
            >
              <div style={{ position: 'absolute', top: -1, left: -1, width: 20, height: 20, borderTop: '3px solid var(--color-brand)', borderLeft: '3px solid var(--color-brand)' }} />
              <div style={{ position: 'absolute', top: -1, right: -1, width: 20, height: 20, borderTop: '3px solid var(--color-brand)', borderRight: '3px solid var(--color-brand)' }} />
              <div style={{ position: 'absolute', bottom: -1, left: -1, width: 20, height: 20, borderBottom: '3px solid var(--color-brand)', borderLeft: '3px solid var(--color-brand)' }} />
              <div style={{ position: 'absolute', bottom: -1, right: -1, width: 20, height: 20, borderBottom: '3px solid var(--color-brand)', borderRight: '3px solid var(--color-brand)' }} />
              <div className="qr-laser-line" />
            </div>
          )}

          {/* Success Overlay */}
          {isDetected && (
            <div
              style={{
                position: 'absolute',
                inset: 0,
                background: 'rgba(16, 185, 129, 0.22)',
                backdropFilter: 'blur(4px)',
                zIndex: 30,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                color: 'var(--color-safe)',
              }}
            >
              <CheckCircle size={64} style={{ marginBottom: 'var(--space-4)' }} />
              <h3 className="heading-cyber">LOCK SECURED</h3>
            </div>
          )}

          {/* Live Camera Viewport */}
          <div id="qr-reader" style={{ width: '100%', height: '100%', position: 'relative' }}>
            <video
              ref={videoRef}
              playsInline
              muted
              autoPlay
              style={{
                width: '100%',
                height: '100%',
                objectFit: 'cover',
                display: 'block',
              }}
            />
          </div>
          <div id="qr-reader-hidden" style={{ visibility: 'hidden', position: 'absolute', top: -9999, left: -9999, width: '300px', height: '300px' }} />

          {isError && (
            <div
              style={{
                position: 'absolute',
                inset: 0,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                padding: 'var(--space-6)',
                textAlign: 'center',
                background: 'rgba(0,0,0,0.82)',
                zIndex: 40,
              }}
            >
              <CameraOff size={44} color="var(--color-danger)" style={{ marginBottom: 'var(--space-4)' }} />
              <p style={{ color: 'var(--color-danger)', marginBottom: 'var(--space-4)', fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', lineHeight: 1.5 }}>
                {errorMessage}
              </p>
              <Button variant="outline" onClick={onRetry}>
                Try Again
              </Button>
            </div>
          )}

          {scannerState === states.REQUESTING && (
            <div
              style={{
                position: 'absolute',
                inset: 0,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                background: 'rgba(0,0,0,0.8)',
                zIndex: 25,
              }}
            >
              <RefreshCw size={32} color="var(--color-brand)" className="spin" style={{ marginBottom: 'var(--space-4)' }} />
              <p style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', fontFamily: 'var(--font-mono)' }}>
                Requesting Camera Access...
              </p>
            </div>
          )}
        </Card>

        {/* Controls */}
        <div style={{ marginTop: 'var(--space-6)', display: 'flex', gap: 'var(--space-4)', justifyContent: 'center', alignItems: 'center', flexWrap: 'wrap' }}>
          {cameras.length > 1 && (
            <Button variant="outline" size="md" onClick={onSwitchCamera} disabled={!isScanning} title="Switch Camera">
              <RefreshCw size={16} />
              <span>Switch Camera</span>
            </Button>
          )}

          <input
            ref={fileInputRef}
            type="file"
            accept="image/*"
            onChange={onFileUpload}
            style={{ display: 'none' }}
            disabled={isDetected}
            aria-label="Upload QR code image"
          />
          <Button
            type="button"
            variant="outline"
            disabled={isDetected}
            onClick={() => fileInputRef.current?.click()}
          >
            <UploadCloud size={16} style={{ marginRight: 'var(--space-2)' }} />
            Upload Image
          </Button>
        </div>
      </div>

      <style>{`
        .spin {
          animation: spin 2s linear infinite;
        }
        @keyframes spin {
          100% { transform: rotate(360deg); }
        }
        @keyframes fadeIn {
          from { opacity: 0; transform: translateY(10px); }
          to { opacity: 1; transform: translateY(0); }
        }
        .qr-laser-line {
          position: absolute;
          left: 4%;
          right: 4%;
          height: 2px;
          background: linear-gradient(90deg, transparent, var(--color-brand), transparent);
          box-shadow: 0 0 10px var(--color-brand);
          animation: qrLaserSweep 2.2s ease-in-out infinite;
        }
        @keyframes qrLaserSweep {
          0% { top: 6%; opacity: 0.35; }
          50% { top: 92%; opacity: 0.95; }
          100% { top: 6%; opacity: 0.35; }
        }
      `}</style>
    </>
  );
};

export default QRReader;
