import React, { useEffect, useRef, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button, Card } from '../components/ui';
import QRReader from '../components/QRReader';
import { setSceneState } from '../context/sceneStore';
import { createVideoDecoderSession, decodeImageFile } from '../utils/qrDecoder';
import { 
  Activity, Link2, Globe, ArrowRight, X, Shield, AlertTriangle, Sparkles 
} from 'lucide-react';
import { useToast } from '../context/ToastContext';

const SCANNER_STATES = {
  IDLE: 'IDLE',
  REQUESTING: 'REQUESTING',
  READY: 'READY',
  SCANNING: 'SCANNING',
  DETECTED: 'DETECTED',
  EXTRACTING: 'EXTRACTING',
  ERROR: 'ERROR'
};

const isVirtualOrIrCamera = (label = '') => {
  const lower = label.toLowerCase();
  return lower.includes('virtual') || lower.includes('obs') || lower.includes('ir ') || lower.includes('infrared');
};

const isRearCamera = (label = '') => {
  const lower = label.toLowerCase();
  return lower.includes('back') || lower.includes('rear') || lower.includes('environment');
};

const orderCameraDevices = (devices) => {
  const rear = devices.filter(d => isRearCamera(d.label) && !isVirtualOrIrCamera(d.label));
  const standard = devices.filter(d => !isRearCamera(d.label) && !isVirtualOrIrCamera(d.label));
  const fallback = devices.filter(d => isVirtualOrIrCamera(d.label));
  return [...rear, ...standard, ...fallback];
};

const Scanner = () => {
  const navigate = useNavigate();
  const { addToast } = useToast();
  
  // Scanner state
  const [scannerState, setScannerState] = useState(SCANNER_STATES.IDLE);
  const [errorMessage, setErrorMessage] = useState('');
  const [cameras, setCameras] = useState([]);
  const [selectedCameraId, setSelectedCameraId] = useState('');
  const [decodedPayload, setDecodedPayload] = useState(null);
  
  // URL Input State
  const [urlInput, setUrlInput] = useState('');
  const [urlError, setUrlError] = useState('');
  const [isUrlFocused, setIsUrlFocused] = useState(false);
  const [isUrlAnalyzing, setIsUrlAnalyzing] = useState(false);
  
  const videoRef = useRef(null);
  const streamRef = useRef(null);
  const decodeLoopTimerRef = useRef(null);
  const isMountedRef = useRef(true);
  const isProcessingRef = useRef(false);
  const scanSessionRef = useRef(0);

  const stopMediaStream = useCallback(() => {
    if (decodeLoopTimerRef.current) {
      clearTimeout(decodeLoopTimerRef.current);
      decodeLoopTimerRef.current = null;
    }
    if (streamRef.current) {
      try {
        streamRef.current.getTracks().forEach(track => {
          try { track.stop(); } catch {}
        });
      } catch {}
      streamRef.current = null;
    }
    if (videoRef.current) {
      try {
        videoRef.current.pause();
        videoRef.current.srcObject = null;
      } catch {}
    }
  }, []);

  const cleanupScanner = useCallback(() => {
    scanSessionRef.current += 1;
    stopMediaStream();
  }, [stopMediaStream]);

  // Initialize & cleanup on unmount
  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      cleanupScanner();
    };
  }, [cleanupScanner]);

  const onScanSuccess = useCallback((decodedText) => {
    if (!isMountedRef.current || isProcessingRef.current || !decodedText) return;
    
    isProcessingRef.current = true;
    setScannerState(SCANNER_STATES.DETECTED);
    setDecodedPayload(decodedText);

    // Pause video frame and stop decode loop cleanly
    if (decodeLoopTimerRef.current) {
      clearTimeout(decodeLoopTimerRef.current);
      decodeLoopTimerRef.current = null;
    }
    if (videoRef.current) {
      try { videoRef.current.pause(); } catch {}
    }
    
    addToast({ type: 'success', message: 'Target payload locked for extraction.' });
    
    // Cinematic sequence
    setTimeout(() => {
      if (isMountedRef.current) {
        setScannerState(SCANNER_STATES.EXTRACTING);
        
        setTimeout(() => {
          if (isMountedRef.current) {
            cleanupScanner();
            const scanId = Math.random().toString(36).substr(2, 9);
            navigate(`/analysis/${scanId}`, { state: { payload: decodedText } });
          }
        }, 1500);
      }
    }, 1000);
  }, [addToast, cleanupScanner, navigate]);

  const startDecodeLoop = useCallback((sessionId) => {
    const decodeFrame = createVideoDecoderSession();

    const tick = async () => {
      if (!isMountedRef.current || scanSessionRef.current !== sessionId || isProcessingRef.current) {
        return;
      }

      const video = videoRef.current;
      if (video && video.readyState >= 2 && video.videoWidth > 0) {
        try {
          const text = await decodeFrame(video);
          if (!isMountedRef.current || scanSessionRef.current !== sessionId) return;
          if (text) {
            onScanSuccess(text);
            return;
          }
        } catch {
          // Keep scanning next frame
        }
      }

      if (isMountedRef.current && scanSessionRef.current === sessionId && !isProcessingRef.current) {
        decodeLoopTimerRef.current = setTimeout(tick, 110);
      }
    };

    decodeLoopTimerRef.current = setTimeout(tick, 150);
  }, [onScanSuccess]);

  const openCameraStream = useCallback(async (deviceId = null) => {
    const baseVideo = deviceId
      ? { deviceId: { exact: deviceId }, width: { ideal: 1280 }, height: { ideal: 720 } }
      : { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } };

    try {
      return await navigator.mediaDevices.getUserMedia({ audio: false, video: baseVideo });
    } catch (firstErr) {
      // Fallback to unconstrained video request if resolution/deviceId constraints fail
      if (deviceId) {
        return navigator.mediaDevices.getUserMedia({ audio: false, video: { deviceId: { exact: deviceId } } });
      }
      try {
        return await navigator.mediaDevices.getUserMedia({ audio: false, video: true });
      } catch {
        throw firstErr;
      }
    }
  }, []);

  const startScanning = useCallback(async (explicitCameraId = null) => {
    const sessionId = ++scanSessionRef.current;
    stopMediaStream();

    if (!isMountedRef.current) return;

    isProcessingRef.current = false;
    setScannerState(SCANNER_STATES.REQUESTING);
    setErrorMessage('');
    setDecodedPayload(null);

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setScannerState(SCANNER_STATES.ERROR);
      setErrorMessage('Camera API unavailable in this browser context. Use Upload Image or Check a URL above.');
      return;
    }

    try {
      let stream = await openCameraStream(explicitCameraId);

      if (!isMountedRef.current || scanSessionRef.current !== sessionId) {
        stream.getTracks().forEach(t => { try { t.stop(); } catch {} });
        return;
      }

      // Enumerate devices now that permission is granted so labels are populated
      let orderedDevices = [];
      try {
        const allDevices = await navigator.mediaDevices.enumerateDevices();
        const videoInputs = allDevices.filter(d => d.kind === 'videoinput');
        orderedDevices = orderCameraDevices(videoInputs);
        if (isMountedRef.current && scanSessionRef.current === sessionId) {
          setCameras(orderedDevices);
        }
      } catch (enumErr) {
        console.warn('Could not enumerate camera devices:', enumErr);
      }

      if (!isMountedRef.current || scanSessionRef.current !== sessionId) {
        stream.getTracks().forEach(t => { try { t.stop(); } catch {} });
        return;
      }

      const activeTrack = stream.getVideoTracks()[0];
      const activeSettings = activeTrack?.getSettings?.() || {};
      const activeDeviceId = activeSettings.deviceId || '';

      // If browser picked a virtual/IR camera by default while a real camera exists, switch to the preferred real camera
      if (!explicitCameraId && orderedDevices.length > 1) {
        const preferred = orderedDevices[0];
        if (preferred?.deviceId && preferred.deviceId !== activeDeviceId && isVirtualOrIrCamera(activeTrack?.label)) {
          try {
            const betterStream = await openCameraStream(preferred.deviceId);
            if (!isMountedRef.current || scanSessionRef.current !== sessionId) {
              betterStream.getTracks().forEach(t => { try { t.stop(); } catch {} });
              stream.getTracks().forEach(t => { try { t.stop(); } catch {} });
              return;
            }
            stream.getTracks().forEach(t => { try { t.stop(); } catch {} });
            stream = betterStream;
          } catch {
            // Keep existing working stream
          }
        }
      }

      const finalDeviceId = stream.getVideoTracks()[0]?.getSettings?.()?.deviceId || explicitCameraId || orderedDevices[0]?.deviceId || '';
      if (finalDeviceId) setSelectedCameraId(finalDeviceId);

      streamRef.current = stream;
      const videoEl = videoRef.current;
      if (!videoEl) {
        stream.getTracks().forEach(t => { try { t.stop(); } catch {} });
        return;
      }

      videoEl.srcObject = stream;
      setScannerState(SCANNER_STATES.READY);

      await videoEl.play().catch(() => {});

      if (!isMountedRef.current || scanSessionRef.current !== sessionId) {
        stopMediaStream();
        return;
      }

      setScannerState(SCANNER_STATES.SCANNING);
      startDecodeLoop(sessionId);
    } catch (err) {
      if (!isMountedRef.current || scanSessionRef.current !== sessionId) return;
      console.error('Camera init error:', err);
      setScannerState(SCANNER_STATES.ERROR);
      const errName = err?.name || '';
      if (errName === 'NotAllowedError' || errName === 'PermissionDeniedError') {
        setErrorMessage('Camera permission denied. Allow camera access in browser settings or use Upload Image below.');
      } else if (errName === 'NotFoundError' || errName === 'DevicesNotFoundError') {
        setErrorMessage('No camera hardware detected. Use Upload Image below or Check a URL above.');
      } else if (errName === 'NotReadableError' || errName === 'TrackStartError') {
        setErrorMessage('Camera is in use by another app. Close the other app or use Upload Image below.');
      } else {
        setErrorMessage(err?.message || 'Camera unavailable. You can still upload a QR image below.');
      }
    }
  }, [openCameraStream, startDecodeLoop, stopMediaStream]);

  const switchCamera = () => {
    if (cameras.length > 1) {
      const currentIndex = cameras.findIndex(c => c.deviceId === selectedCameraId);
      const nextIndex = (currentIndex + 1) % cameras.length;
      startScanning(cameras[nextIndex].deviceId);
    }
  };

  const handleFileUpload = async (event) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    
    setScannerState(SCANNER_STATES.REQUESTING);
    cleanupScanner();
    
    try {
      const decodedText = await decodeImageFile(file);
      
      if (!isMountedRef.current) return;
      isProcessingRef.current = true;
      setScannerState(SCANNER_STATES.DETECTED);
      setDecodedPayload(decodedText);
      addToast({ type: 'success', message: 'QR code extracted from image.' });
      
      setTimeout(() => {
        if (isMountedRef.current) {
          setScannerState(SCANNER_STATES.EXTRACTING);
          
          setTimeout(() => {
            if (isMountedRef.current) {
              const scanId = Math.random().toString(36).substr(2, 9);
              navigate(`/analysis/${scanId}`, { state: { payload: decodedText } });
            }
          }, 1500);
        }
      }, 1000);
      
    } catch (err) {
      console.error("File scan error:", err);
      if (!isMountedRef.current) return;
      isProcessingRef.current = false;
      setScannerState(SCANNER_STATES.ERROR);
      const msg = err?.message || "Could not detect a QR code in the uploaded image.";
      setErrorMessage(msg);
      addToast({ type: 'error', message: msg });
    }
  };

  // URL Validation and Safe Submission
  const validateAndNormalizeUrl = (input) => {
    if (!input || !input.trim()) {
      return { valid: false, error: 'Enter a URL to continue.' };
    }
    
    let trimmed = input.trim();
    
    if (!/^https?:\/\//i.test(trimmed)) {
      if (/^[a-zA-Z0-9-]+\.[a-zA-Z]{2,}/.test(trimmed)) {
        trimmed = 'https://' + trimmed;
      } else {
        return { valid: false, error: 'Please enter a valid URL (e.g., https://example.com).' };
      }
    }
    
    try {
      const parsed = new URL(trimmed);
      if (!['http:', 'https:'].includes(parsed.protocol)) {
        return { valid: false, error: 'Only HTTP and HTTPS URLs are supported.' };
      }
      if (!parsed.hostname || !parsed.hostname.includes('.')) {
        return { valid: false, error: 'Please enter a valid domain name.' };
      }
      return { valid: true, url: trimmed };
    } catch {
      return { valid: false, error: 'Please enter a valid URL.' };
    }
  };

  const handleUrlSubmit = async (e) => {
    if (e) e.preventDefault();
    setUrlError('');

    const validation = validateAndNormalizeUrl(urlInput);
    if (!validation.valid) {
      setUrlError(validation.error);
      addToast({ type: 'error', message: validation.error });
      return;
    }

    const targetUrl = validation.url;
    setIsUrlAnalyzing(true);
    setDecodedPayload(targetUrl);
    setScannerState(SCANNER_STATES.DETECTED);
    addToast({ type: 'success', message: 'Target URL locked for security inspection.' });

    cleanupScanner();

    setTimeout(() => {
      if (isMountedRef.current) {
        setScannerState(SCANNER_STATES.EXTRACTING);
        
        setTimeout(() => {
          if (isMountedRef.current) {
            const scanId = Math.random().toString(36).substr(2, 9);
            navigate(`/analysis/${scanId}`, { state: { payload: targetUrl } });
          }
        }, 1200);
      }
    }, 800);
  };

  // Start scanning on mount
  useEffect(() => {
    startScanning();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const isScanning = scannerState === SCANNER_STATES.SCANNING || scannerState === SCANNER_STATES.READY;
  const isDetected = scannerState === SCANNER_STATES.DETECTED;
  const isExtracting = scannerState === SCANNER_STATES.EXTRACTING;
  const isError = scannerState === SCANNER_STATES.ERROR;

  useEffect(() => {
    setSceneState({
      cameraPosition: isExtracting ? [0, 0, 3] : [0, 0, 5],
      parallaxEnabled: true,
      showGrid: true,
      showParticles: true,
      gridColor: isError ? '#EF4444' : isDetected ? '#10B981' : '#98E300',
      particleColor: isError ? '#EF4444' : isDetected ? '#10B981' : '#98E300',
      coreStatus: (!isScanning && !isDetected && !isExtracting) ? (isError ? 'danger' : 'analyzing') : (isExtracting ? 'analyzing' : null),
      corePosition: [0, 0, -2],
      coreScale: isExtracting ? 1.5 : 1.2,
      showBeam: isScanning || isDetected || isExtracting,
      beamActive: true,
      beamStatus: isDetected ? 'safe' : isExtracting ? 'analyzing' : 'analyzing',
      beamRadius: isExtracting ? 4.0 : isDetected ? 3.5 : 3.0,
      beamSpeed: isExtracting ? 6 : isDetected ? 4 : 2,
      showDataLayer: isExtracting
    });
  }, [isError, isDetected, isExtracting, isScanning]);

  return (
    <div style={{ 
      position: 'relative', 
      width: '100%', 
      minHeight: 'calc(100vh - 80px)', 
      overflowY: 'auto', 
      display: 'flex', 
      flexDirection: 'column', 
      alignItems: 'center', 
      padding: 'var(--space-4) var(--space-4) var(--space-12)' 
    }}>
      
      {/* 1. Header / Page Title */}
      <div style={{ textAlign: 'center', marginBottom: 'var(--space-6)', width: '100%', maxWidth: '720px' }}>
        <div className="wm-tag" style={{ marginBottom: 'var(--space-2)' }}>
          // PROTOCOL INSPECTION INSTRUMENT
        </div>
        <h2 className="heading-cyber" style={{ fontSize: '2rem', margin: 0, textShadow: '0 0 10px rgba(0,0,0,0.8)' }}>
          SECURITY INSPECTION HUB
        </h2>
        <p style={{ 
          color: isError ? 'var(--color-danger)' : isDetected ? 'var(--color-safe)' : isExtracting ? 'var(--color-brand)' : '#A1A1AA', 
          fontFamily: 'var(--font-mono)',
          fontWeight: 600,
          textTransform: 'uppercase',
          letterSpacing: '0.08em',
          fontSize: '0.8125rem',
          marginTop: 'var(--space-1)'
        }}>
          {isError ? 'SCANNER OFFLINE' : isDetected ? 'TARGET LOCKED' : isExtracting ? 'EXTRACTING TARGET' : 'PASTE A URL OR SCAN A QR CODE'}
        </p>
      </div>

      {/* 2. MANUAL URL SECURITY CHECK ("CHECK A URL") */}
      <Card variant="surface" corners={true} style={{ 
        width: '100%', 
        maxWidth: '720px', 
        padding: 'var(--space-6)', 
        position: 'relative',
        background: '#080808',
        zIndex: 5
      }}>
        {/* Section Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 'var(--space-4)', flexWrap: 'wrap', gap: 'var(--space-2)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
            <div style={{ 
              width: '38px', height: '38px', borderRadius: '4px', 
              background: 'rgba(152, 227, 0, 0.1)', border: '1px solid var(--color-brand)', 
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              boxShadow: '0 0 12px var(--color-brand-glow)'
            }}>
              <Globe size={20} color="var(--color-brand)" />
            </div>
            <div>
              <h3 style={{ margin: 0, fontSize: '1.25rem', fontWeight: 700, letterSpacing: '0.04em', color: '#FFFFFF' }}>
                CHECK A URL
              </h3>
              <p style={{ margin: 'var(--space-1) 0 0 0', color: '#A1A1AA', fontSize: '0.8125rem', fontFamily: 'var(--font-mono)' }}>
                Paste a URL to analyze its destination before you open it.
              </p>
            </div>
          </div>
          <span className="wm-pill" style={{ fontSize: '0.6875rem', padding: '0.25rem 0.6rem' }}>
            DIRECT TELEMETRY
          </span>
        </div>

        {/* Input Form */}
        <form onSubmit={handleUrlSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
          <div className="url-input-container" style={{
            display: 'flex',
            alignItems: 'center',
            background: '#040404',
            border: isUrlFocused 
              ? '1px solid var(--color-brand)' 
              : urlError 
                ? '1px solid var(--color-danger)' 
                : '1px solid rgba(255, 255, 255, 0.14)',
            boxShadow: isUrlFocused 
              ? '0 0 20px var(--color-brand-glow)' 
              : urlError 
                ? '0 0 15px rgba(239, 68, 68, 0.3)' 
                : 'none',
            borderRadius: '4px',
            padding: 'var(--space-2) var(--space-3)',
            transition: 'all 0.2s ease'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', padding: '0 var(--space-2)', color: isUrlFocused ? 'var(--color-brand)' : '#71717A' }}>
              <Link2 size={18} />
            </div>

            <input
              type="text"
              value={urlInput}
              onChange={(e) => { setUrlInput(e.target.value); if (urlError) setUrlError(''); }}
              onFocus={() => setIsUrlFocused(true)}
              onBlur={() => setIsUrlFocused(false)}
              placeholder="https://example.com"
              aria-label="URL to analyze"
              disabled={isUrlAnalyzing}
              style={{
                flex: 1,
                background: 'transparent',
                border: 'none',
                outline: 'none',
                color: '#FFFFFF',
                fontFamily: 'var(--font-mono)',
                fontSize: '0.875rem',
                padding: 'var(--space-2)',
                minWidth: 0
              }}
            />

            {urlInput && !isUrlAnalyzing && (
              <button
                type="button"
                onClick={() => { setUrlInput(''); setUrlError(''); }}
                aria-label="Clear URL input"
                style={{
                  background: 'none',
                  border: 'none',
                  color: '#71717A',
                  cursor: 'pointer',
                  padding: 'var(--space-1)',
                  display: 'flex',
                  alignItems: 'center',
                  marginRight: 'var(--space-2)'
                }}
              >
                <X size={16} />
              </button>
            )}

            <Button
              type="submit"
              variant="primary"
              disabled={isUrlAnalyzing || !urlInput.trim()}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 'var(--space-2)',
                fontWeight: 700,
                letterSpacing: '0.05em',
                whiteSpace: 'nowrap',
                padding: '0.45rem 1.15rem',
                fontSize: '0.8125rem'
              }}
            >
              {isUrlAnalyzing ? (
                <>
                  <Activity size={15} className="spin" />
                  <span>ANALYZING...</span>
                </>
              ) : (
                <>
                  <Shield size={15} />
                  <span>ANALYZE URL</span>
                  <ArrowRight size={15} />
                </>
              )}
            </Button>
          </div>

          {/* Validation Error Message */}
          {urlError && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', color: 'var(--color-danger)', fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', paddingLeft: 'var(--space-1)' }}>
              <AlertTriangle size={14} />
              <span>{urlError}</span>
            </div>
          )}

          {/* Quick Demo Test Chips */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', flexWrap: 'wrap', marginTop: 'var(--space-2)' }}>
            <span style={{ fontSize: '0.6875rem', color: '#71717A', fontFamily: 'var(--font-mono)', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <Sparkles size={11} color="var(--color-brand)" /> QUICK TEST:
            </span>
            <button
              type="button"
              onClick={() => { setUrlInput('https://www.slider.com/?domain=thepiratebay.vet'); setUrlError(''); }}
              style={{
                background: 'rgba(239, 68, 68, 0.08)',
                border: '1px solid rgba(239, 68, 68, 0.3)',
                color: '#EF4444',
                fontSize: '0.6875rem',
                padding: '2px 8px',
                borderRadius: '3px',
                fontFamily: 'var(--font-mono)',
                cursor: 'pointer'
              }}
              title="Click to populate pirated cloaked redirect test URL"
            >
              Cloaked Pirated Redirect
            </button>
            <button
              type="button"
              onClick={() => { setUrlInput('https://example.com/login?redirect=https://evil.com'); setUrlError(''); }}
              style={{
                background: 'rgba(245, 158, 11, 0.08)',
                border: '1px solid rgba(245, 158, 11, 0.3)',
                color: '#F59E0B',
                fontSize: '0.6875rem',
                padding: '2px 8px',
                borderRadius: '3px',
                fontFamily: 'var(--font-mono)',
                cursor: 'pointer'
              }}
              title="Click to populate redirect test URL"
            >
              Open Redirect
            </button>
            <button
              type="button"
              onClick={() => { setUrlInput('https://google.com'); setUrlError(''); }}
              style={{
                background: 'rgba(16, 185, 129, 0.08)',
                border: '1px solid rgba(16, 185, 129, 0.3)',
                color: 'var(--color-brand)',
                fontSize: '0.6875rem',
                padding: '2px 8px',
                borderRadius: '3px',
                fontFamily: 'var(--font-mono)',
                cursor: 'pointer'
              }}
              title="Click to populate benign URL"
            >
              Clean URL
            </button>
          </div>
        </form>
      </Card>

      {/* 3. CINEMATIC VISUAL DIVIDER */}
      <div style={{ 
        display: 'flex', 
        alignItems: 'center', 
        width: '100%', 
        maxWidth: '720px', 
        margin: 'var(--space-6) 0 var(--space-4)', 
        gap: 'var(--space-4)' 
      }}>
        <div style={{ flex: 1, height: '1px', background: 'linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.15))' }} />
        <div style={{
          display: 'flex', 
          alignItems: 'center', 
          gap: 'var(--space-2)',
          padding: '0.35rem 1rem',
          background: '#080808',
          border: '1px solid rgba(255, 255, 255, 0.12)',
          borderRadius: '4px',
          fontSize: '0.6875rem', 
          fontWeight: 600,
          fontFamily: 'var(--font-mono)',
          letterSpacing: '0.1em',
          color: 'var(--color-brand)',
          boxShadow: '0 0 14px rgba(0, 0, 0, 0.8)'
        }}>
          <span style={{ width: '5px', height: '5px', borderRadius: '50%', background: 'var(--color-brand)', boxShadow: '0 0 6px var(--color-brand)' }} />
          <span>OR SCAN A QR CODE</span>
        </div>
        <div style={{ flex: 1, height: '1px', background: 'linear-gradient(90deg, rgba(255, 255, 255, 0.15), transparent)' }} />
      </div>

      {/* 4. 3D CAMERA QR SCANNER & UPLOAD */}
      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', width: '100%', maxWidth: '720px' }}>
        <QRReader
          videoRef={videoRef}
          scannerState={scannerState}
          states={SCANNER_STATES}
          errorMessage={errorMessage}
          cameras={cameras}
          onRetry={() => startScanning()}
          onSwitchCamera={switchCamera}
          onFileUpload={handleFileUpload}
        />
        
        {/* Simulation Tools for Development/Testing */}
        <div style={{ marginTop: 'var(--space-4)', display: 'flex', gap: 'var(--space-4)', opacity: 0.6 }}>
          <Button variant="ghost" size="sm" onClick={() => onScanSuccess('http://malicious.example.com')} style={{ fontSize: '0.75rem' }}>
            [SIM: MALICIOUS]
          </Button>
          <Button variant="ghost" size="sm" onClick={() => onScanSuccess('https://safe.example.com')} style={{ fontSize: '0.75rem' }}>
            [SIM: SAFE]
          </Button>
        </div>
      </div>

      {/* Extraction cinematic overlay */}
      {isExtracting && (
        <div style={{ position: 'fixed', inset: 0, zIndex: 100, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', background: 'rgba(0, 0, 0, 0.85)', backdropFilter: 'blur(8px)', animation: 'fadeIn 0.3s ease-out' }}>
          <div style={{ background: 'rgba(152, 227, 0, 0.15)', padding: 'var(--space-6)', borderRadius: '50%', border: '2px solid var(--color-brand)', display: 'flex', flexDirection: 'column', alignItems: 'center', boxShadow: '0 0 35px var(--color-brand-glow)' }}>
            <Activity size={52} color="var(--color-brand)" className="spin" />
          </div>
          <h3 className="heading-cyber" style={{ marginTop: 'var(--space-4)', color: 'var(--color-brand)', textShadow: '0 0 10px var(--color-brand-glow)', fontSize: '1.5rem' }}>
            EXTRACTING TARGET DATA
          </h3>
          <p style={{ color: 'var(--color-text-secondary)', fontFamily: 'var(--font-mono)', fontSize: '0.85rem', marginTop: 'var(--space-1)', maxWidth: '90vw', wordBreak: 'break-all', textAlign: 'center' }}>
            LOCKED: {decodedPayload}
          </p>
        </div>
      )}

      {/* Responsive Styles */}
      <style>{`
        @media (max-width: 640px) {
          .url-input-container {
            flex-direction: column !important;
            align-items: stretch !important;
            gap: var(--space-2) !important;
          }
          .url-input-container button[type="submit"] {
            width: 100% !important;
            justify-content: center !important;
          }
        }
      `}</style>
    </div>
  );
};

export default Scanner;
