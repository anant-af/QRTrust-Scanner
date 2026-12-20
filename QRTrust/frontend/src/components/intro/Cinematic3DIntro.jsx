import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Canvas } from '@react-three/fiber';
import { IntroHexagon } from './IntroHexagon';
import { IntroCamera } from './IntroCamera';
import './intro.css';

class IntroErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  componentDidCatch(error) {
    console.warn('3D Intro WebGL error caught:', error);
    if (this.props.onError) this.props.onError();
  }
  render() {
    if (this.state.hasError) {
      return null;
    }
    return this.props.children;
  }
}

export const Cinematic3DIntro = ({ onComplete }) => {
  // Phase 0: Dark Init
  // Phase 1: Hexagon & Core Reveal
  // Phase 2: QR TRUST Brand Reveal
  // Phase 3: Camera Surge / Hexagon Portal Expansion
  // Phase 4: Dissolve & Hand-off to Homepage
  const [phase, setPhase] = useState(0);
  const [progress, setProgress] = useState(0);
  const [isExiting, setIsExiting] = useState(false);
  const [typedTitle, setTypedTitle] = useState('');
  const [showSubtitle, setShowSubtitle] = useState(false);

  const hasCompletedRef = useRef(false);
  const animationFrameRef = useRef(null);
  const startTimeRef = useRef(null);

  const finishIntro = useCallback(() => {
    if (hasCompletedRef.current) return;
    hasCompletedRef.current = true;
    try {
      sessionStorage.setItem('qrtrust_intro_played', '1');
    } catch {}
    setIsExiting(true);
    setTimeout(() => {
      onComplete?.();
    }, 600);
  }, [onComplete]);

  // Main cinematic timeline controller
  useEffect(() => {
    // Check prefers-reduced-motion
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reducedMotion) {
      const quickTimer = setTimeout(finishIntro, 800);
      return () => clearTimeout(quickTimer);
    }

    const fullTitle = 'QR TRUST';
    startTimeRef.current = performance.now();

    const loop = (now) => {
      const elapsed = (now - startTimeRef.current) / 1000; // in seconds

      // Phase 0: 0.0s - 0.4s
      if (elapsed < 0.4) {
        setPhase(0);
        setProgress(elapsed / 0.4);
      }
      // Phase 1: 0.4s - 1.8s (Hexagon forms and scales up)
      else if (elapsed < 1.8) {
        setPhase(1);
        setProgress((elapsed - 0.4) / 1.4);
      }
      // Phase 2: 1.8s - 3.8s (QR TRUST title reveal & pulse beat)
      else if (elapsed < 3.8) {
        setPhase(2);
        setProgress((elapsed - 1.8) / 2.0);

        // Typewriter effect for "QR TRUST" matching video timing
        const titleProgress = Math.min(1, (elapsed - 1.8) / 0.8);
        const charsToShow = Math.floor(titleProgress * fullTitle.length);
        setTypedTitle(fullTitle.slice(0, Math.max(1, charsToShow)));

        if (elapsed > 2.6) {
          setShowSubtitle(true);
        }
      }
      // Phase 3: 3.8s - 4.6s (Camera forward plunge & portal expansion)
      else if (elapsed < 4.6) {
        setPhase(3);
        setProgress((elapsed - 3.8) / 0.8);
        setTypedTitle(fullTitle);
      }
      // Phase 4: 4.6s+ (Complete transition into website)
      else {
        setPhase(4);
        finishIntro();
        return;
      }

      animationFrameRef.current = requestAnimationFrame(loop);
    };

    animationFrameRef.current = requestAnimationFrame(loop);

    // Failsafe timeout so the user is never stuck
    const fallbackTimer = setTimeout(finishIntro, 6500);

    return () => {
      if (animationFrameRef.current) cancelAnimationFrame(animationFrameRef.current);
      clearTimeout(fallbackTimer);
    };
  }, [finishIntro]);

  return (
    <div 
      className={`intro-overlay ${isExiting ? 'fade-out' : ''}`}
      role="region"
      aria-label="QRTrust Cinematic 3D Entrance"
    >
      {/* 3D WebGL Canvas Layer */}
      <div className="intro-canvas-container">
        <IntroErrorBoundary onError={finishIntro}>
          <Canvas
            camera={{ position: [0, 0, 5.4], fov: 50 }}
            dpr={[1, 2]}
            gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
          >
            <ambientLight intensity={0.8} />
            <IntroCamera phase={phase} progress={progress} />
            <IntroHexagon phase={phase} progress={progress} />
          </Canvas>
        </IntroErrorBoundary>
      </div>

      {/* Cyber Vignette & Lighting */}
      <div className="intro-vignette" />
      <div className={`intro-light-burst ${phase >= 3 ? 'active' : ''}`} />

      {/* Text Branding Reveal (Direct from Reference Video) */}
      <div 
        className="intro-content"
        style={{
          opacity: phase >= 2 && phase < 4 ? 1 : 0,
          transform: phase >= 3 ? 'scale(1.2)' : 'scale(1)',
          transition: 'all 0.4s cubic-bezier(0.16, 1, 0.3, 1)'
        }}
      >
        <h1 className="intro-title">
          {typedTitle || 'QR TRUST'}
        </h1>
        {showSubtitle && (
          <div className="intro-subtitle">
            SCAN BEFORE YOU TRUST
          </div>
        )}
      </div>

      {/* Skip Button matching video reference */}
      <button 
        type="button"
        className="intro-skip-btn"
        onClick={finishIntro}
        aria-label="Skip cinematic intro"
      >
        Skip
      </button>
    </div>
  );
};
