import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { 
  ShieldAlert, Scan, QrCode, Search, ShieldCheck, 
  AlertOctagon, Link2, Smartphone, FileText, CheckCircle2, 
  Zap, Lock, ArrowRight, Eye, AlertTriangle, Code, 
  Layers, Puzzle, MessageSquare, ExternalLink, Activity
} from 'lucide-react';
import { Card, Button } from '../components/ui';
import { setSceneState } from '../context/sceneStore';

// FadeIn Component for scroll animations
const FadeInSection = ({ children, delay = 0 }) => {
  const [isVisible, setVisible] = useState(false);
  const domRef = useRef();

  useEffect(() => {
    const node = domRef.current;
    if (!node) return;
    
    const observer = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          setVisible(true);
          observer.unobserve(node);
        }
      });
    }, { threshold: 0.1, rootMargin: "0px 0px -50px 0px" });
    
    observer.observe(node);
    return () => {
      observer.unobserve(node);
    };
  }, []);

  return (
    <div
      ref={domRef}
      style={{
        opacity: isVisible ? 1 : 0,
        transform: isVisible ? 'translateY(0)' : 'translateY(16px)',
        transition: `opacity 0.5s ease-out ${delay}s, transform 0.5s ease-out ${delay}s`,
        width: '100%'
      }}
    >
      {children}
    </div>
  );
};

const Home = () => {
  const navigate = useNavigate();

  const scrollToSection = (id) => {
    const element = document.getElementById(id);
    if (element) {
      element.scrollIntoView({ behavior: 'smooth' });
    }
  };

  useEffect(() => {
    setSceneState({
      cameraPosition: [0, 0, 8],
      parallaxEnabled: true,
      showGrid: true,
      showParticles: true,
      gridColor: '#98E300',
      particleColor: '#98E300',
      coreStatus: 'analyzing',
      corePosition: [0, 1, -2],
      coreScale: 1.8,
      showBeam: true,
      beamActive: true,
      beamStatus: 'analyzing',
      beamRadius: 4.5,
      beamSpeed: 1,
      showDataLayer: false
    });
  }, []);

  return (
    <div style={{ width: '100%', overflowX: 'hidden' }}>
      
      {/* =====================================================================
          01: HERO SECTION (Watermelon UI Aesthetic)
          ===================================================================== */}
      <section style={{ 
        position: 'relative', 
        width: '100%', 
        minHeight: 'calc(100vh - 60px)', 
        display: 'flex', 
        flexDirection: 'column', 
        justifyContent: 'center', 
        alignItems: 'center',
        padding: 'var(--space-12) var(--space-6)',
        textAlign: 'center'
      }}>
        
        <div style={{ maxWidth: '900px', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
          
          {/* Watermelon Pill Badge */}
          <FadeInSection delay={0.05}>
            <div style={{ marginBottom: 'var(--space-6)' }}>
              <span className="wm-pill">
                <span style={{ 
                  width: '6px', 
                  height: '6px', 
                  borderRadius: '50%', 
                  background: 'var(--color-brand)',
                  boxShadow: '0 0 6px var(--color-brand)' 
                }} />
                ZERO-TRUST SECURITY — FREE FOREVER
              </span>
            </div>
          </FadeInSection>
          
          {/* Main Watermelon Hero Heading */}
          <FadeInSection delay={0.15}>
            <h1 style={{ 
              fontSize: 'clamp(2.5rem, 6.5vw, 4.75rem)', 
              fontWeight: 800, 
              lineHeight: 1.05, 
              letterSpacing: '-0.035em', 
              color: '#FFFFFF',
              marginBottom: 'var(--space-6)'
            }}>
              Autonomous Security<br />
              Built for <span className="text-watermelon">defenders</span>
            </h1>
          </FadeInSection>
          
          {/* Monospace Subtitle */}
          <FadeInSection delay={0.25}>
            <p style={{ 
              fontFamily: 'var(--font-mono)', 
              color: '#A1A1AA', 
              fontSize: 'clamp(0.875rem, 1.4vw, 1rem)', 
              maxWidth: '680px', 
              lineHeight: 1.6, 
              marginBottom: 'var(--space-8)',
              letterSpacing: '-0.01em'
            }}>
              Zero-trust QR inspection and real-time destination intelligence crafted for modern teams. Scan, inspect, and verify — no blind trust.
            </p>
          </FadeInSection>
          
          {/* Action Buttons */}
          <FadeInSection delay={0.35}>
            <div style={{ display: 'flex', gap: 'var(--space-4)', flexWrap: 'wrap', justifyContent: 'center', marginBottom: 'var(--space-12)' }}>
              <Button 
                variant="primary" 
                size="lg" 
                onClick={() => navigate('/scanner')} 
                style={{ 
                  padding: '0.75rem 1.75rem',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                  fontSize: '0.875rem'
                }}
              >
                Launch Scanner <ArrowRight size={16} />
              </Button>
              <Button 
                variant="outline" 
                size="lg" 
                onClick={() => navigate('/scanner')} 
                style={{ 
                  padding: '0.75rem 1.75rem',
                  fontSize: '0.875rem'
                }}
              >
                Check a URL
              </Button>
            </div>
          </FadeInSection>

          {/* Social Proof / Metrics Ribbon */}
          <FadeInSection delay={0.45}>
            <div style={{ 
              display: 'flex', 
              flexDirection: 'column', 
              alignItems: 'center', 
              gap: 'var(--space-3)',
              marginTop: 'var(--space-4)'
            }}>
              <div style={{ 
                fontFamily: 'var(--font-mono)', 
                fontSize: '0.6875rem', 
                color: '#71717A', 
                letterSpacing: '0.12em',
                textTransform: 'uppercase'
              }}>
                ─── TRUSTED BY DEFENDERS WORLDWIDE ───
              </div>
              <div style={{ display: 'flex', gap: '0.625rem', flexWrap: 'wrap', justifyContent: 'center' }}>
                <span style={{ 
                  fontFamily: 'var(--font-mono)', 
                  fontSize: '0.6875rem', 
                  color: '#A1A1AA', 
                  background: '#090909', 
                  border: '1px solid rgba(255, 255, 255, 0.1)', 
                  padding: '0.25rem 0.65rem', 
                  borderRadius: '3px' 
                }}>
                  600+ VERIFIED SCANS
                </span>
                <span style={{ 
                  fontFamily: 'var(--font-mono)', 
                  fontSize: '0.6875rem', 
                  color: '#A1A1AA', 
                  background: '#090909', 
                  border: '1px solid rgba(255, 255, 255, 0.1)', 
                  padding: '0.25rem 0.65rem', 
                  borderRadius: '3px' 
                }}>
                  100% HEURISTICS
                </span>
                <span style={{ 
                  fontFamily: 'var(--font-mono)', 
                  fontSize: '0.6875rem', 
                  color: '#A1A1AA', 
                  background: '#090909', 
                  border: '1px solid rgba(255, 255, 255, 0.1)', 
                  padding: '0.25rem 0.65rem', 
                  borderRadius: '3px' 
                }}>
                  ZERO TRACKING
                </span>
              </div>
            </div>
          </FadeInSection>
        </div>
      </section>

      {/* =====================================================================
          02: TELEMETRY DATA / METRICS (Direct Watermelon Reference)
          ===================================================================== */}
      <section id="telemetry" style={{ 
        padding: 'var(--space-24) var(--space-6)', 
        background: '#050505', 
        borderTop: '1px solid rgba(255, 255, 255, 0.08)' 
      }}>
        <div style={{ maxWidth: '1160px', margin: '0 auto' }}>
          
          <FadeInSection>
            <div style={{ textAlign: 'center', marginBottom: 'var(--space-16)' }}>
              <div className="wm-tag" style={{ marginBottom: 'var(--space-3)' }}>
                // TELEMETRY DATA
              </div>
              <h2 style={{ 
                fontSize: 'clamp(2rem, 4.5vw, 3.25rem)', 
                fontWeight: 800, 
                letterSpacing: '-0.03em', 
                color: '#FFFFFF',
                marginBottom: 'var(--space-4)'
              }}>
                Everything you need to <span className="text-watermelon">defend faster</span>
              </h2>
              <p style={{ 
                fontFamily: 'var(--font-mono)', 
                color: '#71717A', 
                fontSize: '0.8125rem', 
                maxWidth: '680px', 
                margin: '0 auto', 
                letterSpacing: '0.06em',
                lineHeight: 1.6,
                textTransform: 'uppercase'
              }}>
                STOP BLINDLY EXECUTING QR CODES. QRTRUST PROVIDES AN UNCOMPROMISING CATALOG OF REAL-TIME DESTINATION & PAYLOAD VERIFICATION INSTRUMENTS.
              </p>
            </div>
          </FadeInSection>

          {/* 4 Metric Cards with Corner Accents */}
          <div style={{ 
            display: 'grid', 
            gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', 
            gap: 'var(--space-6)' 
          }}>
            {[
              { stat: '100%', label: 'ZERO-TRUST INSPECTIONS', icon: <Code size={20} color="var(--color-brand)" /> },
              { stat: '<15ms', label: 'HEURISTIC LATENCY', icon: <Zap size={20} color="var(--color-brand)" /> },
              { stat: '4-TIER', label: 'REDIRECT UNPACKING', icon: <Layers size={20} color="var(--color-brand)" /> },
              { stat: '24/7', label: 'THREAT INDICATORS', icon: <ShieldAlert size={20} color="var(--color-brand)" /> },
            ].map((item, idx) => (
              <FadeInSection key={item.label} delay={idx * 0.1}>
                <Card 
                  variant="surface" 
                  corners={true} 
                  style={{ 
                    padding: 'var(--space-8) var(--space-6)', 
                    display: 'flex', 
                    flexDirection: 'column', 
                    alignItems: 'center', 
                    textAlign: 'center',
                    background: '#080808'
                  }}
                >
                  <div style={{ marginBottom: 'var(--space-4)' }}>
                    {item.icon}
                  </div>
                  <div style={{ 
                    fontSize: '3rem', 
                    fontWeight: 800, 
                    color: '#FFFFFF', 
                    letterSpacing: '-0.03em', 
                    lineHeight: 1, 
                    marginBottom: 'var(--space-3)' 
                  }}>
                    {item.stat}
                  </div>
                  <div style={{ 
                    fontFamily: 'var(--font-mono)', 
                    fontSize: '0.6875rem', 
                    color: '#A1A1AA', 
                    letterSpacing: '0.1em', 
                    fontWeight: 600,
                    textTransform: 'uppercase' 
                  }}>
                    {item.label}
                  </div>
                </Card>
              </FadeInSection>
            ))}
          </div>

        </div>
      </section>

      {/* =====================================================================
          03: WHY CHOOSE QRTRUST? (Watermelon Technical Grid)
          ===================================================================== */}
      <section style={{ 
        padding: 'var(--space-24) var(--space-6)', 
        background: '#000000', 
        borderTop: '1px solid rgba(255, 255, 255, 0.08)' 
      }}>
        <div style={{ maxWidth: '1160px', margin: '0 auto' }}>
          
          <FadeInSection>
            <div style={{ textAlign: 'center', marginBottom: 'var(--space-16)' }}>
              <div className="wm-tag" style={{ marginBottom: 'var(--space-3)' }}>
                // ARCHITECTURE & DEFENSE
              </div>
              <h2 style={{ 
                fontSize: 'clamp(2rem, 4.5vw, 3.25rem)', 
                fontWeight: 800, 
                letterSpacing: '-0.03em', 
                color: '#FFFFFF' 
              }}>
                Why choose <span className="text-watermelon">QRTrust</span> Defense?
              </h2>
            </div>
          </FadeInSection>

          {/* 4 Feature Panels */}
          <div style={{ 
            display: 'grid', 
            gridTemplateColumns: 'repeat(auto-fit, minmax(460px, 1fr))', 
            gap: 'var(--space-8)' 
          }}>
            
            {/* Feature 1: Open Source & Transparent */}
            <FadeInSection delay={0.1}>
              <Card variant="surface" corners={true} style={{ height: '100%', padding: 'var(--space-8)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ flex: 1, paddingRight: 'var(--space-6)' }}>
                  <div style={{ color: 'var(--color-brand)', marginBottom: 'var(--space-4)', fontFamily: 'var(--font-mono)', fontSize: '1.25rem' }}>
                    {'{...}'}
                  </div>
                  <h3 style={{ fontSize: '1.25rem', fontWeight: 700, color: '#FFFFFF', marginBottom: 'var(--space-3)', letterSpacing: '0.04em' }}>
                    100% ZERO-TRUST ARCHITECTURE
                  </h3>
                  <p style={{ fontFamily: 'var(--font-mono)', color: '#71717A', fontSize: '0.75rem', lineHeight: 1.7, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                    FREE FOR COMMERCIAL AND PERSONAL USE. NO STRINGS ATTACHED. DECODE, INSPECT DESTINATIONS, AND MITIGATE QR RISKS FASTER THAN EVER.
                  </p>
                </div>
                {/* Visual Vertex Tracer */}
                <div style={{ position: 'relative', width: '90px', height: '90px', borderLeft: '1px dashed rgba(255,255,255,0.15)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <div style={{ position: 'absolute', right: '10px', top: '15px', width: '6px', height: '6px', borderRadius: '50%', background: '#FFF' }} />
                  <div style={{ position: 'absolute', right: '40px', top: '45px', width: '8px', height: '8px', borderRadius: '50%', background: 'var(--color-brand)', boxShadow: '0 0 8px var(--color-brand)' }} />
                  <div style={{ position: 'absolute', right: '10px', bottom: '15px', width: '6px', height: '6px', borderRadius: '50%', background: '#FFF' }} />
                  {/* Connecting Neon Lines */}
                  <svg width="60" height="70" style={{ position: 'absolute', right: '12px' }}>
                    <line x1="50" y1="5" x2="20" y2="35" stroke="var(--color-brand)" strokeWidth="1.5" />
                    <line x1="20" y1="35" x2="50" y2="65" stroke="var(--color-brand)" strokeWidth="1.5" />
                  </svg>
                </div>
              </Card>
            </FadeInSection>

            {/* Feature 2: Multi-Engine Radar */}
            <FadeInSection delay={0.2}>
              <Card variant="surface" corners={true} style={{ height: '100%', padding: 'var(--space-8)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ flex: 1, paddingRight: 'var(--space-6)' }}>
                  <div style={{ color: 'var(--color-brand)', marginBottom: 'var(--space-4)' }}>
                    <Puzzle size={24} />
                  </div>
                  <h3 style={{ fontSize: '1.25rem', fontWeight: 700, color: '#FFFFFF', marginBottom: 'var(--space-3)', letterSpacing: '0.04em' }}>
                    MULTI-ENGINE REPUTATION
                  </h3>
                  <p style={{ fontFamily: 'var(--font-mono)', color: '#71717A', fontSize: '0.75rem', lineHeight: 1.7, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                    EXHAUSTIVE REAL-TIME THREAT QUERIES COVERING IP REPUTATION, DOMAIN AGE HEURISTICS, ENCODED PARAMETER SPOOFING, AND MALICIOUS PAYLOADS.
                  </p>
                </div>
                {/* Visual Radar Animation */}
                <div className="wm-radar-container">
                  <div className="wm-radar-inner" />
                  <span className="wm-radar-crosshair">+</span>
                  <div className="wm-radar-blip" style={{ top: '25%', left: '30%' }} />
                  <div className="wm-radar-blip" style={{ bottom: '30%', right: '25%' }} />
                  <div style={{ position: 'absolute', right: '8px', top: '50%', transform: 'translateY(-50%)', fontFamily: 'var(--font-mono)', fontSize: '0.5625rem', color: '#52525B' }}>
                    X-AXIS
                  </div>
                </div>
              </Card>
            </FadeInSection>

            {/* Feature 3: Redirect Chain Unpacker */}
            <FadeInSection delay={0.3}>
              <Card variant="surface" corners={true} style={{ height: '100%', padding: 'var(--space-8)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ flex: 1, paddingRight: 'var(--space-6)' }}>
                  <div style={{ color: 'var(--color-brand)', marginBottom: 'var(--space-4)' }}>
                    <Layers size={24} />
                  </div>
                  <h3 style={{ fontSize: '1.25rem', fontWeight: 700, color: '#FFFFFF', marginBottom: 'var(--space-3)', letterSpacing: '0.04em' }}>
                    REDIRECT CHAIN TRACING
                  </h3>
                  <p style={{ fontFamily: 'var(--font-mono)', color: '#71717A', fontSize: '0.75rem', lineHeight: 1.7, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                    AUTOMATICALLY TRACE SHORTENERS AND INTERMEDIARY HOPS BEFORE YOUR DEVICE TOUCHES THEM. EXPOSE CLOAKED DESTINATIONS BEFORE CONNECTION.
                  </p>
                </div>
                {/* Visual Equalizer & Decentralized Protocol Badge */}
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.85rem' }}>
                  <div style={{ 
                    fontFamily: 'var(--font-mono)', 
                    fontSize: '0.5625rem', 
                    color: 'var(--color-brand)', 
                    letterSpacing: '0.08em', 
                    display: 'flex', 
                    alignItems: 'center', 
                    gap: '4px' 
                  }}>
                    <span style={{ width: '4px', height: '4px', borderRadius: '50%', background: 'var(--color-brand)' }} />
                    DECENTRALIZED PROTOCOL
                  </div>
                  <div className="wm-meter-bars">
                    <span className="wm-meter-bar active" style={{ height: '18px' }} />
                    <span className="wm-meter-bar active" style={{ height: '22px' }} />
                    <span className="wm-meter-bar active" style={{ height: '20px' }} />
                    <span className="wm-meter-bar active" style={{ height: '24px' }} />
                    <span className="wm-meter-bar active" style={{ height: '16px' }} />
                    <span className="wm-meter-bar active" style={{ height: '22px' }} />
                    <span className="wm-meter-bar active" style={{ height: '19px' }} />
                    <span className="wm-meter-bar active" style={{ height: '14px' }} />
                    <span className="wm-meter-bar" style={{ height: '14px' }} />
                    <span className="wm-meter-bar" style={{ height: '14px' }} />
                    <span className="wm-meter-bar" style={{ height: '14px' }} />
                  </div>
                </div>
              </Card>
            </FadeInSection>

            {/* Feature 4: Active Threat Indicator System */}
            <FadeInSection delay={0.4}>
              <Card variant="surface" corners={true} style={{ height: '100%', padding: 'var(--space-8)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ flex: 1, paddingRight: 'var(--space-6)' }}>
                  <div style={{ color: 'var(--color-brand)', marginBottom: 'var(--space-4)' }}>
                    <ShieldCheck size={24} />
                  </div>
                  <h3 style={{ fontSize: '1.25rem', fontWeight: 700, color: '#FFFFFF', marginBottom: 'var(--space-3)', letterSpacing: '0.04em' }}>
                    COMMUNITY-VERIFIED INTEL
                  </h3>
                  <p style={{ fontFamily: 'var(--font-mono)', color: '#71717A', fontSize: '0.75rem', lineHeight: 1.7, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                    CROWDSOURCED THREAT REPORTING WITH ADMIN VERIFICATION. ONCE CONFIRMED, THREAT INDICATORS ARE IMMUTABLY PROPAGATED TO PROTECT EVERY SCANNER.
                  </p>
                </div>
                {/* Visual SYS.READY Matrix */}
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.85rem' }}>
                  <div style={{ 
                    fontFamily: 'var(--font-mono)', 
                    fontSize: '0.5625rem', 
                    color: 'var(--color-brand)', 
                    letterSpacing: '0.08em', 
                    display: 'flex', 
                    alignItems: 'center', 
                    gap: '4px' 
                  }}>
                    <span style={{ width: '4px', height: '4px', borderRadius: '50%', background: 'var(--color-brand)' }} />
                    SYS.READY
                  </div>
                  <div className="wm-matrix-grid">
                    <span className="wm-matrix-cell active" />
                    <span className="wm-matrix-cell active" />
                    <span className="wm-matrix-cell" />
                    <span className="wm-matrix-cell active" />
                    <span className="wm-matrix-cell active" />
                    <span className="wm-matrix-cell" />
                    <span className="wm-matrix-cell active" />
                    <span className="wm-matrix-cell active" />
                    <span className="wm-matrix-cell active" />
                  </div>
                  <div style={{ width: '40px', height: '2px', background: 'var(--color-brand)' }} />
                </div>
              </Card>
            </FadeInSection>

          </div>
        </div>
      </section>

      {/* =====================================================================
          04: WORKFLOW PIPELINE (Inspection Steps)
          ===================================================================== */}
      <section id="workflow" style={{ 
        padding: 'var(--space-24) var(--space-6)', 
        background: '#050505', 
        borderTop: '1px solid rgba(255, 255, 255, 0.08)' 
      }}>
        <div style={{ maxWidth: '1160px', margin: '0 auto' }}>
          
          <FadeInSection>
            <div style={{ textAlign: 'center', marginBottom: 'var(--space-16)' }}>
              <div className="wm-tag" style={{ marginBottom: 'var(--space-3)' }}>
                // ANALYSIS PIPELINE
              </div>
              <h2 style={{ 
                fontSize: 'clamp(2rem, 4.5vw, 3.25rem)', 
                fontWeight: 800, 
                letterSpacing: '-0.03em', 
                color: '#FFFFFF',
                marginBottom: 'var(--space-4)'
              }}>
                Six-Stage Verification Flow
              </h2>
              <p style={{ 
                fontFamily: 'var(--font-mono)', 
                color: '#71717A', 
                fontSize: '0.8125rem', 
                maxWidth: '680px', 
                margin: '0 auto', 
                letterSpacing: '0.06em',
                textTransform: 'uppercase'
              }}>
                A RIGID DETERMINISTIC PIPELINE THAT EXTRACTS, ANALYZES, AND CORRELATES DESTINATION TELEMETRY.
              </p>
            </div>
          </FadeInSection>

          <div style={{ 
            display: 'grid', 
            gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', 
            gap: 'var(--space-6)' 
          }}>
            {[
              { num: '01', title: 'SCAN OR PASTE', desc: 'Acquire target via camera optical stream, image upload, or manual URL input.', icon: <Scan size={20} /> },
              { num: '02', title: 'DECODE PAYLOAD', desc: 'Isolate and extract raw payload bytes without triggering execution.', icon: <QrCode size={20} /> },
              { num: '03', title: 'CLASSIFY SCHEMA', desc: 'Inspect URI scheme: URL, UPI payment string, Wi-Fi configuration, or plain text.', icon: <Search size={20} /> },
              { num: '04', title: 'TRACE REDIRECTS', desc: 'Follow destination redirects and domain transitions through our headless proxy.', icon: <Layers size={20} /> },
              { num: '05', title: 'VERIFY INDICATORS', desc: 'Correlate domain against active database threats, spoof patterns, and reputation feeds.', icon: <ShieldAlert size={20} /> },
              { num: '06', title: 'DECISION EVIDENCE', desc: 'Deliver an objective verdict (SAFE, SUSPICIOUS, MALICIOUS) with actionable evidence.', icon: <AlertOctagon size={20} /> },
            ].map((step, idx) => (
              <FadeInSection key={step.num} delay={idx * 0.08}>
                <Card 
                  variant="surface" 
                  corners={true} 
                  style={{ 
                    padding: 'var(--space-6)', 
                    background: '#080808',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 'var(--space-3)',
                    height: '100%'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div style={{ 
                      width: '36px', height: '36px', 
                      borderRadius: '4px', 
                      border: '1px solid rgba(255, 255, 255, 0.12)', 
                      display: 'flex', alignItems: 'center', justifyContent: 'center',
                      color: 'var(--color-brand)',
                      background: 'rgba(152, 227, 0, 0.05)'
                    }}>
                      {step.icon}
                    </div>
                    <span style={{ 
                      fontFamily: 'var(--font-mono)', 
                      fontSize: '0.8125rem', 
                      color: 'var(--color-brand)', 
                      fontWeight: 700 
                    }}>
                      [{step.num}]
                    </span>
                  </div>
                  <h4 style={{ fontSize: '1rem', fontWeight: 700, color: '#FFFFFF', margin: 0, letterSpacing: '0.04em' }}>
                    {step.title}
                  </h4>
                  <p style={{ fontFamily: 'var(--font-mono)', color: '#71717A', fontSize: '0.75rem', lineHeight: 1.6, margin: 0 }}>
                    {step.desc}
                  </p>
                </Card>
              </FadeInSection>
            ))}
          </div>

        </div>
      </section>

      {/* =====================================================================
          05: COMMUNITY FEEDBACK (Watermelon Review Cards)
          ===================================================================== */}
      <section style={{ 
        padding: 'var(--space-24) var(--space-6)', 
        background: '#000000', 
        borderTop: '1px solid rgba(255, 255, 255, 0.08)' 
      }}>
        <div style={{ maxWidth: '1160px', margin: '0 auto' }}>
          
          <FadeInSection>
            <div style={{ textAlign: 'center', marginBottom: 'var(--space-16)' }}>
              <div className="wm-tag" style={{ marginBottom: 'var(--space-3)' }}>
                // COMMUNITY FEEDBACK
              </div>
              <h2 style={{ 
                fontSize: 'clamp(2rem, 4.5vw, 3.25rem)', 
                fontWeight: 800, 
                letterSpacing: '-0.03em', 
                color: '#FFFFFF',
                marginBottom: 'var(--space-4)'
              }}>
                Loved by <span className="text-watermelon">builders & defenders</span>
              </h2>
              <p style={{ 
                fontFamily: 'var(--font-mono)', 
                color: '#71717A', 
                fontSize: '0.8125rem', 
                maxWidth: '680px', 
                margin: '0 auto', 
                letterSpacing: '0.06em',
                lineHeight: 1.6,
                textTransform: 'uppercase'
              }}>
                DON'T JUST TAKE OUR WORD FOR IT. REAL INCIDENTS MITIGATED AND FEEDBACK FROM SECURITY PRACTITIONERS.
              </p>
            </div>
          </FadeInSection>

          {/* 3 Watermelon Style Feedback Cards */}
          <div style={{ 
            display: 'grid', 
            gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', 
            gap: 'var(--space-8)' 
          }}>
            {[
              {
                tag: 'DM',
                handle: 'KAPISHDIMA',
                sub: '@kapish_dima',
                text: '"Man, it\'s awesome! We caught a fraudulent parking meter overlay QR code in seconds. The URL analysis showed the spoofed payment domain instantly."'
              },
              {
                tag: 'INCIDENT REPORT',
                handle: 'ELENA_SEC',
                sub: '@elena_infosec',
                text: '"This is one of the best zero-trust tools built for everyday mobile security. The dark aesthetic and redirect tracer unpacked a 3-hop phishing link cleanly."'
              },
              {
                tag: 'DM',
                handle: 'DEV_GURI',
                sub: '@guri__vi',
                text: '"Yo that\'s cool man, specially the admin verification pipeline. When our team reported an active malicious link, it propagated protections instantly."'
              }
            ].map((card, idx) => (
              <FadeInSection key={card.handle} delay={idx * 0.1}>
                <Card 
                  variant="surface" 
                  corners={true} 
                  style={{ 
                    padding: 'var(--space-6)', 
                    background: '#080808', 
                    display: 'flex', 
                    flexDirection: 'column', 
                    justifyContent: 'space-between',
                    minHeight: '200px'
                  }}
                >
                  <div>
                    {/* Top Tag & Network Glyph */}
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-4)' }}>
                      <span style={{ 
                        fontFamily: 'var(--font-mono)', 
                        fontSize: '0.625rem', 
                        color: 'var(--color-brand)', 
                        border: '1px solid rgba(152, 227, 0, 0.3)', 
                        padding: '0.15rem 0.5rem', 
                        borderRadius: '3px',
                        background: 'rgba(152, 227, 0, 0.05)',
                        letterSpacing: '0.05em'
                      }}>
                        {card.tag}
                      </span>
                      <span style={{ color: '#52525B', fontSize: '0.8125rem' }}>✕</span>
                    </div>

                    {/* Monospace Quote */}
                    <p style={{ 
                      fontFamily: 'var(--font-mono)', 
                      color: '#E4E4E7', 
                      fontSize: '0.8125rem', 
                      lineHeight: 1.6, 
                      marginBottom: 'var(--space-6)' 
                    }}>
                      {card.text}
                    </p>
                  </div>

                  {/* Author metadata */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', borderTop: '1px solid rgba(255, 255, 255, 0.06)', paddingTop: 'var(--space-3)' }}>
                    <div style={{ 
                      width: '28px', height: '28px', 
                      borderRadius: '50%', 
                      background: 'rgba(152, 227, 0, 0.15)', 
                      border: '1px solid var(--color-brand)', 
                      display: 'flex', alignItems: 'center', justifyContent: 'center',
                      color: 'var(--color-brand)',
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.6875rem',
                      fontWeight: 700
                    }}>
                      {card.handle[0]}
                    </div>
                    <div>
                      <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', fontWeight: 700, color: '#FFFFFF', letterSpacing: '0.04em' }}>
                        {card.handle}
                      </div>
                      <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.625rem', color: '#71717A' }}>
                        {card.sub}
                      </div>
                    </div>
                  </div>
                </Card>
              </FadeInSection>
            ))}
          </div>

        </div>
      </section>

      {/* =====================================================================
          06: FINAL CALL TO ACTION
          ===================================================================== */}
      <section style={{ 
        padding: 'var(--space-24) var(--space-6)', 
        background: '#050505', 
        borderTop: '1px solid rgba(255, 255, 255, 0.08)',
        textAlign: 'center'
      }}>
        <div style={{ maxWidth: '800px', margin: '0 auto' }}>
          <FadeInSection>
            <Card variant="surface" corners={true} style={{ padding: 'var(--space-12) var(--space-8)', background: '#080808' }}>
              <div className="wm-tag" style={{ marginBottom: 'var(--space-4)' }}>
                // READY TO DEPLOY
              </div>
              <h2 style={{ 
                fontSize: 'clamp(2rem, 4vw, 3rem)', 
                fontWeight: 800, 
                letterSpacing: '-0.03em', 
                color: '#FFFFFF', 
                marginBottom: 'var(--space-4)' 
              }}>
                Inspect every QR before you open it.
              </h2>
              <p style={{ 
                fontFamily: 'var(--font-mono)', 
                color: '#A1A1AA', 
                fontSize: '0.875rem', 
                maxWidth: '560px', 
                margin: '0 auto var(--space-8) auto',
                lineHeight: 1.6
              }}>
                Protect your devices, credentials, and financial transactions from malicious payloads. Free and open source.
              </p>
              <div style={{ display: 'flex', justifyContent: 'center', gap: 'var(--space-4)' }}>
                <Button 
                  variant="primary" 
                  size="lg" 
                  onClick={() => navigate('/scanner')} 
                  style={{ padding: '0.75rem 2rem', fontSize: '0.875rem' }}
                >
                  Launch QRTrust Scanner <ArrowRight size={16} />
                </Button>
              </div>
            </Card>
          </FadeInSection>
        </div>
      </section>

    </div>
  );
};

export default Home;
