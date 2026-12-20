import React, { useEffect, useState, useRef } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router-dom';
import { scanService } from '../services/scanService';
import { Card, Button } from '../components/ui';
import { setSceneState } from '../context/sceneStore';
import { 
  CheckCircle, Globe, Link, User, Shield, 
  MapPin, Code, Tag, AlertTriangle, XCircle, ArrowRight, Activity, ShieldAlert, Shuffle
} from 'lucide-react';

const getPipelineDefinition = (payload) => {
  if (!payload) return [];
  if (payload.startsWith('upi://')) {
    return [
      { id: 'parsed', label: 'URI Parsed', icon: Link, steps: [1, 2] },
      { id: 'recipient', label: 'Recipient Extracted', icon: User, steps: [3] },
      { id: 'threat', label: 'Threat Check', icon: Shield, steps: [4, 5] },
      { id: 'context', label: 'Context Verification', icon: CheckCircle, steps: [6, 7, 8] }
    ];
  } else if (payload.startsWith('http://') || payload.startsWith('https://')) {
    return [
      { id: 'original', label: 'Original URL', icon: Globe, steps: [1, 2] },
      { id: 'redirects', label: 'Redirects Checked', icon: Shuffle, steps: [3, 4] },
      { id: 'destination', label: 'Final Destination', icon: MapPin, steps: [5] },
      { id: 'intelligence', label: 'Threat Intelligence', icon: ShieldAlert, steps: [6, 7, 8] }
    ];
  } else {
    return [
      { id: 'decoded', label: 'Payload Decoded', icon: Code, steps: [1, 2] },
      { id: 'classification', label: 'Content Classification', icon: Tag, steps: [3, 4, 5] },
      { id: 'risk', label: 'Risk Assessment', icon: AlertTriangle, steps: [6, 7, 8] }
    ];
  }
};

const Analysis = () => {
  const { id } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const payload = location.state?.payload;
  
  const [currentBackendStep, setCurrentBackendStep] = useState(0);
  const [statusLabel, setStatusLabel] = useState('Initializing Analysis Engine...');
  const [error, setError] = useState(null);
  const [pipeline] = useState(() => payload ? getPipelineDefinition(payload) : []);
  
  const timeoutRef = useRef(null);

  useEffect(() => {
    if (!payload) {
      navigate('/scanner', { replace: true });
      return;
    }

    const runAnalysis = async () => {
      const stages = [
        { step: 1, label: 'Decoding payload...' },
        { step: 3, label: 'Tracing redirects & destination...' },
        { step: 5, label: 'Querying threat intelligence...' },
        { step: 6, label: 'Evaluating security signals...' },
      ];
      let stageIdx = 0;
      setCurrentBackendStep(stages[0].step);
      setStatusLabel(stages[0].label);

      const progressTimer = setInterval(() => {
        stageIdx = Math.min(stageIdx + 1, stages.length - 1);
        setCurrentBackendStep(stages[stageIdx].step);
        setStatusLabel(stages[stageIdx].label);
      }, 900);

      try {
        // Implement timeout guard above backend 20s inspection limit
        const timeoutPromise = new Promise((_, reject) => {
          timeoutRef.current = setTimeout(() => {
            reject(new Error('TIMEOUT'));
          }, 25000);
        });
        
        const analyzePromise = scanService.analyzePayload(payload, (progress) => {
          clearInterval(progressTimer);
          setCurrentBackendStep(progress.step);
          setStatusLabel(progress.label);
        });

        const result = await Promise.race([analyzePromise, timeoutPromise]);
        
        clearInterval(progressTimer);
        clearTimeout(timeoutRef.current);
        setCurrentBackendStep(9);
        setStatusLabel('Analysis complete');
        
        // Let UI settle for a moment before navigating
        setTimeout(() => {
          navigate('/result', { state: { result, payload }, replace: true });
        }, 500);
      } catch (err) {
        clearInterval(progressTimer);
        clearTimeout(timeoutRef.current);
        console.error('Analysis failed:', err);
        setError(err.message === 'TIMEOUT' ? 'Service Timeout: Security Engine Unavailable' : (err.message || 'Analysis Pipeline Failure'));
      }
    };

    runAnalysis();

    setSceneState({
      cameraPosition: [0, 0, 5],
      parallaxEnabled: true,
      showGrid: true,
      showParticles: true,
      gridColor: '#98E300',
      particleColor: '#98E300',
      coreStatus: null,
      showBeam: true,
      beamActive: true,
      beamStatus: 'analyzing',
      beamRadius: 3.0,
      beamSpeed: 2,
      showDataLayer: false
    });

    return () => {
      if (timeoutRef.current) clearTimeout(timeoutRef.current);
    };
  }, [payload, navigate]);

  useEffect(() => {
    setSceneState({
      gridColor: error ? '#EF4444' : '#98E300',
      particleColor: error ? '#EF4444' : '#98E300',
      beamStatus: error ? 'danger' : 'analyzing',
      beamSpeed: error ? 0 : 2
    });
  }, [error]);

  const handleProceedWithError = () => {
    // Generate a fallback result indicating failure and high risk
    const fallbackResult = {
      id: id || Math.random().toString(36).substr(2, 9),
      timestamp: new Date().toISOString(),
      payload,
      type: 'UNKNOWN',
      riskLevel: 'WARNING',
      explanation: 'Analysis pipeline failed or timed out. External services might be unavailable. Treat this payload as untrusted.',
      evidence: ['Security services unavailable', 'Analysis incomplete'],
      paymentData: null,
      signals: [],
      recommendation: 'Do not proceed unless you are absolutely certain about the origin of this payload.'
    };
    navigate('/result', { state: { result: fallbackResult, payload }, replace: true });
  };

  const getStageStatus = (stageSteps) => {
    if (error) return 'error';
    const minStep = Math.min(...stageSteps);
    const maxStep = Math.max(...stageSteps);
    
    if (currentBackendStep > maxStep) return 'completed';
    if (currentBackendStep >= minStep && currentBackendStep <= maxStep) return 'active';
    return 'pending';
  };

  return (
    <div style={{ position: 'relative', width: '100%', minHeight: 'calc(100vh - 80px)', overflow: 'hidden', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
      
      {/* 3D Background is handled globally by Global3DScene via sceneStore */}
      
      <div style={{ position: 'relative', zIndex: 10, width: '100%', maxWidth: '700px', padding: 'var(--space-4)' }}>
        <div style={{ textAlign: 'center', marginBottom: 'var(--space-8)' }}>
          <Activity size={48} color={error ? 'var(--color-danger)' : 'var(--color-brand)'} style={{ marginBottom: 'var(--space-4)', animation: error ? 'none' : 'pulse 2s infinite' }} />
          <h1 className="heading-cyber" style={{ fontSize: '2rem', textShadow: '0 0 10px rgba(0,0,0,0.8)', color: error ? 'var(--color-danger)' : 'var(--color-text-primary)' }}>
            {error ? 'ANALYSIS FAILED' : 'ANALYSIS PIPELINE'}
          </h1>
          <p style={{ color: error ? 'var(--color-danger)' : 'var(--color-brand)', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.1em' }}>
            {error ? error : statusLabel}
          </p>
        </div>

        <Card variant="surface" corners={true} style={{ padding: 'var(--space-6)', position: 'relative', overflow: 'hidden', background: '#080808' }}>
          {error && (
            <div style={{ position: 'absolute', inset: 0, backgroundColor: 'rgba(239, 68, 68, 0.1)', zIndex: 0 }} />
          )}
          
          <div style={{ position: 'relative', zIndex: 1, display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
            {pipeline.map((stage, index) => {
              const status = getStageStatus(stage.steps);
              const isCompleted = status === 'completed';
              const isActive = status === 'active';
              const isError = status === 'error';
              
              let color = 'var(--color-text-secondary)';
              if (isError) color = 'var(--color-danger)';
              else if (isCompleted) color = 'var(--color-success)';
              else if (isActive) color = 'var(--color-brand)';

              const StageIcon = stage.icon;

              return (
                <div key={stage.id} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-4)', opacity: status === 'pending' ? 0.5 : 1, transition: 'all 0.3s ease' }}>
                  
                  {/* Status Indicator / Icon */}
                  <div style={{ 
                    width: '40px', height: '40px', borderRadius: '4px', 
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    backgroundColor: isError ? 'rgba(239, 68, 68, 0.2)' : isCompleted ? 'rgba(16, 185, 129, 0.2)' : isActive ? 'rgba(152, 227, 0, 0.2)' : 'rgba(255, 255, 255, 0.05)',
                    border: `1px solid ${color}`,
                    boxShadow: isActive ? `0 0 15px var(--color-brand-glow)` : 'none',
                    transition: 'all 0.3s ease'
                  }}>
                    {isError ? <XCircle size={20} color={color} /> : isCompleted ? <CheckCircle size={20} color={color} /> : <StageIcon size={20} color={color} />}
                  </div>

                  {/* Connecting Line (except last item) */}
                  {index < pipeline.length - 1 && (
                    <div style={{ 
                      position: 'absolute', 
                      left: '42px', // 24px (padding) + 20px (half icon width) - roughly
                      marginLeft: '-1px', // center the 2px line
                      marginTop: '40px', // below current icon
                      width: '2px', 
                      height: '24px', 
                      backgroundColor: isCompleted ? 'var(--color-success)' : 'var(--color-border-subtle)',
                      zIndex: -1
                    }} />
                  )}
                  
                  {/* Stage Details */}
                  <div style={{ flex: 1 }}>
                    <h3 style={{ margin: 0, fontSize: '1rem', color: isError ? 'var(--color-danger)' : isActive ? 'var(--color-brand)' : 'var(--color-text-primary)' }}>
                      {stage.label}
                    </h3>
                    {isActive && !isError && (
                      <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--color-text-secondary)', marginTop: 'var(--space-1)', fontStyle: 'italic' }}>
                        Processing...
                      </p>
                    )}
                  </div>

                </div>
              );
            })}
          </div>
          
          {error && (
             <div style={{ marginTop: 'var(--space-6)', paddingTop: 'var(--space-4)', borderTop: '1px solid rgba(239, 68, 68, 0.3)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <p style={{ color: 'var(--color-danger)', fontSize: '0.875rem', maxWidth: '70%' }}>
                  Security services failed to complete the analysis.
                </p>
                <Button variant="outline" onClick={handleProceedWithError} style={{ borderColor: 'var(--color-danger)', color: 'var(--color-danger)' }}>
                  View Fallback Result <ArrowRight size={16} style={{ marginLeft: 'var(--space-2)' }} />
                </Button>
             </div>
          )}
        </Card>
      </div>

      <style>{`
        @keyframes pulse {
          0% { transform: scale(1); opacity: 1; }
          50% { transform: scale(1.1); opacity: 0.8; }
          100% { transform: scale(1); opacity: 1; }
        }
      `}</style>
    </div>
  );
};

export default Analysis;
