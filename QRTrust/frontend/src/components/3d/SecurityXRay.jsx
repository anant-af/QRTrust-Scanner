import React, { useRef, useMemo } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import { OrbitControls, Text, Float, Line, Environment } from '@react-three/drei';
import { SceneErrorBoundary } from './SceneErrorBoundary';
import * as THREE from 'three';

const GLASS_MATERIAL = new THREE.MeshPhysicalMaterial({
  color: '#0f172a',
  transparent: true,
  opacity: 0.7,
  roughness: 0.2,
  metalness: 0.8,
  clearcoat: 1,
  side: THREE.DoubleSide
});

const GlassPanel = ({ position, title, data, color, zIndex = 0 }) => {
  return (
    <Float floatIntensity={0.5} speed={2} rotationIntensity={0.2}>
      <group position={position}>
        <mesh material={GLASS_MATERIAL}>
          <planeGeometry args={[8, 3.5]} />
        </mesh>
        
        {/* Glow / Border */}
        <mesh position={[0, 0, -0.01]}>
          <planeGeometry args={[8.1, 3.6]} />
          <meshBasicMaterial color={color} wireframe transparent opacity={0.3} />
        </mesh>
        
        <Text position={[-3.6, 1.3, 0.05]} fontSize={0.25} color={color} anchorX="left" anchorY="middle" letterSpacing={0.1} fontWeight="bold">
          {title.toUpperCase()}
        </Text>
        
        <Text position={[-3.6, 0.2, 0.05]} fontSize={0.3} color="#ffffff" anchorX="left" anchorY="top" maxWidth={7.2} lineHeight={1.5}>
          {data || 'UNKNOWN / UNAVAILABLE'}
        </Text>
      </group>
    </Float>
  );
};

const AnimatedConnector = ({ start, end, color }) => {
  const lineRef = useRef();
  const materialRef = useRef();
  
  useFrame(({ clock }) => {
    if (materialRef.current) {
      // Animate dash offset for a flowing effect
      materialRef.current.dashOffset -= 0.02;
    }
  });

  return (
    <Line
      ref={lineRef}
      points={[start, end]}
      color={color}
      lineWidth={2}
      dashed
      dashSize={0.5}
      gapSize={0.5}
    >
      <lineDashedMaterial ref={materialRef} color={color} transparent opacity={0.5} dashSize={0.5} gapSize={0.5} />
    </Line>
  );
};

const XRayScene = ({ result }) => {
  // Extract data from result object safely
  const payloadStr = result.payload || 'UNKNOWN';
  
  let destStr = 'UNKNOWN';
  if (result.type === 'URL') destStr = `Destination: ${result.finalUrl || result.finalDomain || 'UNKNOWN'}`;
  if (result.type === 'UPI') destStr = `Payee: ${result.payeeName || 'UNKNOWN'} (${result.upiId || 'UNKNOWN'})`;
  if (result.type === 'WIFI') destStr = `SSID: ${result.ssid || 'UNKNOWN'}`;
  
  const contextStr = result.contextMismatch 
    ? `MISMATCH DETECTED\nExpected: ${result.contextMismatch.expected}\nActual: ${result.contextMismatch.actual}`
    : 'No severe context anomalies detected.';
    
  const evidenceStr = (result.evidence && result.evidence.length > 0) 
    ? result.evidence.join('\n') 
    : 'No explicit threat evidence found.';
    
  const riskStr = `${result.riskLevel} RISK\n\nRecommendation:\n${result.recommendation || 'Proceed with extreme caution.'}`;

  const getColor = (level) => {
    if (level === 'SAFE') return '#10B981';
    if (level === 'WARNING') return '#F59E0B';
    if (level === 'CRITICAL' || level === 'DANGER') return '#EF4444';
    return '#8B5CF6'; // Unknown
  };

  const riskColor = getColor(result.riskLevel);

  // Z-positions for layers
  const z1 = 8;
  const z2 = 4;
  const z3 = 0;
  const z4 = -4;
  const z5 = -8;

  return (
    <>
      <ambientLight intensity={0.8} />
      <directionalLight position={[10, 10, 5]} intensity={1} />
      <pointLight position={[-10, -10, -5]} intensity={0.5} color={riskColor} />
      
      <OrbitControls 
        makeDefault 
        minPolarAngle={Math.PI / 4} 
        maxPolarAngle={Math.PI * 3/4} 
        enablePan={false}
        enableZoom={true}
        minDistance={5}
        maxDistance={25}
      />

      <group position={[0, 0, 0]}>
        <GlassPanel position={[0, 0, z1]} title="Layer 1: Payload" data={payloadStr} color="#3B82F6" />
        <GlassPanel position={[0, 0, z2]} title="Layer 2: Destination / Action" data={destStr} color="#60A5FA" />
        <GlassPanel position={[0, 0, z3]} title="Layer 3: Context Analysis" data={contextStr} color="#FBBF24" />
        <GlassPanel position={[0, 0, z4]} title="Layer 4: Evidence & Reputation" data={evidenceStr} color={evidenceStr.includes('No explicit') ? '#94A3B8' : '#F59E0B'} />
        <GlassPanel position={[0, 0, z5]} title="Layer 5: Risk Assessment" data={riskStr} color={riskColor} />

        {/* Connectors */}
        <AnimatedConnector start={[0, -1.75, z1]} end={[0, 1.75, z2]} color="#3B82F6" />
        <AnimatedConnector start={[0, -1.75, z2]} end={[0, 1.75, z3]} color="#60A5FA" />
        <AnimatedConnector start={[0, -1.75, z3]} end={[0, 1.75, z4]} color="#FBBF24" />
        <AnimatedConnector start={[0, -1.75, z4]} end={[0, 1.75, z5]} color={riskColor} />
      </group>
      
      <Environment preset="city" />
    </>
  );
};

export const SecurityXRay = ({ result, onClose }) => {
  return (
    <div style={{
      position: 'fixed',
      inset: 0,
      zIndex: 9999,
      background: 'rgba(2, 6, 23, 0.95)',
      backdropFilter: 'blur(10px)',
      display: 'flex',
      flexDirection: 'column'
    }}>
      <div style={{
        position: 'absolute',
        top: 0, left: 0, right: 0,
        padding: 'var(--space-4)',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        zIndex: 10,
        borderBottom: '1px solid rgba(255,255,255,0.1)',
        background: 'rgba(0,0,0,0.5)'
      }}>
        <div>
          <h2 className="heading-cyber" style={{ margin: 0, fontSize: '1.25rem' }}>SECURITY X-RAY MODE</h2>
          <p style={{ margin: 0, color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>Spatial Intelligence Inspection</p>
        </div>
        <button 
          onClick={onClose}
          style={{
            background: 'transparent',
            border: '1px solid var(--color-border-strong)',
            color: 'white',
            padding: 'var(--space-2) var(--space-4)',
            borderRadius: 'var(--radius-sm)',
            cursor: 'pointer',
            fontFamily: 'var(--font-mono)'
          }}
        >
          EXIT X-RAY
        </button>
      </div>

      <div style={{ flex: 1, position: 'relative' }}>
        <SceneErrorBoundary>
          <Canvas 
            camera={{ position: [10, 5, 15], fov: 45 }}
            dpr={[1, 2]}
            gl={{ antialias: true, alpha: true }}
          >
            <XRayScene result={result} />
          </Canvas>
        </SceneErrorBoundary>
        
        {/* Interaction hints */}
        <div style={{
          position: 'absolute',
          bottom: 'var(--space-6)',
          left: '50%',
          transform: 'translateX(-50%)',
          background: 'rgba(0,0,0,0.6)',
          padding: 'var(--space-2) var(--space-4)',
          borderRadius: '20px',
          border: '1px solid var(--color-border-subtle)',
          color: 'var(--color-text-secondary)',
          fontSize: '0.875rem',
          pointerEvents: 'none',
          fontFamily: 'var(--font-mono)'
        }}>
          DRAG TO ROTATE &bull; SCROLL TO ZOOM
        </div>
      </div>
    </div>
  );
};
