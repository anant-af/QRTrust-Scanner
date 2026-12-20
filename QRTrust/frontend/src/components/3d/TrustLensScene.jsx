import React, { Suspense, useEffect, useState } from 'react';
import { Canvas } from '@react-three/fiber';
import { Grid } from '@react-three/drei';
import { CameraController } from './CameraController';
import { ParticleField } from './ParticleField';
import { SceneErrorBoundary } from './SceneErrorBoundary';

export const TrustLensScene = ({ 
  children, 
  cameraPosition = [0, 0, 6],
  cameraLookAt = [0, 0, 0],
  parallaxEnabled = true,
  ambientIntensity = 0.5,
  showGrid = true,
  gridColor = '#3B82F6',
  showParticles = true,
  particleColor = '#3B82F6',
  className = '',
  style = {}
}) => {
  const [reducedMotion, setReducedMotion] = useState(() => window.matchMedia('(prefers-reduced-motion: reduce)').matches);

  useEffect(() => {
    const mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    
    const handler = (e) => setReducedMotion(e.matches);
    mediaQuery.addEventListener('change', handler);
    return () => mediaQuery.removeEventListener('change', handler);
  }, []);

  return (
    <div 
      className={`trust-lens-container ${className}`} 
      style={{ 
        width: '100%', 
        height: '100%', 
        position: 'absolute', 
        top: 0, 
        left: 0, 
        zIndex: -1, 
        pointerEvents: 'none',
        ...style
      }}
    >
      <SceneErrorBoundary>
        <Canvas 
          camera={{ position: cameraPosition, fov: 60 }} 
          dpr={[1, 2]} // Optimize for device pixel ratio, capped at 2 for performance
          gl={{ antialias: true, alpha: true, powerPreference: "high-performance" }}
          frameloop={reducedMotion ? 'demand' : 'always'}
        >
          <Suspense fallback={null}>
            <CameraController 
              targetPosition={cameraPosition} 
              lookAt={cameraLookAt} 
              parallaxEnabled={parallaxEnabled && !reducedMotion} 
            />
            
            <ambientLight intensity={ambientIntensity} />
            
            {showParticles && !reducedMotion && (
              <ParticleField color={particleColor} />
            )}
            
            {showGrid && (
              <Grid 
                infiniteGrid 
                fadeDistance={30} 
                cellColor={gridColor} 
                sectionColor={gridColor} 
                position={[0, -3, 0]} 
                transparent 
                opacity={0.15} 
              />
            )}

            {children}
          </Suspense>
        </Canvas>
      </SceneErrorBoundary>
    </div>
  );
};
