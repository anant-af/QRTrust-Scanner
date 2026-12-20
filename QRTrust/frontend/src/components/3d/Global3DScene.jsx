import React, { useSyncExternalStore, Suspense, useEffect, useState } from 'react';
import { Canvas } from '@react-three/fiber';
import { Grid } from '@react-three/drei';
import { sceneStore } from '../../context/sceneStore';
import { CameraController } from './CameraController';
import { ParticleField } from './ParticleField';
import { SecurityCore } from './SecurityCore';
import { ScanBeam } from './ScanBeam';
import DataLayer from './DataLayer';
import { SceneErrorBoundary } from './SceneErrorBoundary';

export const Global3DScene = () => {
  const state = useSyncExternalStore(
    (listener) => sceneStore.subscribe(listener),
    () => sceneStore.state
  );
  
  const [reducedMotion, setReducedMotion] = useState(() => window.matchMedia('(prefers-reduced-motion: reduce)').matches);

  useEffect(() => {
    const mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    const handler = (e) => setReducedMotion(e.matches);
    mediaQuery.addEventListener('change', handler);
    return () => mediaQuery.removeEventListener('change', handler);
  }, []);

  return (
    <div 
      className="global-trust-lens-container" 
      style={{ 
        width: '100%', 
        height: '100vh', 
        position: 'fixed', 
        top: 0, 
        left: 0, 
        zIndex: -1, 
        pointerEvents: 'none',
      }}
    >
      <SceneErrorBoundary>
        <Canvas 
          camera={{ position: state.cameraPosition, fov: 60 }} 
          dpr={[1, 2]} 
          gl={{ antialias: true, alpha: true, powerPreference: "high-performance" }}
          frameloop={reducedMotion ? 'demand' : 'always'}
        >
          <Suspense fallback={null}>
            <CameraController 
              targetPosition={state.cameraPosition} 
              lookAt={state.cameraLookAt} 
              parallaxEnabled={state.parallaxEnabled && !reducedMotion} 
            />
            
            <ambientLight intensity={state.ambientIntensity} />
            
            {state.showParticles && !reducedMotion && (
              <ParticleField color={state.particleColor} />
            )}
            
            {state.showGrid && (
              <Grid 
                infiniteGrid 
                fadeDistance={30} 
                cellColor={state.gridColor} 
                sectionColor={state.gridColor} 
                position={[0, -3, 0]} 
                transparent 
                opacity={0.15} 
              />
            )}

            {state.coreStatus && (
              <SecurityCore 
                status={state.coreStatus} 
                position={state.corePosition || [0, 0, 0]} 
                scale={state.coreScale || 1} 
              />
            )}
            {state.showBeam && (
              <ScanBeam 
                status={state.beamStatus || 'analyzing'} 
                active={state.beamActive} 
                radius={state.beamRadius || 2} 
                speed={state.beamSpeed || 1} 
              />
            )}
            {state.showDataLayer && <DataLayer />}
          </Suspense>
        </Canvas>
      </SceneErrorBoundary>
    </div>
  );
};
