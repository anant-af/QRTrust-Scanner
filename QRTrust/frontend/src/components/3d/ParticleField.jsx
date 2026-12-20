/* eslint-disable react/purity */
import { useMemo, useRef, memo } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';

export const ParticleField = memo(({ count = 400, color = '#3B82F6', spread = 20 }) => {
  const meshRef = useRef();

  // Memoize particle positions and random phases for performance
  const [positions, phases] = useMemo(() => {
    const pos = new Float32Array(count * 3);
    const ph = new Float32Array(count);
    for (let i = 0; i < count; i++) {
      pos[i * 3] = (Math.random() - 0.5) * spread;     // x
      pos[i * 3 + 1] = (Math.random() - 0.5) * spread; // y
      pos[i * 3 + 2] = (Math.random() - 0.5) * spread; // z
      ph[i] = Math.random() * Math.PI * 2;             // phase
    }
    return [pos, ph];
  }, [count, spread]);

  useFrame((state) => {
    if (!meshRef.current) return;
    const time = state.clock.getElapsedTime();
    const positionsAttr = meshRef.current.geometry.attributes.position;
    
    // Subtle vertical floating motion for each particle
    for (let i = 0; i < count; i++) {
      positionsAttr.array[i * 3 + 1] += Math.sin(time * 0.5 + phases[i]) * 0.005;
    }
    positionsAttr.needsUpdate = true;
    
    // Slow ambient rotation of the entire field
    meshRef.current.rotation.y = time * 0.015;
  });

  return (
    <points ref={meshRef}>
      <bufferGeometry>
        <bufferAttribute
          attach="attributes-position"
          count={positions.length / 3}
          array={positions}
          itemSize={3}
        />
      </bufferGeometry>
      <pointsMaterial 
        size={0.05} 
        color={color} 
        transparent 
        opacity={0.4} 
        sizeAttenuation 
        blending={THREE.AdditiveBlending}
        depthWrite={false}
      />
    </points>
  );
});

ParticleField.displayName = 'ParticleField';
