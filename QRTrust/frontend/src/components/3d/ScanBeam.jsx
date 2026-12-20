import { useRef, memo } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';

const STATUS_HEX_COLORS = {
  analyzing: '#3B82F6',
  safe: '#10B981',
  warning: '#F59E0B',
  danger: '#EF4444',
  unknown: '#64748B'
};

export const ScanBeam = memo(({ status = 'analyzing', active = true, radius = 2.5, speed = 2 }) => {
  const meshRef = useRef();
  
  const hexColor = STATUS_HEX_COLORS[status] || STATUS_HEX_COLORS.analyzing;

  useFrame((state) => {
    if (!active || !meshRef.current) return;
    const time = state.clock.getElapsedTime();
    // Smooth oscillation along the Y-axis
    meshRef.current.position.y = Math.sin(time * speed) * 2;
    // Continuous rotation around Z-axis (which is mapped to local Y due to group rotation)
    meshRef.current.rotation.z = time * speed;
  });

  if (!active) return null;

  return (
    <mesh ref={meshRef} rotation={[Math.PI / 2, 0, 0]}>
      <ringGeometry args={[radius, radius + 0.05, 64]} />
      <meshBasicMaterial 
        color={hexColor} 
        side={THREE.DoubleSide} 
        transparent 
        opacity={0.6} 
        blending={THREE.AdditiveBlending} 
      />
    </mesh>
  );
});

ScanBeam.displayName = 'ScanBeam';
