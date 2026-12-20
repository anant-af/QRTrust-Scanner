import React, { useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';

const DataLayer = ({ radius = 2, speed = 0.5, opacity = 0.3, color = '#3B82F6', position = [0, 0, 0] }) => {
  const meshRef = useRef();

  useFrame((state, delta) => {
    if (meshRef.current) {
      meshRef.current.rotation.y += delta * speed;
      meshRef.current.rotation.z += delta * speed * 0.5;
    }
  });

  return (
    <mesh ref={meshRef} position={position}>
      <cylinderGeometry args={[radius, radius, 0.1, 64, 1, true]} />
      <meshBasicMaterial
        color={color}
        transparent
        opacity={opacity}
        side={THREE.DoubleSide}
        wireframe={true}
        blending={THREE.AdditiveBlending}
      />
    </mesh>
  );
};

export default DataLayer;
