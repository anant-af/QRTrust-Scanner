import React, { useRef, useMemo } from 'react';
import { useFrame } from '@react-three/fiber';
import { Sphere, Torus } from '@react-three/drei';
import * as THREE from 'three';

export const IntroHexagon = ({ phase, progress = 0 }) => {
  const groupRef = useRef();
  const hexRingRef = useRef();
  const outerHexRef = useRef();
  const coreRef = useRef();
  const haloRef = useRef();
  const particlesRef = useRef();

  // 6 Vertices of the hexagon
  const vertexPositions = useMemo(() => {
    const points = [];
    const radius = 1.6;
    for (let i = 0; i < 6; i++) {
      const angle = (i * Math.PI) / 3 + Math.PI / 6;
      points.push([radius * Math.cos(angle), radius * Math.sin(angle), 0]);
    }
    return points;
  }, []);

  // Ambient cyber particles
  const particleData = useMemo(() => {
    const count = 48;
    const positions = new Float32Array(count * 3);
    const speeds = new Float32Array(count);
    for (let i = 0; i < count; i++) {
      const theta = Math.random() * Math.PI * 2;
      const r = 0.5 + Math.random() * 3.5;
      positions[i * 3] = Math.cos(theta) * r;
      positions[i * 3 + 1] = Math.sin(theta) * r;
      positions[i * 3 + 2] = (Math.random() - 0.5) * 2;
      speeds[i] = 0.2 + Math.random() * 0.8;
    }
    return { positions, speeds, count };
  }, []);

  useFrame((state, delta) => {
    const t = state.clock.getElapsedTime();

    if (groupRef.current) {
      // Gentle floating bob
      groupRef.current.position.y = Math.sin(t * 1.5) * 0.05;
      
      // Phase 3 & 4: Expanding portal transition
      if (phase >= 3) {
        const exitSpeed = (phase === 4 ? 12 : 6) * delta;
        groupRef.current.scale.x += exitSpeed * 2.5;
        groupRef.current.scale.y += exitSpeed * 2.5;
        groupRef.current.scale.z += exitSpeed * 2.5;
      }
    }

    if (hexRingRef.current) {
      hexRingRef.current.rotation.z = Math.sin(t * 0.5) * 0.04;
      hexRingRef.current.rotation.x = Math.sin(t * 0.7) * 0.06;
      hexRingRef.current.rotation.y = Math.cos(t * 0.6) * 0.06;
    }

    if (outerHexRef.current) {
      outerHexRef.current.rotation.z = -Math.sin(t * 0.3) * 0.05;
    }

    if (coreRef.current) {
      // Pulsing central node
      const pulse = 1 + Math.sin(t * 4) * 0.12;
      coreRef.current.scale.set(pulse, pulse, pulse);
    }

    if (haloRef.current) {
      const haloPulse = 1 + Math.sin(t * 2) * 0.2;
      haloRef.current.scale.set(haloPulse, haloPulse, haloPulse);
      haloRef.current.rotation.z += delta * 0.2;
    }

    // Animate convergence particles
    if (particlesRef.current) {
      const positions = particlesRef.current.geometry.attributes.position.array;
      for (let i = 0; i < particleData.count; i++) {
        const idx = i * 3;
        // Slowly drift toward center
        positions[idx] *= 0.995;
        positions[idx + 1] *= 0.995;
        if (Math.abs(positions[idx]) < 0.2 && Math.abs(positions[idx + 1]) < 0.2) {
          const theta = Math.random() * Math.PI * 2;
          const r = 2.5 + Math.random() * 1.5;
          positions[idx] = Math.cos(theta) * r;
          positions[idx + 1] = Math.sin(theta) * r;
        }
      }
      particlesRef.current.geometry.attributes.position.needsUpdate = true;
    }
  });

  // Calculate entrance scale based on progress
  const introScale = Math.min(1, Math.max(0.01, progress * 1.3));

  return (
    <group ref={groupRef} scale={[introScale, introScale, introScale]}>
      {/* 1. Main Primary Hexagonal Shield Ring */}
      <group ref={hexRingRef}>
        {/* Crisp Hexagon Tube (6-sided regular polygon) */}
        <Torus args={[1.6, 0.04, 16, 6]}>
          <meshStandardMaterial 
            color="#FFFFFF" 
            emissive="#FFFFFF" 
            emissiveIntensity={0.6}
            roughness={0.2}
            metalness={0.8}
          />
        </Torus>

        {/* Inner Neon Lime Accent Line */}
        <Torus args={[1.56, 0.012, 8, 6]}>
          <meshBasicMaterial 
            color="#98E300" 
            transparent 
            opacity={0.85} 
          />
        </Torus>

        {/* 6 Corner Vertex Beacon Nodes */}
        {vertexPositions.map((pos, idx) => (
          <mesh key={idx} position={pos}>
            <Sphere args={[0.05, 12, 12]}>
              <meshBasicMaterial color="#98E300" />
            </Sphere>
          </mesh>
        ))}
      </group>

      {/* 2. Outer Faint Wireframe Geometry Ring */}
      <group ref={outerHexRef}>
        <Torus args={[2.0, 0.01, 8, 6]}>
          <meshBasicMaterial 
            color="#98E300" 
            wireframe 
            transparent 
            opacity={0.3} 
          />
        </Torus>
      </group>

      {/* 3. Central Trust Core Node (Golden Amber / Neon Lime from Reference Video) */}
      <group ref={coreRef}>
        {/* Core Sphere */}
        <Sphere args={[0.22, 32, 32]}>
          <meshStandardMaterial 
            color="#F59E0B" 
            emissive="#FBBF24" 
            emissiveIntensity={2.5}
            roughness={0.1}
          />
        </Sphere>

        {/* Inner intense light */}
        <pointLight color="#FBBF24" intensity={3} distance={5} />
        <pointLight color="#98E300" intensity={2} distance={6} />
      </group>

      {/* 4. Core Halo Aura */}
      <group ref={haloRef}>
        <Sphere args={[0.42, 16, 16]}>
          <meshBasicMaterial 
            color="#F59E0B" 
            wireframe 
            transparent 
            opacity={0.18} 
          />
        </Sphere>
      </group>

      {/* 5. Inward Ingestion / Convergence Particles */}
      <points ref={particlesRef}>
        <bufferGeometry>
          <bufferAttribute
            attach="attributes-position"
            count={particleData.count}
            array={particleData.positions}
            itemSize={3}
          />
        </bufferGeometry>
        <pointsMaterial
          size={0.035}
          color="#98E300"
          transparent
          opacity={0.7}
          blending={THREE.AdditiveBlending}
        />
      </points>
    </group>
  );
};
