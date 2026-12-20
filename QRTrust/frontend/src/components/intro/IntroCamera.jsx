import { useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';

export const IntroCamera = ({ phase, progress = 0 }) => {
  const targetPos = useRef(new THREE.Vector3(0, 0, 5.4));

  useFrame((state, delta) => {
    // Phase 0-2: Settled framing with subtle micro-parallax
    if (phase < 3) {
      targetPos.current.set(
        state.pointer.x * 0.25,
        state.pointer.y * 0.25,
        5.4 - progress * 0.4
      );
    } 
    // Phase 3 & 4: Forward cinematic plunge through the aperture
    else if (phase >= 3) {
      targetPos.current.z = THREE.MathUtils.lerp(targetPos.current.z, 0.4, delta * 4);
    }

    state.camera.position.lerp(targetPos.current, delta * 3);
    state.camera.lookAt(0, 0, 0);
  });

  return null;
};
