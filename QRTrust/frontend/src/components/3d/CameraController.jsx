import { useFrame, useThree } from '@react-three/fiber';
import { useRef, useEffect } from 'react';
import * as THREE from 'three';

export const CameraController = ({ 
  parallaxEnabled = true,
  parallaxFactor = 0.5,
  targetPosition = [0, 0, 5],
  lookAt = [0, 0, 0]
}) => {
  const { camera, pointer } = useThree();
  const targetCamPos = useRef(new THREE.Vector3(...targetPosition));
  const currentLookAt = useRef(new THREE.Vector3(...lookAt));

  useEffect(() => {
    targetCamPos.current.set(...targetPosition);
    currentLookAt.current.set(...lookAt);
  }, [targetPosition, lookAt]);

  useFrame((state, delta) => {
    // Base position + Parallax based on mouse pointer
    const targetX = targetCamPos.current.x + (parallaxEnabled ? pointer.x * parallaxFactor : 0);
    const targetY = targetCamPos.current.y + (parallaxEnabled ? pointer.y * parallaxFactor : 0);
    const targetZ = targetCamPos.current.z;

    // Smooth camera movement towards target position
    camera.position.lerp(new THREE.Vector3(targetX, targetY, targetZ), delta * 2.5);
    camera.lookAt(currentLookAt.current);
  });

  return null;
};
