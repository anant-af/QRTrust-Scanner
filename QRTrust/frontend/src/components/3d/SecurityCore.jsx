import { useRef, memo } from 'react';
import { useFrame } from '@react-three/fiber';
import { Torus, Sphere, Box, Icosahedron } from '@react-three/drei';

const STATUS_HEX_COLORS = {
  analyzing: '#3B82F6',
  safe: '#10B981',
  warning: '#F59E0B',
  danger: '#EF4444',
  unknown: '#64748B'
};

export const SecurityCore = memo(({ 
  status = 'analyzing', 
  position = [0, 0, 0], 
  scale = 1 
}) => {
  const coreRef = useRef();
  const outerRef = useRef();
  
  // Use explicit hex colors for ThreeJS materials to avoid CSS var parsing issues in WebGL
  const hexColor = STATUS_HEX_COLORS[status] || STATUS_HEX_COLORS.analyzing;

  useFrame((state, delta) => {
    if (coreRef.current) {
      coreRef.current.rotation.x += delta * 0.2;
      coreRef.current.rotation.y += delta * 0.3;
    }
    if (outerRef.current) {
      outerRef.current.rotation.x -= delta * 0.1;
      outerRef.current.rotation.y += delta * 0.15;
    }
  });

  return (
    <group position={position} scale={scale}>
      {/* Outer Casing - Represents the analysis boundary */}
      <group ref={outerRef}>
        {status === 'analyzing' || status === 'unknown' ? (
           <Sphere args={[2.2, 16, 16]}>
             <meshBasicMaterial color={hexColor} wireframe transparent opacity={0.15} />
           </Sphere>
        ) : status === 'safe' ? (
           <Icosahedron args={[2.2, 1]}>
             <meshBasicMaterial color={hexColor} wireframe transparent opacity={0.2} />
           </Icosahedron>
        ) : (
           <Torus args={[2.2, 0.2, 16, 64]}>
             <meshBasicMaterial color={hexColor} wireframe transparent opacity={0.3} />
           </Torus>
        )}
      </group>

      {/* Inner Core - Represents the payload payload */}
      <group ref={coreRef}>
        {status === 'danger' ? (
          <Box args={[1.8, 1.8, 1.8]}>
             <meshStandardMaterial color={hexColor} wireframe />
          </Box>
        ) : (
          <Sphere args={[1.5, 32, 32]}>
             <meshStandardMaterial 
                color={hexColor} 
                wireframe={status !== 'safe'} 
                transparent 
                opacity={status === 'safe' ? 0.9 : 1} 
                roughness={0.2} 
                metalness={0.8} 
             />
          </Sphere>
        )}
      </group>
      
      {/* Volumetric glow from the core */}
      <pointLight color={hexColor} intensity={1.5} distance={10} />
    </group>
  );
});

SecurityCore.displayName = 'SecurityCore';
