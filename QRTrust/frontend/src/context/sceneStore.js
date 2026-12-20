export const sceneStore = {
  state: {
    cameraPosition: [0, 0, 6],
    cameraLookAt: [0, 0, 0],
    showGrid: true,
    gridColor: '#98E300',
    showParticles: true,
    particleColor: '#98E300',
    coreStatus: null,
    showBeam: false,
    beamActive: false,
    showDataLayer: false,
    parallaxEnabled: true,
    ambientIntensity: 0.5,
  },
  listeners: new Set(),
  setState(newState) {
    this.state = { ...this.state, ...newState };
    this.listeners.forEach(listener => listener(this.state));
  },
  subscribe(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }
};

export const setSceneState = (newState) => sceneStore.setState(newState);
