import * as THREE from 'three';

interface Particle {
  mesh: THREE.Mesh<THREE.SphereGeometry, THREE.MeshBasicMaterial>;
  angle: number;
  progress: number;
  speed: number;
  orbitY: number;
  phase: number;
}

export function mountHeroScene(host: HTMLElement): () => void {
  let renderer: THREE.WebGLRenderer;
  try {
    renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'low-power' });
  } catch {
    return () => undefined;
  }
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.6));
  renderer.setClearColor(0x07111f, 0);
  renderer.domElement.className = 'hero-canvas';
  renderer.domElement.setAttribute('aria-hidden', 'true');
  host.append(renderer.domElement);
  host.classList.add('scene-ready');

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(36, 1, 0.1, 30);
  camera.position.set(0, 0, 8.2);
  const shieldGroup = new THREE.Group();
  scene.add(shieldGroup);

  const shieldShape = new THREE.Shape();
  shieldShape.moveTo(0, 1.55);
  shieldShape.quadraticCurveTo(0.72, 1.32, 1.05, 1.18);
  shieldShape.lineTo(0.99, 0.2);
  shieldShape.quadraticCurveTo(0.88, -0.98, 0, -1.55);
  shieldShape.quadraticCurveTo(-0.88, -0.98, -0.99, 0.2);
  shieldShape.lineTo(-1.05, 1.18);
  shieldShape.quadraticCurveTo(-0.72, 1.32, 0, 1.55);
  const shieldGeometry = new THREE.ExtrudeGeometry(shieldShape, { depth: 0.18, bevelEnabled: true, bevelSegments: 3, steps: 1, bevelSize: 0.06, bevelThickness: 0.05 });
  shieldGeometry.translate(0, 0, -0.09);
  const shieldMaterial = new THREE.MeshStandardMaterial({ color: 0x2386ee, emissive: 0x1254b3, emissiveIntensity: 1.25, metalness: 0.26, roughness: 0.3 });
  shieldGroup.add(new THREE.Mesh(shieldGeometry, shieldMaterial));
  const innerShape = new THREE.Shape();
  innerShape.moveTo(0, 1.28);
  innerShape.lineTo(0.81, 1.01);
  innerShape.lineTo(0.76, 0.18);
  innerShape.quadraticCurveTo(0.69, -0.74, 0, -1.18);
  innerShape.quadraticCurveTo(-0.69, -0.74, -0.76, 0.18);
  innerShape.lineTo(-0.81, 1.01);
  innerShape.closePath();
  const innerLine = new THREE.LineLoop(new THREE.ShapeGeometry(innerShape), new THREE.LineBasicMaterial({ color: 0xaff0ff, transparent: true, opacity: 0.65 }));
  innerLine.position.z = 0.16;
  shieldGroup.add(innerLine);
  const checkPoints = [new THREE.Vector3(-0.43, 0.05, 0.23), new THREE.Vector3(-0.12, -0.28, 0.23), new THREE.Vector3(0.48, 0.38, 0.23)];
  const check = new THREE.Line(new THREE.BufferGeometry().setFromPoints(checkPoints), new THREE.LineBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.94 }));
  check.scale.setScalar(0.8);
  shieldGroup.add(check);

  const glow = new THREE.PointLight(0x22b9ff, 4, 6);
  glow.position.set(0, 0.2, 2.1);
  scene.add(glow);
  const fill = new THREE.PointLight(0x1a5eff, 1.5, 8);
  fill.position.set(-2, -2, 1);
  scene.add(fill);
  const orbitMaterial = new THREE.LineBasicMaterial({ color: 0x35b9ec, transparent: true, opacity: 0.19 });
  for (const [radiusX, radiusY, rotation] of [[2.4, 1.13, -0.26], [2.02, 1.46, 0.46]] as const) {
    const points: THREE.Vector3[] = [];
    for (let index = 0; index <= 120; index += 1) {
      const angle = (index / 120) * Math.PI * 2;
      const x = Math.cos(angle) * radiusX;
      const y = Math.sin(angle) * radiusY;
      points.push(new THREE.Vector3(x * Math.cos(rotation) - y * Math.sin(rotation), x * Math.sin(rotation) + y * Math.cos(rotation), -0.28));
    }
    const orbit = new THREE.LineLoop(new THREE.BufferGeometry().setFromPoints(points), orbitMaterial);
    scene.add(orbit);
  }

  const particles: Particle[] = [];
  const particleGeometry = new THREE.SphereGeometry(0.045, 8, 8);
  for (let index = 0; index < 22; index += 1) {
    const material = new THREE.MeshBasicMaterial({ color: 0x64dfff, transparent: true, opacity: 0.9 });
    const mesh = new THREE.Mesh(particleGeometry, material);
    scene.add(mesh);
    particles.push({ mesh, angle: (index / 22) * Math.PI * 2, progress: (index % 7) / 7, speed: 0.11 + (index % 4) * 0.012, orbitY: (index % 3 - 1) * 0.38, phase: index * 0.72 });
  }

  let width = 1;
  let height = 1;
  const resize = (): void => {
    const bounds = host.getBoundingClientRect();
    width = Math.max(1, bounds.width);
    height = Math.max(1, bounds.height);
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    camera.position.z = width < 500 ? 9 : 8.2;
    camera.updateProjectionMatrix();
  };
  resize();
  const resizeObserver = typeof ResizeObserver === 'undefined' ? undefined : new ResizeObserver(resize);
  resizeObserver?.observe(host);
  window.addEventListener('resize', resize, { passive: true });
  const clock = new THREE.Clock();
  let disposed = false;
  renderer.setAnimationLoop(() => {
    if (disposed) return;
    const delta = Math.min(clock.getDelta(), 0.04);
    const time = clock.elapsedTime;
    shieldGroup.rotation.y = Math.sin(time * 0.42) * 0.09;
    shieldGroup.rotation.x = Math.cos(time * 0.33) * 0.035;
    shieldGroup.position.y = Math.sin(time * 0.72) * 0.035;
    for (const particle of particles) {
      particle.progress += delta * particle.speed;
      if (particle.progress >= 1) particle.progress -= 1;
      const angle = particle.angle + time * 0.13;
      const distance = 2.62 * (1 - particle.progress * 0.72);
      const x = Math.cos(angle) * distance;
      const y = Math.sin(angle) * distance * 0.7 + particle.orbitY;
      particle.mesh.position.set(x, y, 0.23 + Math.sin(particle.phase + time) * 0.22);
      const isHit = particle.progress > 0.62 && particle.progress < 0.82;
      const fade = particle.progress > 0.78 ? Math.max(0, (1 - particle.progress) / 0.22) : 1;
      particle.mesh.material.color.set(isHit ? 0xff596a : 0x64dfff);
      particle.mesh.material.opacity = fade * 0.88;
      const scale = isHit ? Math.max(0.04, 1 - (particle.progress - 0.62) * 3.4) : 0.7 + Math.sin(time + particle.phase) * 0.18;
      particle.mesh.scale.setScalar(scale);
    }
    renderer.render(scene, camera);
  });

  return () => {
    if (disposed) return;
    disposed = true;
    renderer.setAnimationLoop(null);
    resizeObserver?.disconnect();
    window.removeEventListener('resize', resize);
    scene.traverse((object) => {
      if (object instanceof THREE.Mesh || object instanceof THREE.Line || object instanceof THREE.LineLoop) {
        object.geometry.dispose();
        const material = object.material;
        if (Array.isArray(material)) material.forEach((item) => item.dispose());
        else material.dispose();
      }
    });
    orbitMaterial.dispose();
    renderer.dispose();
    renderer.domElement.remove();
    host.classList.remove('scene-ready');
  };
}

