// The star fort: a real-time 3D scene in which every request the gateway
// decides flies in, and either crosses the wall or breaks against it.
import {
  AmbientLight, BoxGeometry, BufferGeometry, CapsuleGeometry, CircleGeometry, Color, ConeGeometry, CylinderGeometry,
  DirectionalLight, DoubleSide, ExtrudeGeometry, Float32BufferAttribute, Fog, Group, HemisphereLight, InstancedMesh,
  Matrix4, Mesh, MeshBasicMaterial, MeshStandardMaterial, OctahedronGeometry, Path, PCFSoftShadowMap, PerspectiveCamera,
  PointLight, Quaternion, RingGeometry, Scene, Shape, ShapeGeometry, Vector3, WebGLRenderer,
} from './three.js';

const THEMES = {
  night: { sky: '#161514', ground: '#211f1d', terrace: '#35312d', stone: '#7b746c', top: '#908980', keep: '#a59c90', water: '#0d1a24', sun: '#a9bdd8', sunPower: 1.7, hemi: .55, lamp: 75, pass: '#5b9fe6', stop: '#f0664a' },
  day: { sky: '#dfe1df', ground: '#c4c8c4', terrace: '#aeb5ae', stone: '#aaa8a2', top: '#bfbeb9', keep: '#cbc9c3', water: '#4f7f98', sun: '#fffaf2', sunPower: 2.5, hemi: 1.25, lamp: 6, pass: '#1f62a8', stop: '#c8341c' },
};
const AMBER = '#f5b82e';
const SIDES = 5, STEP = Math.PI * 2 / SIDES, START = -Math.PI / 2 + STEP / 2; // one curtain wall faces the camera

function outline(scale = 1) {
  const points = [];
  for (let i = 0; i < SIDES; i++) {
    const a = START + i * STEP;
    for (const [r, d] of [[5, -.3], [6.4, -.33], [8.2, 0], [6.4, .33], [5, .3]]) points.push([Math.cos(a + d) * r * scale, Math.sin(a + d) * r * scale]);
  }
  return points;
}
function trace(target, points) {
  points.forEach(([x, y], i) => i ? target.lineTo(x, y) : target.moveTo(x, y));
  target.closePath();
  return target;
}
function slab(points, hole, height, bevel = 0) {
  const shape = trace(new Shape(), points);
  if (hole) shape.holes.push(trace(new Path(), hole));
  const g = new ExtrudeGeometry(shape, { depth: height - bevel, bevelEnabled: bevel > 0, bevelSize: bevel, bevelThickness: bevel, bevelSegments: 1 });
  g.rotateX(-Math.PI / 2);
  return g;
}

export function createScene(canvas, { reducedMotion = false } = {}) {
  const renderer = new WebGLRenderer({ canvas, antialias: true, powerPreference: 'low-power' });
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = PCFSoftShadowMap;
  const scene = new Scene();
  scene.background = new Color();
  scene.fog = new Fog(0, 26, 52);
  const camera = new PerspectiveCamera(30, 1, .5, 90);
  const world = new Group();
  scene.add(world);

  const mat = (o = {}) => new MeshStandardMaterial({ roughness: .92, flatShading: true, ...o });
  const m = { ground: mat(), terrace: mat(), stone: mat(), top: mat(), keep: mat(), water: mat({ roughness: .25, metalness: .3 }), lamp: new MeshBasicMaterial({ color: AMBER }), flag: mat({ color: AMBER, side: DoubleSide }), dark: mat({ color: '#2a2622' }) };
  const add = (geometry, material, x = 0, y = 0, z = 0, parent = world) => {
    const mesh = new Mesh(geometry, material);
    mesh.position.set(x, y, z);
    mesh.castShadow = mesh.receiveShadow = true;
    parent.add(mesh);
    return mesh;
  };

  // Ground, terraces falling away from the moat, and the moat itself.
  const ground = add(new CircleGeometry(60, 64).rotateX(-Math.PI / 2), m.ground, 0, -.75);
  ground.castShadow = false;
  add(slab(outline(1.5), null, .5, .24), m.terrace, 0, -.78);
  add(slab(outline(1.33), outline(1.19), .3, .05), m.stone, 0, -.2);
  add(new ShapeGeometry(trace(new Shape(), outline(1.24))).rotateX(-Math.PI / 2), m.water, 0, -.12).castShadow = false;

  // Walls: a broad rampart carrying a thin parapet with merlons.
  add(slab(outline(1), outline(.8), 1.35, .06), m.stone, 0, -.2);
  add(slab(outline(.985), outline(.93), .28), m.top, 0, 1.15);
  add(slab(outline(.82), null, .3), m.ground, 0, -.1);
  const edge = outline(.957), merlons = [];
  edge.forEach(([x, y], i) => {
    const [nx, ny] = edge[(i + 1) % edge.length], length = Math.hypot(nx - x, ny - y), n = Math.max(2, Math.floor(length / .42));
    for (let k = 0; k < n; k++) merlons.push([x + (nx - x) * (k + .5) / n, -(y + (ny - y) * (k + .5) / n), Math.atan2(ny - y, nx - x)]);
  });
  const crenels = new InstancedMesh(new BoxGeometry(.22, .24, .34), m.top, merlons.length);
  const up = new Vector3(0, 1, 0), one = new Vector3(1, 1, 1), mx = new Matrix4(), q = new Quaternion();
  merlons.forEach(([x, z, a], i) => crenels.setMatrixAt(i, mx.compose(new Vector3(x, 1.52, z), q.setFromAxisAngle(up, a), one)));
  crenels.castShadow = true;
  world.add(crenels);

  const at = (angle, r) => [Math.cos(angle) * r, -Math.sin(angle) * r];
  const flags = [];
  for (let i = 0; i < SIDES; i++) {
    // Sentry turret and flag on each bastion.
    const tip = START + i * STEP, [x, z] = at(tip, 7.15);
    add(new CylinderGeometry(.34, .4, 1, 8), m.keep, x, 1.65, z);
    add(new ConeGeometry(.46, .5, 8), m.stone, x, 2.4, z);
    add(new CylinderGeometry(.025, .025, 1.3, 5), m.dark, x, 3.2, z);
    const cloth = new BufferGeometry();
    cloth.setAttribute('position', new Float32BufferAttribute([0, 0, 0, 0, .46, 0, .85, .23, 0], 3));
    cloth.computeVertexNormals();
    flags.push(add(cloth, m.flag, x, 3.35, z));
    // Ravelin: the detached triangular outwork in front of each curtain.
    const mid = tip + STEP / 2, p = (r, d) => [Math.cos(mid + d) * r, Math.sin(mid + d) * r];
    add(slab([p(6, -.2), p(8.1, 0), p(6, .2)], null, 1, .05), m.stone, 0, -.2);
    // Causeway and lit gate in the curtain behind it.
    const [bx, bz] = at(mid, 5.35), bridge = add(new BoxGeometry(1.7, .12, .7), m.top, bx, .16, bz);
    bridge.rotation.y = mid;
    const [gx, gz] = at(mid, 4.83), gate = add(new BoxGeometry(.08, .72, .62), m.lamp, gx, .5, gz);
    gate.rotation.y = mid;
    gate.castShadow = false;
  }

  // The keep stands for the API being protected, the houses for its services.
  add(new CylinderGeometry(1.5, 1.7, .7, 8), m.stone, 0, .5);
  add(new CylinderGeometry(1.02, 1.18, 2.6, 8), m.keep, 0, 2.1);
  add(new CylinderGeometry(1.24, 1.05, .34, 8), m.top, 0, 3.5);
  for (let i = 0; i < 8; i++) { const [x, z] = at(i * Math.PI / 4 + Math.PI / 8, 1.06); add(new BoxGeometry(.3, .3, .3), m.top, x, 3.8, z).rotation.y = i * Math.PI / 4 + Math.PI / 8; }
  for (let i = 0; i < 8; i++) { const a = i * Math.PI / 4 + Math.PI / 8, [x, z] = at(a, 1.03); const w = add(new BoxGeometry(.06, .42, .16), m.lamp, x, 2.4, z); w.rotation.y = a; w.castShadow = false; }
  const lantern = add(new OctahedronGeometry(.42), m.lamp, 0, 4.35);
  lantern.castShadow = false;
  const glow = new PointLight(AMBER, 1, 22, 1.7);
  glow.position.set(0, 7.4, 0);
  world.add(glow);
  for (let i = 0; i < 15; i++) {
    const a = i * STEP / 3 + .2, r = 2.75 + (i % 3) * .3, [x, z] = at(a, r), h = .5 + (i * 7 % 5) * .11;
    add(new BoxGeometry(.52, h, .72), m.keep, x, .2 + h / 2, z).rotation.y = a;
    const roof = add(new ConeGeometry(.55, .34, 4), m.stone, x, .2 + h + .17, z);
    roof.rotation.y = a + Math.PI / 4;
  }

  const hemi = new HemisphereLight('#ffffff', '#6b625a', 1), sun = new DirectionalLight('#ffffff', 1);
  sun.position.set(-11, 15, 7);
  sun.castShadow = true;
  sun.shadow.mapSize.set(2048, 2048);
  Object.assign(sun.shadow.camera, { left: -14, right: 14, top: 14, bottom: -14, far: 45 });
  sun.shadow.normalBias = .04;
  scene.add(hemi, sun, new AmbientLight('#ffffff', .12));

  // Requests. Meshes are pooled; a burst beyond the pool is simply not drawn.
  const kinds = { pass: new MeshBasicMaterial(), stop: new MeshBasicMaterial() };
  const boltShape = new CapsuleGeometry(.085, .75, 3, 8).rotateX(Math.PI / 2);
  const ringShape = new RingGeometry(.82, 1, 40);
  const pool = Array.from({ length: 48 }, () => {
    const bolt = new Mesh(boltShape, kinds.pass), ring = new Mesh(ringShape, new MeshBasicMaterial({ transparent: true, side: DoubleSide, depthWrite: false }));
    bolt.visible = ring.visible = false;
    world.add(bolt, ring);
    return { bolt, ring, t: -1, kind: 'pass', from: new Vector3(), to: new Vector3() };
  });
  const wall = outline(1), next = new Vector3();
  let pulse = 0, lampPower = 1;
  function emit(kind) {
    const b = pool.find(x => x.t < 0);
    if (!b || reducedMotion || !running) return;
    const i = Math.floor(Math.random() * wall.length), k = Math.random(), [x, y] = wall[i], [nx, ny] = wall[(i + 1) % wall.length];
    b.to.set(x + (nx - x) * k, 1.25, -(y + (ny - y) * k));
    b.from.copy(b.to).setY(0).normalize().multiplyScalar(19).setY(3.5 + Math.random() * 3);
    if (kind === 'pass') b.to.set(0, 4.2, 0);
    Object.assign(b, { t: 0, kind });
    b.bolt.material = kinds[kind];
    b.bolt.visible = true;
  }
  const along = (b, t, out) => { out.lerpVectors(b.from, b.to, t); out.y += Math.sin(Math.PI * t) * (b.kind === 'pass' ? 2.6 : 1.6); return out; };
  function fly(b, dt) {
    if (b.t < 0) return;
    b.t += dt / 1.25;
    if (b.t < 1) {
      along(b, b.t, b.bolt.position);
      b.bolt.lookAt(world.localToWorld(along(b, Math.min(1, b.t + .02), next)));
      return;
    }
    if (b.bolt.visible) {
      b.bolt.visible = false;
      b.ring.visible = true;
      b.ring.material.color.copy(kinds[b.kind].color);
      b.ring.position.copy(b.to);
      if (b.kind === 'pass') { pulse = 1; b.ring.rotation.set(-Math.PI / 2, 0, 0); } else b.ring.lookAt(world.localToWorld(next.copy(b.from).setY(1.25)));
    }
    const f = (b.t - 1) / .6;
    b.ring.scale.setScalar(.2 + f * (b.kind === 'pass' ? 1.5 : 2.1));
    b.ring.material.opacity = Math.max(0, 1 - f);
    if (f >= 1) { b.ring.visible = false; b.t = -1; }
  }

  let yaw = .12, drag = null, spin = 0, running = false, visible = true, last = 0, side = 0, lift = 0;
  function frame(now) {
    if (!running) return;
    const dt = Math.min(.05, (now - last) / 1000 || 0);
    last = now;
    if (!drag) { yaw += dt * .045 + spin; spin *= .94; }
    world.rotation.y = yaw;
    flags.forEach((f, i) => { f.rotation.y = -yaw + .35 + Math.sin(now / 420 + i * 1.7) * .28; });
    lantern.rotation.y = now / 1400;
    pulse *= Math.exp(-dt * 3.5);
    glow.intensity = lampPower * (1 + pulse * 1.6);
    pool.forEach(b => fly(b, dt));
    renderer.render(scene, camera);
    requestAnimationFrame(frame);
  }
  const draw = () => { world.rotation.y = yaw; renderer.render(scene, camera); };
  function update() {
    const should = visible && !document.hidden && !reducedMotion;
    if (should && !running) { running = true; last = performance.now(); requestAnimationFrame(frame); }
    if (!should) running = false;
  }
  function resize() {
    const { clientWidth: w, clientHeight: h } = canvas.parentElement;
    if (!w || !h) return;
    renderer.setPixelRatio(Math.min(devicePixelRatio, 1.75));
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    // Stay far enough back for the whole fort to fit narrow containers.
    const distance = Math.max(29, 33 / Math.min(1.4, camera.aspect * (1 - side)));
    scene.fog.near = distance * .9;
    scene.fog.far = distance * 1.7;
    camera.position.set(0, distance * .56, distance * .83);
    camera.lookAt(0, .6, 0);
    camera.setViewOffset(w, h, -w * side / 2, h * lift, w, h);
    camera.updateProjectionMatrix();
    draw();
  }
  const sizes = new ResizeObserver(resize), seen = new IntersectionObserver(entries => { visible = entries.at(-1).isIntersecting; update(); });
  seen.observe(canvas);
  document.addEventListener('visibilitychange', update);
  canvas.addEventListener('pointerdown', e => { drag = { x: e.clientX, yaw }; canvas.setPointerCapture(e.pointerId); });
  canvas.addEventListener('pointermove', e => { if (!drag) return; const to = drag.yaw + (e.clientX - drag.x) * .006; spin = (to - yaw) * .5; yaw = to; if (!running) draw(); });
  for (const type of ['pointerup', 'pointercancel']) canvas.addEventListener(type, () => { drag = null; });

  return {
    emit,
    // host moves the canvas; share is the fraction of its width kept clear on the
    // left, and raise the fraction of its height by which the fort moves up.
    host(element, share = 0, raise = 0) { sizes.disconnect(); element.prepend(canvas); [side, lift] = [share, raise]; sizes.observe(element); resize(); },
    setTheme(name) {
      const t = THEMES[name];
      scene.background.set(t.sky);
      scene.fog.color.set(t.sky);
      for (const k of ['ground', 'terrace', 'stone', 'top', 'keep', 'water']) m[k].color.set(t[k]);
      sun.color.set(t.sun);
      sun.intensity = t.sunPower;
      hemi.intensity = t.hemi;
      lampPower = glow.intensity = t.lamp;
      kinds.pass.color.set(t.pass);
      kinds.stop.color.set(t.stop);
      draw();
    },
  };
}
