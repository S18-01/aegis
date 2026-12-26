// Variantry 3D scenes: the code city (hero) and the proving tunnel (fix -> rule).
// Bundled with three.js into public/v3d.js by tools/build_3d.sh.
import * as THREE from "three";
import { EffectComposer } from "three/examples/jsm/postprocessing/EffectComposer.js";
import { RenderPass } from "three/examples/jsm/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/examples/jsm/postprocessing/UnrealBloomPass.js";
import { OutputPass } from "three/examples/jsm/postprocessing/OutputPass.js";

const BG = 0x06050d;
const C = { vi: new THREE.Color(0x9b7bff), au: new THREE.Color(0xffc857), rd: new THREE.Color(0xff3d63), gr: new THREE.Color(0x3dffa8), cy: new THREE.Color(0x5ee7ff), dk: new THREE.Color(0x15112b) };
const RM = matchMedia("(prefers-reduced-motion: reduce)").matches;
const ease = (x) => (x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x));
const seg = (t, a, b) => ease((t - a) / (b - a));
let seed = 11;
const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;

function stage(canvas, { fov = 38, bloom = [0.9, 0.55, 0.12] } = {}) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, powerPreference: "high-performance" });
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 1.75));
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.05;
  const scene = new THREE.Scene();
  scene.background = new THREE.Color(BG);
  scene.fog = new THREE.FogExp2(BG, 0.035);
  const camera = new THREE.PerspectiveCamera(fov, 1, 0.1, 200);
  const composer = new EffectComposer(renderer);
  composer.addPass(new RenderPass(scene, camera));
  const bp = new UnrealBloomPass(new THREE.Vector2(256, 256), ...bloom);
  composer.addPass(bp);
  composer.addPass(new OutputPass());
  const fit = () => {
    const w = canvas.clientWidth || 1, h = canvas.clientHeight || 1;
    renderer.setSize(w, h, false); composer.setSize(w, h);
    camera.aspect = w / h; camera.updateProjectionMatrix();
  };
  fit(); addEventListener("resize", fit);
  let vis = true;
  new IntersectionObserver((e) => (vis = e[0].isIntersecting)).observe(canvas);
  const run = (frame) => {
    const t0 = performance.now();
    if (RM) { frame(8.2, 0); composer.render(); return; }
    const loop = () => { requestAnimationFrame(loop); if (!vis || document.hidden) return; frame((performance.now() - t0) / 1000); composer.render(); };
    loop();
  };
  return { renderer, scene, camera, composer, fit, run };
}

function linesTexture(cols = 4, rows = 26, tint = "#b7a6ff") {
  const cv = document.createElement("canvas"); cv.width = 128; cv.height = 256;
  const g = cv.getContext("2d"); g.fillStyle = "#000"; g.fillRect(0, 0, 128, 256);
  for (let r = 0; r < rows; r++) {
    let x = 10 + (r % 5 === 0 ? 0 : 8 * (1 + (r % 3)));
    while (x < 118) { const w = 6 + rnd() * 26; if (x + w > 118) break; g.fillStyle = rnd() < 0.08 ? "#ffc857" : tint; g.globalAlpha = 0.35 + rnd() * 0.5; g.fillRect(x, 6 + r * 9.4, w, 3); x += w + 5; }
  }
  const t = new THREE.CanvasTexture(cv); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 4; return t;
}

function labelSprite(text, color = "#ffc857", w = 300) {
  const cv = document.createElement("canvas"); cv.width = w * 2; cv.height = 72 * 2;
  const g = cv.getContext("2d"); g.scale(2, 2);
  g.fillStyle = "rgba(10,8,22,.86)"; g.strokeStyle = color; g.lineWidth = 2;
  g.beginPath(); g.roundRect(3, 14, w - 6, 44, 12); g.fill(); g.stroke();
  g.fillStyle = color; g.font = "600 21px JetBrains Mono, ui-monospace, monospace"; g.textAlign = "center"; g.textBaseline = "middle";
  g.fillText(text, w / 2, 37);
  const t = new THREE.CanvasTexture(cv); t.colorSpace = THREE.SRGBColorSpace;
  const s = new THREE.Sprite(new THREE.SpriteMaterial({ map: t, transparent: true, depthTest: false, fog: false }));
  s.scale.set(w / 72, 1, 1); s.renderOrder = 10; return s;
}

function gridFloor(size = 60, color = 0x9b7bff) {
  const m = new THREE.ShaderMaterial({
    transparent: true, depthWrite: false,
    uniforms: { c: { value: new THREE.Color(color) }, r: { value: size * 0.42 } },
    vertexShader: "varying vec2 p;void main(){p=position.xy;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}",
    fragmentShader: "uniform vec3 c;uniform float r;varying vec2 p;void main(){vec2 g=abs(fract(p+.5)-.5)/fwidth(p);float l=1.-min(min(g.x,g.y),1.);vec2 G=abs(fract(p/4.+.5)-.5)/fwidth(p/4.);float L=1.-min(min(G.x,G.y),1.);float f=1.-smoothstep(r*.25,r,length(p));gl_FragColor=vec4(c,(l*.10+L*.22)*f);}",
  });
  m.extensions = { derivatives: true };
  const mesh = new THREE.Mesh(new THREE.PlaneGeometry(size, size), m);
  mesh.rotation.x = -Math.PI / 2; return mesh;
}

function dust(n, spread, y0, y1, color) {
  const g = new THREE.BufferGeometry(), p = new Float32Array(n * 3);
  for (let i = 0; i < n; i++) { p[i * 3] = (rnd() - 0.5) * spread; p[i * 3 + 1] = y0 + rnd() * (y1 - y0); p[i * 3 + 2] = (rnd() - 0.5) * spread; }
  g.setAttribute("position", new THREE.BufferAttribute(p, 3));
  return new THREE.Points(g, new THREE.PointsMaterial({ color, size: 0.06, transparent: true, opacity: 0.7, blending: THREE.AdditiveBlending, depthWrite: false }));
}

/* ------------------------------------------------------------------ */
/* Hero: the code city. One patch lands, a rule crystal forms, a scan  */
/* wall sweeps the city and every variant lights up, then is blocked.  */
/* ------------------------------------------------------------------ */
function buildCity(scene) {
  scene.add(new THREE.HemisphereLight(0x8f7bff, 0x0b0820, 0.55));
  const key = new THREE.DirectionalLight(0xc9b8ff, 1.3); key.position.set(-6, 12, 8); scene.add(key);
  const rim = new THREE.DirectionalLight(0xffc857, 0.5); rim.position.set(8, 4, -10); scene.add(rim);
  scene.add(gridFloor(70));

  const N = 15, GAP = 1.0, half = ((N - 1) * GAP) / 2;
  const tex = linesTexture();
  const towerMat = new THREE.MeshStandardMaterial({ color: 0x1a1533, roughness: 0.55, metalness: 0.35, emissive: 0x9b7bff, emissiveMap: tex, emissiveIntensity: 0.55 });
  const box = new THREE.BoxGeometry(0.72, 1, 0.72); box.translate(0, 0.5, 0);
  const cells = [];
  for (let i = 0; i < N; i++) for (let j = 0; j < N; j++) {
    if (i % 5 === 2 || j % 5 === 2) continue; // streets between districts
    const x = i * GAP - half, z = j * GAP - half, d = Math.hypot(x, z);
    const h = 0.35 + Math.pow(rnd(), 1.6) * 2.6 * (1 - d / (half * 1.9)) + 0.2;
    cells.push({ x, z, h, r: rnd() });
  }
  const SRC = cells.reduce((a, c) => (Math.hypot(c.x + 4, c.z + 3) < Math.hypot(a.x + 4, a.z + 3) ? c : a));
  const far = cells.filter((c) => c !== SRC && Math.hypot(c.x - SRC.x, c.z - SRC.z) > 2.2).sort((a, b) => a.r - b.r);
  const VAR = far.slice(0, 13);
  const plain = cells.filter((c) => c !== SRC && !VAR.includes(c));
  const city = new THREE.InstancedMesh(box, towerMat, plain.length);
  const m4 = new THREE.Matrix4();
  plain.forEach((c, k) => { m4.compose(new THREE.Vector3(c.x, 0, c.z), new THREE.Quaternion(), new THREE.Vector3(1, c.h, 1)); city.setMatrixAt(k, m4); });
  scene.add(city);
  // glowing roof caps for the whole city
  const capGeo = new THREE.BoxGeometry(0.74, 0.035, 0.74);
  const caps = new THREE.InstancedMesh(capGeo, new THREE.MeshBasicMaterial({ color: 0xffffff, toneMapped: false }), plain.length);
  const capBase = new THREE.Color(0x3a2d80);
  plain.forEach((c, k) => { m4.makeTranslation(c.x, c.h + 0.02, c.z); caps.setMatrixAt(k, m4); caps.setColorAt(k, capBase); });
  scene.add(caps);

  // special towers (source + variants) are their own meshes so they can move and change colour
  const special = (c, col) => {
    const mat = towerMat.clone(); mat.emissiveMap = tex; mat.emissive = col.clone(); mat.emissiveIntensity = 0.5;
    const t = new THREE.Mesh(box, mat); t.position.set(c.x, 0, c.z); t.scale.y = c.h;
    const cap = new THREE.Mesh(capGeo, new THREE.MeshBasicMaterial({ color: capBase.clone(), toneMapped: false })); cap.position.set(c.x, c.h + 0.02, c.z);
    scene.add(t, cap); return { c, t, cap, mat };
  };
  const src = special(SRC, C.au);
  const vars = VAR.map((c) => {
    const s = special(c, C.vi);
    const beam = new THREE.Mesh(new THREE.CylinderGeometry(0.05, 0.05, 1, 8, 1, true), new THREE.MeshBasicMaterial({ color: C.rd, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false }));
    beam.geometry.translate(0, 0.5, 0); beam.position.set(c.x, c.h, c.z); scene.add(beam);
    const ring = new THREE.Mesh(new THREE.TorusGeometry(0.62, 0.03, 6, 6), new THREE.MeshBasicMaterial({ color: C.gr, transparent: true, opacity: 0, toneMapped: false }));
    ring.rotation.x = Math.PI / 2; ring.rotation.z = Math.PI / 6; ring.position.set(c.x, 0.04, c.z); scene.add(ring);
    const link = new THREE.Line(new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(), new THREE.Vector3()]), new THREE.LineBasicMaterial({ color: C.au, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, toneMapped: false }));
    scene.add(link);
    return { ...s, beam, ring, link, d: c.x - SRC.x };
  });

  // the patch chip: a diff card that drops onto the source tower
  const chipTex = (() => {
    const cv = document.createElement("canvas"); cv.width = 256; cv.height = 160; const g = cv.getContext("2d");
    g.fillStyle = "#120f24"; g.fillRect(0, 0, 256, 160); g.font = "600 22px JetBrains Mono, monospace";
    g.fillStyle = "#ff5c7c"; g.fillRect(0, 34, 256, 40); g.fillStyle = "#3dffa8"; g.fillRect(0, 86, 256, 40);
    g.fillStyle = "#06050d"; g.fillText("- yaml.load(d)", 14, 62); g.fillText("+ safe_load(d)", 14, 114);
    const t = new THREE.CanvasTexture(cv); t.colorSpace = THREE.SRGBColorSpace; return t;
  })();
  const chip = new THREE.Mesh(new THREE.BoxGeometry(1.5, 0.06, 0.94), [0, 0, new THREE.MeshBasicMaterial({ map: chipTex, toneMapped: false }), 0, 0, 0].map((m) => m || new THREE.MeshStandardMaterial({ color: 0xffc857, emissive: 0xffc857, emissiveIntensity: 1.4 })));
  scene.add(chip);
  const shock = new THREE.Mesh(new THREE.RingGeometry(0.9, 1, 64), new THREE.MeshBasicMaterial({ color: C.au, transparent: true, opacity: 0, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false }));
  shock.rotation.x = -Math.PI / 2; shock.position.set(SRC.x, 0.05, SRC.z); scene.add(shock);

  // the rule crystal
  const gem = new THREE.Group();
  const core = new THREE.Mesh(new THREE.OctahedronGeometry(0.42, 0), new THREE.MeshStandardMaterial({ color: 0xffe6a8, emissive: 0xffb43c, emissiveIntensity: 1.3, roughness: 0.2, metalness: 0.1, flatShading: true }));
  const cage = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.OctahedronGeometry(0.62, 0)), new THREE.LineBasicMaterial({ color: 0xffe2a0, transparent: true, opacity: 0.9, toneMapped: false }));
  const orbit = new THREE.Mesh(new THREE.TorusGeometry(0.85, 0.015, 8, 96), new THREE.MeshBasicMaterial({ color: C.au, toneMapped: false }));
  gem.add(core, cage, orbit); scene.add(gem);
  const tag = labelSprite("rule  ✓ verified"); scene.add(tag);

  // the scan wall
  const wall = new THREE.Mesh(new THREE.PlaneGeometry(1, 1), new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, side: THREE.DoubleSide, blending: THREE.AdditiveBlending,
    uniforms: { a: { value: 0 } },
    vertexShader: "varying vec2 u;void main(){u=uv;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}",
    fragmentShader: "uniform float a;varying vec2 u;void main(){float e=pow(1.-u.y,1.6);float s=.55+.45*sin(u.y*90.);gl_FragColor=vec4(vec3(1.,.78,.34)*1.6,a*e*s*(.35+.65*smoothstep(0.,.08,u.x)*smoothstep(1.,.92,u.x)));}",
  }));
  wall.scale.set(N * GAP + 2, 4.5, 1); wall.rotation.y = Math.PI / 2; wall.position.y = 2.25; scene.add(wall);
  const sweep = new THREE.Mesh(new THREE.PlaneGeometry(0.12, N * GAP + 2), new THREE.MeshBasicMaterial({ color: C.au, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, toneMapped: false }));
  sweep.rotation.x = -Math.PI / 2; sweep.position.y = 0.03; scene.add(sweep);
  scene.add(dust(420, 30, 0.2, 8, 0x9b7bff));
  const X0 = -half - 1, X1 = half + 1, CYC = 12;
  const tmp = new THREE.Color();
  // apply(T): T is the story clock (0 patch drops .. 3 scan starts .. 7.6 blocked .. 12 reset)
  function apply(T, time, loop = true) {
    const fade = loop ? 1 - seg(T, CYC - 0.9, CYC) : 1;
    // patch drops
    const drop = seg(T, 0.2, 1.3);
    chip.position.set(SRC.x, SRC.h + 0.06 + (1 - drop) * 6, SRC.z); chip.rotation.y = (1 - drop) * 2.5 + 0.3;
    chip.visible = T >= 0 && T < 2.2; chip.scale.setScalar(T > 1.7 ? 1 - seg(T, 1.7, 2.2) : 1);
    const hit = seg(T, 1.2, 2.4);
    shock.material.opacity = T > 1.2 && T < 2.4 ? (1 - hit) * 0.9 : 0; shock.scale.setScalar(0.4 + hit * 3.5);
    src.cap.material.color.copy(capBase).lerp(C.au, Math.min(1, Math.max(seg(T, 1.15, 1.35) * fade, 0.3)));
    src.mat.emissiveIntensity = 0.5 + seg(T, 1.15, 1.5) * 0.9 * fade;
    // rule crystal forms and rises
    const g = seg(T, 1.6, 2.8);
    gem.visible = T > 1.6; gem.scale.setScalar(g * fade);
    gem.position.set(SRC.x, SRC.h + 0.8 + g * 2.6 + Math.sin(time * 2) * 0.08, SRC.z);
    core.rotation.y = time * 1.4; cage.rotation.y = -time * 0.8; cage.rotation.x = time * 0.5;
    orbit.rotation.x = Math.PI / 2 + Math.sin(time) * 0.4; orbit.rotation.y = time * 0.9;
    tag.position.copy(gem.position).add(new THREE.Vector3(0, 1.15, 0)); tag.material.opacity = seg(T, 2.3, 2.8) * (1 - seg(T, 4.6, 5.2));
    // scan sweep
    const sw = seg(T, 3.0, 7.0), sx = X0 + (X1 - X0) * sw, scanOn = T > 3.0 && T < 7.2;
    wall.position.x = sx; sweep.position.x = sx;
    wall.material.uniforms.a.value = scanOn ? Math.min(1, (T - 3) * 3) * (1 - seg(T, 6.7, 7.2)) * 0.55 : 0;
    sweep.material.opacity = wall.material.uniforms.a.value * 1.5;
    let found = 0;
    const block = seg(T, 7.6, 8.4);
    vars.forEach((v) => {
      const passed = T > 3.0 && sx >= v.c.x, k = passed ? Math.min(1, (sx - v.c.x) * 1.8) : 0;
      if (passed) found++;
      const lift = 0.9 * ease(k) * (1 - block * 0.7) * fade;
      v.t.scale.y = v.c.h + lift; v.cap.position.y = v.c.h + lift + 0.02; v.beam.position.y = v.c.h + lift;
      tmp.copy(C.rd).lerp(C.gr, block);
      v.mat.emissive.copy(C.vi).lerp(tmp, k * fade); v.mat.emissiveIntensity = 0.5 + k * 0.7 * fade;
      v.cap.material.color.copy(capBase).lerp(tmp, k * fade).multiplyScalar(1 + k * 0.5 * fade);
      v.beam.material.color.copy(tmp); v.beam.material.opacity = k * 0.55 * fade; v.beam.scale.y = 1 + k * 7 + Math.sin(time * 9 + v.c.r * 9) * 0.3 * k;
      v.ring.material.opacity = block * fade; v.ring.scale.setScalar(0.6 + block * 0.4 + Math.sin(time * 3 + v.c.r * 7) * 0.04);
      const lp = v.link.geometry.attributes.position; lp.setXYZ(0, gem.position.x, gem.position.y, gem.position.z); lp.setXYZ(1, v.c.x, v.c.h + lift + 0.05, v.c.z); lp.needsUpdate = true;
      v.link.material.opacity = k * (1 - seg(T, 7.2, 8.0)) * 0.75;
    });    return found;
  }
  return { apply, half, SRC, vars, CYC };
}

function hero() {
  const canvas = document.getElementById("hero3d"); if (!canvas) return;
  let S; try { S = stage(canvas, { fov: 34, bloom: [0.7, 0.45, 0.22] }); } catch (e) { canvas.style.display = "none"; return; }
  const { scene, camera, run } = S;
  const city = buildCity(scene);
  const cap = document.getElementById("herocap"), steps = cap ? [...cap.querySelectorAll("[data-s]")] : [], cnt = cap && cap.querySelector(".cnt");
  let mx = 0, my = 0;
  canvas.closest(".hero").addEventListener("pointermove", (e) => { mx = e.clientX / innerWidth - 0.5; my = e.clientY / innerHeight - 0.5; }, { passive: true });
  run((time) => {
    const T = time % city.CYC, fade = 1 - seg(T, city.CYC - 0.9, city.CYC);
    const a = 0.62 + Math.sin(time * 0.07) * 0.35 + mx * 0.25;
    const wide = innerWidth > 1100, R0 = wide ? 30 : 29;
    camera.position.set(Math.sin(a) * R0, 15.5 - my * 2, Math.cos(a) * R0);
    camera.lookAt(0, wide ? 1.2 : 0.2, 0);
    const found = city.apply(T, time);
    if (steps.length) {
      const st = T < 1.6 ? 0 : T < 3.0 ? 1 : T < 7.6 ? 2 : 3;
      steps.forEach((el, i) => el.classList.toggle("on", i === st && fade > 0.5));
      cnt.textContent = T < 3 ? "" : T < 7.6 ? `${found} copies found` : `${found} copies blocked`;
      cnt.className = "cnt " + (T < 7.6 ? "r" : "g");
    }
  });
}

/* ------------------------------------------------------------------ */
/* Fix -> rule: the proving tunnel. Five hexagonal gates in a row; each */
/* candidate rule is a crystal. Rejected crystals shatter at the gate   */
/* that failed them; shipped ones dock into the signed rule pack.       */
/* ------------------------------------------------------------------ */
function tunnel() {
  const canvas = document.getElementById("gate3d"); if (!canvas) return;
  let S; try { S = stage(canvas, { fov: 30, bloom: [0.8, 0.45, 0.15] }); } catch (e) { canvas.style.display = "none"; return; }
  const { scene, camera, run } = S;
    scene.add(new THREE.HemisphereLight(0x8f7bff, 0x0b0820, 0.7));
  const dl = new THREE.DirectionalLight(0xffffff, 1.1); dl.position.set(3, 6, 8); scene.add(dl);
  const floor = gridFloor(60); floor.position.y = -1.6; scene.fog.density = 0.045; scene.add(floor);
  const GX = [-6, -3, 0, 3, 6];
  const gates = GX.map((x) => {
    const grp = new THREE.Group(); grp.position.x = x;
    const frame = new THREE.Mesh(new THREE.TorusGeometry(1.15, 0.07, 10, 6), new THREE.MeshStandardMaterial({ color: 0x2a2150, emissive: 0x7d68d6, emissiveIntensity: 1, roughness: 0.3, metalness: 0.6 }));
    const inner = new THREE.Mesh(new THREE.TorusGeometry(0.92, 0.015, 6, 6), new THREE.MeshBasicMaterial({ color: 0x9b7bff, toneMapped: false, transparent: true, opacity: 0.6 }));
    const film = new THREE.Mesh(new THREE.CircleGeometry(1.12, 6), new THREE.MeshBasicMaterial({ color: 0x9b7bff, transparent: true, opacity: 0.06, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false }));
    [frame, inner, film].forEach((m) => { m.rotation.y = Math.PI / 2; m.rotation.x = Math.PI / 6; });
    const post = new THREE.Mesh(new THREE.CylinderGeometry(0.05, 0.12, 0.6, 6), frame.material); post.position.y = -1.3;
    grp.add(frame, inner, film, post); scene.add(grp);
    return { grp, frame, inner, film, flash: 0, col: new THREE.Color() };
  });
  const rail = new THREE.Mesh(new THREE.CylinderGeometry(0.012, 0.012, 18, 6), new THREE.MeshBasicMaterial({ color: 0x9b7bff, transparent: true, opacity: 0.45, toneMapped: false }));
  rail.rotation.z = Math.PI / 2; scene.add(rail);
  // the rule pack: a signed vault at the end of the tunnel
  const vault = new THREE.Group(); vault.position.x = 9.2;
  const vcore = new THREE.Mesh(new THREE.BoxGeometry(0.9, 0.9, 0.9), new THREE.MeshStandardMaterial({ color: 0x0f2a22, emissive: 0x3dffa8, emissiveIntensity: 0.35, roughness: 0.3, metalness: 0.5 }));
  const vedge = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(1.25, 1.25, 1.25)), new THREE.LineBasicMaterial({ color: 0x3dffa8, toneMapped: false }));
  vault.add(vcore, vedge); scene.add(vault);
  const vtag = labelSprite("signed rule pack", "#3dffa8", 330); vtag.scale.multiplyScalar(0.7); vtag.position.set(9.2, 1.35, 0); scene.add(vtag);
  // crystals
  const crystals = Array.from({ length: 10 }, () => {
    const m = new THREE.Mesh(new THREE.OctahedronGeometry(0.3, 0), new THREE.MeshStandardMaterial({ color: 0xffffff, emissive: 0xffc857, emissiveIntensity: 1.4, flatShading: true }));
    m.visible = false; scene.add(m); return m;
  });
  // shatter shards
  const SH = 160, shGeo = new THREE.BufferGeometry(), shPos = new Float32Array(SH * 3), shVel = new Float32Array(SH * 3), shLife = new Float32Array(SH);
  shGeo.setAttribute("position", new THREE.BufferAttribute(shPos, 3));
  const shards = new THREE.Points(shGeo, new THREE.PointsMaterial({ color: 0xff3d63, size: 0.09, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false }));
  scene.add(shards); let shN = 0;
  const burst = (p) => { for (let i = 0; i < 16; i++) { const k = shN++ % SH; shPos.set([p.x, p.y, p.z], k * 3); shVel.set([(rnd() - 0.6) * 3, (rnd() - 0.3) * 3, (rnd() - 0.5) * 3], k * 3); shLife[k] = 1; } };
  scene.add(dust(200, 22, -1.5, 3, 0x9b7bff));

  let plan = [], t0 = 0, now = 0, docked = 0;
  window.GATE.load = (e) => {
    plan = []; const ship = Math.min(e.rules.length, 5);
    e.rules.slice(0, 5).forEach((r, k) => plan.push({ stop: 5, ok: true, model: r.source !== "baseline", d: k * 0.45 }));
    e.rejected.slice(0, 10 - ship).forEach((r, k) => plan.push({ stop: window.gateOf(r.why), ok: false, d: (k + ship) * 0.45 }));
    plan.forEach((p) => (p.done = false)); t0 = now; docked = 0;
  };
  if (window.GATE.q) window.GATE.load(window.GATE.q);
  const fitCam = () => { const a = canvas.clientWidth / Math.max(canvas.clientHeight, 1); return Math.min(26, Math.max(14, 30 / a)); };
  let last = 0;
  run((time) => {
    now = time; const dt = Math.min(0.05, time - last); last = time; const T = time - t0;
    const Z = fitCam();
    const k = innerWidth > 860 ? 1 : 1.35;
    camera.position.set((-12.5 + Math.sin(time * 0.15) * 0.8) * k, 3.1 * k, Z * 0.62 * k); camera.lookAt(2.2, -0.2, 0);
    gates.forEach((g) => { g.flash = Math.max(0, g.flash - dt * 1.6); g.col.copy(C.vi); });
    plan.forEach((p, i) => {
      const m = crystals[i]; if (!m) return; m.visible = true;
      const lim = p.ok ? 9.2 : GX[Math.min(p.stop, 4)] - 0.35, raw = -9 + Math.max(0, T - p.d) * 2.6, x = Math.min(raw, lim);
      const y = Math.sin(i * 1.7) * 0.28, z = Math.cos(i * 1.3) * 0.28;
      m.position.set(x, y, z); m.rotation.y = time * 2 + i; m.rotation.x = time * 1.3;
      m.material.emissive.copy(p.model ? C.vi : C.au); m.scale.setScalar(1);
      GX.forEach((gx, gi) => { if (Math.abs(x - gx) < 0.45 && (p.ok || gi < p.stop)) { gates[gi].col.copy(C.gr); } });
      if (!p.ok && raw >= lim) {
        if (!p.done) { p.done = true; burst(m.position); gates[Math.min(p.stop, 4)].flash = 1; }
        m.visible = false;
      }
      if (p.ok && raw >= lim) { if (!p.done) { p.done = true; docked++; } m.visible = false; }
      if (p.ok && x > GX[4] + 0.5) m.material.emissive.copy(C.gr);
      if (T - p.d > 9) { p.d = T + 0.6; p.done = false; if (p.ok) docked = Math.max(0, docked - 1); }
    });
    gates.forEach((g) => {
      if (g.flash > 0) g.col.copy(C.rd).multiplyScalar(0.6 + g.flash);
      g.frame.material.emissive.copy(g.col); g.inner.material.color.copy(g.col);
      g.film.material.color.copy(g.col); g.film.material.opacity = 0.05 + g.flash * 0.25;
      g.grp.rotation.x = Math.sin(time * 0.6 + g.grp.position.x) * 0.06;
    });
    vault.rotation.y = time * 0.5; vault.rotation.x = 0.35;
    vcore.material.emissiveIntensity = 0.35 + docked * 0.35 + Math.sin(time * 3) * 0.1;
    for (let k = 0; k < SH; k++) if (shLife[k] > 0) {
      shLife[k] -= dt * 0.9; shVel[k * 3 + 1] -= dt * 4;
      for (let a = 0; a < 3; a++) shPos[k * 3 + a] += shVel[k * 3 + a] * dt;
      if (shLife[k] <= 0) shPos.set([0, -99, 0], k * 3);
    }
    shGeo.attributes.position.needsUpdate = true;
  });
}


/* ------------------------------------------------------------------ */
/* Scroll story: the same city, driven by scroll position (window.STORY_P */
/* runs 0..5 across five chapters): alert storm, fix, hunt, cleanup, gate. */
/* ------------------------------------------------------------------ */
function story() {
  const canvas = document.getElementById("story3d"); if (!canvas) return;
  let S; try { S = stage(canvas, { fov: 34, bloom: [0.7, 0.45, 0.22] }); } catch (e) { canvas.style.display = "none"; return; }
  const { scene, camera, run } = S;
  const city = buildCity(scene), { half, vars } = city;
  // the alert storm
  const AN = 170, aGeo = new THREE.BoxGeometry(0.36, 0.2, 0.03);
  const alerts = new THREE.InstancedMesh(aGeo, new THREE.MeshBasicMaterial({ color: 0xffffff, toneMapped: false, transparent: true }), AN);
  const A = Array.from({ length: AN }, (_, k) => ({ x: (rnd() - 0.5) * half * 2.2, y: 2.2 + rnd() * 5, z: (rnd() - 0.5) * half * 2.2, r: rnd(), keep: k < vars.length, v: vars[k % vars.length] }));
  const col = new THREE.Color();
  A.forEach((a, k) => alerts.setColorAt(k, col.set(a.r < 0.55 ? 0xff3d63 : a.r < 0.85 ? 0xffa24a : 0xffc857)));
  scene.add(alerts);
  const q = new THREE.Quaternion(), e3 = new THREE.Euler(), v3 = new THREE.Vector3(), sc = new THREE.Vector3(), mm = new THREE.Matrix4();
  // the admission gate beside the city
  const gx = half + 5.5;
  const gate = new THREE.Mesh(new THREE.TorusGeometry(1.25, 0.08, 10, 6), new THREE.MeshStandardMaterial({ color: 0x2a2150, emissive: 0x7d68d6, emissiveIntensity: 1.2, roughness: 0.3, metalness: 0.6 }));
  gate.rotation.y = Math.PI / 2; gate.rotation.x = Math.PI / 6; gate.position.set(gx, 1.3, 0); scene.add(gate);
  const film = new THREE.Mesh(new THREE.CircleGeometry(1.2, 6), new THREE.MeshBasicMaterial({ color: 0x9b7bff, transparent: true, opacity: 0.08, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false }));
  film.rotation.copy(gate.rotation); film.position.copy(gate.position); scene.add(film);
  const lane = new THREE.Mesh(new THREE.PlaneGeometry(12, 0.5), new THREE.MeshBasicMaterial({ color: 0x9b7bff, transparent: true, opacity: 0.12, toneMapped: false }));
  lane.rotation.x = -Math.PI / 2; lane.position.set(gx, 0.02, 0); scene.add(lane);
  const gTag = labelSprite("admission gate", "#c9b8ff", 290); gTag.scale.multiplyScalar(0.7); gTag.position.set(gx, 3.2, 0); scene.add(gTag);
  const pkg = (hex) => { const g = new THREE.Group(); g.add(new THREE.Mesh(new THREE.BoxGeometry(0.6, 0.6, 0.6), new THREE.MeshStandardMaterial({ color: 0x111, emissive: hex, emissiveIntensity: 0.9, roughness: 0.3 })), new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(0.78, 0.78, 0.78)), new THREE.LineBasicMaterial({ color: hex, toneMapped: false }))); scene.add(g); return g; };
  const good = pkg(0x3dffa8), bad = pkg(0xff3d63);
  const goodTag = labelSprite("signed build  ✓", "#3dffa8", 290), badTag = labelSprite("tampered build  ✗", "#ff3d63", 310);
  [goodTag, badTag].forEach((t) => { t.scale.multiplyScalar(0.6); scene.add(t); });
  const cams = [
    [new THREE.Vector3(0, 27, 29), new THREE.Vector3(0, 2.5, 0)],
    [new THREE.Vector3(city.SRC.x - 7, 9, city.SRC.z + 12), new THREE.Vector3(city.SRC.x, 2, city.SRC.z)],
    [new THREE.Vector3(16, 17, 21), new THREE.Vector3(0, 0.6, 0)],
    [new THREE.Vector3(-15, 16, 19), new THREE.Vector3(0, 1.4, 0)],
    [new THREE.Vector3(gx - 11, 8, 15), new THREE.Vector3(gx + 0.5, 1.1, 0)],
  ];
  const cp = new THREE.Vector3(), cl = new THREE.Vector3(), tp = new THREE.Vector3(), tl = new THREE.Vector3();
  let first = true;
  run((time) => {
    const p = Math.max(0, Math.min(4.999, window.STORY_P || 0)), ch = Math.floor(p), f = p - ch;
    const T = p < 1 ? -1 : p < 2 ? (p - 1) * 3.1 : p < 3 ? 3 + (p - 2) * 4.3 : p < 4 ? 7.4 : 7.6 + Math.min(1, (p - 4) * 2);
    city.apply(T, time, false);
    // camera: glide between chapter keyframes
    const k = ease(Math.max(0, (f - 0.55) / 0.45)), nx = Math.min(4, ch + 1);
    tp.copy(cams[ch][0]).lerp(cams[nx][0], k); tl.copy(cams[ch][1]).lerp(cams[nx][1], k);
    tp.x += Math.sin(time * 0.2) * 0.8; tp.y += Math.sin(time * 0.27) * 0.3;
    if (first) { cp.copy(tp); cl.copy(tl); first = false; } else { cp.lerp(tp, 0.06); cl.lerp(tl, 0.06); }
    camera.position.copy(cp); camera.lookAt(cl);
    // alerts: storm (ch0), hang dim (ch1-2), collapse to the real ones (ch3), gone (ch4)
    const clean = p < 3 ? 0 : ease(Math.min(1, (p - 3) / 0.8)), gone = ease(Math.max(0, (p - 3.9) / 0.4));
    const dim = p < 1 ? 1 : p < 1.6 ? 1 - (p - 1) * 1.2 : p < 3 ? 0.25 : 0.25 + 0.75 * clean;
    alerts.material.opacity = dim * (1 - gone);
    A.forEach((a, i) => {
      const bob = Math.sin(time * 1.3 + a.r * 20) * 0.15;
      let x = a.x, y = a.y + bob, z = a.z, s = 1;
      if (a.keep) { const tx = a.v.c.x, ty = a.v.c.h + 1.4, tz = a.v.c.z; x += (tx - x) * clean; y += (ty - y) * clean; z += (tz - z) * clean; s = 1 + clean * 0.4; }
      else { y -= clean * (a.y + 0.5); s = 1 - clean; }
      e3.set(0, time * 0.4 + a.r * 6, Math.sin(time + a.r * 9) * 0.25); q.setFromEuler(e3);
      mm.compose(v3.set(x, y, z), q, sc.set(s, s, s)); alerts.setMatrixAt(i, mm);
    });
    alerts.instanceMatrix.needsUpdate = true; alerts.visible = gone < 1;
    // the gate: signed build passes, tampered build is stopped and broken up
    const g1 = ease(Math.max(0, Math.min(1, (p - 4.0) / 0.45))), g2 = ease(Math.max(0, Math.min(1, (p - 4.3) / 0.4))), brk = ease(Math.max(0, Math.min(1, (p - 4.7) / 0.25)));
    const showGate = p > 3.6;
    [gate, film, lane, gTag, good, bad, goodTag, badTag].forEach((o) => (o.visible = showGate));
    good.position.set(gx - 5 + g1 * 9.5, 0.55, 0); good.rotation.y = time;
    bad.position.set(gx - 5 + g2 * 3.6, 0.55, 0); bad.rotation.y = -time; bad.scale.setScalar(1 - brk);
    goodTag.position.copy(good.position).add(v3.set(0, 1.1, 0)); goodTag.material.opacity = g1 > 0 ? 1 : 0;
    badTag.position.copy(bad.position).add(v3.set(0, 1.1, 0)); badTag.material.opacity = g2 > 0.05 ? 1 - brk * 0.3 : 0;
    const passing = Math.abs(good.position.x - gx) < 0.8, blocked = g2 > 0.95;
    col.copy(C.vi); if (passing) col.copy(C.gr); if (blocked) col.copy(C.rd).multiplyScalar(1 + Math.sin(time * 10) * 0.3);
    gate.material.emissive.copy(col); film.material.color.copy(col); film.material.opacity = blocked ? 0.28 : passing ? 0.2 : 0.08;
  });
}

function whenNear(id, fn) {
  const el = document.getElementById(id); if (!el) return;
  const io = new IntersectionObserver((e) => { if (e[0].isIntersecting) { io.disconnect(); fn(); } }, { rootMargin: "400px" });
  io.observe(el);
}

hero();
whenNear("story3d", story);
whenNear("gate3d", tunnel);
