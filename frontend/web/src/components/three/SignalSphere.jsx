import { useEffect, useRef } from "react";
import * as THREE from "three";

// The vertex deformation and latitude contours share object-space coordinates.
const vertex = `
varying vec3 point;
uniform float clock;
void main() {
  point = normalize(position);
  float fold = sin(point.y * 5. + point.x * 3. + clock) * cos(point.z * 3. - clock * .4);
  vec3 surface = point * (1. + .11 * fold + .035 * sin(point.x * 9. + point.z * 4.));
  gl_Position = projectionMatrix * modelViewMatrix * vec4(surface, 1.);
}`;
const fragment = `
varying vec3 point;
uniform float clock;
void main() {
  vec3 p = normalize(point);
  float bands = p.y * 49. + 2.8 * sin(p.x * 4. + p.z * 3. + clock) + .8 * sin(p.x * 8. - clock);
  float line = 1. - smoothstep(.05, .10 + min(.26, fwidth(bands)), abs(fract(bands) - .5));
  float lighting = .34 + .66 * pow(abs(p.z), .6);
  vec3 ink = mix(vec3(.64,.35,1.),vec3(.20,.90,1.),smoothstep(-.65,.8,p.x+.34*p.y));
  vec3 surface = mix(vec3(.028,.016,.09),ink*.16,.35+.65*lighting);
  gl_FragColor = vec4(surface + ink * line * lighting * 1.42,1.);
}`;
export default function SignalSphere() {
  const host = useRef(null);
  useEffect(() => {
    const box = host.current;
    let renderer;
    try { renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: "low-power" }); }
    catch { return; }
    box.append(renderer.domElement);
    const camera = new THREE.PerspectiveCamera(34, 1, .1, 20);
    camera.position.z = 4.2;
    const scene = new THREE.Scene();
    const geometry = new THREE.SphereGeometry(1, 140, 110);
    const material = new THREE.ShaderMaterial({ vertexShader: vertex, fragmentShader: fragment, uniforms: { clock: { value: 0 } } });
    const globe = new THREE.Mesh(geometry, material);
    globe.rotation.z = -.28;
    scene.add(globe);
    let x = 0, y = 0, active = false, frame = 0, previous = 0;
    function draw(time) {
      if (!active || document.hidden) return;
      frame = requestAnimationFrame(draw);
      if (time - previous < 32) return;
      material.uniforms.clock.value += Math.min(80, time - previous) * .00018;
      previous = time;
      globe.rotation.y += (.16 + x * .32 - globe.rotation.y) * .07;
      globe.rotation.x += (.10 + y * .22 - globe.rotation.x) * .07;
      renderer.render(scene, camera);
      box.dataset.ready = "true";
    }
    function restart() { cancelAnimationFrame(frame); if (active && !document.hidden) frame = requestAnimationFrame(draw); }
    const observer = new IntersectionObserver(([entry]) => { active = entry.isIntersecting; restart(); });
    observer.observe(box);
    const resize = new ResizeObserver(() => {
      const { width, height } = box.getBoundingClientRect();
      if (!width || !height) return;
      renderer.setPixelRatio(Math.min(devicePixelRatio, 1.5));
      renderer.setSize(width, height, false);
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
    });
    resize.observe(box);
    function move(event) { const rect = box.getBoundingClientRect(); x = (event.clientX - rect.left) / rect.width - .5; y = (event.clientY - rect.top) / rect.height - .5; }
    box.addEventListener("pointermove", move);
    document.addEventListener("visibilitychange", restart);
    return () => {
      cancelAnimationFrame(frame); observer.disconnect(); resize.disconnect();
      box.removeEventListener("pointermove", move); document.removeEventListener("visibilitychange", restart);
      geometry.dispose(); material.dispose(); renderer.dispose(); renderer.domElement.remove();
    };
  }, []);
  return <div className="signal-webgl" ref={host} aria-hidden="true" />;
}
