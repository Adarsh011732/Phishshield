import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";

const MODEL_NODES = [
  {
    key: "text",
    label: "TEXT",
    sub: "TF-IDF LR",
    pos: [-1.85, 0.9, 0.2],
    gatePct: 14,
    cornerClass: "top-3 left-3 items-start text-left",
    anchorPct: { x: 17, y: 17 },
  },
  {
    key: "structure",
    label: "STRUCTURE",
    sub: "LightGBM SHAP",
    pos: [1.85, 0.9, 0.2],
    gatePct: 34,
    cornerClass: "top-3 right-3 items-end text-right",
    anchorPct: { x: 83, y: 17 },
  },
  {
    key: "semantic_bge",
    label: "BGE SEMANTIC",
    sub: "ONNX 384d",
    pos: [-1.85, -0.78, 0.2],
    gatePct: 54,
    cornerClass: "bottom-9 left-3 items-start text-left",
    anchorPct: { x: 17, y: 78 },
  },
  {
    key: "scam_expert",
    label: "SCAM EXPERT",
    sub: "DeBERTa INT8",
    pos: [1.85, -0.78, 0.2],
    gatePct: 72,
    cornerClass: "bottom-9 right-3 items-end text-right",
    anchorPct: { x: 83, y: 78 },
  },
];

const STATE_PALETTES = {
  idle: { wire: 0xd97724, inner: 0xff8a30, core: 0xff7b24, wireOp: 0.42, coreOp: 0.16 },
  scanning: { wire: 0xff9b38, inner: 0xffc04d, core: 0xff922e, wireOp: 0.64, coreOp: 0.28 },
  below_threshold: { wire: 0x2ca573, inner: 0x39c08a, core: 0x249164, wireOp: 0.5, coreOp: 0.22 },
  review: { wire: 0xffbe3b, inner: 0xffd56b, core: 0xffae19, wireOp: 0.68, coreOp: 0.34 },
  flag: { wire: 0xff3b5c, inner: 0xff6b84, core: 0xff284c, wireOp: 0.74, coreOp: 0.36 },
};

function deriveFusionUiState(scanning, progress, scanResult, thresholdFallback = 0.56) {
  const scores = scanResult?.scores || {};
  const action = scanResult?.action || null;
  const tau = scanResult?.threshold ?? thresholdFallback;
  const mode = scanning ? "scanning" : action || "idle";

  const litMap = {};
  const disagreeMap = {};

  for (const n of MODEL_NODES) {
    const score = scores[n.key];
    litMap[n.key] = scanning ? progress >= n.gatePct : score != null;
    disagreeMap[n.key] = false;
  }

  if (mode === "review") {
    const present = MODEL_NODES.map((n) => ({ key: n.key, val: scores[n.key] })).filter(
      (x) => typeof x.val === "number"
    );
    if (present.length >= 2) {
      const sorted = [...present].sort((a, b) => a.val - b.val);
      const mid = sorted[Math.floor(sorted.length / 2)].val;
      const fusionVal = typeof scores.fusion === "number" ? scores.fusion : mid;
      const fusionSide = fusionVal >= tau;

      let flaggedAny = false;
      for (const item of present) {
        const crossesThreshold = (item.val >= tau) !== fusionSide;
        const farFromCenter = Math.abs(item.val - mid) >= 0.2 || Math.abs(item.val - fusionVal) >= 0.22;
        if (crossesThreshold || farFromCenter) {
          disagreeMap[item.key] = true;
          flaggedAny = true;
        }
      }
      if (!flaggedAny && sorted[sorted.length - 1].val - sorted[0].val >= 0.14) {
        disagreeMap[sorted[0].key] = true;
        disagreeMap[sorted[sorted.length - 1].key] = true;
      }
    }
  }

  const fusionVal = typeof scores.fusion === "number" ? scores.fusion : null;
  const verdictLabel =
    mode === "scanning"
      ? "FUSING MODELS"
      : action === "flag"
        ? "FLAG"
        : action === "review"
          ? "REVIEW"
          : action === "below_threshold"
            ? "BELOW THRESHOLD"
            : "IDLE";

  return { mode, action, scores, tau, fusionVal, verdictLabel, litMap, disagreeMap };
}

/**
 * Live 3D Model Fusion Core (Three.js geodesic amber sphere + 4 model nodes + energy pulses).
 * Labels remain fixed on screen while the sphere core rotates smoothly, and final state
 * colors + shockwaves react directly to backend verdicts.
 */
export default function HudWireframeScanner({
  scanning = false,
  progress = 0,
  scanResult = null,
  theme = "destiny",
  modelInfo = null,
}) {
  const mountRef = useRef(null);
  const [nodeCoords, setNodeCoords] = useState([]);
  const [webglUnavailable, setWebglUnavailable] = useState(false);

  const ui = useMemo(
    () => deriveFusionUiState(scanning, progress, scanResult, modelInfo?.threshold ?? 0.56),
    [scanning, progress, scanResult, modelInfo]
  );

  // Refs allow smooth 60fps transitions inside the Three.js loop without recreating WebGL
  const liveRef = useRef(ui);
  liveRef.current = ui;

  const flagPulseStartRef = useRef(0);
  const prevResultKeyRef = useRef("");
  const prevScanningRef = useRef(false);
  const renderOnceRef = useRef(null);

  useEffect(() => {
    const resKey = scanResult ? `${scanResult.scan_id ?? ""}:${scanResult.message_id ?? ""}:${scanResult.action ?? ""}` : "";
    const justFinishedScan = prevScanningRef.current && !scanning;
    prevScanningRef.current = scanning;

    if (scanResult?.action === "flag" && (resKey !== prevResultKeyRef.current || justFinishedScan)) {
      flagPulseStartRef.current = performance.now();
    }
    if (resKey !== prevResultKeyRef.current) {
      prevResultKeyRef.current = resKey;
    }
    renderOnceRef.current?.();
  }, [scanResult, scanning, progress, modelInfo]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return undefined;

    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    const width = container.clientWidth || 640;
    const height = container.clientHeight || 310;

    let renderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "high-performance" });
    } catch {
      setWebglUnavailable(true);
      return undefined;
    }

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, width / height, 0.1, 100);
    camera.position.set(0, 0.12, 6.15);
    camera.lookAt(0, 0, 0);

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    container.replaceChildren(renderer.domElement);

    // Central rotating fusion sphere + inner polyhedron + volumetric orb + gyro rings
    const coreGroup = new THREE.Group();
    scene.add(coreGroup);

    const outerGeo = new THREE.IcosahedronGeometry(1.16, 2);
    const outerWireGeo = new THREE.WireframeGeometry(outerGeo);
    const outerMat = new THREE.LineBasicMaterial({
      color: STATE_PALETTES.idle.wire,
      transparent: true,
      opacity: STATE_PALETTES.idle.wireOp,
    });
    const outerMesh = new THREE.LineSegments(outerWireGeo, outerMat);
    coreGroup.add(outerMesh);

    const innerGeo = new THREE.IcosahedronGeometry(0.76, 1);
    const innerWireGeo = new THREE.WireframeGeometry(innerGeo);
    const innerMat = new THREE.LineBasicMaterial({
      color: STATE_PALETTES.idle.inner,
      transparent: true,
      opacity: 0.34,
    });
    const innerMesh = new THREE.LineSegments(innerWireGeo, innerMat);
    coreGroup.add(innerMesh);

    const orbGeo = new THREE.SphereGeometry(0.5, 22, 16);
    const orbMat = new THREE.MeshBasicMaterial({
      color: STATE_PALETTES.idle.core,
      transparent: true,
      opacity: STATE_PALETTES.idle.coreOp,
    });
    const orbMesh = new THREE.Mesh(orbGeo, orbMat);
    coreGroup.add(orbMesh);

    const gyroGeo1 = new THREE.TorusGeometry(1.38, 0.011, 8, 64);
    const gyroMat1 = new THREE.LineBasicMaterial({ color: STATE_PALETTES.idle.wire, transparent: true, opacity: 0.28 });
    const gyro1 = new THREE.Mesh(gyroGeo1, gyroMat1);
    gyro1.rotation.set(Math.PI / 2.6, 0.2, 0);
    coreGroup.add(gyro1);

    const gyroGeo2 = new THREE.TorusGeometry(1.5, 0.008, 8, 64);
    const gyroMat2 = new THREE.LineBasicMaterial({ color: STATE_PALETTES.idle.inner, transparent: true, opacity: 0.18 });
    const gyro2 = new THREE.Mesh(gyroGeo2, gyroMat2);
    gyro2.rotation.set(-Math.PI / 3.1, -0.3, 0);
    coreGroup.add(gyro2);

    // One-shot Flag shockwave ring crossing the core when verdict === "flag"
    const waveGeo = new THREE.RingGeometry(0.56, 0.72, 48);
    const waveMat = new THREE.MeshBasicMaterial({
      color: 0xff3b5c,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0,
    });
    const waveMesh = new THREE.Mesh(waveGeo, waveMat);
    scene.add(waveMesh);

    // 4 Satellite Model Nodes + Filaments + Energy Pulses toward Center
    const nodeGeo = new THREE.OctahedronGeometry(0.145, 0);
    const haloGeo = new THREE.RingGeometry(0.2, 0.245, 28);
    const pulseGeo = new THREE.SphereGeometry(0.056, 10, 10);

    const satellites = MODEL_NODES.map((spec, idx) => {
      const vec = new THREE.Vector3(...spec.pos);
      const nodeMat = new THREE.MeshBasicMaterial({
        color: 0xd97724,
        wireframe: true,
        transparent: true,
        opacity: 0.55,
      });
      const nodeMesh = new THREE.Mesh(nodeGeo, nodeMat);
      nodeMesh.position.copy(vec);
      scene.add(nodeMesh);

      const haloMat = new THREE.MeshBasicMaterial({
        color: 0xff9b38,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.3,
      });
      const haloMesh = new THREE.Mesh(haloGeo, haloMat);
      haloMesh.position.copy(vec);
      scene.add(haloMesh);

      const lineGeo = new THREE.BufferGeometry().setFromPoints([vec, new THREE.Vector3(0, 0, 0)]);
      const lineMat = new THREE.LineBasicMaterial({
        color: 0xd97724,
        transparent: true,
        opacity: 0.24,
      });
      const line = new THREE.Line(lineGeo, lineMat);
      scene.add(line);

      const pulses = [0, 0.34, 0.68].map((offset) => {
        const pMat = new THREE.MeshBasicMaterial({ color: 0xffd066, transparent: true, opacity: 0 });
        const pMesh = new THREE.Mesh(pulseGeo, pMat);
        pMesh.visible = false;
        scene.add(pMesh);
        return { mesh: pMesh, mat: pMat, offset };
      });

      return { spec, idx, vec, nodeMesh, nodeMat, haloMesh, haloMat, lineGeo, lineMat, pulses };
    });

    let targetRotX = 0.16;
    let pointerOffsetY = 0;
    const onPointerMove = (e) => {
      const rect = container.getBoundingClientRect();
      const nx = ((e.clientX - rect.left) / Math.max(1, rect.width)) * 2 - 1;
      const ny = ((e.clientY - rect.top) / Math.max(1, rect.height)) * 2 - 1;
      pointerOffsetY = nx * 0.45;
      targetRotX = 0.16 + ny * 0.25;
    };
    container.addEventListener("pointermove", onPointerMove);

    const onResize = () => {
      const w = container.clientWidth || 640;
      const h = container.clientHeight || 310;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener("resize", onResize);

    const targetWireCol = new THREE.Color();
    const targetInnerCol = new THREE.Color();
    const targetCoreCol = new THREE.Color();
    const targetNodeCol = new THREE.Color();
    const projVec = new THREE.Vector3();
    const ORIGIN_VEC = new THREE.Vector3(0, 0, 0);

    let rafId = 0;
    let tick = 0;
    let spinY = 0;
    let prevNow = performance.now();

    const projectSatellites = () => {
      const w = container.clientWidth || 640;
      const h = container.clientHeight || 310;
      const coords = satellites.map((s) => {
        projVec.copy(s.vec).project(camera);
        return {
          key: s.spec.key,
          sx: (projVec.x * 0.5 + 0.5) * w,
          sy: (-projVec.y * 0.5 + 0.5) * h,
        };
      });
      setNodeCoords(coords);
    };

    const animate = (now) => {
      const dt = Math.min(0.05, Math.max(0.001, (now - prevNow) / 1000));
      prevNow = now;
      const t = now * 0.001;

      const cur = liveRef.current;
      const pal = STATE_PALETTES[cur.mode] || STATE_PALETTES.idle;

      // Update sphere & core colors smoothly toward verdict palette
      targetWireCol.setHex(pal.wire);
      targetInnerCol.setHex(pal.inner);
      targetCoreCol.setHex(pal.core);

      const lerpAlpha = reduced ? 1.0 : 0.08;
      outerMat.color.lerp(targetWireCol, lerpAlpha);
      innerMat.color.lerp(targetInnerCol, lerpAlpha);
      orbMat.color.lerp(targetCoreCol, lerpAlpha);
      gyroMat1.color.lerp(targetWireCol, lerpAlpha);
      gyroMat2.color.lerp(targetInnerCol, lerpAlpha);

      let wireOpacity = pal.wireOp;
      let coreOpacity = pal.coreOp;

      if (cur.mode === "review" && !reduced) {
        const pulse = 0.5 + 0.5 * Math.sin(t * 4.4);
        wireOpacity = 0.45 + pulse * 0.4;
        coreOpacity = 0.2 + pulse * 0.34;
      }

      // Short red shockwave pulse across core when verdict transitions to "flag"
      const flagAgeMs = now - flagPulseStartRef.current;
      if (cur.mode === "flag" && flagPulseStartRef.current > 0 && flagAgeMs >= 0 && flagAgeMs <= 1150 && !reduced) {
        const p = flagAgeMs / 1150;
        const easeOut = 1 - Math.pow(1 - p, 3);
        waveMesh.visible = true;
        waveMesh.scale.setScalar(0.7 + easeOut * 2.9);
        waveMat.opacity = (1 - p) * 0.92;
        wireOpacity = Math.min(0.98, pal.wireOp + (1 - p) * 0.25);
        coreOpacity = Math.min(0.8, pal.coreOp + (1 - p) * 0.42);
      } else {
        waveMesh.visible = false;
        waveMat.opacity = 0;
      }

      outerMat.opacity = wireOpacity;
      orbMat.opacity = coreOpacity;

      if (!reduced) {
        const spinRate = cur.mode === "scanning" ? 0.58 : cur.mode === "review" ? 0.34 : 0.22;
        spinY += dt * spinRate;
        coreGroup.rotation.y = spinY + pointerOffsetY * 0.5;
        coreGroup.rotation.x += (targetRotX + Math.sin(t * 0.7) * 0.06 - coreGroup.rotation.x) * 0.06;
        innerMesh.rotation.y -= dt * 0.35;
        innerMesh.rotation.z += dt * 0.2;
        gyro1.rotation.z += dt * 0.25;
        gyro2.rotation.z -= dt * 0.18;
      }

      // Animate the 4 Model Nodes + Incoming Pulses
      for (const sat of satellites) {
        const k = sat.spec.key;
        const isLit = Boolean(cur.litMap[k]);
        const isDisagree = Boolean(cur.disagreeMap[k]);
        const scoreVal = cur.scores?.[k];
        const highRiskNode = typeof scoreVal === "number" && scoreVal >= (cur.tau ?? 0.56);

        if (!reduced) {
          sat.nodeMesh.rotation.y += dt * (isLit ? 1.4 : 0.55);
          sat.nodeMesh.rotation.x += dt * 0.4;
        }

        // Choose node & filament accent by verdict state
        let nodeHex = 0xd97724;
        let lineOp = 0.2;
        let haloOp = 0.22;
        let nodeScale = 1.0;

        if (cur.mode === "scanning") {
          nodeHex = isLit ? 0xffcb47 : 0x7a4a1e;
          lineOp = isLit ? 0.58 : 0.14;
          haloOp = isLit ? 0.72 : 0.16;
          nodeScale = isLit ? 1.18 : 0.92;
        } else if (cur.mode === "review") {
          if (isDisagree) {
            const p = reduced ? 1 : 0.5 + 0.5 * Math.sin(t * 5.2 + sat.idx);
            nodeHex = 0xffcb47;
            lineOp = 0.48 + p * 0.42;
            haloOp = 0.55 + p * 0.4;
            nodeScale = 1.15 + p * 0.16;
          } else {
            nodeHex = 0x736345;
            lineOp = 0.16;
            haloOp = 0.18;
            nodeScale = 0.88;
          }
        } else if (cur.mode === "below_threshold") {
          nodeHex = highRiskNode ? 0xffbe3b : 0x2ca573;
          lineOp = 0.34;
          haloOp = 0.4;
        } else if (cur.mode === "flag") {
          nodeHex = highRiskNode ? 0xff3b5c : 0xe07a5f;
          lineOp = highRiskNode ? 0.55 : 0.26;
          haloOp = highRiskNode ? 0.68 : 0.28;
          nodeScale = highRiskNode ? 1.12 : 0.95;
        }

        targetNodeCol.setHex(nodeHex);
        sat.nodeMat.color.lerp(targetNodeCol, lerpAlpha);
        sat.haloMat.color.lerp(targetNodeCol, lerpAlpha);
        sat.lineMat.color.lerp(targetNodeCol, lerpAlpha);
        sat.lineMat.opacity = lineOp;
        sat.haloMat.opacity = haloOp;
        sat.nodeMesh.scale.setScalar(nodeScale);
        sat.haloMesh.scale.setScalar(nodeScale);

        // Energy pulses traveling from lit node -> fusion sphere core while scanning
        const showPulses = !reduced && cur.mode === "scanning" && isLit;
        for (const pulse of sat.pulses) {
          if (!showPulses) {
            pulse.mesh.visible = false;
            continue;
          }
          const phase = (t * 0.95 + pulse.offset + sat.idx * 0.13) % 1;
          pulse.mesh.visible = true;
          pulse.mesh.position.lerpVectors(sat.vec, ORIGIN_VEC, phase);
          pulse.mat.opacity = Math.sin(phase * Math.PI) * 0.95;
        }
      }

      renderer.render(scene, camera);
      if (tick === 0) projectSatellites();
      tick++;

      if (!reduced) {
        rafId = requestAnimationFrame(animate);
      }
    };

    renderOnceRef.current = () => {
      if (reduced) animate(performance.now());
    };

    const onResizeProject = () => {
      onResize();
      projectSatellites();
    };
    window.removeEventListener("resize", onResize);
    window.addEventListener("resize", onResizeProject);

    rafId = requestAnimationFrame(animate);

    return () => {
      cancelAnimationFrame(rafId);
      renderOnceRef.current = null;
      container.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("resize", onResizeProject);
      outerGeo.dispose();
      outerWireGeo.dispose();
      outerMat.dispose();
      innerGeo.dispose();
      innerWireGeo.dispose();
      innerMat.dispose();
      orbGeo.dispose();
      orbMat.dispose();
      gyroGeo1.dispose();
      gyroMat1.dispose();
      gyroGeo2.dispose();
      gyroMat2.dispose();
      waveGeo.dispose();
      waveMat.dispose();
      nodeGeo.dispose();
      haloGeo.dispose();
      pulseGeo.dispose();
      satellites.forEach((s) => {
        s.nodeMat.dispose();
        s.haloMat.dispose();
        s.lineGeo.dispose();
        s.lineMat.dispose();
        s.pulses.forEach((p) => p.mat.dispose());
      });
      renderer.dispose();
    };
  }, [theme]);

  const verdictBadgeClass =
    ui.mode === "flag"
      ? "border-[#ff3b5c] bg-[#ff3b5c]/18 text-[#ff8aa0] shadow-[0_0_24px_rgba(255,59,92,0.35)]"
      : ui.mode === "review"
        ? "border-amber-400 bg-amber-400/18 text-amber-200 shadow-[0_0_22px_rgba(255,190,59,0.28)]"
        : ui.mode === "below_threshold"
          ? "border-emerald-400/70 bg-emerald-500/15 text-emerald-300 shadow-[0_0_18px_rgba(44,165,115,0.25)]"
          : ui.mode === "scanning"
            ? "border-amber-400/80 bg-amber-500/15 text-amber-200"
            : "border-[var(--hud)]/45 bg-black/75 text-amber-200/85";

  const statusTagText =
    ui.mode === "scanning"
      ? `ACTIVE SWEEP ${progress}%`
      : ui.action === "flag"
        ? "THREAT QUARANTINED"
        : ui.action === "review"
          ? "BRANCH DISAGREEMENT"
          : ui.action === "below_threshold"
            ? "VERIFIED SAFE"
            : "IDLE MONITORING";

  return (
    <div className="crt-panel crt-grid-bg relative overflow-hidden rounded-sm">
      {/* Header Strip */}
      <div className="flex items-center justify-between border-b border-[var(--hud)]/30 px-3 py-1.5 font-mono-hud text-[11px] uppercase tracking-widest text-[var(--hud)]">
        <span className="flex items-center gap-2">
          <span
            className={`h-2 w-2 rounded-full ${ui.mode === "flag"
              ? "bg-[#ff3b5c]"
              : ui.mode === "below_threshold"
                ? "bg-emerald-400"
                : ui.mode === "scanning"
                  ? "animate-ping bg-amber-400"
                  : "bg-amber-400"
              }`}
          />
          LIVE MODEL FUSION
        </span>
        <span
          className={
            ui.mode === "flag"
              ? "text-[#ff6d85]"
              : ui.mode === "below_threshold"
                ? "text-emerald-300"
                : "text-amber-300"
          }
        >
          {statusTagText}
        </span>
      </div>

      {/* 3D Canvas + Fixed Quadrant Labels + Centered Verdict Core */}
      <div className="relative h-[300px] w-full sm:h-[330px]">
        {!webglUnavailable ? (
          <div ref={mountRef} className="h-full w-full cursor-crosshair" />
        ) : (
          <div className="flex h-full w-full items-center justify-center">
            <div className="h-44 w-44 rounded-full border border-dashed border-amber-400/45" />
          </div>
        )}

        {/* Fixed 2D Connector Ticks from Corner Labels to Projected 3D Satellite Orbs */}
        {nodeCoords.length === 4 && (
          <svg className="pointer-events-none absolute inset-0 h-full w-full" aria-hidden="true">
            {MODEL_NODES.map((spec, i) => {
              const pt = nodeCoords[i];
              if (!pt) return null;
              const isDisagree = ui.disagreeMap[spec.key];
              const stroke =
                ui.mode === "review" && isDisagree
                  ? "#ffbe3b"
                  : ui.mode === "flag"
                    ? "rgba(255, 59, 92, 0.55)"
                    : ui.mode === "below_threshold"
                      ? "rgba(44, 165, 115, 0.5)"
                      : "rgba(255, 155, 56, 0.45)";
              return (
                <line
                  key={spec.key}
                  x1={`${spec.anchorPct.x}%`}
                  y1={`${spec.anchorPct.y}%`}
                  x2={pt.sx}
                  y2={pt.sy}
                  stroke={stroke}
                  strokeWidth={isDisagree ? 1.5 : 1}
                  strokeDasharray={ui.mode === "idle" ? "3 3" : undefined}
                />
              );
            })}
          </svg>
        )}

        {/* Fixed On-Screen Labels for the 4 Model Nodes */}
        {MODEL_NODES.map((spec) => {
          const score = ui.scores?.[spec.key];
          const isLit = ui.litMap[spec.key];
          const isDisagree = ui.disagreeMap[spec.key];
          const scorePct = typeof score === "number" ? `${(score * 100).toFixed(1)}%` : null;

          const cardTone =
            ui.mode === "review" && isDisagree
              ? "border-amber-400 bg-amber-400/18 text-amber-200 shadow-[0_0_12px_rgba(255,190,59,0.35)]"
              : ui.mode === "review"
                ? "border-white/15 bg-black/75 text-slate-400 opacity-75"
                : ui.mode === "scanning" && isLit
                  ? "border-amber-400/80 bg-black/85 text-amber-200"
                  : ui.mode === "below_threshold"
                    ? "border-emerald-400/45 bg-black/80 text-emerald-200"
                    : ui.mode === "flag" && typeof score === "number" && score >= ui.tau
                      ? "border-[#ff3b5c]/75 bg-black/85 text-[#ff9bb0]"
                      : "border-[var(--hud)]/45 bg-black/80 text-slate-200";

          return (
            <div
              key={spec.key}
              className={`pointer-events-none absolute flex flex-col font-mono-hud ${spec.cornerClass}`}
            >
              <div className={`min-w-[116px] border px-2 py-1 backdrop-blur-[2px] transition-colors duration-200 ${cardTone}`}>
                <div className="flex items-center justify-between gap-2 text-[10px] font-bold tracking-wider">
                  <span>{spec.label}</span>
                  <span className="tabular-nums">
                    {scorePct ?? (ui.mode === "scanning" ? (isLit ? "PULSE" : "WAIT") : "--")}
                  </span>
                </div>
                <div className="mt-0.5 flex items-center justify-between gap-2 text-[9px] uppercase tracking-wider opacity-80">
                  <span>{spec.sub}</span>
                  {isDisagree && <span className="text-amber-300 font-bold">DISAGREE</span>}
                </div>
              </div>
            </div>
          );
        })}

        {/* Fixed Center Core Readout: Real Fusion Risk Score + Backend Verdict */}
        <div className="pointer-events-none absolute inset-x-0 top-0 bottom-7 flex items-center justify-center">
          <div
            className={`min-w-[138px] border px-3.5 py-2 text-center font-mono-hud backdrop-blur-xs transition-colors duration-300 ${verdictBadgeClass}`}
          >
            <div className="text-[9px] uppercase tracking-[0.2em] opacity-80">FUSION RISK</div>
            <div className="text-2xl font-bold leading-tight tabular-nums text-white">
              {ui.fusionVal != null
                ? `${(ui.fusionVal * 100).toFixed(1)}%`
                : ui.mode === "scanning"
                  ? `${progress}%`
                  : "--%"}
            </div>
            <div className="mt-0.5 text-[10px] font-bold uppercase tracking-widest">
              {ui.verdictLabel}
            </div>
          </div>
        </div>

        {/* Bottom Status Bar */}
        <div className="pointer-events-none absolute inset-x-0 bottom-0 flex items-center justify-between gap-3 border-t border-[var(--hud)]/40 bg-[#06070d]/85 px-3 py-1 font-mono-hud text-[11px] uppercase tracking-wider">
          <span className="crt-text-glow shrink-0">
            {scanning
              ? `Streaming Nodes to Core... [${progress}%]`
              : scanResult
                ? `Fusion Complete · Threshold ${(ui.tau * 100).toFixed(1)}%`
                : "4-Branch Core Ready"}
          </span>
          <span
            className={`truncate text-right ${ui.mode === "flag"
              ? "text-[#ff6d85]"
              : ui.mode === "below_threshold"
                ? "text-emerald-300"
                : "text-amber-300/90"
              }`}
          >
            {scanning
              ? "Pulsing Evidence Filaments"
              : scanResult?.reason
                ? scanResult.reason
                : "Awaiting Email Payload"}
          </span>
        </div>
      </div>
    </div>
  );
}
