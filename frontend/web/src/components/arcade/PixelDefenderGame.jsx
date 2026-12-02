import { useEffect, useRef, useState } from "react";
import { Crosshair, Gamepad2, Heart, RotateCcw, Zap } from "lucide-react";

const THREAT_TYPES = [
  {
    name: "HOMOGLYPH",
    hp: 1,
    speed: 0.92,
    points: 120,
    color: "#ff4967",
    sprite: [
      "..1..1..",
      ".111111.",
      "11.11.11",
      "11111111",
      ".1.11.1.",
      "1......1",
    ],
  },
  {
    name: "U+E0000",
    hp: 1,
    speed: 1.12,
    points: 150,
    color: "#ffbe3b",
    sprite: [
      ".111111.",
      "1.1111.1",
      "11111111",
      ".11..11.",
      "1..11..1",
    ],
  },
  {
    name: "STUFFING",
    hp: 2,
    speed: 0.72,
    points: 220,
    color: "#ff7e38",
    sprite: [
      ".11111111.",
      "111.11.111",
      "1111111111",
      "1.111111.1",
      "..11..11..",
    ],
  },
  {
    name: "URL PHISH",
    hp: 1,
    speed: 1.32,
    points: 140,
    color: "#ff3b5c",
    sprite: [
      "...11...",
      "..1111..",
      ".11.111.",
      "11111111",
      "1..11..1",
    ],
  },
  {
    name: "PROMPT INJ",
    hp: 2,
    speed: 0.9,
    points: 260,
    color: "#38e5d0",
    sprite: [
      "..1111..",
      ".11..11.",
      "11111111",
      "11.11.11",
      ".111111.",
      "..1..1..",
    ],
  },
];

const FIGHTER_SPRITE = [
  ".....1.....",
  "....131....",
  "....131....",
  "...11111...",
  "..2111112..",
  ".221111122.",
  "22111111122",
  "2.1.111.1.2",
  "....1.1....",
];

function drawBitmap(ctx, rows, x, y, px, palette) {
  const h = rows.length;
  const w = rows[0].length;
  const ox = Math.round(x - (w * px) / 2);
  const oy = Math.round(y - (h * px) / 2);
  for (let r = 0; r < h; r++) {
    const line = rows[r];
    for (let c = 0; c < w; c++) {
      const ch = line[c];
      if (ch === ".") continue;
      ctx.fillStyle = palette[ch] || palette["1"];
      ctx.fillRect(ox + c * px, oy + r * px, px, px);
    }
  }
}

/**
 * Interactive & Autonomous Pixel Arcade Fighter Defense Game.
 * - AUTO-PILOT: Continuously intercepts incoming attack waves autonomously.
 * - MANUAL MODE: 3 Shield Lives limit! Enemies reaching the bottom firewall or crashing into
 *   the fighter drain shield lives until GAME OVER with High Score & Restart.
 */
export default function PixelDefenderGame({ theme = "destiny", threatActive = false }) {
  const canvasRef = useRef(null);
  const modeRef = useRef("auto"); // "auto" | "manual"
  const resetReqRef = useRef(false);

  const [pilotMode, setPilotMode] = useState("auto");
  const [gameOver, setGameOver] = useState(false);
  const [bestScore, setBestScore] = useState(() => {
    try {
      return Number(localStorage.getItem("arxai_arcade_hi") || 0);
    } catch {
      return 0;
    }
  });
  const [stats, setStats] = useState({
    kills: 42,
    score: 6420,
    wave: 3,
    lives: 3,
    lastThreat: "HOMOGLYPH",
  });

  const switchMode = (nextMode) => {
    modeRef.current = nextMode;
    setPilotMode(nextMode);
    setGameOver(false);
    resetReqRef.current = true;
  };

  const restartManual = () => {
    modeRef.current = "manual";
    setPilotMode("manual");
    setGameOver(false);
    resetReqRef.current = true;
  };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    const W = 460;
    const H = 340;
    canvas.width = W;
    canvas.height = H;

    const accent = theme === "hadrian" ? "#ff5468" : "#ff6428";
    const secondary = theme === "hadrian" ? "#38e5d0" : "#ffbe3b";

    const stars = Array.from({ length: 58 }, () => ({
      x: Math.floor(Math.random() * W),
      y: Math.floor(Math.random() * H),
      speed: 0.45 + Math.random() * 1.4,
      size: Math.random() > 0.78 ? 2 : 1,
    }));

    const makeWaveEnemies = () =>
      Array.from({ length: 4 }, (_, i) => {
        const t = THREAT_TYPES[i % THREAT_TYPES.length];
        return {
          x: 68 + i * 96,
          y: 34 + (i % 2) * 30,
          vx: (i % 2 === 0 ? 1 : -1) * 0.48,
          vy: t.speed * 0.85,
          hp: t.hp,
          maxHp: t.hp,
          type: t,
          hitFlash: 0,
        };
      });

    const state = {
      shipX: W / 2,
      shipY: H - 44,
      targetX: W / 2,
      manualX: W / 2,
      keys: { left: false, right: false, fire: false },
      bullets: [],
      enemies: makeWaveEnemies(),
      particles: [],
      popups: [],
      fireCooldown: 0,
      spawnTimer: 0,
      invulnTicks: 0,
      damageFlash: 0,
      isGameOver: false,
      kills: 42,
      score: 6420,
      wave: 3,
      lives: 3,
      shake: 0,
      tick: 0,
    };

    const syncStats = (lastThreat) => {
      setStats((prev) => ({
        kills: state.kills,
        score: state.score,
        wave: state.wave,
        lives: state.lives,
        lastThreat: lastThreat || prev.lastThreat,
      }));
    };

    const resetSession = () => {
      const isManual = modeRef.current === "manual";
      state.shipX = W / 2;
      state.manualX = W / 2;
      state.bullets = [];
      state.enemies = makeWaveEnemies();
      state.particles = [];
      state.popups = [];
      state.fireCooldown = 0;
      state.spawnTimer = 0;
      state.invulnTicks = isManual ? 40 : 0;
      state.damageFlash = 0;
      state.isGameOver = false;
      state.kills = isManual ? 0 : 42;
      state.score = isManual ? 0 : 6420;
      state.wave = isManual ? 1 : 3;
      state.lives = 3;
      syncStats("READY");
    };

    const spawnEnemy = () => {
      const waveBoost = modeRef.current === "manual" ? Math.min(0.65, (state.wave - 1) * 0.08) : 0;
      const t = THREAT_TYPES[Math.floor(Math.random() * THREAT_TYPES.length)];
      state.enemies.push({
        x: 34 + Math.random() * (W - 68),
        y: -18,
        vx: (Math.random() - 0.5) * (0.85 + waveBoost * 0.5),
        vy: t.speed + waveBoost + (threatActive ? 0.35 : 0),
        hp: t.hp,
        maxHp: t.hp,
        type: t,
        hitFlash: 0,
      });
    };

    const onPointerMove = (e) => {
      const rect = canvas.getBoundingClientRect();
      const nx = ((e.clientX - rect.left) / Math.max(1, rect.width)) * W;
      state.manualX = Math.max(24, Math.min(W - 24, nx));
    };
    const onPointerDown = () => {
      if (modeRef.current === "manual" && !state.isGameOver) state.keys.fire = true;
    };
    const onPointerUp = () => {
      state.keys.fire = false;
    };
    const onKeyDown = (e) => {
      const tag = e.target?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "ArrowLeft" || e.key === "a" || e.key === "A") state.keys.left = true;
      if (e.key === "ArrowRight" || e.key === "d" || e.key === "D") state.keys.right = true;
      if (e.key === " ") {
        if (modeRef.current === "manual") e.preventDefault();
        state.keys.fire = true;
      }
    };
    const onKeyUp = (e) => {
      if (e.key === "ArrowLeft" || e.key === "a" || e.key === "A") state.keys.left = false;
      if (e.key === "ArrowRight" || e.key === "d" || e.key === "D") state.keys.right = false;
      if (e.key === " ") state.keys.fire = false;
    };

    canvas.addEventListener("pointermove", onPointerMove);
    canvas.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("pointerup", onPointerUp);
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("keyup", onKeyUp);

    let rafId = 0;

    const addExplosion = (x, y, color, text, count = 14) => {
      for (let i = 0; i < count; i++) {
        const ang = (Math.PI * 2 * i) / count + Math.random() * 0.3;
        const spd = 1.1 + Math.random() * 2.8;
        state.particles.push({
          x,
          y,
          vx: Math.cos(ang) * spd,
          vy: Math.sin(ang) * spd,
          life: 18 + Math.random() * 14,
          color: i % 3 === 0 ? "#ffffff" : color,
          size: i % 2 === 0 ? 3 : 2,
        });
      }
      if (text) {
        state.popups.push({ x, y: Math.max(20, y - 8), text, color, life: 40 });
      }
    };

    const damageShip = (reasonText, x, y) => {
      if (modeRef.current !== "manual" || state.invulnTicks > 0 || state.isGameOver) return;
      state.lives = Math.max(0, state.lives - 1);
      state.invulnTicks = 55;
      state.damageFlash = 14;
      state.shake = reduced ? 0 : 7;
      addExplosion(x, y, "#ff3b5c", reasonText, 18);

      if (state.lives <= 0) {
        state.isGameOver = true;
        setGameOver(true);
        setBestScore((prev) => {
          const next = Math.max(prev, state.score);
          try {
            localStorage.setItem("arxai_arcade_hi", String(next));
          } catch {}
          return next;
        });
      }
      syncStats(reasonText);
    };

    const step = () => {
      if (resetReqRef.current) {
        resetReqRef.current = false;
        resetSession();
      }

      state.tick++;

      if (!reduced) {
        for (const s of stars) {
          s.y += s.speed;
          if (s.y >= H) {
            s.y = 0;
            s.x = Math.floor(Math.random() * W);
          }
        }
      }

      if (!state.isGameOver) {
        if (state.invulnTicks > 0) state.invulnTicks--;
        if (state.damageFlash > 0) state.damageFlash--;

        // Ship piloting
        if (modeRef.current === "auto") {
          if (state.enemies.length > 0) {
            let danger = state.enemies[0];
            for (const en of state.enemies) {
              if (en.y > danger.y) danger = en;
            }
            state.targetX = danger.x + danger.vx * 8;
          } else {
            state.targetX = W / 2 + Math.sin(state.tick * 0.04) * 110;
          }
          state.shipX += (state.targetX - state.shipX) * 0.14;
        } else {
          if (state.keys.left) state.manualX -= 5.6;
          if (state.keys.right) state.manualX += 5.6;
          state.manualX = Math.max(24, Math.min(W - 24, state.manualX));
          state.shipX += (state.manualX - state.shipX) * 0.34;
        }
        state.shipX = Math.max(24, Math.min(W - 24, state.shipX));

        // Weapons fire: auto-pilot fires at targets; manual mode fires on click/Space (or auto-pulse slower if idle)
        if (state.fireCooldown > 0) state.fireCooldown--;
        const wantsFire = modeRef.current === "auto" ? state.enemies.length > 0 : state.keys.fire;
        if (!reduced && wantsFire && state.fireCooldown <= 0) {
          state.bullets.push(
            { x: state.shipX - 10, y: state.shipY - 14, vy: -8.8 },
            { x: state.shipX + 10, y: state.shipY - 14, vy: -8.8 }
          );
          state.fireCooldown = modeRef.current === "manual" ? 8 : threatActive ? 6 : 9;
        }

        // Wave spawner
        if (!reduced) {
          state.spawnTimer++;
          const manualPace = Math.max(18, 34 - (state.wave - 1) * 3);
          const spawnEvery = modeRef.current === "manual" ? manualPace : threatActive ? 22 : 34;
          const cap = modeRef.current === "manual" ? Math.min(12, 6 + state.wave) : 10;
          if (state.spawnTimer >= spawnEvery && state.enemies.length < cap) {
            state.spawnTimer = 0;
            spawnEnemy();
          }
        }

        for (const b of state.bullets) b.y += b.vy;
        state.bullets = state.bullets.filter((b) => b.y > -12 && !b.hit);

        const survivors = [];
        for (const en of state.enemies) {
          if (!reduced) {
            en.x += en.vx;
            en.y += en.vy;
            if (en.x < 24 || en.x > W - 24) en.vx *= -1;
            if (en.hitFlash > 0) en.hitFlash--;
          }

          for (const b of state.bullets) {
            if (b.hit) continue;
            if (Math.abs(b.x - en.x) < 19 && Math.abs(b.y - en.y) < 16) {
              b.hit = true;
              en.hp -= 1;
              en.hitFlash = 4;
              state.particles.push({ x: b.x, y: b.y, vx: (Math.random() - 0.5) * 2, vy: 1.2, life: 8, color: "#fff", size: 2 });
              if (en.hp <= 0) break;
            }
          }

          if (en.hp <= 0) {
            state.kills += 1;
            state.score += en.type.points;
            state.wave = 1 + Math.floor(state.kills / 10);
            state.shake = reduced ? 0 : 3.5;
            addExplosion(en.x, en.y, en.type.color, `${en.type.name} +${en.type.points}`);
            syncStats(en.type.name);
            continue;
          }

          // Ship collision in Manual mode
          if (modeRef.current === "manual" && Math.abs(en.x - state.shipX) < 22 && Math.abs(en.y - state.shipY) < 20) {
            damageShip("HULL HIT -1", state.shipX, state.shipY);
            continue;
          }

          // Firewall breach at bottom line
          if (en.y > H - 20) {
            if (modeRef.current === "manual") {
              damageShip("BREACH -1", en.x, H - 22);
            } else {
              state.kills += 1;
              state.score += 80;
              addExplosion(en.x, H - 22, secondary, `${en.type.name} SHIELD`);
              syncStats(en.type.name);
            }
            continue;
          }

          survivors.push(en);
        }
        state.enemies = survivors;
      }

      for (const p of state.particles) {
        p.x += p.vx;
        p.y += p.vy;
        p.life -= 1;
      }
      state.particles = state.particles.filter((p) => p.life > 0);
      for (const pop of state.popups) {
        pop.y -= 0.55;
        pop.life -= 1;
      }
      state.popups = state.popups.filter((pop) => pop.life > 0);

      // ---------------- RENDER PIXEL FRAME ----------------
      ctx.imageSmoothingEnabled = false;
      ctx.save();
      if (state.shake > 0) {
        ctx.translate((Math.random() - 0.5) * state.shake, (Math.random() - 0.5) * state.shake);
        state.shake *= 0.72;
        if (state.shake < 0.3) state.shake = 0;
      }

      ctx.fillStyle = state.damageFlash > 0 ? "#240810" : "#06070d";
      ctx.fillRect(0, 0, W, H);

      ctx.strokeStyle = "rgba(255, 100, 40, 0.08)";
      ctx.lineWidth = 1;
      const gridOffset = (state.tick * 1.2) % 28;
      for (let gx = 0; gx < W; gx += 28) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, H);
        ctx.stroke();
      }
      for (let gy = gridOffset; gy < H; gy += 28) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(W, gy);
        ctx.stroke();
      }

      for (const s of stars) {
        ctx.fillStyle = s.size === 2 ? "rgba(255,255,255,0.55)" : "rgba(255,140,90,0.35)";
        ctx.fillRect(Math.round(s.x), Math.round(s.y), s.size, s.size);
      }

      // Firewall line
      ctx.fillStyle = state.lives === 1 && modeRef.current === "manual" ? "#ff3b5c" : accent;
      ctx.globalAlpha = 0.45;
      ctx.fillRect(0, H - 14, W, 2);
      ctx.globalAlpha = 1;

      for (const b of state.bullets) {
        ctx.fillStyle = secondary;
        ctx.fillRect(Math.round(b.x) - 1, Math.round(b.y), 3, 10);
        ctx.fillStyle = "#ffffff";
        ctx.fillRect(Math.round(b.x), Math.round(b.y), 1, 8);
      }

      ctx.font = "bold 8px monospace";
      ctx.textAlign = "center";
      for (const en of state.enemies) {
        const col = en.hitFlash > 0 ? "#ffffff" : en.type.color;
        drawBitmap(ctx, en.type.sprite, en.x, en.y, 3, { 1: col });
        ctx.fillStyle = "rgba(255,255,255,0.75)";
        ctx.fillText(en.type.name, Math.round(en.x), Math.round(en.y) - 15);
      }

      for (const p of state.particles) {
        ctx.globalAlpha = Math.max(0.15, p.life / 28);
        ctx.fillStyle = p.color;
        ctx.fillRect(Math.round(p.x), Math.round(p.y), p.size, p.size);
      }
      ctx.globalAlpha = 1;

      // Fighter Jet (blinks while invulnerable after taking hit)
      if (!state.isGameOver && (state.invulnTicks === 0 || state.tick % 6 < 3)) {
        const flameH = state.tick % 4 < 2 ? 9 : 5;
        ctx.fillStyle = secondary;
        ctx.fillRect(Math.round(state.shipX) - 4, Math.round(state.shipY) + 14, 3, flameH);
        ctx.fillRect(Math.round(state.shipX) + 2, Math.round(state.shipY) + 14, 3, flameH);
        drawBitmap(ctx, FIGHTER_SPRITE, state.shipX, state.shipY, 3, {
          1: "#eef2ff",
          2: accent,
          3: secondary,
        });
      }

      ctx.font = "bold 9px monospace";
      for (const pop of state.popups) {
        ctx.globalAlpha = Math.min(1, pop.life / 20);
        ctx.fillStyle = pop.color;
        ctx.fillText(pop.text, Math.round(pop.x), Math.round(pop.y));
      }
      ctx.globalAlpha = 1;
      ctx.restore();

      if (!reduced) rafId = requestAnimationFrame(step);
    };

    step();

    return () => {
      cancelAnimationFrame(rafId);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("pointerup", onPointerUp);
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("keyup", onKeyUp);
    };
  }, [theme, threatActive]);

  return (
    <div className="crt-panel relative overflow-hidden">
      {/* Arcade Top Telemetry Bezel */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--hud)]/40 bg-black/80 px-3 py-1.5 font-mono-hud text-[11px] uppercase">
        <div className="flex items-center gap-2 crt-text-glow font-semibold">
          <Crosshair className="h-3.5 w-3.5" />
          <span>AR-XAI INTERCEPTOR MK-II</span>
        </div>

        <div className="flex items-center gap-3 text-[10px]">
          {pilotMode === "manual" && (
            <span className="flex items-center gap-1" aria-label={`Lives remaining: ${stats.lives}`}>
              {[0, 1, 2].map((i) => (
                <Heart
                  key={i}
                  className={`h-3 w-3 ${i < stats.lives ? "fill-[#ff3b5c] text-[#ff3b5c]" : "text-white/20"}`}
                />
              ))}
            </span>
          )}
          <span className="text-emerald-300">BLOCKED: {stats.kills}</span>
          <span className="text-amber-300">SCORE: {stats.score.toLocaleString()}</span>
          <span className="text-[var(--muted)]">WAVE {stats.wave}</span>
        </div>
      </div>

      {/* Pixel Arcade Canvas + Manual GAME OVER Overlay */}
      <div className="relative bg-[#06070d]">
        <canvas
          ref={canvasRef}
          aria-label="Interactive Pixel Fighter Plane Cyber Defense Game"
          style={{ imageRendering: "pixelated" }}
          className="block h-[310px] w-full sm:h-[360px] cursor-crosshair"
        />

        {gameOver && pilotMode === "manual" && (
          <div className="absolute inset-0 flex flex-col items-center justify-center bg-black/85 p-5 text-center font-mono-hud backdrop-blur-[2px]">
            <div className="border border-[#ff3b5c] bg-[#ff3b5c]/15 px-3 py-1 text-xs uppercase tracking-widest text-[#ff8aa0]">
              FIREWALL PERIMETER BREACHED
            </div>
            <div className="mt-3 text-3xl font-bold tracking-wider text-white">GAME OVER</div>
            <div className="mt-2 flex gap-5 text-xs text-slate-300">
              <span>SCORE: <strong className="text-amber-300">{stats.score.toLocaleString()}</strong></span>
              <span>BLOCKED: <strong className="text-emerald-300">{stats.kills}</strong></span>
              <span>HI-SCORE: <strong className="crt-text-glow">{Math.max(bestScore, stats.score).toLocaleString()}</strong></span>
            </div>
            <div className="mt-5 flex flex-wrap justify-center gap-3">
              <button
                type="button"
                onClick={restartManual}
                className="cursor-pointer inline-flex items-center gap-1.5 bg-[var(--hud)] px-4 py-2 text-xs font-bold uppercase text-black hover:brightness-110"
              >
                <RotateCcw className="h-3.5 w-3.5" /> Play Again
              </button>
              <button
                type="button"
                onClick={() => switchMode("auto")}
                className="cursor-pointer border border-white/25 bg-white/5 px-4 py-2 text-xs uppercase text-white hover:border-[var(--hud)] hover:text-[var(--hud)]"
              >
                AI Auto-Pilot
              </button>
            </div>
          </div>
        )}

        {/* Arcade Footer Controls */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--hud)]/35 bg-black/85 px-3 py-1.5 font-mono-hud text-[10px] uppercase">
          <span className="text-slate-300">
            {pilotMode === "auto"
              ? `AI AUTO-DEFENSE · LAST BLOCKED: ${stats.lastThreat}`
              : `MANUAL (3 LIVES): MOVE MOUSE / A-D + CLICK OR SPACE TO FIRE`}
          </span>

          <div className="flex items-center gap-2">
            {threatActive && (
              <span className="inline-flex items-center gap-1 border border-[#ff3b5c] bg-[#ff3b5c]/20 px-1.5 py-0.5 text-[#ff8ea0]">
                <Zap className="h-2.5 w-2.5" /> OVERDRIVE
              </span>
            )}
            <button
              type="button"
              onClick={() => switchMode(pilotMode === "auto" ? "manual" : "auto")}
              className="cursor-pointer inline-flex items-center gap-1 border border-[var(--hud)]/60 bg-[var(--hud-soft)] px-2 py-0.5 text-[var(--hud)] transition hover:bg-[var(--hud)] hover:text-black"
            >
              <Gamepad2 className="h-3 w-3" />
              {pilotMode === "auto" ? "PLAY MANUAL (3 LIVES)" : "AUTO-PILOT"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
