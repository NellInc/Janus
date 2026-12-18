// JANUS Sprint 84/86: Stage Lifecycle Manager & Clamped 35 Hz Accumulator (T019, T032)

export class StageLifecycle {
  constructor() {
    this._rafIds = new Set();
    this._audioCtxs = new Set();
    this._cleanups = new Set();
  }

  trackRaf(id) {
    if (id) this._rafIds.add(id);
    return id;
  }

  trackAudio(ctx) {
    if (ctx) this._audioCtxs.add(ctx);
    return ctx;
  }

  onDispose(fn) {
    if (typeof fn === "function") this._cleanups.add(fn);
    return fn;
  }

  dispose() {
    for (const id of this._rafIds) cancelAnimationFrame(id);
    this._rafIds.clear();
    for (const ctx of this._audioCtxs) {
      try {
        if (ctx && ctx.state !== "closed" && typeof ctx.close === "function") ctx.close();
      } catch (_) {}
    }
    this._audioCtxs.clear();
    for (const fn of this._cleanups) {
      try { fn(); } catch (_) {}
    }
    this._cleanups.clear();
  }
}

// Clamped fixed-timestep accumulator (35 Hz default for Doom / Freedoom, prevents spiral of death on tab resume)
export function createFixedAccumulator(hz = 35, maxDeltaMs = 100, maxStepsPerFrame = 3) {
  const stepMs = 1000 / hz;
  let acc = 0;
  let lastTs = 0;
  return {
    reset() {
      acc = 0;
      lastTs = 0;
    },
    tick(ts, stepFn) {
      const dt = lastTs ? Math.min(maxDeltaMs, Math.max(0, ts - lastTs)) : stepMs;
      lastTs = ts;
      acc = Math.min(acc + dt, maxDeltaMs);
      let steps = 0;
      while (acc >= stepMs && steps < maxStepsPerFrame) {
        acc -= stepMs;
        steps++;
        if (stepFn() === false) return { steps, stopped: true };
      }
      return { steps, stopped: false };
    },
  };
}
