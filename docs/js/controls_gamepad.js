// JANUS Sprint 95: W3C Gamepad API Integration (standard 17-button / 4-axis, 0.15 deadzone) (T149)
const DEADZONE = 0.15;
const BUTTON_KEY_MAP = [
  [12, "ArrowUp"],
  [13, "ArrowDown"],
  [14, "ArrowLeft"],
  [15, "ArrowRight"],
  [0, "KeyZ"],       // South (A/Cross) / Use
  [1, "KeyX"],       // East (B/Circle) / Fire
  [2, "Space"],      // West (X/Square)
  [3, "ShiftLeft"],  // North (Y/Triangle) / Run
  [4, "BracketLeft"],  // LB / Prev mode or weapon
  [5, "BracketRight"], // RB / Next mode or weapon
  [6, "ShiftLeft"],    // LT
  [7, "ControlLeft"],  // RT / Fire
  [8, "Tab"],          // Back / Select / Automap
  [9, "Enter"],        // Start
];

let rafId = 0;
let prevMask = 0;
let activeBadge = null;

function dispatchKey(type, code) {
  const key = code.startsWith("Key") ? code.slice(3).toLowerCase()
    : code === "Space" ? " "
    : code === "BracketLeft" ? "["
    : code === "BracketRight" ? "]"
    : code;
  const ev = new KeyboardEvent(type, { code, key, bubbles: true, cancelable: true });
  window.dispatchEvent(ev);
}

function pollGamepads() {
  const pads = navigator.getGamepads ? navigator.getGamepads() : [];
  let pad = null;
  for (let i = 0; i < pads.length; i++) {
    if (pads[i] && pads[i].connected) { pad = pads[i]; break; }
  }
  if (!pad) {
    if (prevMask !== 0) {
      for (let i = 0; i < BUTTON_KEY_MAP.length; i++) {
        if ((prevMask >>> i) & 1) dispatchKey("keyup", BUTTON_KEY_MAP[i][1]);
      }
      prevMask = 0;
    }
    rafId = 0;
    return;
  }
  let mask = 0;
  const ax0 = pad.axes && pad.axes.length > 0 ? pad.axes[0] : 0;
  const ax1 = pad.axes && pad.axes.length > 1 ? pad.axes[1] : 0;
  const mag = Math.hypot(ax0, ax1);
  const stickUp = mag > DEADZONE && ax1 < -DEADZONE;
  const stickDown = mag > DEADZONE && ax1 > DEADZONE;
  const stickLeft = mag > DEADZONE && ax0 < -DEADZONE;
  const stickRight = mag > DEADZONE && ax0 > DEADZONE;

  for (let i = 0; i < BUTTON_KEY_MAP.length; i++) {
    const [bIdx] = BUTTON_KEY_MAP[i];
    const pressed = Boolean(pad.buttons && pad.buttons[bIdx] && pad.buttons[bIdx].pressed)
      || (bIdx === 12 && stickUp)
      || (bIdx === 13 && stickDown)
      || (bIdx === 14 && stickLeft)
      || (bIdx === 15 && stickRight);
    if (pressed) mask |= (1 << i);
    const was = Boolean((prevMask >>> i) & 1);
    if (pressed !== was) {
      dispatchKey(pressed ? "keydown" : "keyup", BUTTON_KEY_MAP[i][1]);
    }
  }
  prevMask = mask;
  rafId = requestAnimationFrame(pollGamepads);
}

export function initGamepad(badgeEl) {
  activeBadge = badgeEl;
  const updateBadge = (connected, id) => {
    if (!activeBadge) return;
    activeBadge.textContent = connected ? `Gamepad: ${(id || "Ready").slice(0, 22)}` : "Gamepad: Press pad button";
    activeBadge.dataset.connected = connected ? "1" : "0";
  };
  window.addEventListener("gamepadconnected", (e) => {
    updateBadge(true, e.gamepad && e.gamepad.id);
    if (!rafId) rafId = requestAnimationFrame(pollGamepads);
  });
  window.addEventListener("gamepaddisconnected", () => {
    updateBadge(false, "");
  });
  const pads = navigator.getGamepads ? navigator.getGamepads() : [];
  for (let i = 0; i < pads.length; i++) {
    if (pads[i] && pads[i].connected) {
      updateBadge(true, pads[i].id);
      if (!rafId) rafId = requestAnimationFrame(pollGamepads);
      break;
    }
  }
}
