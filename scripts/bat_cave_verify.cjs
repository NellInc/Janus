// Raw 512 x 478 x 4 PPU buffers from native, unmodified LakeSnes 9db90b86,
// identical NTSC ROM and inputs, one snes_runFrame per tick, zero-based.
const fs = require('node:fs'), assert = require('node:assert/strict');
const sha = b => require('node:crypto').createHash('sha256').update(b).digest('hex');
const frames = new Map([
  [60,   '8942f4ca93f59aaffaf524313513313d1a698dd6e9a95416137f30504ad8ff53'],
  [150,  'b3259e81c60c845cd3e0b308d9635eec378c872b1412a276c7e0e13d51bd23c6'],
  [300,  '1c6585e9602e04d72b7e5bd94a058991cf5d428d62597093c93c8d737cfd51d7'],
  [600,  '37088d94e9ee6c0d5cff3f65d62e656669f1484743fbe3c996e3968f30957390'],
  [1200, '857100134bce8f04a6f7575b2906c4100b2c2dbbe9c9e61d724d0c5d366d2b53'],
]);
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2] || 'docs/assets/bat-cave/flight.wasm'));
assert.deepEqual(WebAssembly.Module.imports(mod), []);
const e = new WebAssembly.Instance(mod).exports;
assert.equal(e.janus_wasm_init(), 1);
const pixels = Buffer.from(e.memory.buffer, e.raw(), 512*478*4);
for (let i=0; i<=1200; i++) {
  const keys = (i%23<8 ? 20 : 0) | (i%120<60 ? 2 : 1) | (i%300>260 ? 8 : 0);
  assert.equal(e.janus_wasm_step_frame(keys), 1);
  if (frames.has(i)) assert.equal(sha(pixels), frames.get(i), 'PPU at frame '+i);
}
console.log('Bat Cave: all five native PPU checkpoints match');
