/* JANUS-AOT v1.6.0 Client-Side 16-Bit PCM RIFF WAV Recorder for Sound Card Studios.
 * Captures raw Int16 frames directly from `createJanusAudioStream()` in `docs/app.js`
 * and encodes a standards-compliant RIFF WAVE `.wav` download 100% locally in-browser.
 *
 * License: Apache-2.0
 */
(function () {
  "use strict";

  const MAX_RECORD_SECONDS = 60;
  let recording = false;
  let recSampleRate = 44100;
  let recChannels = 2;
  let recChunks = [];
  let recFrames = 0;
  let recDemoKey = "janus_audio";
  let onAutoStop = null;

  function encodeWavBlob(chunks, totalFrames, sampleRate, channels) {
    const ch = channels === 1 ? 1 : 2;
    const sr = Math.max(8000, Math.min(192000, sampleRate | 0));
    const dataBytes = totalFrames * ch * 2;
    const buf = new ArrayBuffer(44 + dataBytes);
    const dv = new DataView(buf);
    const writeStr = (off, s) => {
      for (let i = 0; i < s.length; i++) dv.setUint8(off + i, s.charCodeAt(i));
    };
    writeStr(0, "RIFF");
    dv.setUint32(4, 36 + dataBytes, true);
    writeStr(8, "WAVE");
    writeStr(12, "fmt ");
    dv.setUint32(16, 16, true); // PCM chunk size
    dv.setUint16(20, 1, true); // AudioFormat = 1 (PCM)
    dv.setUint16(22, ch, true);
    dv.setUint32(24, sr, true);
    dv.setUint32(28, sr * ch * 2, true); // ByteRate
    dv.setUint16(32, ch * 2, true); // BlockAlign
    dv.setUint16(34, 16, true); // BitsPerSample
    writeStr(36, "data");
    dv.setUint32(40, dataBytes, true);

    const out = new Int16Array(buf, 44, totalFrames * ch);
    let offset = 0;
    for (let i = 0; i < chunks.length; i++) {
      const c = chunks[i];
      const rem = out.length - offset;
      if (rem <= 0) break;
      if (c.length <= rem) {
        out.set(c, offset);
        offset += c.length;
      } else {
        out.set(c.subarray(0, rem), offset);
        offset += rem;
      }
    }
    return new Blob([buf], { type: "audio/wav" });
  }

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  }

  function start(demoKey, autoStopCb) {
    recording = true;
    recChunks = [];
    recFrames = 0;
    recSampleRate = 44100;
    recChannels = 2;
    recDemoKey = String(demoKey || "janus_audio").replace(/[^a-zA-Z0-9_-]/g, "_");
    onAutoStop = typeof autoStopCb === "function" ? autoStopCb : null;
    window.__janusWavCapture = function (pcm16, frameCount, sampleRate, channels) {
      if (!recording || !pcm16 || frameCount <= 0) return;
      if (recFrames === 0) {
        recSampleRate = sampleRate || 44100;
        recChannels = channels === 1 ? 1 : 2;
      }
      const nSamples = frameCount * recChannels;
      const copy = new Int16Array(nSamples);
      copy.set(pcm16.subarray(0, nSamples));
      recChunks.push(copy);
      recFrames += frameCount;
      if (recFrames >= recSampleRate * MAX_RECORD_SECONDS) {
        const res = stopAndDownload();
        if (onAutoStop) onAutoStop(res);
      }
    };
  }

  function stopAndDownload(skipDownload) {
    recording = false;
    window.__janusWavCapture = null;
    const frames = recFrames;
    const sr = recSampleRate;
    const ch = recChannels;
    const chunks = recChunks;
    recChunks = [];
    recFrames = 0;
    if (frames <= 0) {
      return { ok: false, frames: 0, seconds: 0, bytes: 0, filename: "" };
    }
    const blob = encodeWavBlob(chunks, frames, sr, ch);
    const filename = `${recDemoKey}_${sr}hz.wav`;
    if (!skipDownload) {
      triggerDownload(blob, filename);
    }
    return {
      ok: true,
      frames,
      sampleRate: sr,
      channels: ch,
      seconds: Number((frames / sr).toFixed(2)),
      bytes: blob.size,
      filename,
      blob,
    };
  }

  window.JANUS_WAV_RECORDER = {
    start,
    stopAndDownload,
    encodeWavBlob,
    isRecording: () => recording,
    getStats: () => ({
      recording,
      frames: recFrames,
      sampleRate: recSampleRate,
      channels: recChannels,
      seconds: recSampleRate > 0 ? Number((recFrames / recSampleRate).toFixed(2)) : 0,
    }),
  };
})();
