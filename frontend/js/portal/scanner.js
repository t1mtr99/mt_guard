// In-app QR scanner: camera preview, scanning frame, torch and camera switch when supported.
// Decoding: the browser's BarcodeDetector when available, otherwise the bundled decoder
// (js/lib/qrdecode.js), so it also works in Firefox and Safari. getUserMedia needs HTTPS or localhost.
// Only one scanner runs at a time; every camera track is stopped when it closes, when the page
// changes or when the tab is hidden.
import { h, icon } from '../lib/dom.js';
import { t as tr } from '../lib/i18n.js';
import { decodeImageData } from '../lib/qrdecode.js';

let active = null;

/** Close the scanner if one is open (used on navigation). */
export function closeScanner() { active?.close(); }

const CAMERA_ERRORS = {
  NotAllowedError: 'Camera access was refused. Allow the camera for this site in your browser settings, or enter the reference manually.',
  SecurityError: 'Camera access was refused. Allow the camera for this site in your browser settings, or enter the reference manually.',
  NotFoundError: 'No camera was found on this device. Enter the reference printed under the QR code.',
  OverconstrainedError: 'This camera cannot be used. Try another camera or enter the reference manually.',
  NotReadableError: 'The camera is being used by another application. Close it and try again.',
  AbortError: 'The camera could not start. Try again or enter the reference manually.',
};

/**
 * openScanner({ onResult, onManual, title })
 *   onResult(text) -> Promise<true | string>  true = accepted (scanner closes); a string = error shown, scan again possible
 *   onManual()      the customer prefers to type the reference
 */
export function openScanner({ onResult, onManual, title = 'Scan QR Code' }) {
  if (active) active.close();
  let stream = null; let timer = null; let closed = false; let busy = false; let deviceIds = []; let deviceIndex = -1; let torchOn = false;
  const video = h('video.scan-video', { playsinline: true, muted: true, autoplay: true, 'aria-label': 'Camera preview' });
  video.setAttribute('playsinline', '');
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  const status = h('p.scan-status', { role: 'status', 'aria-live': 'polite' }, 'Starting the camera…');
  const torchBtn = h('button.scan-btn', { type: 'button', hidden: true, 'aria-pressed': 'false', on: { click: () => toggleTorch() } }, icon('bolt', 18), h('span', 'Flashlight'));
  const switchBtn = h('button.scan-btn', { type: 'button', hidden: true, on: { click: () => switchCamera() } }, icon('refresh', 18), h('span', 'Switch camera'));
  const againBtn = h('button.scan-btn.scan-primary', { type: 'button', hidden: true, on: { click: () => start() } }, icon('camera', 18), h('span', 'Scan again'));
  const manualBtn = h('button.scan-btn', { type: 'button', on: { click: () => { close(); onManual?.(); } } }, icon('edit', 18), h('span', 'Enter reference manually'));
  const frame = h('div.scan-frame', { 'aria-hidden': 'true' }, h('i.c1'), h('i.c2'), h('i.c3'), h('i.c4'), h('span.scan-line'));
  const stage = h('div.scan-stage', video, frame);
  const panel = h('div.scan-panel', { role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
    h('header.scan-head', h('h2', title),
      h('button.scan-close', { type: 'button', 'aria-label': 'Close the scanner', title: 'Close', on: { click: () => close() } }, icon('close', 20))),
    stage,
    h('p.scan-hint', 'Position the QR code inside the frame'),
    status,
    h('div.scan-actions', againBtn, torchBtn, switchBtn, manualBtn));
  const overlay = h('div.overlay.scan-overlay', panel);
  document.body.appendChild(overlay);
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const onHide = () => { if (document.hidden && stream) { stopCamera(); setStatus('The camera was paused. Tap “Scan again” to continue.'); againBtn.hidden = false; } };
  document.addEventListener('keydown', onKey);
  document.addEventListener('visibilitychange', onHide);
  window.addEventListener('hashchange', close, { once: true });
  window.addEventListener('pagehide', close, { once: true });

  function setStatus(text, kind = '') { status.textContent = tr(text); status.className = `scan-status${kind ? ` scan-${kind}` : ''}`; }

  function stopCamera() {
    clearTimeout(timer); timer = null;
    if (stream) stream.getTracks().forEach((t) => t.stop());
    stream = null;
    video.srcObject = null;
    torchOn = false; torchBtn.setAttribute('aria-pressed', 'false');
    stage.classList.remove('scanning');
  }

  function close() {
    if (closed) return;
    closed = true;
    stopCamera();
    overlay.remove();
    document.removeEventListener('keydown', onKey);
    document.removeEventListener('visibilitychange', onHide);
    window.removeEventListener('hashchange', close);
    window.removeEventListener('pagehide', close);
    if (active === api) active = null;
  }

  async function start() {
    if (closed) return;
    againBtn.hidden = true;
    stopCamera();
    if (!window.isSecureContext) { setStatus('The camera needs a secure connection (HTTPS). Enter the reference manually.', 'error'); return; }
    if (!navigator.mediaDevices?.getUserMedia) { setStatus('This browser cannot use the camera. Enter the reference manually.', 'error'); return; }
    setStatus('Starting the camera…');
    try {
      const constraints = deviceIndex >= 0 && deviceIds[deviceIndex]
        ? { video: { deviceId: { exact: deviceIds[deviceIndex] }, width: { ideal: 1280 }, height: { ideal: 720 } }, audio: false }
        : { video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } }, audio: false };
      const s = await navigator.mediaDevices.getUserMedia(constraints);
      if (closed) { s.getTracks().forEach((t) => t.stop()); return; }
      stream = s;
      video.srcObject = stream;
      await video.play().catch(() => {});
      const track = stream.getVideoTracks()[0];
      const caps = track?.getCapabilities ? track.getCapabilities() : {};
      torchBtn.hidden = !caps.torch;
      try {
        const cams = (await navigator.mediaDevices.enumerateDevices()).filter((d) => d.kind === 'videoinput');
        deviceIds = cams.map((d) => d.deviceId);
        if (deviceIndex < 0) deviceIndex = Math.max(0, deviceIds.indexOf(track?.getSettings?.().deviceId));
        switchBtn.hidden = deviceIds.length < 2;
      } catch { switchBtn.hidden = true; }
      setStatus('Looking for a QR code…');
      stage.classList.add('scanning');
      loop();
    } catch (e) {
      setStatus(CAMERA_ERRORS[e?.name] || 'The camera is not available. Enter the reference manually.', 'error');
      againBtn.hidden = false;
    }
  }

  const detector = 'BarcodeDetector' in window ? (() => { try { return new window.BarcodeDetector({ formats: ['qr_code'] }); } catch { return null; } })() : null;

  async function readFrame() {
    if (!video.videoWidth) return null;
    if (detector) {
      try { const codes = await detector.detect(video); if (codes.length) return codes[0].rawValue; } catch { /* fall back below */ }
    }
    const scale = Math.min(1, 720 / Math.max(video.videoWidth, video.videoHeight));
    canvas.width = Math.round(video.videoWidth * scale);
    canvas.height = Math.round(video.videoHeight * scale);
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    return decodeImageData(ctx.getImageData(0, 0, canvas.width, canvas.height));
  }

  async function loop() {
    if (closed || !stream || busy) return;
    busy = true;
    let text = null;
    try { text = await readFrame(); } catch { text = null; }
    busy = false;
    if (closed || !stream) return;
    if (text) {
      stopCamera();  // stop immediately after a successful read
      if (navigator.vibrate) navigator.vibrate(60);
      setStatus('QR code read. Checking with the bank…');
      let res;
      try { res = await onResult(text); } catch (e) { res = e?.message || 'This QR code could not be checked.'; }
      if (closed) return;
      if (res === true) { setStatus('QR code accepted.', 'ok'); close(); return; }
      setStatus(typeof res === 'string' ? res : 'This QR code is not valid for a payment.', 'error');
      againBtn.hidden = false;
      return;
    }
    timer = setTimeout(loop, detector ? 150 : 250);
  }

  async function toggleTorch() {
    const track = stream?.getVideoTracks()[0];
    if (!track) return;
    try {
      torchOn = !torchOn;
      await track.applyConstraints({ advanced: [{ torch: torchOn }] });
      torchBtn.setAttribute('aria-pressed', String(torchOn));
    } catch { torchOn = false; torchBtn.hidden = true; }
  }

  function switchCamera() {
    if (deviceIds.length < 2) return;
    deviceIndex = (deviceIndex + 1) % deviceIds.length;
    start();
  }

  const api = { close };
  active = api;
  panel.querySelector('.scan-close').focus();
  start();
  return api;
}
