// The device's position, asked only when it is needed and only with the person's consent (the browser asks).
// A refusal is reported as a refusal: no position is ever made up, and the payment can still continue.
let last = null;  // one position is reused for two minutes, so a customer is not asked twice for one payment

export async function devicePosition({ fresh = false } = {}) {
  if (!fresh && last && Date.now() - last.at < 120000) return last.report;
  if (!window.isSecureContext || !navigator.geolocation) return { status: 'unavailable' };
  const report = await new Promise((resolve) => {
    navigator.geolocation.getCurrentPosition(
      (p) => resolve({ status: 'ok', latitude: p.coords.latitude, longitude: p.coords.longitude, accuracy: p.coords.accuracy }),
      (e) => resolve({ status: { 1: 'denied', 2: 'unavailable', 3: 'timeout' }[e.code] || 'unavailable' }),
      { enableHighAccuracy: false, timeout: 10000, maximumAge: 60000 });
  });
  if (report.status === 'ok') last = { at: Date.now(), report };
  return report;
}

/** Already refused in this browser? (to explain it before the payment instead of after) */
export async function positionRefused() {
  try { return (await navigator.permissions.query({ name: 'geolocation' })).state === 'denied'; } catch { return false; }
}
