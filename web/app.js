// PQSB Litecoin Wallet — UI logic. No secrets are ever displayed or logged.
// Mobile / iOS: 16px inputs (no Safari zoom), 48px touch targets, safe-area
// CSS in index.html, progress bar + cancel for the long level-80 solve.
//
// API token: the server requires X-PQSB-Token on every /api call. The PC
// launcher opens the page with ?token=<token>; it is kept in
// sessionStorage (not localStorage) and sent as a header on every call.
// If the token is missing or wrong the API answers 401 and the UI says so.
let currentJobId = null;
let pollTimer = null;

const urlToken = new URLSearchParams(window.location.search).get('token');
if (urlToken) sessionStorage.setItem('pqsbApiToken', urlToken);
const apiToken = () => sessionStorage.getItem('pqsbApiToken') || '';

async function j(method, path, body) {
  const headers = {'Content-Type': 'application/json'};
  const token = apiToken();
  if (token) headers['X-PQSB-Token'] = token;
  const r = await fetch(path, {method, headers,
    body: body ? JSON.stringify(body) : undefined});
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
  return d;
}
function fmtTries(n) {
  if (n == null) return '';
  return (n >= 1e9 ? (n / 1e9).toFixed(2) + 'B' : (n / 1e6).toFixed(1) + 'M') + ' tries';
}
async function refresh() {
  try {
    const s = await j('GET', '/api/status');
    document.getElementById('status').textContent =
      `Engine: ${s.engine} · level ${s.level} · fee ${s.fee_litoshi} litoshis · expected solve ~${Math.round(s.expected_solve_seconds / 60)} min (can be 13+ min)`;
    document.getElementById('demoBanner').hidden = !s.demo;
    document.getElementById('serverInfo').innerHTML =
      '<small>Server: ' + window.location.origin + ' · solving runs on this server, not on the phone.</small>';
    const b = await j('GET', '/api/balance');
    document.getElementById('balance').textContent =
      `${b.balance_ltc} LTC (${b.balance_litoshi} litoshis) across ${b.vaults.length} vault(s). ` +
      `Confirmed ${b.confirmed_litoshi} · pending ${b.unconfirmed_litoshi}. ` +
      (b.receive_addresses.length ? 'Receive: ' + b.receive_addresses.join(', ') : 'No active receive address yet.');
  } catch (e) { document.getElementById('status').textContent = 'Error: ' + e.message; }
}
document.getElementById('refresh').onclick = refresh;
document.getElementById('scanFunding') && (document.getElementById('scanFunding').onclick = async () => {
  const out = document.getElementById('receiveOut');
  try {
    const d = await j('POST', '/api/refresh', {});
    out.textContent = 'Funding scan: ' + d.refreshed.length + ' vault(s) updated' +
      (d.errors.length ? ' · ' + d.errors.length + ' check(s) failed (see log)' : '') +
      ` · balance ${d.balance_litoshi} litoshis (confirmed ${d.confirmed_litoshi}, pending ${d.unconfirmed_litoshi}).`;
    await refresh();
  } catch (e) { out.textContent = 'Funding scan failed: ' + e.message; }
});
document.getElementById('receive').onclick = async () => {
  const out = document.getElementById('receiveOut');
  try { const d = await j('POST', '/api/receive', {network: 'main'});
    out.textContent = 'Send LTC to: ' + d.address + (d.demo ? ' (DEMO address, fake)' : '');
    const copyBtn = document.getElementById('copyReceive');
    copyBtn.hidden = false;
    copyBtn.onclick = async () => {
      try { await navigator.clipboard.writeText(d.address); copyBtn.textContent = 'Copied'; }
      catch (e) { copyBtn.textContent = 'Copy failed — long-press the address'; }
    };
  } catch (e) { out.textContent = 'Receive unavailable: ' + e.message; }
};
function setProgress(elapsedS, tries) {
  // Progress is indicative only: a level-80 solve is ~7 min mean, up to 13+ min.
  const wrap = document.getElementById('progressWrap');
  const bar = document.getElementById('progressBar');
  if (!elapsedS) { wrap.style.display = 'none'; return; }
  wrap.style.display = 'block';
  bar.style.width = Math.min(95, Math.round(elapsedS / 780 * 100)) + '%';
}
document.getElementById('send').onclick = async () => {
  const out = document.getElementById('sendOut');
  const sendBtn = document.getElementById('send');
  out.textContent = 'Solving… this takes ~7–13 minutes for a real level-80 spend. Do not close the app.';
  sendBtn.disabled = true;
  try {
    const d = await j('POST', '/api/send', {
      vault_id: document.getElementById('vaultId').value,
      destination: document.getElementById('dest').value,
      amount_litoshi: Number(document.getElementById('amount').value)});
    currentJobId = d.job.job_id;
    document.getElementById('cancelSend').hidden = false;
    out.textContent = 'Job ' + currentJobId + ' solving… polling for progress.';
    pollTimer = setInterval(async () => {
      try {
        const s = await j('GET', '/api/jobs/' + currentJobId);
        const job = s.job;
        const p = job.progress || {};
        setProgress(p.elapsed_s, p.tries);
        out.textContent = 'Job ' + currentJobId + ' — ' + job.status +
          (p.elapsed_s ? ' · ' + p.elapsed_s + 's elapsed' : '') +
          (p.tries ? ' · ' + fmtTries(p.tries) : '') +
          (p.note ? ' · ' + p.note : '') +
          (job.spend_txid ? ' · txid ' + job.spend_txid : '') +
          (job.error ? ' · ' + job.error : '');
        if (['confirmed', 'failed', 'cancelled', 'built'].includes(job.status)) {
          clearInterval(pollTimer); pollTimer = null; sendBtn.disabled = false;
          document.getElementById('cancelSend').hidden = true;
        }
      } catch (e) { out.textContent = 'Polling failed: ' + e.message; clearInterval(pollTimer); sendBtn.disabled = false; }
    }, 15000);
  } catch (e) { out.textContent = 'Send failed: ' + e.message; sendBtn.disabled = false; }
};
document.getElementById('cancelSend').onclick = async () => {
  if (!currentJobId) return;
  const out = document.getElementById('sendOut');
  try {
    const d = await j('POST', '/api/jobs/' + currentJobId + '/cancel', {});
    out.textContent = 'Cancel requested — ' + (d.job && d.job.status ? d.job.status : 'see job status') +
      '. Note: the solve may still run to completion on the server, but nothing is broadcast.';
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    document.getElementById('send').disabled = false;
  } catch (e) { out.textContent = 'Cancel failed: ' + e.message; }
};
document.getElementById('history').onclick = async () => {
  const a = document.getElementById('histAddr').value.trim();
  try { const d = await j('GET', '/api/address/' + encodeURIComponent(a));
    document.getElementById('log').textContent = JSON.stringify(d, null, 2).slice(0, 4000); }
  catch (e) { document.getElementById('log').textContent = 'Lookup failed: ' + e.message; }
};
refresh();
