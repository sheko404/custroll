'use strict';

(() => {
  const ALLOWED_IMG_MIMES = new Set(['image/jpeg', 'image/webp', 'image/png']);
  const B64_RE = /^[A-Za-z0-9+/=\r\n]+$/;

  const tokenInput = document.getElementById('tokenInput');
  const deviceSelect = document.getElementById('deviceSelect');
  const statusBox = document.getElementById('statusBox');
  const twoFaBanner = document.getElementById('twoFaBanner');
  const treeList = document.getElementById('treeList');
  const treeMeta = document.getElementById('treeMeta');
  const screenshotImg = document.getElementById('screenshotImg');
  const screenMeta = document.getElementById('screenMeta');

  let twoFaExpiresAtMs = 0;
  let twoFaTimer = null;
  let lastScreenW = 1080;
  let lastScreenH = 2400;

  function formatRem(sec) {
    const s = Math.max(0, Math.floor(sec));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    const parts = [];
    if (d) parts.push(`${d}d`);
    if (h) parts.push(`${h}h`);
    if (m) parts.push(`${m}m`);
    if (r || !parts.length) parts.push(`${r}s`);
    return parts.join(' ');
  }

  function updateTwoFaBanner(remainingSec) {
    if (remainingSec == null || Number.isNaN(remainingSec)) return;
    twoFaExpiresAtMs = Date.now() + remainingSec * 1000;
    const render = () => {
      const left = Math.max(0, Math.round((twoFaExpiresAtMs - Date.now()) / 1000));
      if (left <= 0) {
        twoFaBanner.textContent = 'Temporary 2FA access expired — next request requires re-approval.';
        if (twoFaTimer) {
          clearInterval(twoFaTimer);
          twoFaTimer = null;
        }
      } else {
        twoFaBanner.textContent = `Temporary 2FA access: ${formatRem(left)} left before disconnect.`;
      }
      twoFaBanner.style.display = 'block';
    };
    render();
    if (!twoFaTimer) twoFaTimer = setInterval(render, 1000);
  }

  if (localStorage.getItem('bridge_token')) {
    tokenInput.value = localStorage.getItem('bridge_token');
  }

  tokenInput.addEventListener('change', () => {
    localStorage.setItem('bridge_token', tokenInput.value.trim());
  });

  function setStatus(msg) {
    statusBox.textContent = String(msg);
  }

  function getHeaders() {
    return {
      'Authorization': 'Bearer ' + tokenInput.value.trim(),
      'Content-Type': 'application/json'
    };
  }

  function selectedDevice() {
    return deviceSelect.value || null;
  }

  async function apiFetch(path, opts = {}) {
    const res = await fetch(path, {
      ...opts,
      headers: { ...getHeaders(), ...(opts.headers || {}) }
    });
    const remHdr = res.headers.get('X-Custroll-2FA-Remaining-Seconds');
    if (remHdr !== null) {
      updateTwoFaBanner(parseInt(remHdr, 10));
    }
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`HTTP ${res.status}: ${text}`);
    }
    const data = await res.json();
    if (data && data.two_factor_access && data.two_factor_access.mode === 'timed') {
      updateTwoFaBanner(data.two_factor_access.remaining_seconds);
    }
    return data;
  }

  async function refreshDevices() {
    try {
      const data = await apiFetch('/api/devices');
      deviceSelect.replaceChildren();
      const devices = Array.isArray(data.devices) ? data.devices : [];
      if (!devices.length) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = 'No devices connected';
        deviceSelect.appendChild(opt);
        setStatus('Connected to server, but no Android device is online yet.');
        return;
      }
      for (const d of devices) {
        const opt = document.createElement('option');
        opt.value = String(d.device_id ?? '');
        opt.textContent = `${String(d.device_name ?? '')} (${String(d.device_id ?? '')}) - Android ${String(d.android_version ?? '')}`;
        deviceSelect.appendChild(opt);
      }
      setStatus(`Found ${devices.length} connected device(s).`);
    } catch (e) {
      setStatus('Error: ' + e.message);
    }
  }

  async function refreshTree() {
    try {
      setStatus('Fetching accessibility tree...');
      const dev = selectedDevice();
      const qs = dev ? `?device_id=${encodeURIComponent(dev)}` : '';
      const res = await apiFetch('/api/tree' + qs);
      if (!res.ok) {
        const errMsg = typeof res.error === 'object' ? JSON.stringify(res.error) : (res.error || 'Unknown error');
        setStatus('Tree error: ' + errMsg);
        return;
      }
      const data = res.data || {};
      lastScreenW = Number(data.screen_width) || lastScreenW;
      lastScreenH = Number(data.screen_height) || lastScreenH;
      const nodes = Array.isArray(data.nodes) ? data.nodes : [];
      treeMeta.textContent = `App: ${String(data.package || 'unknown')} | Screen: ${lastScreenW}x${lastScreenH} | Gen: ${String(data.tree_generation ?? '?')} | Nodes: ${nodes.length}`;
      treeList.replaceChildren();

      // Build every node strictly with DOM textContent — never trust any field from the phone!
      for (const n of nodes) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'node-btn';

        const nodeId = Number.isFinite(Number(n.id)) ? Number(n.id) : n.id;
        const role = String(n.role ?? 'View');
        const label = String(n.text || n.desc || '(unlabeled)');
        const cx = Number.isFinite(Number(n.cx)) ? Number(n.cx) : 0;
        const cy = Number.isFinite(Number(n.cy)) ? Number(n.cy) : 0;
        const flags = [];
        if (n.clickable) flags.push('clickable');
        if (n.editable) flags.push('editable');
        if (n.scrollable) flags.push('scrollable');

        const leftSpan = document.createElement('span');
        const strongId = document.createElement('strong');
        strongId.textContent = `[${String(nodeId)}]`;
        leftSpan.appendChild(strongId);
        leftSpan.appendChild(document.createTextNode(` ${role}: ${label}`));

        const badgeSpan = document.createElement('span');
        badgeSpan.className = 'badge';
        badgeSpan.textContent = `@(${cx},${cy})${flags.length ? ' ' + flags.join(', ') : ''}`;

        btn.appendChild(leftSpan);
        btn.appendChild(badgeSpan);
        btn.addEventListener('click', () => clickNode(nodeId, label));
        treeList.appendChild(btn);
      }
      setStatus(`Loaded ${nodes.length} accessibility nodes.`);
    } catch (e) {
      setStatus('Error: ' + e.message);
    }
  }

  async function clickNode(nodeId, label) {
    try {
      setStatus(`Clicking [${String(nodeId)}] ${String(label)}...`);
      const res = await apiFetch('/api/click', {
        method: 'POST',
        body: JSON.stringify({ node_id: nodeId, device_id: selectedDevice() })
      });
      setStatus(`Click [${String(nodeId)}] result: ${JSON.stringify(res)}`);
      setTimeout(refreshTree, 500);
    } catch (e) {
      setStatus('Error: ' + e.message);
    }
  }

  async function doAction(action) {
    try {
      setStatus(`Performing action: ${action}...`);
      const res = await apiFetch('/api/action', {
        method: 'POST',
        body: JSON.stringify({ action, device_id: selectedDevice() })
      });
      setStatus(`Action '${action}' result: ${JSON.stringify(res)}`);
      setTimeout(refreshTree, 500);
    } catch (e) {
      setStatus('Error: ' + e.message);
    }
  }

  async function takeScreenshot() {
    try {
      setStatus('Capturing screenshot...');
      const dev = selectedDevice();
      const qs = dev ? `?grid=false&device_id=${encodeURIComponent(dev)}` : '?grid=false';
      const res = await apiFetch('/api/screenshot' + qs);
      if (!res.ok) {
        const errMsg = typeof res.error === 'object' ? JSON.stringify(res.error) : (res.error || 'Unknown error');
        setStatus('Screenshot error: ' + errMsg);
        return;
      }
      const data = res.data || {};
      const mime = String(data.mime_type || 'image/jpeg').toLowerCase().trim();
      const b64 = String(data.image_base64 || '').trim();
      if (!ALLOWED_IMG_MIMES.has(mime) || !b64 || !B64_RE.test(b64)) {
        setStatus('Screenshot rejected: untrusted image format from device.');
        return;
      }
      lastScreenW = Number(data.screen_width) || lastScreenW;
      lastScreenH = Number(data.screen_height) || lastScreenH;
      screenshotImg.src = `data:${mime};base64,${b64}`;
      screenshotImg.style.display = 'block';
      screenMeta.textContent = `Device screen: ${lastScreenW}x${lastScreenH}. Click anywhere on the image to tap.`;
      setStatus('Screenshot captured.');
    } catch (e) {
      setStatus('Error: ' + e.message);
    }
  }

  screenshotImg.addEventListener('click', async (ev) => {
    const rect = screenshotImg.getBoundingClientRect();
    const x = Math.round(((ev.clientX - rect.left) / rect.width) * lastScreenW);
    const y = Math.round(((ev.clientY - rect.top) / rect.height) * lastScreenH);
    try {
      setStatus(`Tapping (${x}, ${y})...`);
      const res = await apiFetch('/api/tap', {
        method: 'POST',
        body: JSON.stringify({ x, y, device_id: selectedDevice() })
      });
      setStatus(`Tap (${x}, ${y}) result: ${JSON.stringify(res)}`);
      setTimeout(takeScreenshot, 600);
    } catch (e) {
      setStatus('Error: ' + e.message);
    }
  });

  document.querySelectorAll('button[data-action]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const act = btn.getAttribute('data-action');
      if (act) doAction(act);
    });
  });

  document.getElementById('connectBtn').addEventListener('click', refreshDevices);
  document.getElementById('refreshTreeBtn').addEventListener('click', refreshTree);
  document.getElementById('screenshotBtn').addEventListener('click', takeScreenshot);

  document.getElementById('sendTypeBtn').addEventListener('click', async () => {
    const text = document.getElementById('typeTextInput').value;
    const nidRaw = document.getElementById('typeNodeId').value.trim();
    const payload = { text, device_id: selectedDevice() };
    if (nidRaw) payload.node_id = parseInt(nidRaw, 10);
    try {
      setStatus('Typing text...');
      const res = await apiFetch('/api/type', { method: 'POST', body: JSON.stringify(payload) });
      setStatus('Type result: ' + JSON.stringify(res));
      setTimeout(refreshTree, 500);
    } catch (e) {
      setStatus('Error: ' + e.message);
    }
  });

  document.getElementById('launchBtn').addEventListener('click', async () => {
    const package_or_name = document.getElementById('launchInput').value.trim();
    if (!package_or_name) return;
    try {
      setStatus(`Launching ${package_or_name}...`);
      const res = await apiFetch('/api/launch', {
        method: 'POST',
        body: JSON.stringify({ package_or_name, device_id: selectedDevice() })
      });
      setStatus('Launch result: ' + JSON.stringify(res));
      setTimeout(refreshTree, 800);
    } catch (e) {
      setStatus('Error: ' + e.message);
    }
  });

  document.getElementById('uploadFileBtn').addEventListener('click', async () => {
    const input = document.getElementById('fileInput');
    if (!input.files || !input.files.length) {
      setStatus('Pick a file first.');
      return;
    }
    const fd = new FormData();
    fd.append('file', input.files[0]);
    if (selectedDevice()) fd.append('device_id', selectedDevice());
    try {
      setStatus(`Uploading ${input.files[0].name} to phone (auto-deletes from server after delivery)...`);
      const res = await fetch('/api/files/upload', {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + tokenInput.value.trim() },
        body: fd
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      setStatus('File sent to phone & deleted from server: ' + JSON.stringify(data));
      input.value = '';
    } catch (e) {
      setStatus('File upload error: ' + e.message);
    }
  });

  if (tokenInput.value.trim()) {
    refreshDevices().then(refreshTree);
  }
})();
