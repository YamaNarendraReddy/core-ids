// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

(function () {
  const rateHistory = new Array(60).fill(0);
  const chi2History = new Array(60).fill(0);
  const badge = document.getElementById('state-badge');
  const tbody = document.getElementById('alert-tbody');
  const ctrlStatus = document.getElementById('ctrl-status');
  const canvas = document.getElementById('telemetry-canvas');
  const ctx = canvas.getContext('2d');

  const proto = window.location.protocol === 'https:' ? 'wss://' : 'ws://';
  const ws = new WebSocket(proto + window.location.host + '/ws');

  function drawChart() {
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const maxRate = Math.max(120, ...rateHistory);
    ctx.strokeStyle = '#38bdf8';
    ctx.lineWidth = 2;
    ctx.beginPath();
    rateHistory.forEach((v, idx) => {
      const x = (idx / (rateHistory.length - 1)) * w;
      const y = h - 10 - (v / maxRate) * (h - 20);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();

    const maxChi = Math.max(20, ...chi2History);
    ctx.strokeStyle = '#f59e0b';
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    chi2History.forEach((v, idx) => {
      const x = (idx / (chi2History.length - 1)) * w;
      const y = h - 10 - (v / maxChi) * (h - 20);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
  }

  ws.onopen = () => {
    badge.textContent = 'CONNECTED';
    badge.className = 'badge badge-ok';
  };

  ws.onclose = () => {
    badge.textContent = 'DISCONNECTED';
    badge.className = 'badge badge-crit';
  };

  ws.onmessage = (evt) => {
    const data = JSON.parse(evt.data);
    if (data.msg_type === 'status') {
      document.getElementById('m-platform').textContent = data.platform;
      const stoEl = document.getElementById('m-sto');
      stoEl.textContent = data.sto_allow ? 'ALLOW' : 'CUT (SAFE)';
      stoEl.style.color = data.sto_allow ? 'var(--ok)' : 'var(--crit)';
      document.getElementById('m-rates').textContent = `${data.cmd_vel_rate} / ${data.can_rate}`;
      document.getElementById('m-physics').textContent =
        `${Number(data.kalman_chi2).toFixed(2)} / ${Number(data.cusum_score).toFixed(2)}`;
      document.getElementById('m-alerts').textContent = String(data.total_alerts);
      document.getElementById('m-wire').textContent = String(data.wire_rejected);

      badge.textContent = data.state;
      if (data.state === 'MONITORING') badge.className = 'badge badge-ok';
      else if (data.state === 'DEGRADED') badge.className = 'badge badge-warn';
      else badge.className = 'badge badge-crit';

      rateHistory.shift();
      rateHistory.push(Number(data.cmd_vel_rate) || 0);
      chi2History.shift();
      chi2History.push(Number(data.kalman_chi2) || 0);
      drawChart();
    } else if (data.msg_type === 'alert') {
      const row = document.createElement('tr');
      const cells = [
        `T${data.tier}`,
        data.attack_type,
        data.topic,
        `${Number(data.metric).toFixed(2)} / ${Number(data.threshold).toFixed(2)}`,
        data.detail
      ];
      cells.forEach((txt) => {
        const td = document.createElement('td');
        td.textContent = String(txt);
        row.appendChild(td);
      });
      tbody.prepend(row);
      while (tbody.children.length > 40) tbody.removeChild(tbody.lastChild);
    } else if (data.msg_type === 'control_ack') {
      ctrlStatus.textContent = `${data.accepted ? 'ACCEPTED' : 'DENIED'}: ${data.message} (${data.state || ''})`;
      ctrlStatus.style.color = data.accepted ? 'var(--ok)' : 'var(--crit)';
    }
  };

  window.sendSafetyCmd = function (action) {
    const token = document.getElementById('auth-token').value;
    if (ws.readyState !== WebSocket.OPEN) {
      ctrlStatus.textContent = 'WebSocket not connected';
      return;
    }
    ws.send(JSON.stringify({ action, token }));
  };

  document.getElementById('btn-estop').addEventListener('click', () => window.sendSafetyCmd('ESTOP'));
  document.getElementById('btn-rearm').addEventListener('click', () => window.sendSafetyCmd('REARM'));
})();
