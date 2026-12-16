(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  function fmt(v, decimals) {
    if (v === null || v === undefined) return "-";
    if (typeof decimals === "number" && typeof v === "number") return v.toFixed(decimals);
    return String(v);
  }

  function setIndicator(el, text, cls) {
    el.className = "ind " + cls;
    el.lastElementChild.textContent = text;
  }

  function livenessTag(status) {
    if (status === "ALIVE") return '<span class="tag tag-ok">ALIVE</span>';
    if (status === "SUSPECTED") return '<span class="tag tag-warn">SUSPECTED</span>';
    return '<span class="tag tag-err">DEAD</span>';
  }

  function riskTagClass(cls) {
    if (cls === "Trascurabile") return "tag tag-ok";
    if (cls === "Moderato") return "tag tag-warn";
    return "tag tag-err";
  }

  function render(state) {
    setIndicator(
      $("pill-mqtt"),
      state.mqtt_connected ? "MQTTS: UP" : "MQTTS: DOWN",
      state.mqtt_connected ? "ind-ok" : "ind-err"
    );

    const eth = state.blockchain || {};
    setIndicator(
      $("pill-eth"),
      eth.connected ? `ETH: ${eth.chain_id}` : "ETH: OFFLINE",
      eth.connected ? "ind-ok" : "ind-warn"
    );

    const qOk = state.quorum_capacity_ok && state.byzantine_count <= 1;
    setIndicator(
      $("pill-quorum"),
      qOk ? "QUORUM: OK" : "QUORUM: DEGRADED",
      qOk ? "ind-ok" : "ind-err"
    );

    $("nodes-tbody").innerHTML = (state.nodes || [])
      .map((n) => {
        const flags = [];
        if (n.sensor_tamper) flags.push('<span class="tag tag-err">TAMPER</span>');
        if (n.shock_detected) flags.push('<span class="tag tag-err">SHOCK</span>');
        if (n.temp_excursion) flags.push('<span class="tag tag-warn">TEMP_EXC</span>');
        if (n.local_warning) flags.push('<span class="tag tag-warn">LOCAL_WARN</span>');
        if (flags.length === 0) flags.push('<span class="tag tag-ok">NOMINAL</span>');
        return `<tr>
          <td><strong>${n.node_id}</strong></td>
          <td class="muted">${fmt(n.device_id)}</td>
          <td>${livenessTag(n.liveness)}</td>
          <td class="num">${fmt(n.seq)}</td>
          <td class="num">${fmt(n.temp_dht_c, 2)}</td>
          <td class="num">${fmt(n.temp_ntc_c, 2)}</td>
          <td class="num">${fmt(n.delta_temp_c, 2)}</td>
          <td class="num">${fmt(n.g_mag_g, 2)}</td>
          <td>${flags.join(" ")}</td>
        </tr>`;
      })
      .join("");

    const f = state.fuzzy || {};
    $("risk-index").textContent = fmt(f.risk_index, 1);
    const rc = $("risk-class");
    rc.textContent = fmt(f.risk_class);
    rc.className = riskTagClass(f.risk_class);
    $("risk-rec").textContent = fmt(f.recommendation);
    $("risk-exp").textContent = fmt(f.physical_exposure);
    $("risk-rel").textContent = fmt(f.signal_reliability);
    const bar = $("risk-bar");
    bar.style.width = Math.min(100, Math.max(0, Number(f.risk_index || 0))) + "%";
    bar.style.background =
      f.risk_class === "Trascurabile"
        ? "var(--ok)"
        : f.risk_class === "Moderato"
        ? "var(--warn)"
        : "var(--err)";

    $("eth-batch").textContent = eth.connected ? eth.batch_id : (eth.error || "OFFLINE");
    const ethSt = $("eth-status");
    ethSt.textContent = eth.connected ? eth.status : "OFFLINE";
    ethSt.className =
      "tag " +
      (eth.status === "ACTIVE" || eth.status === "AUDITED"
        ? "tag-ok"
        : eth.status === "COMPROMISED"
        ? "tag-err"
        : "tag-warn");
    $("eth-seq").textContent = fmt(eth.last_batch_seq);
    $("eth-count").textContent = fmt(eth.incident_count);
    $("eth-ev").textContent = fmt(eth.indexed_events_count);

    const incs = eth.incidents || [];
    $("incidents-tbody").innerHTML =
      incs.length === 0
        ? '<tr><td colspan="6" class="muted">No on-chain incidents committed</td></tr>'
        : incs
            .map(
              (inc) => `<tr>
            <td class="num">${inc.batch_seq}</td>
            <td><span class="tag tag-err">${inc.incident_type}</span></td>
            <td class="num">${inc.consensus_signers_count}</td>
            <td>${inc.telemetry_hash.slice(0, 18)}...</td>
            <td>${inc.verified_tee_signer.slice(0, 14)}...</td>
            <td class="num">${inc.timestamp}</td>
          </tr>`
            )
            .join("");

    $("events-list").innerHTML = (state.events || [])
      .map((e) => `<div class="event-line">[${e.time}] [${e.category}] ${e.message}</div>`)
      .join("");
  }

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    return data;
  }

  $("btn-apply-byz").addEventListener("click", async () => {
    const fb = $("ctrl-feedback");
    try {
      const payload = {
        byzantine_count: Number($("byz-count").value),
        fault_profile: $("fault-profile").value,
        normal_mode: $("normal-mode").value,
        injected_temp: Number($("inj-temp").value),
        duration_seconds: 300,
      };
      await postJson("/api/control/byzantine", payload);
      fb.textContent = `APPLIED: byzantine=${payload.byzantine_count} profile=${payload.fault_profile}`;
    } catch (err) {
      fb.textContent = `ERR: ${err.message}`;
    }
  });

  $("btn-reset-tamper").addEventListener("click", async () => {
    const fb = $("ctrl-feedback");
    try {
      await postJson("/api/control/reset-tamper", {});
      fb.textContent = "SENT: RESET_TAMPER -> node-0";
    } catch (err) {
      fb.textContent = `ERR: ${err.message}`;
    }
  });

  $("asset-crit").addEventListener("change", async () => {
    try {
      await postJson("/api/config/asset-criticality", {
        asset_criticality: $("asset-crit").value,
      });
    } catch (_) {}
  });

  function connectWs() {
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${window.location.host}/ws`);
    ws.onmessage = (ev) => {
      try {
        render(JSON.parse(ev.data));
      } catch (_) {}
    };
    ws.onclose = () => setTimeout(connectWs, 2000);
  }

  connectWs();
})();
