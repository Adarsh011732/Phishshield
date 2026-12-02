"use strict";

function inspectLink(input) {
  const raw = input.trim();
  if (!/^https?:\/\//i.test(raw)) throw Error("Enter a complete HTTP or HTTPS URL.");
  if (/\s|\\/.test(raw)) throw Error("The URL contains whitespace or a backslash. Check the original text.");
  const url = new URL(raw);
  const signals = [];
  if (url.username || url.password) signals.push("Includes embedded userinfo credentials before @.");
  if (url.protocol === "http:") signals.push("Uses unencrypted HTTP transport.");
  if (/^\[|^\d+\.\d+\.\d+\.\d+$/.test(url.hostname)) signals.push("Destination uses a raw IP address instead of domain.");
  if (url.hostname.split(".").some(part => part.startsWith("xn--"))) signals.push("Hostname uses Punycode (IDN homoglyph risk).");
  if (url.port) signals.push("Specifies a non-default network port.");
  return { host: url.host, signals };
}

function showLink(value, output) {
  const result = inspectLink(value);
  const wrap = node("div", "", "link-box");
  wrap.append(node("h3", result.host));
  if (result.signals.length) {
    const ul = node("ul", "", "driver-list");
    result.signals.forEach(s => ul.append(node("li", s, "driver-risk")));
    wrap.append(ul);
  } else {
    wrap.append(node("p", "No basic syntax warnings (running Track-B ML & reputation checks…)", "mono-dim"));
  }
  output.append(wrap);
}

async function saveInspection(kind, value, output) {
  const data = await api("/v1/inspect/" + kind, {
    method: "POST",
    headers: { "Content-Type": "text/plain;charset=UTF-8" },
    body: value,
  });

  const banner = node("div", "", "verdict-banner " + data.action);
  const left = node("div");
  left.append(
    node("small", `TRACK B/C CASE #${data.scan_id} · ${kind.toUpperCase()}`, "mono-dim"),
    node("h3", ACTION_LABELS[data.action] || data.action)
  );
  const right = node("div", "", "verdict-score");
  const ml = data.evidence && (data.evidence.ml_assessment || data.evidence.ml_analysis) ? (data.evidence.ml_assessment || data.evidence.ml_analysis) : null;
  if (ml && typeof ml.ml_score === "number") {
    right.append(
      node("div", `${(ml.ml_score * 100).toFixed(1)}%`, "score-big"),
      node("small", `GBM ${(ml.components.lexical_gbm * 100).toFixed(0)}% · Char ${(ml.components.char_ngram * 100).toFixed(0)}%`)
    );
  } else {
    right.append(
      node("div", data.action.toUpperCase(), "score-big"),
      node("small", "Deterministic DOM/QR Audit")
    );
  }
  banner.append(left, right);
  output.append(banner);

  if (ml && Array.isArray(ml.ml_reasons) && ml.ml_reasons.length) {
    const mlBox = node("div", "", "xai-box");
    mlBox.append(node("h4", "Track-B Lexical & Structural Drivers"));
    const ul = node("ul", "", "driver-list");
    ml.ml_reasons.forEach(r => ul.append(node("li", r, "driver-risk")));
    mlBox.append(ul);
    output.append(mlBox);
  }

  if (data.evidence && data.evidence.reputation) {
    output.append(node("p", "Reputation feed match: " + data.evidence.reputation, "driver-risk"));
  }
  if (data.evidence && Array.isArray(data.evidence.indicators) && data.evidence.indicators.length) {
    const domBox = node("div", "", "xai-box");
    domBox.append(node("h4", "DOM / Form Risk Indicators"));
    const ul = node("ul", "", "driver-list");
    data.evidence.indicators.forEach(ind => ul.append(node("li", ind, "driver-risk")));
    domBox.append(ul);
    output.append(domBox);
  }

  output.append(evidenceDrawer(data));
}

if (el("pageForm")) {
  el("pageForm").onsubmit = async event => {
    event.preventDefault();
    const output = el("pageResult");
    const file = el("pageFile").files[0];
    output.replaceChildren();
    try {
      if (!file || file.size > 500000) throw Error("Choose an HTML file under 500 KB.");
      await saveInspection("page", await file.text(), output);
    } catch (err) {
      output.append(node("p", err.message, "driver-risk"));
    }
  };
}

if (el("linkForm")) {
  el("linkForm").onsubmit = async event => {
    event.preventDefault();
    const output = el("linkResult");
    output.replaceChildren();
    try {
      showLink(el("linkInput").value, output);
      await saveInspection("url", el("linkInput").value, output);
    } catch (err) {
      output.append(node("p", err.message, "driver-risk"));
    }
  };
}

if (el("qrForm")) {
  el("qrForm").onsubmit = async event => {
    event.preventDefault();
    const button = event.submitter;
    const output = el("qrResult");
    const file = el("qrFile").files[0];
    button.disabled = true;
    output.textContent = "Decoding QR code image…";
    let bitmap;
    try {
      if (!file || file.size > 5 * 1024 * 1024) throw Error("Choose a PNG, JPEG or WebP image under 5 MB.");
      bitmap = await createImageBitmap(file);
      const scale = Math.min(1, 1800 / Math.max(bitmap.width, bitmap.height));
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      const context = canvas.getContext("2d");
      context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(pixels.data, pixels.width, pixels.height);
      if (!code) throw Error("No readable QR code found. Try cropping closer to the QR pattern.");
      output.replaceChildren(
        node("h3", "Decoded QR Payload"),
        node("pre", code.data, "json-pre")
      );
      if (/^https?:\/\//i.test(code.data.trim())) {
        showLink(code.data, output);
      } else {
        output.append(node("p", "Non-HTTP QR payload detected; payload inspected as text.", "mono-dim"));
      }
      await saveInspection("qr", code.data, output);
    } catch (err) {
      output.replaceChildren(node("p", err.message, "driver-risk"));
    } finally {
      if (bitmap) bitmap.close();
      button.disabled = false;
    }
  };
}
