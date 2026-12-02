/**
 * Unified API & Server-Sent Events (SSE) client for the Node.js application gateway.
 */

export async function apiJson(path, { method = "GET", headers = {}, body = undefined, token = "", signal = undefined } = {}) {
  const hdrs = new Headers(headers);
  if (token?.trim()) {
    hdrs.set("Authorization", `Bearer ${token.trim()}`);
  }
  const res = await fetch(path, { method, headers: hdrs, body, signal, cache: "no-store" });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof data.detail === "string" ? data.detail : `Request failed (${res.status})`);
  }
  return data;
}

function dispatchSseFrame(frame, onEvent) {
  let eventName = "message";
  let dataLine = "";
  for (const line of frame.split("\n")) {
    if (line.startsWith("event:")) eventName = line.slice(6).trim();
    else if (line.startsWith("data:")) dataLine += line.slice(5).trim();
  }
  if (!dataLine) return;
  try {
    onEvent?.(eventName, JSON.parse(dataLine));
  } catch {
    onEvent?.(eventName, { line: dataLine });
  }
}

/**
 * Consume an SSE HTTP response (works for both GET streams and POST /api/scan-stream).
 */
export async function consumeSse(path, { method = "GET", headers = {}, body = undefined, token = "", signal = undefined, onEvent } = {}) {
  const hdrs = new Headers(headers);
  if (token?.trim()) {
    hdrs.set("Authorization", `Bearer ${token.trim()}`);
  }
  const res = await fetch(path, { method, headers: hdrs, body, signal, cache: "no-store" });
  if (!res.ok || !res.body) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Stream request failed (${res.status})`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";

  while (true) {
    const { done, value } = await reader.read();
    if (value) {
      buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
      const frames = buffer.split("\n\n");
      buffer = frames.pop() || "";
      for (const frame of frames) {
        if (frame.trim()) dispatchSseFrame(frame, onEvent);
      }
    }
    if (done) {
      buffer += decoder.decode().replace(/\r\n/g, "\n");
      if (buffer.trim()) {
        for (const frame of buffer.split("\n\n")) {
          if (frame.trim()) dispatchSseFrame(frame, onEvent);
        }
      }
      break;
    }
  }
}
