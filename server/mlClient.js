/**
 * HTTP client bridging the Node.js full-stack server with the Python ML Inference Service.
 * All inference, normalization, structural SHAP, ONNX INT8 models, and ADR/SCD math run
 * exclusively inside the Python ML microservice; Node handles orchestration, SSE, auth & UI.
 */

export function getMlBaseUrl() {
  return (process.env.ML_SERVICE_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
}

export function mlBody(body, contentType, method = "POST") {
  return { method, headers: { "Content-Type": contentType }, body };
}

/**
 * Forward a request to the Python ML service and return parsed JSON + HTTP status.
 */
export async function mlRequest(
  path,
  { method = "GET", headers = {}, body = undefined, req = null, timeoutMs = 25000, signal = null } = {}
) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("Upstream ML request timed out")), timeoutMs);
  const onAbort = () => controller.abort(signal?.reason || new Error("Client disconnected"));
  if (signal) {
    if (signal.aborted) {
      clearTimeout(timer);
      throw new DOMException("Client disconnected", "AbortError");
    }
    signal.addEventListener("abort", onAbort, { once: true });
  }

  const url = `${getMlBaseUrl()}${path}`;
  try {
    const res = await fetch(url, {
      method,
      headers: {
        ...(req?.headers?.authorization ? { authorization: req.headers.authorization } : {}),
        ...headers,
      },
      body,
      signal: controller.signal,
    });
    const text = await res.text();
    let data;
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { detail: text || "Upstream ML response error" };
    }
    return { ok: res.ok, status: res.status, data };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
}

export async function fetchMlStatus(req = null) {
  try {
    const [ready, model] = await Promise.all([
      mlRequest("/health/ready", { timeoutMs: 4000 }),
      mlRequest("/v1/model", { req, timeoutMs: 4000 }),
    ]);
    return {
      online: ready.ok,
      ready: ready.data,
      model: model.ok ? model.data : null,
      baseUrl: getMlBaseUrl(),
    };
  } catch (err) {
    return {
      online: false,
      error: err?.message || "Python ML inference engine unreachable",
      baseUrl: getMlBaseUrl(),
    };
  }
}
