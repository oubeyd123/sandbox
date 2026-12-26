import { useEffect, useState } from "react";

export async function getJson(url) {
  const reply = await fetch(url);
  if (!reply.ok) throw new Error(reply.status === 404 ? "This scan does not exist." : `Fennec answered with an error (${reply.status}).`);
  return reply.json();
}

// Loads a URL and, with `every`, loads it again on that interval (ms).
export function useApi(url, every = 0) {
  const [state, setState] = useState({ url, data: null, error: null });
  useEffect(() => {
    let stopped = false;
    let timer;
    const load = async () => {
      try {
        const data = await getJson(url);
        if (!stopped) setState({ url, data, error: null });
      } catch (error) {
        // Keep the last data on screen while the backend is unreachable.
        const message = error instanceof TypeError ? "Fennec is not answering. Is main.py running?" : error.message;
        if (!stopped) setState((s) => ({ url, data: s.url === url ? s.data : null, error: message }));
      }
      if (!stopped && every) timer = setTimeout(load, every);
    };
    load();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [url, every]);
  return state.url === url ? state : { data: null, error: null };
}

// Sends the file to be analyzed; onProgress gets 0–1. Resolves to the analysis id.
export function startScan(file, timeout, admin, fakeInternet, vm, onProgress) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", `/api/scans?name=${encodeURIComponent(file.name)}&timeout=${timeout}&admin=${admin}&fake_internet=${fakeInternet}${vm ? `&vm=${vm}` : ""}`);
    request.setRequestHeader("Content-Type", "application/octet-stream");
    request.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    request.onerror = () => reject(new Error("The upload failed. Is main.py still running?"));
    request.onload = () => {
      let body = {};
      try {
        body = JSON.parse(request.responseText);
      } catch {
        // not JSON: use the general message below
      }
      if (request.status === 201) resolve(body.id);
      else reject(new Error(typeof body.detail === "string" ? body.detail : `Fennec answered with an error (${request.status}).`));
    };
    request.send(file);
  });
}

export function fileSize(bytes) {
  if (bytes == null) return "–";
  if (bytes < 1024) return `${bytes} B`;
  return bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(0)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function duration(seconds) {
  const s = Math.max(0, Math.round(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}
