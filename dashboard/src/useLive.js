import { useEffect, useState } from "react";

const EMPTY = { events: [], detections: [], analysis: null, connected: false };

// Everything the server knows about one analysis, kept up to date over a WebSocket.
// On every (re)connect the server first sends all stored events, so nothing is lost.
export function useLive(analysisId) {
  const [state, setState] = useState(EMPTY);

  useEffect(() => {
    setState(EMPTY);
    if (analysisId == null) return undefined;
    let socket;
    let timer;
    let stopped = false;
    let delay = 500;

    const connect = () => {
      const protocol = location.protocol === "https:" ? "wss" : "ws";
      socket = new WebSocket(`${protocol}://${location.host}/ws/analyses/${analysisId}`);
      socket.onopen = () => {
        delay = 500;
      };
      socket.onmessage = (message) => {
        const data = JSON.parse(message.data);
        if (data.type === "snapshot") {
          setState({ events: data.events, detections: data.detections || [], analysis: data.analysis, connected: true });
        } else if (data.type === "events") {
          setState((s) => ({ ...s, events: s.events.concat(data.events) }));
        } else if (data.type === "detections") {
          setState((s) => ({ ...s, detections: data.detections,
            analysis: s.analysis && { ...s.analysis, verdict: data.verdict } }));
        } else if (data.type === "analysis") {
          setState((s) => ({ ...s, analysis: data.analysis }));
        }
      };
      socket.onclose = () => {
        setState((s) => ({ ...s, connected: false }));
        if (!stopped) {
          timer = setTimeout(connect, delay);
          delay = Math.min(delay * 2, 5000);
        }
      };
    };

    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      socket?.close();
    };
  }, [analysisId]);

  return state;
}
