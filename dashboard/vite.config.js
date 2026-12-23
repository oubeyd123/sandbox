import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `npm run dev` serves on 5173 and passes API and WebSocket calls to the backend on 8001.
// `npm run build` writes dist/, which the backend serves itself on http://127.0.0.1:8001.
export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": "http://127.0.0.1:8001",
      "/ws": { target: "ws://127.0.0.1:8001", ws: true },
    },
  },
});
