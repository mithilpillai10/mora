import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const backendTarget = "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  base: "/",
  build: {
    outDir: "../ui/dist",
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      "/ws": {
        target: backendTarget,
        ws: true,
      },
      "/health": { target: backendTarget, changeOrigin: true },
      "/events": { target: backendTarget, changeOrigin: true },
      "/agents": { target: backendTarget, changeOrigin: true },
      "/policy": { target: backendTarget, changeOrigin: true },
      "/scenarios": { target: backendTarget, changeOrigin: true },
      "/run": { target: backendTarget, changeOrigin: true },
      "/metrics": { target: backendTarget, changeOrigin: true },
      "/results": { target: backendTarget, changeOrigin: true },
      "/lab": { target: backendTarget, changeOrigin: true },
      "/overview": { target: backendTarget, changeOrigin: true },
      "/incidents": { target: backendTarget, changeOrigin: true },
      "/audit": { target: backendTarget, changeOrigin: true },
    },
  },
});
