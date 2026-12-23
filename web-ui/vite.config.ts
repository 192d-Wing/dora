import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// The dev server passes API requests on to dora, so that the browser sees one
// origin. Set DORA_API_URL (or put it in .env.local) for another address.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "DORA_");
  const target = env.DORA_API_URL || "http://127.0.0.1:3333";
  const paths = ["/health", "/ready", "/v1", "/metrics", "/docs", "/openapi.json"];
  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: Object.fromEntries(paths.map((path) => [path, target])),
    },
  };
});
