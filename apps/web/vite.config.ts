import { serviceUrl } from "./src/lib/http.ts";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { tanstackRouter } from "@tanstack/router-plugin/vite";
import path from "node:path";
let origin = "'none'";
export default defineConfig({
  base: process.env["PAGES_BASE_PATH"] || "/devrescue/",
  plugins: [
    {
      name: "pages-csp",
      apply: "build",
      configResolved(config) {
        const value = config.env["VITE_API_BASE_URL"];
        if (value) {
          const api = serviceUrl(value);
          origin = api.origin;
          if (
            api.protocol !== "https:" ||
            api.pathname !== "/" ||
            ["localhost", "127.0.0.1"].includes(api.hostname)
          )
            throw Error("Set the HTTPS API origin");
        }
      },
      transformIndexHtml() {
        return [
          {
            tag: "meta",
            injectTo: "head-prepend",
            attrs: {
              "http-equiv": "Content-Security-Policy",
              content:
                "default-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src " +
                origin,
            },
          },
        ];
      },
    },
    tanstackRouter({ target: "react", autoCodeSplitting: true }),
    react(),
    tailwindcss(),
  ],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  build: { outDir: "dist", sourcemap: false },
  server: { host: "127.0.0.1", port: 5173 },
});
