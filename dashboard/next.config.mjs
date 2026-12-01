// Static export (ADR-0005): `npm run build` writes plain files to out/, which the FastAPI app
// serves. No Node.js server runs in production, so no server-side Next.js features are used.
const isDev = process.env.NODE_ENV === "development";

/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "export",
  // /login/ -> out/login/index.html, which the API's StaticFiles(html=True) serves directly.
  trailingSlash: true,
  images: { unoptimized: true },
  reactStrictMode: true,
  poweredByHeader: false,
  // Dev only: forward /api to the running dashboard API so cookies stay same-origin.
  // (Rewrites are ignored by the static build.)
  ...(isDev
    ? {
        async rewrites() {
          const api = process.env.DASHBOARD_API_ORIGIN ?? "http://127.0.0.1:8000";
          return [{ source: "/api/:path*", destination: `${api}/api/:path*` }];
        },
      }
    : {}),
};

export default nextConfig;
