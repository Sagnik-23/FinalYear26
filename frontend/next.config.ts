import type { NextConfig } from "next";

const isDesktopExport = process.env.DESKTOP_EXPORT === "1";

const nextConfig: NextConfig = isDesktopExport
  ? {
      output: "export",
      trailingSlash: true,
      images: {
        unoptimized: true,
      },
    }
  : {};

export default nextConfig;
