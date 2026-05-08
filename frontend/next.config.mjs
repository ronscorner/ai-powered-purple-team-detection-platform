/** @type {import('next').NextConfig} */
const nextConfig = {
  distDir: process.env.NODE_ENV === "production" ? ".next-prod" : ".next-dev",
  experimental: {
    typedRoutes: true
  },
  webpack: (config, { dev }) => {
    if (dev) {
      // Disable webpack's persistent filesystem cache in dev on this Windows workspace.
      // It has been intermittently corrupting .next cache packs and causing missing chunk errors.
      config.cache = false;
    }

    return config;
  }
};

export default nextConfig;
