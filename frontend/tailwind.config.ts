import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./lib/**/*.{js,ts,jsx,tsx,mdx}"
  ],
  theme: {
    extend: {
      colors: {
        surface: {
          950: "#050816",
          900: "#0a1020",
          800: "#121a30",
          700: "#18233d"
        },
        accent: {
          cyan: "#55e6ff",
          emerald: "#2dd4bf",
          amber: "#fbbf24",
          rose: "#fb7185"
        }
      },
      boxShadow: {
        panel: "0 20px 45px rgba(0, 0, 0, 0.28)"
      },
      fontFamily: {
        sans: ["var(--font-geist-sans)", "Segoe UI", "sans-serif"],
        mono: ["var(--font-geist-mono)", "Consolas", "monospace"]
      }
    }
  },
  plugins: []
};

export default config;
