/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        bg: { DEFAULT: '#080D16', secondary: '#0D1421' },
        card: { DEFAULT: '#111C2C', elevated: '#172438' },
        accent: { DEFAULT: '#00E5FF', soft: '#0E2A3A' },
        secondary: { DEFAULT: '#00D68F', soft: '#0D2B24' },
        warning: { DEFAULT: '#FFB020', soft: '#2E2312' },
        critical: { DEFAULT: '#FF4757', soft: '#33141A' },
        txt: { primary: '#EAF2FF', secondary: '#8FA3BA', muted: '#5C7189' },
        border: { DEFAULT: '#25364D', subtle: '#1B2940' },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
      },
      boxShadow: {
        card: '0 1px 2px rgba(0,0,0,.4), 0 8px 24px rgba(0,0,0,.25)',
        glow: '0 0 24px rgba(0,229,255,.16)',
        'inner-line': 'inset 0 1px 0 rgba(234,242,255,.04)',
      },
      backgroundImage: {
        grid: 'linear-gradient(rgba(37,54,77,.25) 1px, transparent 1px), linear-gradient(90deg, rgba(37,54,77,.25) 1px, transparent 1px)',
        'radial-fade': 'radial-gradient(ellipse at top, rgba(0,229,255,.06), transparent 60%)',
      },
      animation: {
        'pulse-dot': 'pulse 2.4s cubic-bezier(.4,0,.6,1) infinite',
        'fade-in': 'fadeIn .25s ease-out',
        'slide-in': 'slideIn .3s cubic-bezier(.16,1,.3,1)',
      },
      keyframes: {
        fadeIn: { from: { opacity: '0' }, to: { opacity: '1' } },
        slideIn: { from: { opacity: '0', transform: 'translateY(8px)' }, to: { opacity: '1', transform: 'translateY(0)' } },
      },
    },
  },
  plugins: [],
};
