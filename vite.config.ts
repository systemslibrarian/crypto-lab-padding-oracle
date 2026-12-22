import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'padding-oracle-python-kit.zip', prefix: 'padding-oracle-python-kit' }),
  ],
  base: '/crypto-lab-padding-oracle/',
  build: {
    outDir: 'dist',
    target: 'es2022',
  },
});
