import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { createLabViteConfig } from '@c2pig/lab-shell/vite';

export default defineConfig(
  createLabViteConfig({
    slug: 'workforce-identity',
    localDevPort: 5186,
    plugins: [react()]
  })
);
