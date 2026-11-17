import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';
import {readFileSync} from 'node:fs';
export default defineConfig({plugins:[react(),{name:'manifest',generateBundle(){this.emitFile({type:'asset',fileName:'manifest.json',source:readFileSync('manifest.json','utf8')});}}],
build:{rollupOptions:{input:{panel:'panel.html',worker:'src/worker.ts',adapter:'src/adapter.ts'},output:{entryFileNames:'[name].js',chunkFileNames:'chunks/[name]-[hash].js'}}}});
