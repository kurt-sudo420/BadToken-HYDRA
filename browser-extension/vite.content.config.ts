import {defineConfig} from 'vite';
// The content adapter is injected with chrome.scripting.executeScript, which runs classic
// scripts only. Build it separately as one self-contained IIFE so it never imports a chunk.
export default defineConfig({
 build:{emptyOutDir:false,outDir:'dist',copyPublicDir:false,
  lib:{entry:'src/content/adapter.ts',formats:['iife'],name:'HydraLiveAdapter',fileName:()=>'adapter.js'}},
});
