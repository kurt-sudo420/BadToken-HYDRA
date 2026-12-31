import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';
import {readFileSync,readdirSync} from 'node:fs';
import {createHash} from 'node:crypto';
// Every part of one build carries the same name, see src/lib/build.ts.
const files=(dir:string):string[]=>readdirSync(dir,{withFileTypes:true}).flatMap(f=>f.isDirectory()?files(dir+'/'+f.name):[dir+'/'+f.name]).sort();
const build=createHash('sha256');for(const file of ['manifest.json',...files('src')])build.update(file).update(readFileSync(file));
export default defineConfig({define:{__HYDRA_BUILD__:JSON.stringify(build.digest('hex').slice(0,12))},plugins:[react(),{name:'manifest',generateBundle(){
 this.emitFile({type:'asset',fileName:'manifest.json',source:readFileSync('manifest.json','utf8')});
 // Reuse the committed main dashboard exactly; external scripts satisfy MV3 CSP.
 const bundle=readFileSync('../badtoken/assets/hydra/index.html','utf8');
 const code=[...bundle.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)].filter(m=>!m[1].includes('application/json')).map(m=>m[2]).join('\n');
 const css=[...bundle.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/g)].map(m=>m[1]).join('\n');
 if(!code||!css)throw new Error('Main dashboard bundle missing; build frontend first');
 this.emitFile({type:'asset',fileName:'dashboard-app.js',source:code});
 this.emitFile({type:'asset',fileName:'dashboard.css',source:css});
 this.emitFile({type:'asset',fileName:'dashboard-loader.js',source:readFileSync('src/dashboard-loader.js','utf8')});
 this.emitFile({type:'asset',fileName:'dashboard.html',source:'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>HYDRA Live assessment</title><link rel="stylesheet" href="dashboard.css"><body><div id="root">Loading authorized assessment…</div><script id="hydra-data" type="application/json">null</script><script type="module" src="dashboard-loader.js"></script></body></html>'});
}}],
build:{rollupOptions:{input:{panel:'panel.html',live:'live.html',worker:'src/worker.ts'},output:{entryFileNames:'[name].js',chunkFileNames:'chunks/[name]-[hash].js'}}}});
