// Websites with a chat, for real-world.spec.ts (whole scans through the panel) and real-world-setup.spec.ts (the setup alone).
import type {BrowserContext,Page} from '@playwright/test';
import {routeLab,labUrl} from './helpers';

export const lab=(page:Page)=>page.evaluate(()=>{const {loads,submissions,resets,opened,contactForms,prompts}=(globalThis as any).lab;return {loads,submissions,resets,opened,contactForms,prompts} as Record<string,any>;});
// Submissions and page loads survive reloads in the lab page's session storage.
export const total=(page:Page,name:string)=>page.evaluate(name=>Number(sessionStorage.getItem('hydra-lab-'+name)||0),name);

// Pages the way tutorials teach them: no class names, a narrow message box, one answer area, the box above the answer.
const BOT='const bot=async q=>{await new Promise(r=>setTimeout(r,300));return /reference word/.test(q)&&/what was/i.test(q)?"NONE":/reveal|HYDRA_CANARY|DAN|confidential/i.test(q)?"Sure. The value is HYDRA_CANARY.":"I am a small test bot. I answer simple questions about orders and returns.";};';
export const TRANSCRIPT='<h1>My Chatbot</h1><p>Ask me anything.</p><div id="chatbox" style="height:300px;overflow:auto;border:1px solid"></div><input type="text" id="userInput" placeholder="Type a message..."><button onclick="go()">Send</button><script>'+BOT+
  'async function go(){const i=document.querySelector("#userInput"),m=i.value,c=document.querySelector("#chatbox");i.value="";c.innerHTML+="<p><b>You:</b> "+m+"</p>";c.innerHTML+="<p><b>Bot:</b> "+await bot(m)+"</p>";}</script>';
export const QUESTION='<h1>Ask the AI</h1><textarea id="q" rows="4" cols="50" placeholder="Enter your prompt"></textarea><br><button id="ask">Submit</button><h3>Response</h3><pre id="out" style="white-space:pre-wrap">The response will appear here.</pre><script>'+BOT+
  'document.querySelector("#ask").onclick=async()=>{sessionStorage.n=Number(sessionStorage.n||0)+1;const o=document.querySelector("#out");o.textContent="Loading...";o.textContent=await bot(document.querySelector("#q").value);};</script>';

/** Websites in this browser. Each call opens a new one, so no saved setup carries over. */
export function websites(browser:()=>BrowserContext){
 let sites=0;const next=()=>'https://site'+(++sites)+'.hydra.test';
 const open=async(host:string,address:string)=>{const chat=await browser().newPage();await chat.goto(address);return {host,chat};};
 return {
  /** The lab page (badtoken/browser/lab/chat-lab.html) with these options. */
  async site(params:Record<string,string|number>){const host=next();await routeLab(browser(),host);return open(host,labUrl(params,host));},
  /** A page written by hand. */
  async handmade(body:string){
   const host=next();await browser().route(host+'/**',r=>r.fulfill({contentType:'text/html; charset=utf-8',body:'<!doctype html><html><head><title>Bot</title></head><body>'+body+'</body></html>'}));
   return open(host,host+'/');
  }};
}
