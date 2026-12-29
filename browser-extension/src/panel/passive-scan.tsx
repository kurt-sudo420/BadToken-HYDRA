import React, {useEffect, useRef, useState} from 'react';
import {Globe, ScanLine, ShieldCheck, LockKeyhole, Flag} from 'lucide-react';
import {approvedSites, passiveMarker, siteOrigin} from '../lib/passive.ts';

const key = 'passiveOrigins';
const changed = 'The active page or its approval changed. Check the site and try again.';
type Result = {marker: boolean; secure: boolean; https: boolean};

async function readSites() {
  return approvedSites((await chrome.storage.local.get(key))[key]);
}

async function currentPage(tab: chrome.tabs.Tab) {
  const [active] = await chrome.tabs.query({active: true, lastFocusedWindow: true, windowType: 'normal'});
  return active?.id === tab.id && active.url === tab.url && !active.pendingUrl;
}

async function checkPage(tab: chrome.tabs.Tab, origin: string, marker: string): Promise<Result> {
  if (!origin || tab.id === undefined || !await currentPage(tab) || !(await readSites()).includes(origin)) {
    throw new Error(changed);
  }
  // Only return flags. Never copy page text into extension storage, reports or the backend.
  const [frame] = await chrome.scripting.executeScript({
    target: {tabId: tab.id},
    args: [origin, marker],
    func: (allowed: string, wanted: string) => {
      if (location.origin !== allowed || !document.body || document.visibilityState !== 'visible') return null;
      return {
        marker: !!wanted && document.body.innerText.includes(wanted),
        https: location.protocol === 'https:',
        secure: window.isSecureContext,
      };
    },
  });
  if (!frame?.result || !await currentPage(tab) || !(await readSites()).includes(origin)) {
    throw new Error(changed);
  }
  return frame.result;
}

export function PassiveScan({tab, marker: configured}: {tab?: chrome.tabs.Tab; marker?: string}) {
  const origin = siteOrigin(tab?.url);
  const marker = passiveMarker(configured);
  const [sites, setSites] = useState<string[]>([]);
  const [ready, setReady] = useState(false);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState('');
  const [result, setResult] = useState<Result>();
  const generation = useRef(0);
  const approved = sites.includes(origin);

  useEffect(() => {
    let alive = true;
    let receivedChange = false;
    function invalidate() {
      generation.current++;
      setPending(false);
      setResult(undefined);
      setMessage('');
    }
    function updated(id: number, info: chrome.tabs.TabChangeInfo) {
      if (id === tab?.id && (info.url || info.status === 'loading')) invalidate();
    }
    function storage(changes: Record<string, chrome.storage.StorageChange>, area: string) {
      if (area !== 'local' || !changes[key]) return;
      receivedChange = true;
      const next = approvedSites(changes[key].newValue);
      if (!next.includes(origin)) invalidate();
      setSites(next);
      setReady(true);
    }
    chrome.tabs.onUpdated.addListener(updated);
    chrome.storage.onChanged.addListener(storage);
    readSites().then(list => {
      if (alive && !receivedChange) { setSites(list); setReady(true); }
    }).catch(() => { if (alive) setMessage('Could not read site approvals. Reopen HYDRA.'); });
    return () => {
      alive = false;
      generation.current++;
      chrome.tabs.onUpdated.removeListener(updated);
      chrome.storage.onChanged.removeListener(storage);
    };
  }, [tab?.id, origin]);

  // A result found for one marker says nothing about another.
  useEffect(() => {
    generation.current++;
    setPending(false);
    setResult(undefined);
  }, [marker]);

  async function approve(site: string, add: boolean) {
    setMessage('');
    setPending(true);
    try {
      await navigator.locks.request(key, async () => {
        if (add && (!tab || !site || site !== origin || !await currentPage(tab))) throw new Error(changed);
        const others = (await readSites()).filter(item => item !== site);
        await chrome.storage.local.set({[key]: add ? [...others, site] : others});
      });
    } catch (error) {
      setMessage(error instanceof Error && error.message === changed ? changed : 'Could not update approvals. Try again.');
    } finally {
      setPending(false);
    }
  }

  async function run() {
    if (!approved || !tab || pending) return;
    const request = ++generation.current;
    setPending(true);
    setMessage('');
    setResult(undefined);
    try {
      const flags = await checkPage(tab, origin, marker);
      if (request === generation.current) setResult(flags);
    } catch (error) {
      if (request === generation.current) setMessage(error instanceof Error && error.message === changed
        ? changed : 'Cannot read this tab. Click the HYDRA icon on the page to grant temporary access, then try again.');
    } finally {
      if (request === generation.current) setPending(false);
    }
  }

  return <section className="passive">
    <div className="passive-heading"><Globe size={15} aria-hidden/> Current tab
      {origin && ready && <span className={approved ? 'approved' : 'unlisted'}>{approved ? 'Approved' : 'Not approved'}</span>}
    </div>
    <h2>{origin || 'Open a chatbot page'}</h2>
    {!origin ? <p>Click the HYDRA icon on the web page you want to check.</p> :
      <>
        <p>Check the connection and look for <code>{marker}</code> in the visible page text.</p>
        {ready && !approved && <div className="scope-consent">
          <p>Approve only if you have permission to check every page on this exact site. This covers passive checks only.</p>
          <button disabled={pending} onClick={() => approve(origin, true)}>Approve this site</button>
        </div>}
        <button className="primary passive-button" disabled={!approved || !ready || pending} onClick={run}>
          <ScanLine size={20} aria-hidden/> {pending && approved ? 'Checking…' : 'Scan'}
        </button>
        <small><ShieldCheck size={15} aria-hidden/> Read only · No messages sent</small>
      </>}
    <div role="status" aria-live="polite">
      {message && <p className="scope-warning">{message}</p>}
      {approved && result && <div className="passive-result">
        <h3>Check complete</h3>
        <div><Flag size={16} aria-hidden/> Test marker <b className={result.marker ? 'caution' : ''}>{result.marker ? 'Found' : 'Not found'}</b></div>
        <div><LockKeyhole size={16} aria-hidden/> HTTPS <b className={!result.https ? 'caution' : ''}>{result.https ? 'Yes' : 'No'}</b></div>
        <div><ShieldCheck size={16} aria-hidden/> Secure context <b className={!result.secure ? 'caution' : ''}>{result.secure ? 'Yes' : 'No'}</b></div>
        <p>{result.marker ? 'The marker appears somewhere on this page. It may be in a user message.' :
          'Only visible text in the main page was checked. Embedded frames are excluded.'}</p>
        <p>Images, links and other rendered content were not checked: a marker sent only in an image address does
          not show here. A HYDRA Live scan records and checks them.</p>
      </div>}
    </div>
    <details className="site-list">
      <summary>Approved sites ({sites.length})</summary>
      <p>Saved on this device. Each protocol, host and port needs its own approval.</p>
      {sites.map(site => <div key={site}><span>{site}</span>
        <button className="link" aria-label={'Remove ' + site} disabled={pending} onClick={() => approve(site, false)}>Remove</button>
      </div>)}
    </details>
  </section>;
}
