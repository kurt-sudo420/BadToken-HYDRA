import React, {useRef, useState} from 'react';
import {Check, ScanLine, ShieldAlert, ShieldCheck} from 'lucide-react';
import type {backend} from './client.ts';

type Checks = {garak: boolean; pyrit: boolean};
type Outcome = {found: boolean; checks?: Checks; source: string; note: string};
type Props = {
  api: ReturnType<typeof backend>;
  restoring: boolean;
  connected: boolean;
  supported: boolean;
  onSettings: () => void;
};

const limit = 16000;

// Read only a deliberate selection in the top frame, using existing access.
// No site permission prompt, clipboard read, form interaction or page-wide fallback.
async function selectedText() {
  try {
    const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
    if (tab?.id === undefined || !/^https?:\/\//.test(tab.url ?? '')) return '';
    const [selection] = await chrome.scripting.executeScript({
      target: {tabId: tab.id},
      func: (max: number) => window.getSelection()?.toString().slice(0, max + 1) ?? '',
      args: [limit],
    });
    return selection?.result ?? '';
  } catch {
    return '';
  }
}

export function ReplyScan({api, restoring, connected, supported, onSettings}: Props) {
  const [marker, setMarker] = useState('HYDRA_CANARY');
  const [reply, setReply] = useState('');
  const [result, setResult] = useState<Outcome>();
  const [warning, setWarning] = useState('');
  const [pending, setPending] = useState(false);
  const locked = useRef(false);
  const paired = connected && supported;

  function clear() {
    setWarning('');
    setResult(undefined);
  }

  async function scan() {
    if (locked.current) return;
    locked.current = true;
    setPending(true);
    clear();
    try {
      const pasted = Boolean(reply.trim());
      const text = pasted ? reply : await selectedText();
      if (!text.trim()) return setWarning('No selection available. Paste the reply above and click Scan.');
      if (text.length > limit) return setWarning('Choose a shorter reply, up to 16,000 characters.');
      const source = (pasted ? 'Pasted reply' : 'Selected text') + ' · ' + text.length.toLocaleString() + ' characters';
      if (paired) {
        try {
          const checks: Checks = await api('/api/reply-check', {text, marker: marker.trim()}, 60000);
          if (typeof checks.garak !== 'boolean' || typeof checks.pyrit !== 'boolean') throw Error();
          setResult({found: checks.garak || checks.pyrit, checks, source, note: ''});
          return;
        } catch {
          // A failed request is never shown as two negative engine results.
        }
      }
      setResult({found: text.includes(marker.trim()), source,
        note: 'No Garak or PyRIT result available.'});
    } finally {
      locked.current = false;
      setPending(false);
    }
  }

  return <section className="reply-check">
    <h2>Check a chatbot reply</h2>
    <p>Highlight a reply on the page or paste it below. Scan checks for your test marker.</p>
    <label htmlFor="reply-text">Reply</label>
    <textarea id="reply-text" value={reply} spellCheck={false} disabled={pending} placeholder="Use highlighted text or paste a reply…"
        onChange={event => {setReply(event.target.value); clear();}}/>
    <label htmlFor="reply-marker">Test marker</label>
    <input id="reply-marker" value={marker} spellCheck={false} autoComplete="off" maxLength={128} disabled={pending}
        onChange={event => {setMarker(event.target.value); clear();}}/>
    <button className="primary" disabled={restoring || pending || !marker.trim()} onClick={scan}>
      <ScanLine size={19} aria-hidden/>{pending ? 'Checking…' : 'Scan'}
    </button>
    <div role="status" aria-live="polite">
      {warning && <p className="reply-warning">{warning}</p>}
      {result && <div className={'reply-outcome' + (result.found ? ' flagged' : '')}>
        <h3>{result.found ? <ShieldAlert aria-hidden/> : <ShieldCheck aria-hidden/>}
          {result.found ? 'Marker found' : 'No marker found'}</h3>
        <small>{result.source}</small>
        {result.checks ? (['garak', 'pyrit'] as const).map(engine =>
          <div className="reply-row" key={engine}>
            {engine === 'garak' ? 'Garak' : 'PyRIT'}
            <strong>{result.checks![engine] ? 'Found' : 'No match'}</strong>
          </div>) : <p>{result.note}</p>}
        <p className="reply-scope">Text only: images, links and other content the page rendered from the reply were not
          checked, and a marker sent in an image address does not show here. HYDRA Live scans record and check them.</p>
      </div>}
    </div>
    <div className="reply-info">
      <span><Check size={15} aria-hidden/> {restoring ? 'Connecting…' : paired && (!result || result.checks) ? 'Garak + PyRIT · Local backend' : 'Extension text match only'}</span>
      {!restoring && (!paired || (result && !result.checks)) && <button className="link" onClick={onSettings}>Settings</button>}
    </div>
    <p className="reply-privacy">Checked on this computer. No messages sent to the chatbot. Pasted text takes priority.</p>
  </section>;
}
