import React from 'react';
import {title,type Diagnostic} from '../lib/diagnostics.ts';
import type {Check} from '../lib/preflight.ts';
import {summarize} from '../lib/preflight.ts';
import type {CheckStatus} from '../lib/profile.ts';

const LABEL:Record<CheckStatus,string>={passed:'passed',warning:'warning',failed:'failed',unsupported:'unsupported',unverified:'unverified'};

export function Chip({status,children}:{status:CheckStatus|'info';children?:React.ReactNode}){
 return <span className={'chip '+status}>{children??LABEL[status as CheckStatus]??status}</span>;
}

export function DiagnosticView({d,role='alert',onDismiss}:{d:Diagnostic;role?:string;onDismiss?:()=>void}){
 return <div role={role} className="notice error diagnostic">
  <div className="diag-head"><b>{title(d)}</b></div>
  <p className="diag-cause">{d.cause}</p>
  <p className="diag-action"><b>Next step:</b> {d.action}</p><details><summary>Error details</summary><code>{d.code}</code><dl className="compact"><dt>Component</dt><dd>{d.component}</dd>{d.selector&&<><dt>Selector</dt><dd><code>{d.selector}</code></dd></>}{d.detail&&<><dt>Detail</dt><dd><code>{d.detail}</code></dd></>}</dl></details>
  {onDismiss&&<button className="link" onClick={onDismiss}>Dismiss</button>}
 </div>;
}

export function Checks({checks,empty}:{checks:Check[];empty?:string}){
 if(!checks.length)return <p className="muted">{empty??'No checks run yet.'}</p>;
 const s=summarize(checks);
 return <>
  <p className="summary"><Chip status={s.status}/> {s.counts.passed} passed · {s.counts.warning} warning · {s.counts.failed} failed · {s.counts.unsupported} unsupported · {s.counts.unverified} unverified</p>
  <ul className="checks">{checks.map(c=><li key={c.id}><Chip status={c.status}/><div><b>{c.label}</b><span>{c.detail}</span>
   {c.selector&&<code>{c.selector}</code>}{c.action&&<em>{c.action}</em>}</div></li>)}</ul>
 </>;
}
