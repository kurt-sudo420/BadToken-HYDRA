// The panel's decisions about its backend pairing and the scan the worker drives, as pure functions so they can
// be tested without Chrome. The worker writes `scan` (id and status) and `snapshot` (the full backend state) to
// extension session storage; `binding` exists only while the worker is driving a scan in a tab, and
// `interruptedBinding` while a stop has not yet been confirmed by the backend.

type ScanRow={id?:string;status?:string}|null|undefined;
export type SessionState={
 token?:string;
 managed?:boolean;
 binding?:unknown;
 interruptedBinding?:{id?:string}|null;
 scan?:ScanRow;
 snapshot?:{id?:string;status?:string;[key:string]:unknown}|null;
};

export const terminal=(status?:string)=>['completed','failed','stopped','interrupted'].includes(String(status));

// The worker records a terminal `scan` row even when the backend could not confirm the stop. That row is
// authoritative: a snapshot of the same scan that still says running is shown as ended, with nothing pending.
export function effectiveSnapshot<T extends {id?:string;status?:string}>(snapshot:T|null|undefined,scan:ScanRow):T|undefined{
 if(!snapshot)return undefined;
 if(!scan?.id||scan.id!==snapshot.id||!terminal(scan.status)||terminal(snapshot.status))return snapshot;
 return {...snapshot,status:scan.status,pending:null};
}

// A scan this browser still drives, or one whose stop is still unconfirmed. An unconfirmed stop no longer counts
// once the worker has ended the scan locally: nothing is left to protect, and keeping it would pin the panel to a
// backend that is gone.
export function hasActiveSession(s:SessionState){
 if(s.binding)return true;
 const ended=!!s.scan&&terminal(s.scan.status);
 if(s.interruptedBinding&&!ended)return true;
 return [s.scan,effectiveSnapshot(s.snapshot,s.scan)].some(row=>!!row?.id&&!terminal(row.status));
}

// Pairing with `key` would take a running scan away from the backend that runs it. Pairing again with the same
// token is a reconnect, never a replacement; without a live binding no scan depends on the old backend.
export function pairingBlocked(s:SessionState,key:string){
 return hasActiveSession(s)&&!!s.binding&&key!==s.token;
}

// How the panel restores its backend when it opens (or reconnects a managed pairing):
//  reuse  — try the saved token first;
//  ensure — if that fails or is skipped, ask the worker for the managed helper;
//  surface — if the saved token fails, show that error instead of trying anything else.
export function restorePlan(s:SessionState){
 const inUse=hasActiveSession(s),live=!!s.binding;
 const reuse=!!s.token&&(!s.managed||inUse);
 return {inUse,reuse,ensure:!live,surface:live};
}
