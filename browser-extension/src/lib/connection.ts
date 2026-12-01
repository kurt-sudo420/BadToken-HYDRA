// The local backend is loopback-only. The port is selectable from a fixed set, listed
// explicitly in manifest host permissions and the CSP, so a second instance (or a port
// already in use) does not require editing the extension.
export const PORTS=[8766,8767,8768,8769] as const;
export const DEFAULT_PORT=8766;

export function validPort(value:unknown):number {
 const port=Number(value);
 return (PORTS as readonly number[]).includes(port)?port:DEFAULT_PORT;
}
export const httpBase=(port:number)=>'http://127.0.0.1:'+validPort(port);
export const wsBase=(port:number)=>'ws://127.0.0.1:'+validPort(port);

export async function storedPort():Promise<number> {
 const {connection}=await chrome.storage.local.get('connection');
 return validPort(connection?.port);
}
