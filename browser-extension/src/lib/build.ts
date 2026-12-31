declare const __HYDRA_BUILD__:string|undefined;
/** Names the build (vite.config.ts). The panel always comes from the files on disk. The worker does not: after an update
 *  Chrome keeps running the old one, also after a restart of the browser, until the extension itself is reloaded. */
export const BUILD=typeof __HYDRA_BUILD__==='string'?__HYDRA_BUILD__:'';
