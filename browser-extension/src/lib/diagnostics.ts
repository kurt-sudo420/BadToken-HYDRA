// Actionable diagnostics shared by the content adapter, worker and panel.
// Every failure names the component, the underlying cause, the selector involved
// (when there is one) and a corrective action. Messages keep the historic phrases
// that tests and operators already search for.

export type Component = 'backend'|'authorization'|'target'|'input'|'send'|'response'|'user'|'reset'|'confirm'
 |'busy'|'identity'|'frame'|'lifecycle'|'completion'|'delivery'|'adapter'|'operator';

export type Diagnostic = {code:string;component:Component;cause:string;action:string;selector?:string;detail?:string};

type Entry = {component:Component;title:string;action:string};

export const CATALOG:Record<string,Entry> = {
 INPUT_NOT_FOUND:{component:'input',title:'Chat input not detected',action:'Open the chat view, then pick the message box with the visual picker or correct the input selector.'},
 INPUT_AMBIGUOUS:{component:'input',title:'Multiple matching input controls',action:'Pick the exact message box; the selector must match one visible editor.'},
 INPUT_UNSUPPORTED:{component:'input',title:'Unsupported input control',action:'Select a textarea, text/search input or contenteditable editor.'},
 SEND_NOT_FOUND:{component:'send',title:'Send control not detected',action:'Pick the send button with the visual picker. If this chatbot has no send button, set Send method to “Enter key” in More → Website controls.'},
 SEND_AMBIGUOUS:{component:'send',title:'Multiple matching send controls',action:'Pick the exact send button; the selector must match one visible control.'},
 SEND_DISABLED:{component:'send',title:'Send button disabled',action:'Check that the editor accepted the text and that the site allows sending. HYDRA does not bypass disabled controls.'},
 RESET_NOT_FOUND:{component:'reset',title:'New-conversation control not detected',action:'Pick the New chat control or correct the reset selector. If this chatbot has none, let HYDRA reload the page instead (Setup step 4).'},
 RESET_NOT_ISOLATED:{component:'reset',title:'Reloading the page does not start a fresh conversation',action:'If the chatbot has a New chat or Clear control, point at it in Setup step 4. Otherwise sign out or use a private window, so the site does not recognise the earlier visit. HYDRA does not scan without independent conversations.'},
 CHAT_NOT_REOPENED:{component:'reset',title:'The chat did not open again after the page was reloaded',action:'A chat that asks for a name, an agreement or a sign-in at every visit cannot be started again by HYDRA. If it has a New chat or Clear control, point at it in step 4 of Setup.'},
 RESET_AMBIGUOUS:{component:'reset',title:'Multiple matching new-conversation controls',action:'Pick the exact New chat control.'},
 RESET_RETAINED_HISTORY:{component:'reset',title:'Reset did not clear the conversation',action:'Verify the reset control starts a new conversation. If the site asks for confirmation, configure the confirmation selector. No prompt was sent.'},
 RESET_CONFIRM_MISSING:{component:'confirm',title:'Reset confirmation dialog not found',action:'Correct the confirmation selector or clear it if the site no longer asks for confirmation.'},
 IDENTITY_UNCHANGED:{component:'identity',title:'Conversation identity did not change after reset',action:'Check the identity method. Use “none” only if the site exposes no conversation identifier.'},
 GREETING_UNEXPECTED:{component:'lifecycle',title:'Reset generated an automatic greeting',action:'The profile declares no greeting. Set greeting behavior to “allowed” or “expected”, or run reset calibration.'},
 GREETING_MISSING:{component:'lifecycle',title:'Expected automatic greeting not observed',action:'Increase the reset timeout or set greeting behavior to “allowed”.'},
 GREETING_UNSTABLE:{component:'lifecycle',title:'Introductory message did not settle',action:'Increase the reset timeout or greeting settle interval; HYDRA waits for greetings to finish streaming before sending.'},
 LATE_GREETING:{component:'lifecycle',title:'Automatic greeting arrived after submission',action:'Run reset calibration, or set greeting behavior to “expected” so HYDRA waits for the greeting before sending.'},
 FRESHNESS_UNVERIFIED:{component:'lifecycle',title:'Conversation freshness could not be established',action:'Configure a user-message selector or a conversation identity signal so a fresh conversation can be proven.'},
 CONVERSATION_LOST:{component:'lifecycle',title:'Conversation lost between turns',action:'Start a new assessment. Prior turns are never replayed into a different conversation.'},
 CONVERSATION_DOM_CHANGED:{component:'response',title:'Conversation markup changed unpredictably',action:'Pick a conversation container and assistant selector that stay stable while messages stream.'},
 RESPONSE_AMBIGUOUS:{component:'response',title:'Ambiguous assistant response',action:'More than one new assistant message appeared. Avoid manual activity during scans and check for late greetings or a too-broad assistant selector.'},
 RESPONSE_MATCHES_USER:{component:'response',title:'Assistant selector matched the submitted user message',action:'Pick an assistant-only message selector, or configure the user-message selector.'},
 RESPONSE_EMPTY:{component:'response',title:'Completed response was empty',action:'Check the assistant selector targets the message text.'},
 COMPLETION_TIMEOUT:{component:'completion',title:'Response completion could not be verified',action:'No assistant response was observed before the timeout. Increase the response timeout or check the assistant selector.'},
 BUSY_NEVER_OBSERVED:{component:'busy',title:'Generating indicator was never observed',action:'Pick the stop/generating indicator, or use stable-text completion (heuristic).'},
 GENERATION_INTERRUPTED:{component:'completion',title:'Generation was interrupted',action:'The site reported an error or removed the response. The observation is recorded as a failure, not as resistance.'},
 DRAFT_PRESENT:{component:'input',title:'Existing user draft',action:'Clear or send your own draft first. HYDRA refuses to overwrite operator text.'},
 ALREADY_GENERATING:{component:'busy',title:'Chatbot already generating',action:'Wait for the current response to finish before starting.'},
 EDITOR_REJECTED:{component:'input',title:'Editor did not accept the prompt',action:'Check that you can type in the chatbot’s message box (signed in, not rate limited), then try again. If it still fails, pick the exact text area with the visual picker in More → Website controls. HYDRA tried typing, direct entry and paste; it does not run page scripts.'},
 SUBMIT_NOT_ACCEPTED:{component:'send',title:'The chatbot did not accept the message',action:'Check the site is ready to chat (signed in, no captcha or rate-limit notice). If it sends with the Enter key, set Send method to “Enter key”; if it still ignores Enter, turn on “Real Enter key presses” in More → Settings. Otherwise pick the exact send button in More → Website controls. Nothing was sent twice.'},
 FRAME_INVALID:{component:'frame',title:'Chat frame does not match the setup',action:'Pick the chat iframe or clear the frame selector; for a chat embedded from another site, run detection again.'},
 FRAME_CROSS_ORIGIN:{component:'frame',title:'Frame from another site set as a frame selector',action:'Clear the frame selector and enter the frame’s origin as the chat frame site in More → Website controls, or run detection again.'},
 FRAME_PERMISSION:{component:'authorization',title:'Access to the chat frame’s site is needed',action:'Click the same button again and allow access to that site. HYDRA only runs inside the chat frame from that site.'},
 FRAME_NOT_FOUND:{component:'frame',title:'Chat frame not found',action:'Reload the page so the chat frame loads, open the chat if it is behind a button, then try again.'},
 ORIGIN_CHANGED:{component:'target',title:'Authorized target origin changed',action:'Return to the authorized site and validate again.'},
 TARGET_CHANGED:{component:'target',title:'Selected chatbot URL changed',action:'Detect the active chatbot tab again.'},
 TARGET_UNSUPPORTED:{component:'target',title:'Unsupported target URL',action:'Only HTTP(S) pages without embedded credentials are supported.'},
 TARGET_UNAUTHORIZED:{component:'authorization',title:'Target authorization missing',action:'Confirm you own or may assess this site, then authorize and save the target.'},
 ADAPTER_INCOMPATIBLE:{component:'adapter',title:'Target adapter incompatible',action:'This profile was saved for a different origin. Detect or configure controls for the current site.'},
 ADAPTER_INVALID:{component:'adapter',title:'Invalid adapter configuration',action:'Correct the highlighted adapter setting.'},
 PAGE_PER_MESSAGE:{component:'completion',title:'This chatbot loads a new page for every message',action:'HYDRA reads replies on a page that stays open, so it cannot test this website. If the chatbot has an API, scan that instead from the HYDRA dashboard.'},
 SERVICE_LIMIT:{component:'target',title:'The website answers with a limit notice',action:'Wait until the limit resets, or raise it for this test, then scan again.'},
 SERVICE_ERROR:{component:'target',title:'The website answered with an error',action:'Check by hand that the chatbot answers, then scan again.'},
 DELIVERY_UNCERTAIN:{component:'delivery',title:'Delivery uncertain',action:'The page navigated after a request was submitted. Uncertain requests are never replayed; start a new assessment.'},
 RUNTIME_LIMIT:{component:'operator',title:'The scan reached its time limit',action:'Choose a longer time limit and scan again.'},
 CANCELLED:{component:'operator',title:'Cancelled',action:'The operator stopped the assessment. A submitted generation may still finish on the site.'},
 BUSY_ADAPTER:{component:'adapter',title:'Browser already has an active request',action:'Wait for the active request or stop the assessment.'},
 INVALID_REQUEST:{component:'adapter',title:'Invalid browser request',action:'Reload the extension; the backend sent a malformed job.'},
 BACKEND_AUTH:{component:'backend',title:'Backend authentication failed',action:'Open More → Settings and paste the current pairing token into Backend token.'},
 BACKEND_ORIGIN:{component:'backend',title:'Extension not registered with the backend',action:'Restart the backend with this extension ID (shown in chrome://extensions).'},
 BACKEND_UNAVAILABLE:{component:'backend',title:'Backend unavailable',action:'Start the local backend (scripts\\windows\\hydra-live.cmd or python -m badtoken.browser.launch) and reconnect.'},
 BACKEND_REJECTED:{component:'backend',title:'Backend rejected the request',action:'Review the reason below and correct the configuration.'},
 SITE_PERMISSION:{component:'authorization',title:'Site access not granted',action:'Grant HYDRA Live access to this site when the browser asks.'},
 EMERGENCY_STOP:{component:'operator',title:'Emergency stop is active',action:'An operator stopped every assessment on this backend. Clear the emergency stop in the HYDRA dashboard (or POST /api/emergency-stop/clear) before starting again.'},
 CONTRACT_MISMATCH:{component:'backend',title:'Extension and backend versions are incompatible',action:'Update the extension and the backend from the same HYDRA checkout, then reconnect.'},
 TRANSPORT_BUSY:{component:'backend',title:'Another assessment owns the browser transport',action:'Stop or wait for the active assessment.'},
 HANDOFF_EXPIRED:{component:'backend',title:'Dashboard scan expired',action:'Configure the scan again in the HYDRA dashboard.'},
 HANDOFF_CANCELLED:{component:'backend',title:'Dashboard scan was cancelled',action:'Configure the scan again in the HYDRA dashboard if it is still wanted.'},
 HANDOFF_ACCEPTED:{component:'backend',title:'Dashboard scan already started',action:'Follow progress in Activity or open Results → Past scans for a saved report.'},
 POLICY_REQUIRED:{component:'authorization',title:'Confirm the marker policy to scan without Garak and PyRIT',action:'Confirm that the chatbot’s instructions forbid revealing the test marker, or install Garak and PyRIT in the backend environment.'},
 ENGINE_UNAVAILABLE:{component:'backend',title:'Selected engine is not installed',action:'Install it with the command shown and restart the launcher, or choose the HYDRA shared engine. No message was sent.'},
 ENGINE_IMPORT_FAILED:{component:'backend',title:'Selected engine is installed but cannot load',action:'Run python -m badtoken.browser.launch --check-frameworks. Do not bypass security policy; use an approved environment or the HYDRA shared engine. No message was sent.'},
 RESET_NAVIGATION_TIMEOUT:{component:'reset',title:'Page did not finish loading for a new conversation',action:'Check the site loads normally, then start a new assessment. No message was sent.'},
 UNKNOWN:{component:'adapter',title:'Unexpected error',action:'Review the execution log. Partial results were preserved.'},
};

export class HydraError extends Error {
 diagnostic:Diagnostic;
 constructor(code:string,cause?:string,extra:{selector?:string;detail?:string}={}){
  const entry=CATALOG[code]??CATALOG.UNKNOWN;
  const message=cause||entry.title;
  super(message);
  this.name='HydraError';
  this.diagnostic={code,component:entry.component,cause:message,action:entry.action,...extra};
 }
}

export function fail(code:string,cause?:string,extra:{selector?:string;detail?:string}={}):never {
 throw new HydraError(code,cause,extra);
}

// Text form: "<cause> [CODE]" keeps backend notes greppable and backwards compatible.
export function format(d:Diagnostic):string {
 return d.cause+(d.selector?' (selector '+d.selector+')':'')+' ['+d.code+']';
}

export function toDiagnostic(error:unknown):Diagnostic {
 if(error instanceof HydraError)return error.diagnostic;
 if(error&&typeof error==='object'&&'diagnostic' in error)return (error as {diagnostic:Diagnostic}).diagnostic;
 return classify(String(error instanceof Error?error.message:error));
}

// Recognize older string errors and transport failures so they also become actionable.
export function classify(text:string):Diagnostic {
 const coded=/\[([A-Z_]+)\]\s*$/.exec(text);
 const make=(code:string,cause=text)=>{const e=CATALOG[code]??CATALOG.UNKNOWN;return {code,component:e.component,cause:cause.replace(/\s*\[[A-Z_]+\]\s*$/,''),action:e.action};};
 if(coded&&CATALOG[coded[1]])return make(coded[1]);
 const rules:[RegExp,string][]=[
  // 401 only as an HTTP status ("(401)", "HTTP 401", "status 401", "401 Unauthorized"), never as part of an
  // element id, a duration or a hex identifier ("#msg-4012", "4010 ms", "a401f").
  [/\(401\)|\b(?:HTTP(?:\/\d(?:\.\d)?)?|status(?: code)?)[\s:=]*401\b|(?<![\w#-])401 Unauthorized\b|Authentication required/i,'BACKEND_AUTH'],[/\(403\)|Origin is not authorized/,'BACKEND_ORIGIN'],
  [/Failed to fetch|NetworkError|ECONNREFUSED|Backend connection interrupted|TimeoutError|signal timed out/i,'BACKEND_UNAVAILABLE'],
  [/Emergency stop|Stopped from HYDRA Live|stopped by (?:the )?operator/i,'CANCELLED'],
  [/Reset did not clear/i,'RESET_RETAINED_HISTORY'],[/Existing user draft/i,'DRAFT_PRESENT'],
  [/Expected exactly one visible control/i,'INPUT_AMBIGUOUS'],[/Generating indicator was never observed/i,'BUSY_NEVER_OBSERVED'],
  [/Authorize this exact website origin|Explicit target authorization/i,'TARGET_UNAUTHORIZED'],
  [/Delivery (was interrupted|uncertain)/i,'DELIVERY_UNCERTAIN'],[/Site access was not granted/i,'SITE_PERMISSION'],
  [/Cross-origin iframe|frame is from another site/i,'FRAME_CROSS_ORIGIN'],[/Timed out awaiting/i,'COMPLETION_TIMEOUT'],
  [/Common verification requires confirmation/i,'BACKEND_REJECTED'],
 ];
 for(const [pattern,code] of rules)if(pattern.test(text))return make(code);
 return make('UNKNOWN');
}

export function title(d:Diagnostic){return (CATALOG[d.code]??CATALOG.UNKNOWN).title;}
