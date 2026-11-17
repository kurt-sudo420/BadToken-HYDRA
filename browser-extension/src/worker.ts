chrome.runtime.onInstalled.addListener(() => {
  chrome.sidePanel.setPanelBehavior({openPanelOnActionClick:true}).catch(console.error);
  chrome.storage.session.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'});
});
