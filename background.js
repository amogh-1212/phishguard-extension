chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "checkLink",
    title: "Check with PhishGuard",
    contexts: ["link"]
  });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === "checkLink") {
    chrome.storage.local.set({
      phishguard_url: info.linkUrl
    });
  }
});
