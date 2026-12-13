"use strict";

const CONTEXT_MENU_ID = "callguard-check-selection";
const PENDING_SELECTION_KEY = "callGuardPendingSelection";
const MAX_SELECTION_LENGTH = 8000;

/** Rebuild the one selection-only context menu after install or extension update. */
chrome.runtime.onInstalled.addListener(function () {
  chrome.contextMenus.removeAll(function () {
    if (chrome.runtime.lastError) return;
    chrome.contextMenus.create({
      id: CONTEXT_MENU_ID,
      title: "Check with CallGuard AI",
      contexts: ["selection"]
    });
  });
});

/** Keep toolbar action behavior consistent when the worker wakes again. */
try {
  const behaviorRequest = chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  if (behaviorRequest && typeof behaviorRequest.catch === "function") behaviorRequest.catch(function () {});
} catch (_error) {
  // The side panel remains available from the context menu on unsupported builds.
}

/** Open the panel during the click gesture, then hand selected text over in session memory. */
chrome.contextMenus.onClicked.addListener(function (info, tab) {
  if (!info || info.menuItemId !== CONTEXT_MENU_ID) return;
  if (!tab || !Number.isInteger(tab.windowId)) return;

  // Keep this call synchronous in the user gesture, before storage's async work.
  try {
    const openRequest = chrome.sidePanel.open({ windowId: tab.windowId });
    if (openRequest && typeof openRequest.catch === "function") openRequest.catch(function () {});
  } catch (_error) {
    // Storage handoff can still let an already-open panel receive the selection.
  }

  const selectedText = typeof info.selectionText === "string"
    ? info.selectionText.slice(0, MAX_SELECTION_LENGTH)
    : "";
  if (!selectedText.trim()) return;

  const pendingSelection = {
    token: Date.now().toString(36) + Math.random().toString(36).slice(2),
    text: selectedText,
    capturedAt: Date.now()
  };
  const writeRequest = chrome.storage.session.set({ [PENDING_SELECTION_KEY]: pendingSelection });
  if (writeRequest && typeof writeRequest.catch === "function") writeRequest.catch(function () {});
});
