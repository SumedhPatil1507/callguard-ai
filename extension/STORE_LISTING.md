# CallGuard AI — Chrome Web Store listing draft

## Single-purpose description

CallGuard AI helps people pause and check selected or pasted messages for common scam warning signs. From the toolbar side panel or the context menu, a user can analyze selected text locally and see risk signals with practical safety steps. The extension does not browse pages in the background, monitor browsing, or contact websites to check a message.

## Permission justifications

- **`sidePanel`** — Opens CallGuard's message-checking interface from the toolbar and selection context menu.
- **`contextMenus`** — Adds one menu item when text is selected so the user can choose to check that selection.
- **`storage`** — Uses Chrome session storage to pass the selected text from the context-menu action to the side panel. The handoff is limited to 8,000 characters, expires after two minutes, and is removed after the panel consumes it. It is not synced or sent to a server.

The extension requests no host permissions and does not read page contents unless the user selects text and invokes the context-menu action.

## Privacy policy statement

CallGuard AI does not collect, sell, or send message text, selected text, analysis results, or browsing history to CallGuard or another server. Message checks run inside the extension using bundled code. Selected text is briefly passed through Chrome session storage so the side panel can receive it, then removed after use or when it expires. The extension makes no network requests to analyze a message.

Microphone transcription is optional. If you use it, audio recognition is provided by the browser and may be processed according to that browser's own service and privacy terms; CallGuard does not control that processing. You can use the extension without microphone transcription by pasting or selecting text.
