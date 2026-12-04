# Jani brand

**The name is the logo.** Jani has no separate symbol, icon tile or monogram of its own: the word
*Jani* is enough.

| File | Use |
|---|---|
| `jani-wordmark.svg` | On light backgrounds (navy) |
| `jani-wordmark-inverse.svg` | On dark backgrounds (off-white) |

The files are outlined from Inter SemiBold (SIL Open Font License), so they render
identically everywhere without the font installed. Inside the web workspace the name is
live text set in the page's serif (`.brand .word` in `backend/server/src/ui/index.html`),
the same face as its headings.

## Tab icon

A browser tab is too small for the name, so Jani uses the mark of ifinsta, the company whose
product it is: `ifinsta-favicon.svg`, the white "if" on a blue (`#2563EB`) tile. It is the
web favicon of the main ifinsta application, with the letters converted to paths so no font is
needed. It is used only as the browser icon; inside the pages the name remains the only mark.

- The workspace page carries it as a `data:` address and draws a status dot over it, pulsing while Jani works
  ([what each dot means](../../docs/WEB_WORKSPACE.md#the-browser-tab)).
- The pages `jani-cloud` writes itself load it from `/favicon.svg`, without a dot.
- Change the file and the copy in `backend/server/src/ui/index.html` together;
  `backend/server/tests/ui.rs` fails if they differ.

## Rules

These apply to the Jani name.

- Solid colour only: navy `#0F2B5B` on light surfaces, off-white on dark. **No gradients, shine or shadows**, per the UI skill's flat-colour rule.
- Do not put the name in a tile or badge, and do not add a symbol beside it.
- Smallest width: 48 px.
- Clear space: at least half the height of the *J* on every side.
- Do not rotate, outline, stretch or recolour it.
