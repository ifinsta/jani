# Jani brand

**The mark** is a lowercase *j*. Its square dot is the checkpoint: the point where Jani
stops and asks before it changes anything. The hook is cut flat, like a gate.

| File | Use |
|---|---|
| `jani-mark.svg` | App icon, avatar, favicon on light surfaces (Blue 600 tile, white glyph) |
| `jani-mark-inverse.svg` | The same on dark surfaces (lighter blue tile, white glyph) |
| `jani-lockup.svg` | Mark and wordmark on light backgrounds |
| `jani-lockup-inverse.svg` | Mark and wordmark on dark backgrounds |
| `jani-glyph.svg` | The bare *j*, filled with `currentColor`, for tiles the product already draws |

The wordmark is outlined from Inter SemiBold (SIL Open Font License), so it renders
identically everywhere without the font installed.

## Rules

- Colour is the ifinsta family: solid Blue 600 `#1A56DB` for the tile (`#3B82F6` on dark surfaces), navy `#0F2B5B` for the wordmark, and white. **No gradients, shine or shadows**, per the UI skill's flat-colour rule.
- No other accent colour behind the mark.
- Smallest size: 16 px for the mark, 80 px wide for the lockup.
- Clear space: at least one dot width (about 1/6 of the tile) on every side.
- Do not rotate, outline, stretch, recolour the dot, or set the wordmark in another typeface.
- The in-app mark is the same glyph (`jlogo()` in `backend/server/src/ui/index.html`) filled with the interface's `--on-accent` on an `--accent` tile, so it follows light and dark mode. The interface accent is still ink, so the in-app mark is ink until the interface accent moves to the same blue; these files are the reference.
