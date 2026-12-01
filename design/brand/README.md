# Jani brand

**The mark** is a lowercase *j*. Its square dot is the checkpoint: the point where Jani
stops and asks before it changes anything. The hook is cut flat, like a gate.

| File | Use |
|---|---|
| `jani-mark.svg` | App icon, avatar, favicon on light surfaces (ink tile, white glyph) |
| `jani-mark-inverse.svg` | The same on dark surfaces (near-white tile, ink glyph) |
| `jani-lockup.svg` | Mark and wordmark on light backgrounds |
| `jani-lockup-inverse.svg` | Mark and wordmark on dark backgrounds |
| `jani-glyph.svg` | The bare *j*, filled with `currentColor`, for tiles the product already draws |

The wordmark is outlined from Inter SemiBold (SIL Open Font License), so it renders
identically everywhere without the font installed.

## Rules

- Colour is solid ink `#0B0B0C` and white. **No gradients, shine or shadows**, per the UI skill's flat-colour rule.
- No blue, and no other accent colour behind the mark.
- Smallest size: 16 px for the mark, 80 px wide for the lockup.
- Clear space: at least one dot width (about 1/6 of the tile) on every side.
- Do not rotate, outline, stretch, recolour the dot, or set the wordmark in another typeface.
- The in-app mark is the same glyph (`jlogo()` in `backend/server/src/ui/index.html`) filled with the interface's `--on-accent` on an `--accent` tile, so it follows light and dark mode.
