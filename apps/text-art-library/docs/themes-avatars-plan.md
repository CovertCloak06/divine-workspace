# Personal themes and avatars — decisions so far

Owner request (2026-12-10): each person can pick their own look for Frostline, apart from
the stock WoS-style look, and pick their own avatar.

## Decided

| Question | Answer |
|---|---|
| When | **After all of Wave 4** (events, reminders, calculator, polls, gift codes, activity chart) |
| Avatars | **Built-in set first**: Frostline-drawn avatars (original icons and text-art faces, with a colour and a frame). No uploads, nothing to moderate. Photo upload can come later. No game art. |
| Sync | **Synced for signed-in members**: a member's theme and avatar are saved to their chat account and follow them to every device. Visitors (no account) keep a per-device theme. |
| How much each person can change | **Option A plus text size** (owner, 2026-12-11) — see below |

## Themes: option A plus text size

- A "My look" screen in ☰ with about 6–8 ready-made looks: Frostline (today's WoS style,
  the default), Frostfire, Aurora, Monochrome, plus new ones (e.g. Midnight, Light, and an
  extra-readable high-contrast look).
- Two colour pickers: **Accent** (buttons, top bar) and **Background**.
- Text colour is chosen automatically so it stays readable; a pick that would make text
  hard to read is nudged to the nearest readable colour.
- **Text size**: smaller / normal / larger.
- Live preview, and "Reset to Frostline default" always works.
- Not now (option C, can be added later under "More options"): separate card / title bar /
  search bar / bubble colours, card roundness, button thickness.

## What exists today (starting point)

- `index.html` already has a theme engine used by the editor to set the site-wide look
  (`window.FROSTLINE_TWEAKS`): 4 moods (arctic = the stock WoS look, frostfire, aurora,
  monochrome), accent colour, page and card colours, title/search bar colours, card
  roundness and button "chunkiness". A personal theme would reuse it, layered on top of
  the site default.
- Many colours are still written straight into the stylesheets (about 590 in `style.css`,
  170 in `chat/chat.css`, 30 in `tools/tools.css`). Those parts would not follow a theme
  until they are moved onto the shared colour settings — a one-time clean-up needed for
  either option.
- Chat avatars today: the first letter of the name on a colour picked from the username
  (`chat/chat-dom.js` `avatar()`).

## Update 2026-12-16: full themes, not colour presets

- The owner wants **entire new themes**, not recolours of today's look: "no more boxes that look like windows".
  Today's ice look stays as one choice, and stays the default.
- Mockups of 6 directions: https://claude.ai/artifact/3DLyuuH5YH6PXb7nWBDsGW
- **Picked: Arcade Neon, Terminal, Furnace and Viking** (Viking added by the owner on 2026-12-16). The owner wants them as lively as the ice look, which uses
  real-looking pictures (ice frames, buttons, title, backdrop), not just code.
- **Agreed way to make them:**
  - Pictures for anything that should look real. Meshy (Nano Banana models) makes them, Hugging Face cuts
    them out and sharpens them, and they're sliced into stretchable corner and edge pieces so frames fit any box.
  - Movement in code: embers and sparks, neon flicker, scan lines and cursor.
  - One theme at a time, checked on the owner's S24 from a preview.
  - Budget: about 50–100 Meshy credits per theme.
- **Status:** the owner said "Start with Viking" (2026-12-16). Viking is being built first; Furnace, Arcade
  and Terminal follow, one at a time.
- PR #68 ("My look", colour presets) stays a draft. Its colour clean-up is the base for full themes.
- **Owner idea, 2026-12-16: a Viking theme.** Many players name their characters after Ragnar Lothbrok. A mockup
  (board 7) was added to the canvas. Keep it generic Norse (carved wood, iron, runes, a longship and a fjord) with
  no TV-show names or logos. The real version would use pictures (wood, iron, a longship backdrop) and a flickering
  hearth glow.

### Viking — built 2026-12-16 (on PR #68, not live)

- **No ice, no snow.** The owner: "even though they are associated with ice a lot I'd like not to focus on that
  aspect of their culture." A first try at a snowy fjord backdrop was dropped for that reason. Viking shows the
  rest of the culture: the great hall and its hearth fire, carved oak, runes, iron, gold, shields.
- **Pictures** (`assets/viking/`, made with Meshy nano-banana-pro, 36 credits, cut out automatically):
  `viking-card.webp` (carved-oak card frame, iron corners, leather inside; 9-slice 152 fill),
  `viking-bar.webp` (rune-carved plank with iron bands and wolf heads; slice 86 134 67 135 fill),
  `viking-btn.webp` (oak plate in an iron rim with a fire-lit edge), `viking-title.webp` (hammered-gold FROSTLINE).
- **In code** (`themes/viking.css`): a firelit room (warm light and plank walls), the hearth glow breathing,
  18 sparks rising and drifting (transform and opacity only; off with reduced motion), a round red-and-gold shield
  emblem with an iron boss in place of the snowflake (still the editor's hidden key), gold arrowheads for the tab
  arrows. Snowfall, chimney smoke and the snow drift are hidden.
- **How it switches on:** `viking` is a ready-made look in ☰ › My look, marked "Full theme". Its `theme: 'viking'`
  sets `html[data-theme="viking"]` before the first paint; every rule in `themes/viking.css` sits under it, so
  the ice look is untouched (screens compared pixel by pixel) and the Viking pictures are only fetched when picked.
  Colours (walnut panels, gold accent, readable text) come from the look engine like any other look.
- **Still to do:** a painted great-hall backdrop (a firelit mead hall with a central hearth, shields and carved
  pillars, no snow) to replace the warm light in code. It is made with ElevenLabs and waits for the owner's OK on
  that generation.
