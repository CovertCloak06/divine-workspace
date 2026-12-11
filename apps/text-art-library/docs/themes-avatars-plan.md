# Personal themes and avatars — decisions so far

Owner request (2026-12-10): each person can pick their own look for Frostline, apart from
the stock WoS-style look, and pick their own avatar.

## Decided

| Question | Answer |
|---|---|
| When | **After all of Wave 4** (events, reminders, calculator, polls, gift codes, activity chart) |
| Avatars | **Built-in set first**: Frostline-drawn avatars (original icons and text-art faces, with a colour and a frame). No uploads, nothing to moderate. Photo upload can come later. No game art. |
| Sync | **Synced for signed-in members**: a member's theme and avatar are saved to their chat account and follow them to every device. Visitors (no account) keep a per-device theme. |

## Open

- **How much each person can change**: A (ready-made themes + own accent and background
  colour) or C (A plus every colour, card roundness, button thickness and text size).
  Explained to the owner on 2026-12-11; waiting for the pick.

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
