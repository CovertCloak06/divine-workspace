# Frostline — Text Art Library

Curated text art for one Whiteout Survival alliance. Tap, copy, paste into chat.

## Local preview

This app runs **in this preview** without any backend — it falls back to `localStorage` when neither Netlify Functions nor Cloudflare Pages Functions are reachable. The dev fallback password is `0022`.

To open the live preview, just view `index.html`.

## Deploy options

The client auto-detects whichever backend is live: it probes `/.netlify/functions/get-art` first, falls back to `/api/get-art` (Cloudflare Pages Functions). So either deploy path works without code changes.

### A. Cloudflare Pages + Workers + KV (recommended — generous free tier)

1. **Install Wrangler** locally if you don't have it: `npm i -g wrangler`
2. **Authenticate**: `npx wrangler login`
3. **Create the KV namespace** (one-time):
   ```sh
   npx wrangler kv namespace create FROSTLINE_KV
   ```
   Note the `id` it prints, paste it into `wrangler.toml` under `[[kv_namespaces]]`.
4. **Create the Pages project** (one-time, via dashboard or CLI):
   ```sh
   npx wrangler pages project create frostline-art --production-branch main
   ```
5. **Set the editor password** in the Cloudflare dashboard:
   *Pages → frostline-art → Settings → Environment variables → Production*
   - `EDITOR_PASSWORD` = your chosen password
   *Then bind the KV namespace*:
   - Settings → Functions → KV namespace bindings → Variable name `FROSTLINE_KV` → select the namespace
6. **Deploy**:
   ```sh
   cd apps/text-art-library
   npx wrangler pages deploy . --project-name=frostline-art
   ```

### B. Netlify Functions + Blobs

1. **Install function dependencies** once:
   ```sh
   cd apps/text-art-library
   npm install
   ```
2. **Set the editor password** in the Netlify dashboard:
   *Site config → Environment variables → Functions scope*
   - `EDITOR_PASSWORD` = your chosen password
3. **Deploy from the CLI**:
   ```sh
   npx netlify-cli@latest deploy --prod --dir . --functions ./netlify/functions --no-build
   ```

## Bug feedback pipeline

There's an in-app feedback form in the Settings drawer (Send Feedback section) that anyone using the site can submit. Each submission flows through `netlify/functions/submit-bug.js`, which does four things in order — all of them optional and skipped silently if their env var is missing:

1. **AI triage** via Anthropic's API (model `claude-haiku-4-5`). Reads the report, returns severity / area / summary / likely-cause / suggested-fix area as JSON. Costs pennies per report.
2. **GitHub Issue** created in `CovertCloak06/divine-workspace` with the triage analysis pre-filled in the body, labeled `bug` + `triage:<sev>`.
3. **Discord push** to your phone via the Discord mobile app (a webhook URL = a push notification).
4. **Storage** in Netlify Blobs (`frostline-feedback` store) under `bug/<id>.json` for the full report + everything that happened.

To enable any of the four, add these env vars in *Netlify Site config → Environment variables*:

| Variable | What it enables | Where to get it |
|---|---|---|
| `ANTHROPIC_API_KEY` | AI triage on every report | https://console.anthropic.com/ |
| `DISCORD_WEBHOOK_URL` | Push notifications to your phone | Discord server → Server Settings → Integrations → Webhooks |
| `GITHUB_TOKEN` | Tracking issue creation | https://github.com/settings/tokens (classic, `repo` scope) |
| `GITHUB_REPO` | Target repo for issues | Just `CovertCloak06/divine-workspace` |

(`.env.example` also lists these — add them to your local `.env` for `netlify dev`.)

### Auto-fix loop (optional but slick)

If `GITHUB_TOKEN` is set, every bug report becomes a tracking Issue. From there, you can add the `auto-fix` label to any issue and a GitHub Action (`.github/workflows/claude-auto-fix.yml`) spawns a Claude Code session that reads the issue, makes a surgical fix, and opens a draft PR.

To enable the auto-fix loop:

1. Add `ANTHROPIC_API_KEY` to *GitHub repo → Settings → Secrets and variables → Actions* (same key as above).
2. Install the GitHub App referenced by the action (run `claude /install-github-app` once if you haven't, or follow the action's setup docs).
3. That's it. Add the `auto-fix` label to a triaged issue and watch the PR appear.

You stay in the loop: the PRs are draft, so nothing merges without you reviewing on your phone.

## File layout

```
apps/text-art-library/
├── index.html            # page structure
├── style.css             # main styles
├── art.js                # global const ART = [...] — bundled source of truth
├── app.js                # all client-side JS (auto-detects backend)
├── tweaks-panel.jsx      # Tweaks panel React shell + form controls
├── README.md
│
├── chat/                 # Frostline chat (browser side) — see "Chat" below
├── tools/                # ☰ Game tools (no account): Game time & events — see "Chat" below
├── vendor/               # pinned third-party files (Supabase browser library)
├── supabase/             # chat backend: migrations/ (database) + functions/ (Edge Function)
│
├── netlify.toml          # Netlify build config
├── package.json          # @netlify/blobs dependency
├── netlify/functions/    # Netlify Functions backend
│   ├── auth.js
│   ├── get-art.js
│   ├── save-art.js
│   ├── get-flags.js
│   └── save-flags.js
│
├── wrangler.toml         # Cloudflare Pages config
└── functions/api/        # Cloudflare Pages Functions backend (parallel)
    ├── auth.js
    ├── get-art.js
    ├── save-art.js
    ├── get-flags.js
    └── save-flags.js
```

You can ship with either or both backends in the folder — the client picks whichever responds.

## How the data layer works

- **`art.js`** is the bundled source of truth. Always committed.
- **Backend store** holds runtime state under these keys:
  - `art` — user-created pieces added through the editor
  - `deletedIds` — IDs of bundled pieces the editor removed
  - `flag/<id>` — per-piece flag note (one key per flagged piece)
  - Netlify uses Blobs, Cloudflare uses KV — same semantics.
- On load, the client merges: bundle → filter by deletedIds → overlay `wosVerified` from store → append user-created.
- When you've accumulated user-created pieces, the editor can hit **⬇ Download updated art.js**, commit that, then clear the store (or just leave it — still valid).

## Editor mode

- There is no lock button anywhere in the chrome.
- Tap the **snowflake icon** in the header **7 times within 3 seconds** to open the auth modal.
- Editor mode lasts until the tab is closed or refreshed.

## Tabs and categorising (wos120, wos121)

- The gallery starts with just the built-in **All** tab (it always shows every published piece).
  The editor builds the rest: **✎ edit** on the tab bar → type a name → **+ Add** → **Save tabs**.
- **Art is only ever in the tabs the editor puts it in** (wos121). Each piece has its own list, `tabs`,
  set only by the editor — tap **🏷 tabs** on a card (saves instantly) or the tab chips in the save sheet.
  Every piece starts in no tab. The old free-text labels (`tags`) are now only invisible *search words*
  and never put art in a tab; visitors cannot set tabs (`submit-art` never stores them) and an owner
  editing their own art keeps the tabs the editor chose.
- Cards and the picture view show the tabs a piece is in (not the old labels). Search matches the
  title, the search words and the tabs.
- Drafts never show in tabs — the picker says so and has a **Publish it** button.
- Renaming a tab keeps its art in it. Removing a tab takes its art out of it (so making a tab with that
  name again starts empty). Only the pieces involved are re-saved.
- The tab list lives at the blob key `config/theme-tags` as `{ "v": 2, "tags": [...] }` (`save-tags` writes it,
  `get-art` returns it as `themeTags`). A bare array there is the pre-wos120 list and is read as "erased".
- **Favorites** is its own button at the bottom of the search panel (thumbs-up + "Favorites"), not a tab; likes are per device (`frostline:liked-art`).
- Card footer (wos122): the Copy pill on top, centred; the thumbs-up in the bottom-left corner and the flag in the bottom-right corner. On phones the search bar takes the full width of the panel and the tabs are smaller.

## 18+ art — only where it's needed (wos135)

Frostline used to show a full-screen "Adults Only — 18+" birth-year check before anything painted
(wos93). Now **nothing is gated on load**: the game tools, chat (sign-in and every screen), alliance
join links (`#join=…`), event links (`#chat-events=…`), Send feedback and all-ages art open at once.
Only 18+ art stays behind the same birth-year check.

- **Each piece has its own marker, `adult`**, stored on the piece itself (`piece/<id>` in Blobs, and
  in `art.js` when exported):
  - `adult: false` — **All ages**. Only a curator (the unlocked editor) can set it.
  - `adult: true` — **18+**. Set by the curator, or by a submitter for their own art.
  - **no marker** — not sorted yet, which **counts as 18+**. Every piece from before wos135 and every
    new submission starts here (submissions go live unreviewed, so they never start All ages).
    Anything that is not exactly `true`/`false` also counts as 18+. **Nothing ships pre-marked** —
    the owner decides.
- **Who can change it, enforced on the server:** `save-art` (the curator's tools) needs the editor
  password, like every other curator edit. `submit-art` refuses `adult: false` from a submitter
  (403 "Only a curator can mark art All ages"), accepts `adult: true`, and refuses anything else
  that is not true/false (400). An owner's update **never writes `adult: false`**: it stores 18+
  when the request or the stored piece says 18+, and otherwise leaves the piece not sorted — so
  **any** owner edit, even a re-save with nothing changed, takes a curator's All ages away until the
  curator looks again. (Deciding from the stored copy was unsafe: Blobs reads are eventually
  consistent, so a stale read of an older All-ages copy could have brought All ages back.) The
  owner's own screen shows the same. The admin password can set either through `submit-art` too. (The Cloudflare `functions/api/` copy has no `submit-art`; its `save-art` is
  editor-only, so the same rule holds.)
- **A device that has not confirmed its age** sees only All-ages art, plus one quiet row above the
  gallery: **"🔞 18+ art is hidden — Show 18+ art"**. 18+ pieces are left out of every tab, search,
  Favorites, Drafts, the flagged view, the 🆕 New / 🔥 Popular rails and the chat's 🎨 art drawer
  (which has the same quiet row); every count (Favorites, Drafts, flagged, My art) is what its view
  can show. When nothing is left: *"All the art here is 18+ for now. Tap Show 18+ art to see it."*
  **The owner's own art always shows to them** — in My art, on their own (YOURS) cards and in the
  picture view — since its text is already on their device; nobody else sees it before confirming. The picture view — a remembered picture, the chat's
  "Open in gallery", the admin "View art" — shows a cover instead: **"🔞 This piece is 18+ — Show
  18+ art"**, with no title, art, size, Copy or Send. Copy refuses (it opens the check). In chat, a
  shared art card (messages, your own unsent ones, 📌 pins and 📣 announcements) is drawn as
  **"🔞 18+ art — tap to confirm your age"** unless it is *exactly* an All-ages piece as the gallery
  has it now: its id is marked All ages **and** its text (normalised like the app saves art: NFC,
  spaces → NBSP, no trailing blank rows) and its title match that piece's current art and title
  (`FrostlineHost.isAllAgesArt`). The chat server stores whatever text and title a member sent with
  an id, and a message keeps the copy it was sent with — so a forged card (an All-ages id with other
  text) or an old one (the piece has changed since) stays covered; the 🎨 art drawer sends the piece
  as it is, so ordinary cards show. Art the gallery does not know counts as 18+; cards drawn before
  the library arrived are drawn again when it does. While covered, the art text, its title and its
  Copy button are not put on the page, and the message menu offers "Show 18+ art" instead of "Copy
  for WoS". One-line previews never name covered art either: the top bar (📣/📌), the reply bar,
  quotes, the message menu and the admin's Reports say **"🎨 Art"** (a quote of art that is not
  loaded says "🎨 Art" until this device confirms). Editor analytics show **"🔞 18+ art"** with a
  plain thumbnail in "Most-copied" and hide the drill-down preview too.
- **The check** is the same card as before (`#content-gate`), rewritten: *"Some art here is for adults
  only. To see it, enter your birth year — you must be 18 or older…"*. A self-declared birth year:
  the **boundary year is refused** (someone born in this year − 18 may still be 17), and so is
  anything that is not a 4-digit year up to this year (the year box has `autocomplete="off"`).
  **"Not now"** (or Esc) only closes it and keeps 18+ hidden — nobody is sent away from the site any
  more; a refused year shows "You must be 18 or older to see 18+ art." (focus stays in the check) and
  then it closes by itself. After confirming, focus goes back to what opened the check if it is
  still there, else into the window it was in (chat, the picture view), else the gallery. Confirming
  is remembered **per device** under the same key as before, **`localStorage['frostline:age18']`**,
  so anyone who confirmed under wos93 is not asked again. Only if the browser refuses to store it
  does the page remember it until it is closed; whenever the key is removed (☰ › Hide in another
  tab, or site data cleared) every open tab covers 18+ art again. While it is open the rest of the
  page is out of reach (`inert`), even over chat.
- **☰ › Art › "Hide 18+ art on this device"** removes the confirmation (18+ art goes at once, also in
  chat and in other open tabs). Before confirming, the same row reads **"Show 18+ art"**.
- **Curator tools** (unlocked editor only; the curator confirms their age like everyone else):
  - an **All ages / 18+** chip on every card, next to 🏷 tabs — one tap switches and saves at once
    (green = All ages, red = 18+, dashed = not sorted yet);
  - **"Who can see it"** in the save sheet: All ages / 18+ (new art starts not sorted). Visitors
    get "🔞 Mark it 18+" instead, and a plain note: *"Your art goes live at once. People who haven't
    confirmed they're 18+ won't see it until the site owner has looked at it."* (the toast after
    publishing says *"Your art is live. …"*);
  - **☰ › Editor tools › Sort art for all ages** (with a count of what is left): one piece at a
    time, big **All ages / 🔞 18+ / Skip** buttons and **"12 left · 3 skipped"**. Published art
    first, drafts last; skipped pieces stay 18+ and come round again ("Go through the skipped ones").
    Taps in the ~400 ms after a decision are ignored (a double tap never decides the next piece);
    **↩ Undo last** puts the previous piece back as it was (saved the same way) and shows it again;
    a refused save puts that piece back with a toast but never moves the screen; focus stays inside
    the screen and goes back where it was when it closes.
  - **⬇ Download Art (.js)** keeps the markers.
- **Honest limits.** This is a self-declared birth year, exactly like before — not age
  verification. 18+ pieces are still in the public data the site loads: `get-art` returns every
  piece (with its marker) to anyone, and `art.js` bundles the seed art; hiding them is done by the
  app. `get-art` reads every piece record itself, so it *could* easily leave 18+ pieces out unless
  asked with a flag (e.g. `?adult=1` after the check) — not built in wos135: anyone can still add the
  flag and `art.js` stays public, so it would only make casual downloads smaller, at the cost of a
  second fetch after confirming and an offline cache split in two. Also:
  - **Chat messages carry the art text in the API response.** `get_messages`, pins and
    announcements return `art_text` and `art_title` to every member of the chat; only the screen
    covers them. (Fixing that needs a database change, which wos135 does not make.)
  - **`backups/` is published with the site and includes 18+ art.** `netlify.toml` publishes the
    whole folder (`publish = "."`), so `backups/library-latest.json` and the monthly snapshots
    (written by `.github/workflows/frostline-backup.yml`) can be downloaded by anyone who knows the
    path — every piece, 18+ included. The site does not need them (they are for restoring Blobs), so
    excluding them from the published site is recommended. **Not changed in wos135** (deploy config);
    the proposed change for `netlify.toml` is:

    ```toml
    # Library snapshots are for the GitHub backup job only — never serve them.
    [[redirects]]
      from = "/backups/*"
      to = "/404.html"
      status = 404
      force = true
    ```

    (`force = true` makes the rule win even though the files exist.) The snapshots are also in the
    git repository, so they are only private if the repository is.
- **Going live:** deploy the files (no database or Blobs change, nothing to migrate). Until the
  curator sorts the art, a visitor who has not confirmed sees **no art** — just the quiet row (and
  "All the art here is 18+ for now. Tap Show 18+ art to see it."); everyone who confirmed before
  sees everything as today. **Sort before go-live:** `save-art`, `submit-art`, `get-art` and the
  editor password all use `getStore('frostline')` — a **site-wide** Blobs store, not a deploy-scoped
  one (`getDeployStore`) — so the deploy preview reads and writes the same art as the live site. The
  owner can open the deploy preview, unlock the editor (same password: `auth/password` is in the
  same store) and run ☰ › Editor tools › **Sort art for all ages** before publishing. That is
  harmless for the live site: the live (old) app ignores `adult` (everything is behind its old
  full-site gate). What the live (old) functions do with the marker meanwhile:
  - **live `save-art` keeps it.** It stores the piece exactly as the app sends it, and every old
    curator path (edit, 🏷 tabs, tab rename, ✓ verified, drafts) sends `{ ...piece, … }` — the
    stored piece with the change — so the marker rides along. One caveat: a curator tab of the old
    app that was opened *before* the sorting holds the older copy, and saving from it writes that
    copy (without the marker) back; reload old tabs after sorting.
  - **live `submit-art` drops it.** Its update stores a fixed shape (`id, title, tags, width, height,
    art, wosVerified` + `tabs`), so an owner who edits their piece on the live site before go-live
    loses its marker — the piece goes back to **not sorted** (18+). That only ever hides art, never
    shows it, and the new `submit-art` does the same for All ages anyway. Pieces created on the live
    site in that window start not sorted, as they would after go-live.
- Tests: `tests/gallery/age.test.mjs`.

## Chat (wos123 → wos134)

Invite-only messaging inside the gallery: friends, one-to-one chats, group chats, and sending a
gallery piece to a friend ("💬 Send to a friend" in the picture view). **Chat** is the first item in
the menu (☰), for everyone; the ☰ button shows a red count for unread messages and friend requests
(and so does Chat inside the menu).

**The menu (☰) is a hub (wos127).** From the top:
- **Chat card** — says who you are: *Invite-only · for alliances and friends* (visitor), *Signed in on
  this device* (while chat is still loading), *Signed in as NAME*, or *Waiting for your R5/R4 to let
  you in*. Tapping it opens chat as before.
- **Chat rows** under it, each opening its chat screen directly (Back goes to Chats): your alliance
  (up to 2; tag chip + red count for you), **Requests & join link** for its R5/R4 (red count of people
  waiting), **🎁 N codes to redeem** (wos133: a quiet grey row with a grey count, "9+" from 9; only when a
  gift code is waiting for you — it opens the Gift codes sheet), **New chat**, **Friends** (red count of friend requests), **I have a code** (visitors; and
  members not yet in an alliance — paste an alliance join link), **Chat account** (name, password,
  sign out) and **Chat admin** (chat admins only).
- **Art** — Favorites (grey count), Submit art, My art, Drafts (gallery editor), Share Frostline
  (copies the site link), and (wos135) Show 18+ art / Hide 18+ art on this device. None of these
  ever needs a sign-in.
- **Send Feedback**, then **Editor tools** (gallery editor only): Sort art for all ages (wos135),
  Bug Inbox, Analytics, Character Palette, Site Text, Change Password.

How it works: `chat/boot.js` (the only chat file visitors download) is the single writer of
`<html data-chat="visitor|saved|waiting|member">` and of the chat rows. At page load it only knows
whether this device has a saved chat login; after that it follows the `frostline:chat-state` event
that `chat-ui.js` sends (only when something changed) once it has loaded. Rows call
`FrostlineChat.openTo(screen, id)`. Alliance rows appear only when the chats list really carries the
alliance fields. Red counts always mean "new for you" in chat; gallery counts are grey.

- **Backend:** a free Supabase project, `frostline-chat` (ref `rqfmlniwobkvlenrqfjr`). Postgres holds
  the data, Supabase Auth the logins, Realtime pushes new messages live.
- **Accounts:** username + password only. A username signs in as `<username>@frostline.invalid`
  behind the scenes (no email is ever sent). Joining needs a one-time **invite code** from an admin.
  The **first account ever created is the admin**; admins can make other members admins.
- **Database** (`supabase/migrations/20261209000000_chat.sql`): every table has Row Level Security;
  browsers can only *read* through those rules and change things only through database functions that
  check everything themselves (friends only, members only, owners manage groups, admins only, rate
  limits). A trigger on `auth.users` refuses any new account without a valid unused invite, however
  it was created.
- **Edge Function** `chat-account` (`supabase/functions/chat-account/`): sign-up with an invite, and the
  admin actions that need the server key (reset a member's password — they get signed out —
  and remove a member). Deployed with JWT verification off; it checks callers itself.
- **Browser code** (`chat/`): `boot.js` (loads with the page: the menu's Chat button, the lazy loader),
  `chat-api.js` (data layer; holds the project URL and the *publishable* key, which is meant to be
  public), `chat-ui.js` (panel, navigation, sign-in/join, chats list, live updates + polling fallback,
  unread badge, phone Back button), `chat-convo.js` (a conversation, chat info, adding people),
  `chat-people.js` (friends, new chat/group, settings, admin, sending art), `chat-dom.js`, `chat.css`.
  The Supabase library (`vendor/supabase-js-2.119.2.min.js`, see `vendor/README.md`) and the chat
  screens download only when someone opens chat — or quietly for a member already signed in on that
  device, for the badge. Everything a member typed is put on the page as text, never as HTML.
- **Rules worth knowing:**
  - The very first invite code was made directly in the database (there is no admin yet to make
    one); the person who uses it becomes the admin. After that, admins make invites in the app.
  - "Sign out of chat" signs out *this device* only. An admin password reset signs that member out
    everywhere (checked on the live project).
  - Members can't see who is an admin. There is always at least one admin, and an admin can't reset
    the password of — or remove — another admin until that admin's rights are removed.
  - Limits: 30 messages a minute and 300,000 characters an hour per member; 30 friend requests
    (or username look-ups) and 20 new groups an hour; 20 reports an hour; 50 unused invites at a time;
    10 announcements a day per owner/leader (R5/R4), counted across all their groups (taking one
    back is free); 10 "Who can write" changes an hour.
  - A report keeps a copy of the reported message, so deleting it afterwards doesn't hide it from admins.
  - Someone added to a group can read the group's earlier messages.
- **Database updates:** `supabase/migrations/20261209000000_chat.sql` (the chat),
  `20261209010000_chat_hardening.sql` (the review fixes: limits that can't be dodged, report copies,
  strong random invite codes, admin flag hidden, one-time admin bootstrap, a capped live-update feed)
  `20261209020000_chat_foundations.sql` (Wave 0, below), `20261209030000_chat_wave1.sql` (Wave 1
  and the Wave 0 review fixes, below), `20261210000000_chat_ranks.sql` (Wave 2 step 1: owner/leader/
  member ranks and the group log), `20261210010000_chat_wave1_fixes.sql` (the Wave 1 review fixes),
  `20261210020000_chat_alliances.sql` (Wave 2 step 2: alliances, join links, waiting accounts,
  approvals), `20261210030000_chat_alliance_fixes.sql` (the step 2 review fixes) and
  `20261211000000_chat_announcements.sql` (Wave 2 step 3: announcements, below),
  `20261213000000_chat_events.sql` (Wave 4 step 1: events), `20261214000000_chat_reminders.sql`
  (Wave 4 step 2: phone reminders), `20261214100000_chat_push_keys.sql` (the reminder keys kept in the
  database) — then deploy the `chat-push` Edge Function, below — `20261215000000_chat_polls.sql` (Wave 4
  step 4: polls and time votes), `20261216000000_chat_gift_codes.sql` (Wave 4 step 5: gift codes) and
  `20261217000000_chat_activity.sql` (Wave 4 step 6: the leaders' "When members read the alliance chat" chart). Apply
  them in order
  (Supabase dashboard → SQL, or the CLI), each file as ONE request (the dashboard runs it as one
  transaction), **always before** deploying the browser code that needs them (the old browser code
  keeps working on the new database; the new code does not work on the old one). Then redeploy
  `chat-account` if its files changed.
- **Wave 0 foundations** (`20261209020000_chat_foundations.sql`):
  - Every message has a *change number* (`seq`) that is renewed whenever it changes. Phones catch
    up with "everything after change N" (`get_message_changes`) instead of re-downloading pages.
  - Live updates carry only a tiny per-chat signal (`chat_signals`: chat + latest change number),
    never whole messages (art can be 20 KB); the phone then fetches just what changed.
  - Groundwork for alliances: members can be owner (R5), leader (R4) or member; a leaving owner
    hands over to a leader first; groups hold up to 200 people (`chat_group_cap()`).
  - Invite codes can be for several people (`max_uses`, shown as "used 3 of 25") and can drop the
    new member straight into a group (`group_id`; group owners/leaders only, wired up in Wave 2).
  - Members can no longer see when other members last read a chat.
  - Daily keep-awake: `netlify/functions/chat-keepalive.js`, scheduled `@daily` in `netlify.toml`,
    calls the public `keepalive()` function (it only stamps the time, at most once an hour). It runs
    on the live site only.
  - Admin → **Room**: storage and live-update use against the free plan's limits, in plain words.
- **Wave 1** (wos124, `20261209030000_chat_wave1.sql`; design notes in `docs/`):
  - Tap (or long-press) a message: six reactions, Reply, Copy for WoS, Copy text, Pin, See who reacted,
    Delete / Report. Swipe a message right to reply. Replies quote what they answer (tap to jump there).
  - `@username` mentions (suggested while typing in groups). Pins: either person in a one-to-one chat,
    the owner/leaders in groups, 20 per chat; pinned art is the group's "art kit".
  - 🎨 in the message box: send gallery art (Favorites, Recent, All, the gallery's tabs, search). Art is
    drawn like the WoS chat bubble; Copy for WoS uses game-safe spaces.
  - Outbox: a message shows at once and waits through bad signal; each has its own id (`client_id`),
    so a re-send never arrives twice. Drafts per chat. Both survive closing the app and are wiped from
    the phone on a deliberate sign-out (`chat/chat-store.js`).
  - Opens at your first unread message ("New messages" line); "3 new ↓" pill when scrolled up.
  - Calm badge: the ☰ count is only what is meant for you — one-to-one messages, @mentions of you,
    replies to you (and friend requests). Group chatter alone is a quiet dot on Chat inside the menu.
  - Review fixes: change numbers are handed out under a per-chat lock held until commit (so they
    become visible in order); removing an account no longer renumbers its old messages; group codes
    stop working when their maker no longer leads the group or is no longer an admin; deleting a group
    cancels its codes; demoting an admin cancels their unused codes; the live connection is let go
    after 2 minutes in the background (the free plan allows 200 at once).
- **Wave 2** (alliances; the design and build order are in `docs/chat-wave2.md`): ranks — owner/R5,
  leader/R4, member — and the group log (wos125), alliance join links with R5/R4 letting each person
  in (wos126, review fixes in wos128).
- **Wave 2, step 3 — Announcements** (wos129, `20261211000000_chat_announcements.sql`; the screens
  are in `chat/chat-board.js`):
  - **Who can write.** On a group's info page (ⓘ) the owner (the R5 in an alliance) picks *Everyone*
    or *Only the owner and leaders* (*Only R5/R4* in an alliance). In a leaders-only group the members
    have no message box and no Reply; a calm blue note says why, and they can still read, react and
    report a message to the admins. Everything the owner and leaders write there is an announcement
    by itself. Switching never changes earlier messages, and each switch goes in the group log.
    Everyone else sees one line on the info page: "Who can write: …".
  - **📣 Announce.** In any group, the owner and leaders can announce any message from its menu (after
    a confirm), much like pinning it. Up to 10 a day each; **Undo announcement** is free. A leader (R4)
    takes back only their own announcements (or one whose announcer has left the group or lost their
    rank); the owner (R5) can take back anyone's. One-to-one chats have no announcements.
  - **The card.** An announcement is drawn as a gold-framed 📣 card ("📣 Announcement", or "📣
    Announced by NAME" when someone other than the sender announced it; no heading in leaders-only
    groups, where every leader message is one). **📋 Copy for WoS** copies its text exactly as written
    (normal spaces, no extra heading), ready to paste into the game's chat; a card that also has art
    says **📋 Copy text** for the words, and the art keeps its own Copy for WoS.
  - **For you.** A new announcement counts "for you" until you open the chat — once, even if it also
    mentions you: the red count on ☰, a 📣1 chip on the chats list, and "📣 New announcement" on the
    alliance's row in the menu. Messages you wrote or announced yourself, and those from people you
    blocked, never do. One that arrives while you are looking at the chat counts as read at once.
    Only opening the chat counts as reading it — sending a message (sharing art from the gallery,
    or a message waiting in the outbox) does not, so it never hides a new announcement or puts you
    in "Seen by". Closing chat and opening it again starts a new visit for the top bar.
  - **One top bar.** At the top of a chat: the newest announcement you had not seen when you opened
    it (it stays for the visit until you tap it), else the latest pin, else a quiet "📣 Announcements ·
    See all". Tapping it opens one sheet with two tabs, 📣 Announcements (the latest 30) and 📌 Pinned,
    with Copy for WoS, Show in chat, and — for the owner and leaders — Seen by and (where the rule
    above allows it) Undo. Opening a chat costs one extra request only when a new announcement is
    waiting.
  - **Seen by** (owner and leaders only). **👁 Seen by…** on an announcement shows "Seen by 12 of 30"
    and two lists of names: who has opened the chat since it was announced, and who has not yet. Never
    times. "Seen" means "opened the chat", not "read it" (the sheet says so). The sender, the announcer
    and anyone who joined later are not counted. It is worked out when asked (a snapshot that never
    updates by itself), so nobody can watch the count change. Members never see it.
- **Wave 4, step 1 — Alliance events and ☰ Game tools** (wos130, `20261213000000_chat_events.sql`; research in
  `docs/chat-wave4-research.md`; screens in `chat/chat-events.js` and `chat/chat-event-edit.js`):
  - **Events.** The owner and leaders (R5/R4 in an alliance; also in ordinary groups) add, change and
    remove a group's events: Bear Trap 1/2, Crazy Joe, Foundry, Canyon Clash, Mercenary, Other. The editor
    asks "When is the next one?" (a UTC day and a time in 5-minute steps, with your own time live under it);
    the repeat, how long it lasts and a note are optional. Joe and Canyon have **no repeat chosen for the
    leader** ("Check in your game calendar"; the game's own rule is disputed). Each event is one *cycle*
    (first start + repeat + "and again N later" + length), counted in plain seconds, so a clock change never
    moves a game time. Every time is shown as "19:00 UTC · 20:00 your time (Thu)": UTC is always 24-hour,
    your time follows the phone's own 12/24-hour setting. Limits: 20 events per group, 30 changes an hour
    per person, 60 a day per group. No live signals, no push (reminders come in step 2).
  - **On each event:** 📋 Copy for WoS (a plain line to paste in the game chat) and 📅 Add to calendar (a
    `.ics` file; alarm chips 60/30/10, 10 ticked; "again" times are extra calendar events; calendar copies
    never follow later changes). The group info page (ⓘ) has a "📅 Events" part with the next one; it hides
    itself on a database without the update.
  - **☰ → Game tools → 🕒 Game time & events** (`tools/`, works for everyone with no sign-in and loads no chat
    or Supabase code): game time (UTC), your time and zone, countdowns to the daily reset and the new game week
    (Monday 00:00 UTC), and a UTC ↔ my time converter. Members also see their groups' events, the next one on
    top; a row opens the chat Events screen and Back (the "‹ Game time" link, or the phone's Back) returns to
    the tool. The tool's code loads on the first tap (`tools/tools-boot.js` is the only part that loads with
    the gallery). Tests: `tools.test.mjs`, `events.test.mjs`, `wos-time.test.mjs`.
  - **☰ → Game tools → 🧮 Speedup calculator** (Wave 4 step 3, ships with wos131; no account, no database):
    a Training tab (batch time, troops per batch, troops wanted, Training + General speedups as steppers →
    still to wait, troops your speedups can finish, items left over, a suggested item mix and any waste, and an
    approximate "what if I add a buff") and a Speedups tab (Building / Research / Training / Healing, time left →
    left after speedups, or "Enough — X wasted"). The last numbers are kept on the phone. Maths in
    `tools/calc.js` (pure functions), screen in `tools/speedup-calc.js` + `.css`. Tests: `calc.test.mjs`,
    `speedup-calc.test.mjs`.
- **Wave 4, step 2 — Phone reminders** (wos131, `20261214000000_chat_reminders.sql` and
  `20261214100000_chat_push_keys.sql` + the Edge Function
  `supabase/functions/chat-push`; screens in `chat/chat-reminders.js`, browser plumbing in `chat/chat-push.js`,
  the notifications themselves in `sw.js`):
  - **Per phone, opt-in.** Chat account → *Phone reminders* → "🔔 Turn on reminders on this phone" (the browser
    asks only after that tap), "Send me a test" (5 an hour), "Turn off on this phone", and *Quiet hours (my time)*
    (reminders still come, without a sound). The Events screen shows "🔕 Reminders are off on this phone — 🔔 Turn
    on" until this phone is on. In an iPhone Safari tab the button is replaced by "Share → Add to Home Screen, then
    open Frostline from its icon" (Web Push needs the Home Screen app, iOS 16.4+). Up to 5 phones per person: a 6th
    turns off the one used least recently, and says so.
  - **Per event, per person:** "Remind me" chips on each event card — 60 / 30 / 10 min and *When it starts* (0; the
    owner has not confirmed that one yet: it is the single `0` in `REMIND_MINUTES` in `tools/wos-time.js`, and the
    database accepts it either way). Nothing is ticked for you. "📅 Add to calendar" starts with your own picks.
  - **How it is sent:** pg_cron runs `push_tick()` every minute → it queues what is due (once per phone, only for
    current members, at most 40 reminder pushes an hour per person — the rest are kept as "dropped" and shown as
    skipped in Admin → Room; a phone signed up after a reminder was queued still gets it before the start) → only
    then pg_net wakes `chat-push` → which claims a batch (`push_claim`, leased 90 s, each row with a lease number),
    sends Web Push (web-push 3.6.7 encrypts; one signed VAPID token per push service, reused 6 h), and reports back
    (`push_settle`, tried 3 times; only under the same lease: 404/410 removes the phone, 429/5xx/no answer — and a
    signing or encrypting hiccup — try again after Retry-After or 1/2/4/8 min; a phone refused 3 times in a row that
    never got a reminder is removed). A wrong wake-up token is refused without any database write; `chat-push`
    remembers the right one (its hash) for 5 minutes and counts wrong ones in batches (Admin → Room).
    **The VAPID keys live in the database** (`push_vapid_keys`: row level security on, no member rights, read and
    written only by `push_vapid_get` / `push_vapid_init`, server key only). There are no key secrets: the first time
    a key version is needed, `chat-push` makes a pair itself (WebCrypto, P-256), stores it, and everyone uses the pair
    stored first; a pair that fails a sign-and-verify check is never used. Every message is signed with the key
    version its phone signed up with (`push_claim` says which). The phone writes the words itself from checked fields ("Bear Trap 1 · 19:00 UTC ·
    20:00 your time" / "in 28 min"); a tap opens that group's Events (`#chat-events=…`, also read on page load).
    Leaving, removal and bans drop that person's reminders for the group. Push addresses must be on one allow-list
    (`chat_push_endpoint_ok`: Google FCM, Mozilla, Apple, Windows; Samsung Internet's host is still to be checked on
    a real Galaxy phone). A daily job (`push_prune`) clears old queue rows, dead phones, rate-limit rows older than 2
    days and old cron history. Admin → Room shows "Phone reminders" numbers.
  - **The version self-heal** in `index.html` no longer unregisters a service worker that holds a reminder
    subscription (it is only updated), and every signed-in open quietly re-checks this phone (re-subscribes when the
    browser dropped or renewed it, or the keys changed — it asks `chat-push` for the key fresh each time); signing out
    (every path goes through `ChatApi.signOut`) removes this phone, and so does a login that Supabase ends by itself
    (only on the phone), or finding nobody signed in where reminders were on. If the old build is still running after
    the self-heal's gentle reload, a second try drops every service worker anyway (reminders sign up again by
    themselves), then it stops.
  - **Setting it up live** (in this order): pg_cron and pg_net (Database → Extensions, or let the migration create
    them); apply `20261214000000_chat_reminders.sql` (it schedules `frostline-push-tick` and `frostline-prune`, makes
    the database's own wake-up token in `chat_meta`, and takes the net and cron schemas away from anon/authenticated
    where it can), then `20261214100000_chat_push_keys.sql`; check, read-only, that
    `has_schema_privilege('authenticated', 'net', 'usage')`, `has_table_privilege('authenticated', 'net._http_response',
    'select')` and `has_table_privilege('authenticated', 'net.http_request_queue', 'select')` (and the same for `anon`)
    are all false — pg_net keeps request headers, the token among them, in those tables for a while; deploy
    `chat-push` with **verify_jwt = false** (no secrets to create; `VAPID_SUBJECT` is optional, the site address by
    default); then the browser code. Phones read the public key from `chat-push` (GET; cached 5 minutes, asked for
    fresh on every open; a 503 — the database out of reach — reads "Reminders are not ready yet" on the phone).
  - **Applying the migration again** makes a new wake-up token: a run that is in flight is then refused when it
    reports back (counted as a wrong token), and a warm `chat-push` keeps trusting the old token for up to 5
    minutes. Apply it while the queue is idle (`select count(*) from public.push_queue where status in ('queued',
    'sending')` is 0).
  - **New keys:** `update chat_meta set value = '2' where key = 'vapid_version'` — that is all. Never edit or delete
    rows in `push_vapid_keys` (a deleted row is remade under the same version, and phones signed up with the old pair
    would be refused): always move to a new version instead. `chat-push` makes the
    version 2 pair the next time it needs one (it reads the version again at least every 5 minutes, and at once when
    a phone on the new version comes up), the tick, the test button and the sender only use phones on the current
    version, and every phone signs up again by itself the next time Frostline opens. Tests: `reminders.test.mjs`,
    `tests/chat-functions/push.test.mjs`, and the two reminders blocks of `tests/chat-db/test.sql`.
- **Wave 4, step 4 — Polls and time votes** (wos132, `20261215000000_chat_polls.sql`; the card in
  `chat/chat-poll.js`, the editor in `chat/chat-poll-edit.js`):
  - **Who:** R5/R4 in an alliance, the owner and leaders in an ordinary group, tap **📊** next to 🎨 in the
    message box. Everyone in the group can vote (also members of a leaders-only chat, where a poll is an
    announcement like everything leaders write). A poll is one chat message: its text is "📊 " and the
    question, so the chats list, replies, the top bar and older apps show it as text.
  - **Two kinds:** *Vote for a time* — UTC times with your own time under each ("19:00 UTC · 20:00 your
    time"; "(next day)" when your day differs), quick chips 02/12/14/19/21 (tap again to take one out),
    "🏭 Foundry times" and "⚔️ Canyon Clash times", "+1 hour" to copy a time an hour later, and an optional
    day; and *Quick question* — 2 to 10 short answers. Voting rules in plain words: "Tick every time you can
    make" (the default for times), "Pick one" (the default for questions), "Choose the 2 best times" (two
    traps or two legions: each person picks up to 2, the 2 most-picked win); time votes also have "I can't
    make any". People tick, then **Vote**; they can change it (or take it back) until it closes.
  - **Closing:** in 1 hour / 1 day / 2 days (default) / when a leader closes it (**Close now**). "Closed" is
    worked out from the time, so a card closes by itself; the step 2 tick (`push_tick`, every minute) also
    stamps overdue polls closed and signals their card once.
  - **Results:** "6 of 12 voted", a bar and % per choice, ✅ on the winner(s) once closed, ties flagged
    ("It's a tie — R5/R4 decide."), and 📋 Copy for WoS ("Which time for Bear? → 19:00 UTC"). R5/R4 can tap
    **👥 Show names** to see who picked what (in `<bdi>`): the database sends names only to them. Counts are
    kept on the choices (a trigger keeps them right when someone votes, leaves, is removed or banned).
  - **Use this time** (R5/R4, a closed time vote): pick the time (the winner first) and an event — the event
    keeps its day and repeat and only its UTC time of day changes (through `save_event`: same checks, limits
    and group log; reminders follow) — or "＋ New event at 19:00 UTC", which opens the event editor with that
    time (and the voted weekday, if any); the leader picks the day. The poll then remembers the event.
  - **Live updates and cost:** a vote renumbers the poll's message at most once a minute per poll (votes
    inside that minute are sent by the tick); phones read the results again only for a newer change number,
    and at most once a minute per poll — except my own vote, Close now and Use this time (read at once, even
    right after a read already on its way) and the deadline passing (one read for the final counts). A
    closed poll already read is final until its message changes; opening a chat reads at most 3 cards at
    once. Leaving, removal and bans drop that person's votes, and the next tick renumbers the group's open
    cards ("X of Y voted" changed). Limits: 10 polls a day per person, 10 open polls per group, 60 vote
    changes an hour; a vote has at most 10 picks. A poll in a group you are not in answers "That poll is
    gone", like one that does not exist. On a database without the update, 📊 hides itself and poll messages
    show as their text. Tests: `polls.test.mjs` and the polls block of `tests/chat-db/test.sql`.
  - **Deleting a poll:** deleting the poll message deletes the poll and every vote, so your own poll can be
    deleted only while you could start one there (R5/R4; the owner and leaders) — after losing the rank or
    leaving, "Delete for everyone" is gone and the database says "Only R5/R4 can delete polls" (or "Only the
    group's owner or leaders can delete polls"). A leader can still delete a lower rank's poll, as any of
    their messages (with its group log line). Other messages are as before.
  - **Going live** (in this order): apply `20261215000000_chat_polls.sql` (one request); check, read-only, that
    members can call 74 functions and visitors 1; then deploy the browser code (wos132).
- **Wave 4, step 5 — Gift codes** (wos133, `20261216000000_chat_gift_codes.sql`; the card and the ☰ sheet in
  `chat/chat-gift.js`, the editor in `chat/chat-gift-edit.js`):
  - **Who:** any member of a group — alliances and ordinary groups — taps **🎁** next to 📊 in the message box,
    or **Share a gift code** in the menu of one of their own messages (the editor is then filled in with the
    code that message most likely carries: the first word that fits the code pattern and has both letters
    and digits, else the first all-capitals word of 5+ letters, else nothing — never a plain number like
    "2000" or an ordinary word like "code"). Not in one-to-one chats. In a leaders-only chat only the
    owner/R5 and leaders/R4 write, so only they share there (as an announcement).
    *Confirmed by the owner:* any member may share a code; the poster or R5/R4 (the owner and leaders of an
    ordinary group) may mark it ended; in leaders-only chats only R5/R4 can share. A poster who has since
    been demoted can still mark their own code ended (accepted as it is).
  - **The code:** 4 to 24 letters and numbers (`^[A-Za-z0-9]{4,24}$`), kept exactly as typed (white space
    around it is dropped). Optional: **Ends on** (a UTC day, today up to 60 days ahead; the code works until
    23:59 UTC that day, shown in UTC and your time) and a **note** of up to 140 characters (invisible and
    direction-changing characters taken out, as in polls). The chat message's text is "🎁 CODE — note", so
    the chats list and older apps show it as text.
  - **The card:** the code in a monospace pill, **📋 Copy code** (if the phone will not copy, it says so and
    tells you to long-press the code to copy it), **Open the official page**
    (`https://wos-giftcode.centurygame.com/`, confirmed by the owner as the official page; a new tab), how
    to redeem (Android: Avatar → Settings → Gift Code; iPhone: use the website with your Player ID), the note
    in `<bdi>`, the end date. **My own state:** *Not done yet*
    (grey) → **✓ Redeemed**, **✗ Didn't work** (then Expired / Not found / Limit reached / Already had it),
    or **Hide this code** (the card folds to one line with **Show**). Tapping the pressed button again
    takes it back. The poster and R5/R4 (the owner and leaders of an ordinary group) get **Mark as ended**.
    While a tap is saved the keyboard stays on the button you pressed (or the one that takes its place), and
    a card is only drawn again when something on it changes, so a selection or long-press on the code is
    not cut short by the once-a-minute update. The message menu of a gift card offers **Copy code** (just
    the code) instead of Copy text; deleting it asks "Delete this gift code for everyone? Everyone's ✓/✗
    marks go too." On a phone under 360px wide the round buttons of the message box shrink to 40px only
    when 🎨 📊 🎁 all show; 🎨 alone keeps its 44px.
  - **Advice on the card** (advice only — the code is never hidden or greyed out because of it): *New,
    nobody checked yet*; *✓ Worked for N*; *Some people say it did not work (N)* — only when 3 or more
    people said so after the last "Redeemed" ("Already had it" is not a failure); *Check the spelling* after 2
    or more "Not found" while nobody redeemed it; *Ended* (marked ended, or its end day is over); *May have
    expired* after 14 days.
  - **☰ "🎁 N codes to redeem"** (from the chats list's new `gift_pending`): codes posted in your groups
    after you joined, under 14 days old, not ended, that you have not marked (Redeemed, Didn't work or
    hidden), not shared by you, not from someone you blocked — counted up to 9 per group ("9+"). Tapping it
    opens the **Gift codes** sheet over Chats: every code of the last 14 days in your groups (at most 100;
    codes to redeem first — the database lists them first too, so the 100 never cuts one off), each with Copy
    and the same buttons, so you can redeem everything without scrolling chats.
  - **Live updates and cost:** a tap sends **no** live signal. Each card reads its numbers in one batched call
    for all cards on screen, at most once a minute per card (and at once after your own tap); "Mark as
    ended" renumbers the message once, so every phone re-reads that card. Leaving, removal and bans drop
    that person's marks on the group's codes; deleting the message deletes the code (both through triggers
    of their own — `chat_after_member_removed` and `chat_soft_delete` are not changed). The daily clean-up
    (`push_prune`) deletes codes older than 60 days; their messages then show as plain text.
  - **Limits:** 10 codes shared a day per person; the same code in the same group within 14 days is refused
    ("This code was already shared here"; *confirmed by the owner:* compared without regard to capitals —
    `lower(code)` — so `ABCD1234` blocks `abcd1234`, while the code itself is kept, shown and copied exactly
    as typed). A leader (or the poster) frees a blocked code by deleting its message; marking it **ended
    does not** free it.
    120 taps an hour per person (an unchanged tap is free); up to 100 codes per status read (over 200 ids in
    all, or a nested array, is refused before any work). Marking a code that does not exist and a code of a
    group you are not in get the same answer ("That gift code is gone"), so nobody can probe for codes.
  - On a database without the update, 🎁 and "Share a gift code" hide themselves and gift messages show as
    their text. Signing out forgets every code, mark and card on the phone. Tests: `gifts.test.mjs` and the
    "Gift codes (Wave 4 step 5)" block of `tests/chat-db/test.sql`.
  - **Going live** (in this order): apply `20261216000000_chat_gift_codes.sql` (one request); check,
    read-only, that members can call 78 functions and visitors 1 and that `gift_codes` / `gift_marks` have
    row level security on; smoke-test with `zz_smoke_*` accounts only; then deploy the browser code (wos133).
- **Wave 4, step 6 — When members read the alliance chat** (wos134, `20261217000000_chat_activity.sql`; the
  button and the chart sheet in `chat/chat-activity.js`):
  - **Scope (confirmed by the owner 2026-12-11; the review made the wording exact and tightened who counts):** it
    shows when members **read the alliance chat** — the app marks the chat read (`mark_read`) when it is opened
    and while it is on screen — not when they play the game, and not the gallery, one-to-one chats or other
    groups; only **R5/R4** see it; only in **alliances with 10 or more members who joined at least a week ago**;
    hours with **fewer than 5 people are hidden**.
  - **What is kept:** reading an alliance chat sets one bit for the current UTC hour in a row per alliance,
    member and UTC day (`activity_hours`: a 24-bit mask — no times, no counts, no messages). `mark_read` decides
    with plain reads first and writes only when that hour's bit is new: at most one small write per member,
    alliance and hour. Ordinary groups, one-to-one chats and alliances under 10 members in for a week keep
    nothing. No live signal. Everything `mark_read` did before is unchanged.
  - **Never in the way of reading:** only when a write is due does `mark_read` lock anything extra, and then
    the group's row (key share) **before** its member row — the order of the functions that hold the group's
    row and then change member rows (joins, the heir rule when an owner leaves or is removed). The old order
    (member row first) could deadlock with them and undo the whole read mark. The activity part also runs in
    its own exception block: if its lock or its write fails for any reason, the chat is still marked read and
    only that hour is not kept.
  - **Who sees it:** on the alliance's info page (ⓘ), right under Events, R5/R4 of an alliance with 10+ members
    get **📈 When members read the alliance chat** ("Only R5/R4 see this."). The button shows from the chats list
    alone — drawing the info page never asks the database; opening the sheet does. Nobody else ever sees the
    button, and the database refuses them anyway: "You are not in this chat", "This chart is only for alliances",
    "Only R5/R4 can see when members read the chat", "The chart is for alliances of 10 or more members who joined
    at least a week ago".
  - **The chart:** a heat-map of a fixed window — the **28 complete UTC days before today** (each weekday counts 4
    days). Today is kept but only shown from tomorrow, so the chart changes once a day, at 00:00 UTC: a leader
    looking every few minutes never sees a square change the moment one more member opens the chat. There is no
    way to pick another window, so two answers cannot be compared to single out one person. Each square is a UTC
    weekday and hour: the number of different *current* members who had the chat open then on any of those days
    — counting only members who had been in the alliance **at least 7 days at the start of today (UTC)**, so new
    or borrowed accounts cannot pad a square or probe one person, and that set too changes only at 00:00 UTC.
    The database hides every square under 5 people and rounds the rest to the nearest 5; the app shades them on
    one blue ramp (dark = few, light = many) and draws a hidden square as an empty dashed box ("fewer than 5") —
    never as a shade, so it never reads as "nobody".
    **Layout:** one row per UTC hour with your own time next to it ("19:00 · 20:00", or "19:00 · 2:00 PM" on a
    12-hour phone), and "+1" / "−1" when that is on your next / previous day ("22:00 · 03:30 +1" in India,
    "07:00 · 11:00 PM −1" in Los Angeles); one column per UTC day, Mon … Sun; the day names stay on top while it
    scrolls down. (The chat panel is at most 460px wide, so 24 hour columns would leave no room for your own
    time; hours down and days across fits a 320px phone with no sideways scrolling and reads best at 360px.)
  - **Peak line:** "Busiest in the chat: 19:00–21:00 UTC (20:00–22:00 your time)". Rule: each UTC hour's total
    over the week (hidden squares count 0); hours with at least 80% of the busiest hour's total are top hours;
    top hours next to each other merge into one span, also across midnight; spans are ranked by their total
    people (a tie: the longer, then the earlier UTC start). Every hour within 80%: "Busiest in the chat: about
    the same all day".
  - **Always on the chart:** "Counts members who opened or had this chat on screen — not game activity. Last 4
    full weeks (UTC), one count per person per hour." Tapping a square (or the arrow keys and Enter — one tab
    stop, each square has its own label for screen readers) shows its weekday and hour in UTC and your time and
    "about N different members had the chat open" or "fewer than 5". With every square hidden or no data yet:
    "Not enough data yet. Check again in a few days."
  - **What the sheet does with each answer:** a database without the chart (PGRST202): "This chart is not
    available yet." and the button goes for the rest of the session; too few members in for a week (22023): the
    database's words; the hourly limit (54000): "You’ve looked a lot this hour — try again later."; not R5/R4 any
    more (42501): the sheet closes with the database's words and the button goes; anything else (no signal):
    its words and "Try again".
  - **Cost and limits:** the sheet reads the chart; the answer is kept 10 minutes per group (a failed reload keeps
    the rows read before) and signing out forgets it. 30 looks an hour per person. Leaving, removal and bans
    delete that person's rows for that alliance (a trigger of its own — `chat_after_member_removed` is not
    changed); the daily clean-up (`push_prune`, its earlier work unchanged) deletes rows the window no longer
    needs (before today − 28). Your own time uses one moment per hour — that hour on today's UTC day — for the
    row and its squares alike, so they always agree; right after a clock change the older weeks are shown one
    hour off in your time (UTC is always right). Tests: `activity.test.mjs` and the "Activity (Wave 4 step 6)"
    block of `tests/chat-db/test.sql`.
  - **Not done, on purpose:**
    - Hiding near-full squares (more than members − 5 people): too costly for small alliances.
    - Random noise per square: it makes the numbers less true; complete days and the week-in rule answer the same attacks.
    - The test fake mirrors the delete trigger on the three member-removal calls (and deleting an account) only: enough.
  - **Going live** (in this order): apply
    `20261217000000_chat_activity.sql` (one request); check, read-only, that members can call 79 functions and
    visitors 1, that `activity_hours` has row level security on and no rights for `anon` / `authenticated`, that
    the trigger `chat_activity_member_removed` is on `conversation_members`, and that `push_prune` holds the
    `activity_hours` line; smoke-test with `zz_smoke_*` accounts only (a member opening a smoke alliance chat
    still works; `alliance_activity` refuses a smoke member, and refuses a smoke R5 of an alliance under 10 with
    "The chart is for alliances of 10 or more members who joined at least a week ago"); then deploy the browser
    code (wos134).
- **One Frostline account, step by step (never a forced switch).** The account only ever *adds*
  things; nothing that works today without it will ever need it.
  1. *Now (wos127):* one menu hub — the Chat card shows "Signed in as NAME", the one place that means "you".
  2. *Call it one thing:* rename "chat sign-in" to "Frostline account" everywhere, and add a
     no-email recovery code first (today a forgotten password needs an admin reset).
  3. *Opt-in perks, copied never moved:* "Keep my favorites on all my phones" (saved to the account
     as well, merged; the gallery still reads this phone's list first) and "Link my art to my
     account" (the phone's My art owner token is registered to the account, so pieces can be edited
     from another phone; the device token keeps working for everyone else).
  4. *New identity features ask for it, old ones never do:* reminders, event polls / time votes, the
     "when is the alliance online" chart, contributor badges. Browsing, search, copy, favorites and
     submitting stay open.
  5. *Only when most active visitors are signed in:* the Chat card becomes the single "Sign in" door,
     and the gallery editor password can become an admin setting on the owner's own account.
- **Live updates:** messages arrive instantly over a WebSocket where the network allows it; if that
  can't connect, the chat checks every 4 seconds in an open conversation (every 12 s on the lists,
  every 60 s in the background) — still works, just a little slower.
- **Admin screen** (chat ⚙ Settings → Open admin): make invite codes (with an optional note and an
  expiry; "Copy invite message" gives a ready-to-send text), cancel unused ones, reset a member's
  password, make/remove admins, remove a member, and handle reports (delete the message / mark done).
  Admins cannot read other people's chats — only messages someone reported.
- **Free plan notes:** 500 MB database, 2 million live-update messages and 200 simultaneous live
  connections a month — far beyond a family-and-friends chat. Supabase *pauses* a free project after
  about a week with very little use (it emails the owner a week before); a paused project is resumed
  from the Supabase dashboard (Resume project) within 90 days with everything intact.

## Tests (site)

Browser tests run the real function files against an in-memory Blobs stand-in (no network, no real data):

```bash
node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/*.test.mjs
```

`tests/gallery/age.test.mjs` covers 18+ art (wos135: the gallery, the check, chat cards, the curator
tools, and `submit-art` / `save-art` refusing what a visitor may not do);
`tests/gallery/age-review.test.mjs` the second pass (forged and old chat cards, previews, two tabs,
the sort screen's undo / double taps / refused saves / focus, owners, analytics, counts), and
`tests/gallery/auth-functions.test.mjs` the editor password on the server (no fallback on a read
error, the wrong-password limit, no password work for ordinary submissions). Every other browser test
opens the app as a device that already confirmed the age check (`env.app({ age: true })`, the
default); pass `age: false` for a visitor who never did.
`tests/gallery/chat.test.mjs` (with `announce.test.mjs` for announcements and `menu.test.mjs` for the
☰ menu) drives the chat against a fake Supabase that lives in the test browser
(`tests/gallery/_helpers/fake-supabase.js`, which mirrors the database functions and the shapes they
return). The chat's server side has its own tests:

```bash
node --test tests/chat-functions/*.test.mjs                               # the chat-account Edge Function
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres tests/chat-db/run.sh         # the database rules (any Postgres 15+, superuser)
```

They need Playwright (preinstalled in the cloud sandbox; the browser tests skip themselves without it).

## WoS rules (cheat-sheet)

Whiteout Survival chat renders in a proportional font, so raw character counts
are meaningless. The width model (editor meter + informational audit notes):
**visual columns**, where narrow chars (`. , : ; ' | ! i l`) count 0.5, wide
chars (`M W @ # % &`) count 1.5, and everything else counts 1.0. Soft note
past **30**, strong note past **34** (the line wraps in the game bubble).

**Publishing is UNGATED (wos112).** There is no character whitelist, no
submission blocking, and no "test in game" messaging anywhere — the earlier
heuristic gate wrongly rejected art that works in game. The gallery is
governed by curation and the 🚩 bug-report flow: art in the gallery is
ready-to-go by definition, and anything that misbehaves in game gets reported
and fixed/removed by the admin.

Invisible save-path normalization (client and server): NFC, spaces → NBSP,
trailing blank rows trimmed.

The lightbox preview is a true game view: a fixed 17.5em bubble that wraps
over-wide lines at glyph level exactly like the game — art is never shrunk to
"fit" anymore.

Safe character families:
- Pure emoji rows
- Block + box-drawing (`█ ▓ ▒ ░ ─ │ ┌ ┐ └ ┘ ╔ ╗ ╚ ╝ ═ ║`)
- Fullwidth chars where empty cells use `　` (U+3000)

Avoid ASCII `/ \ - | # * +` for shape-building — they're proportional and will
drift. Avoid Hangul/Tibetan/IPA/modifier-letter kaomoji — the game font lacks
them (they render blank/tofu in chat even though desktops show them fine).

## Art library backups

The user-submitted library lives in Netlify Blobs — which means a billing
lapse, account problem, or accidental site deletion could take it with it.
`.github/workflows/frostline-backup.yml` therefore snapshots the live library
into `backups/` twice a day and commits only when something changed:

- `backups/library-latest.json` — current library (deterministic serialization)
- `backups/snapshots/library-YYYY-MM.json` — one restore point per month
- `backups/status.json` — when the last run happened and what it saw

The backup script (`scripts/backup-art.mjs`) refuses to overwrite a good
backup with a bad read: a suspended site, an empty store, or a >20% shrink
all abort loudly instead of writing. After an intentional bulk delete, re-run
once with `ALLOW_SHRINK=1` to accept the smaller library.

**Restore drill** (if Blobs data is ever lost):

```sh
EDITOR_PASSWORD=<editor password> node scripts/restore-art.mjs
# or restore a specific monthly snapshot:
EDITOR_PASSWORD=... node scripts/restore-art.mjs backups/snapshots/library-2026-08.json
```

Restores are additive upserts — nothing that only exists on the live site is
deleted, so running a restore against a healthy site is harmless.
