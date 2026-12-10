# Frostline chat — Wave 2: Alliances (design, v2)

v1 was attacked by four independent critics (abuse/security, WoS alliance practice,
database fit, scope) and merged into this version. Owner decisions are marked **(owner)**.

## Fixed decisions

- Chat keeps **its own sign-in** for now; the gallery never needs an account. Later goal:
  one Frostline sign-in for all features (art stays open without one). **(owner)**
- Invite-only stays: every account comes from an admin code, an admin's "New alliance"
  code, or an alliance join link.
- Site admins (the owner and partner) only get **escalations**. **(owner)**
- **No-approval links:** only the R5 can make one, for at most 20 people and 2 days, with
  a warning "anyone who sees this gets in". All other links need R5/R4 to let each person
  in. **(owner)**
- **Reports about leaders:** about an R4 → that alliance's R5 (never the R4); about the R5
  → the admins; anything unhandled for 3 days → the admins. **(owner)**
- **Link life:** approval links last until a leader stops them (1 / 7 / 30 days also
  offered). **(owner)**
- Words: R5/R4 **only in alliances**; ordinary groups say owner/leader. One label,
  "📋 Copy for WoS", everywhere. Plain words for non-native speakers ("People: 12 of
  100 used", "Works for: 7 days", "R5/R4 let each person in", "Send to Frostline admins",
  "Stop writing for: 1 hour…").

## Build order (each step its own database update, tests and screens)

### Step 1 — Ranks (built first)
- Owner/R5 makes and unmakes leaders/R4s, hands the group over (two-step confirm showing
  the @sign-in name; old owner becomes a leader). Exactly one owner (unique index).
- Leaders add their friends, remove members, delete members' messages. Nobody acts on
  equal or higher rank; the owner takes a leader's rank away before removing them.
- Group log (90 days): adds, removals, rank changes, hand-overs, leader deletes (with the
  deleted text as evidence); readable by the owner, leaders and site admins.
- Limits: 30 rank changes / removals / leader deletes per hour.
- Screens: tap a person in group info → a sheet with only the actions your rank allows;
  owner/leader chips next to names; leader "Delete" in the message menu; the group log.

### Step 2 — Alliance join
- `invites.kind` ('invite' | 'join' | 'alliance'), `requires_approval` (column default
  false; the UI defaults new join links to approval ON). Only kind='invite' counts toward
  the admins' 50-open cap / list / demotion revoke.
- **Admin → Alliances → New alliance** (name, 3-character tag kept as typed, optional
  state #): a one-use 'alliance' code/link. Whoever uses it (new account or signed-in
  member) becomes R5 of a new alliance group (no friend needed, admin never joins). The
  list shows name, tag, R5, size, link on/off; actions: Set R5, Remove from group, read
  the log, Stop alliance.
- **One live join link per alliance**, owned by the alliance (not by the R4 who made it):
  card in group info "People: 12 of 100 used · works until stopped · R5/R4 let each
  person in", [Copy link] [Copy message] [New link] [Stop]. Presets for people
  (20/50/100/200) and time (1/7/30 days/until stopped). Waiting cap ~20 per link;
  "Decline all and stop".
- `#join=CODE` is read and removed from the address bar by an inline script **before
  Sentry loads**; Sentry also scrubs `#join=` in beforeSend/breadcrumbs.
- **link_info** (Edge Function, code in the POST body): only for a live join/alliance code
  → alliance name, tag, state, approval on/off; every other case gets the same "This link
  doesn't work any more — ask your R5/R4 in the game". One SQL check `chat_check_code`
  is shared by the sign-up gate, request_join and link_info.
- **Rate limits in Postgres** for the Edge Function (hashed IP + daily salt): sign-up
  ~3/hour ~10/day per IP, link_info ~30/hour per IP, sign-up ~20/hour per code. The
  "username taken" answer only after the limits pass.
- **Join screen** (from the link, or a code/whole WoS message pasted into "I have a
  code"): "Already on Frostline? Sign in" at the top; then "Your name in WoS" +
  password (shown, with Hide); the sign-in name is generated (NFKC, accents stripped,
  symbols dropped, `<tag>_123` fallback for non-Latin names, auto-retry on taken),
  shown read-only with ✎; afterwards a "Your sign-in" card (copy / screenshot).
- **Waiting accounts** = no rows anywhere: the new-user trigger makes a join request
  instead of a membership; triggers refuse memberships/friendships for pending users;
  `require_member_id()` refuses them with "Waiting for an R5/R4 to let you in" (42501,
  never a sign-in error); they may only call my_profile, set_display_name,
  request_join, my_join_requests, cancel. One pending request at a time; can use another
  link after a decline. The waiting screen holds no live connection (checks on focus and
  every 60 s), offers "Copy message for alliance chat", home-screen tips and Check again.
- **Join requests:** one row per (group, person), status pending/approved/declined/
  removed, decided atomically; shared admit step locks the group and enforces 200.
  "3 want to join · Review" banner for leaders in the chat + count in their badge;
  one-tap Approve, Approve all, Decline with confirm and undo ("Let in after all", 14
  days). Approving verifies the in-game name. A removed person is refused on no-approval
  links and flagged "⚠ Removed by R4 Kim on 3 Dec" on approval links.
- **Clean-up:** waiting accounts declined or undecided for 7 days delete themselves
  (sweep from the daily keep-alive / sign-ups).
- **Alliance R5 can't Leave** while others remain ("Hand over first"); if the R5's account
  is deleted anyway, heir = longest-standing R4, else flagged "R5 changed automatically"
  in Admin → Alliances.
- Names are cleaned on the server (no bidi/zero-width characters, no ✓ marks, no
  "admin/frostline/moderator/official/support" for non-admins, no leading "[XXX]"); badges
  are chips outside the name; names use `<bdi>`. "Frostline admins never ask for your
  password."

### Step 3 — Announcements (built: wos129, `20261211000000_chat_announcements.sql`)
- Group setting "Who can write": everyone / only R5/R4. In leaders-only groups every
  leader message is an announcement automatically; in mixed groups a leader uses "📣
  Announce" in the message menu (undoable, like Pin; 10 a day).
- Announcement card with 📋 Copy for WoS; counts as "for you" in the calm badge.
- One top bar: newest unseen announcement, else latest pin; one sheet with 📣 / 📌 tabs.
- "Seen by 42 of 61": seen = last_read_at ≥ posted and > joined, sender excluded, members
  who were there when it was posted; a snapshot (never pushed live); names (seen / not
  yet, no times) for R5/R4 only, announcements only.
- As built:
  - An announcement is a message with `announced_at` / `announced_by`; "Who can write" is
    `conversations.leaders_only`. No receipts table: "seen" is worked out from each
    member's read position only when an R5/R4 asks (`announcement_seen`).
  - Announce costs 1 of 10 a day per R5/R4 (all their groups together); Undo is free. An
    R4 undoes only their own announcements (or ones whose announcer left or lost rank);
    the R5 undoes any. Announcing in a leaders-only chat (automatic) only has the normal
    send limits. Announce/undo are not in the group log (it would copy message text where
    the site admins can read it); "Who can write" changes are (10 an hour).
  - Members of a leaders-only chat can still react and report (no message box, no Reply).
  - "Seen" also leaves out whoever announced it, and only counts people who were in the
    group when it was announced. Opening the chat counts as seen; sending a message does
    not (review fix). An announcement sent in a leaders-only chat is timed when it is
    written, holding the chat's lock — like Announce — so opening the chat during the send
    still counts it as new.
  - A new announcement counts once in "for you" (also when it mentions you); the top bar
    costs one extra request, only when something new is waiting.
- Defaults the owner can change later **(owner)**:
  - Only the R5/owner switches "Who can write" (like renaming the group or setting the
    alliance tag); R4s/leaders can't.
  - "Seen by" — the count and the names — is for R5/R4 only; members see neither.
  - Leaders-only chats have no extra cap on R5/R4 messages beyond the normal send limits
    (30 messages a minute, 300,000 characters an hour), even though each one counts as
    new for every member.

### Step 4 — Welcome, verify, mentions, people list
- Welcome card: the R5's text + [📌 Art kit] + [Got it], shown once as the first item in
  the chat; text fetched only when shown.
- Verified tick lives on the membership, shown only in that alliance ("Checked by R4 Kim ·
  3 Dec"), valid only while the in-game name is unchanged; nobody verifies themselves.
- @mentions by in-game name in any script; render as the person's current in-game name.
- People list for 100–200: search, sections (Waiting, R5, R4, Members, Can't write).

### Step 5 — Moderation and report routing
- Mute ("Stop writing for: 1 hour / 1 day / 1 week / until I allow"), members only,
  enforced in require_can_write (send, react, pin); never blocks report().
- Report routing per the owner's decision above; reporter shown to leaders as "a member";
  leaders' buttons "Send to Frostline admins" / "Done"; the reporter can forward a Done
  report; a removed or muted person can report the leader for 14 days (allowed by the log).
- Until step 5, all reports go to the admins as today.

## Migration rules
Only trailing parameters with defaults and trailing columns; when a return type changes,
drop and recreate it and every reader that copies its shape in the same update, end with
the full grant list, call every reader once in the database tests and mirror shapes in
the test fake. New columns with constant defaults only; never UPDATE messages in a
migration. Deploy order: database → Edge Function → browser code.

## Not in Wave 2
Notifications (Wave 3), events/RSVP/polls (Wave 4), name maker/translate/recovery code
(Wave 5), one Frostline sign-in for everything (later), R4 titles, player IDs, leaders
adding non-friends to other groups.
The staged path to one Frostline sign-in (account optional, never forced) is in the README,
Chat → "One Frostline account, step by step"; its first step, the menu hub, shipped in wos127.
