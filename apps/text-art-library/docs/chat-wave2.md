# Frostline chat — Wave 2: Alliances (design)

Status: design, before building. Owner decisions so far:
- Chat keeps **its own sign-in** for now. The art gallery stays fully usable with no
  account (regulars must never be locked out of art). **Later goal:** one Frostline
  sign-in for all features (the chat account becomes that account; art stays open
  without one). Nothing in Wave 2 may make the gallery need a login.
- Invite-only stays the rule: every account still comes from a code an admin made, or
  (new) from an **alliance join link** made by that alliance's leaders.
- The owner and their partner (the site admins) should only get **escalations**;
  each alliance's leaders run their own group.

## Words

| Word | Meaning |
|---|---|
| Alliance | A group chat an admin has marked as an alliance (optional 2–4 letter tag, e.g. `ICE`). Only alliances get join links made by leaders. |
| R5 | The group's owner (one per group). |
| R4 | A leader. The R5 picks them. |
| Member | Everyone else in the group. |

## 1. Alliance join link (one link for everyone)

- R5/R4 of an alliance make a link: **seats** (how many people may use it, 1–200),
  **expiry** (1 day … 30 days), **leader approval** (ON by default).
- The link is `https://frostline-art.netlify.app/#join=CODE` (CODE = 8 letters/numbers,
  same alphabet as invite codes). The `#…` part never reaches any server log.
- Leaders see each link's seats used, can copy it ("Copy for WoS" text ready to paste
  in alliance chat) and cancel it.
- Opening the link:
  - **No account yet → "Join [ICE] Wolves" screen (≈30 seconds):** in-game name,
    username (suggested from the in-game name), password. One tap creates the account.
    - Approval ON: the account starts as **waiting**. It can sign in but sees only
      "Waiting for an R5/R4 of [ICE] to let you in" (it cannot add friends, make
      groups or message anyone). Approve → it becomes a normal member and lands in
      the alliance with the welcome card. Decline → "Not accepted — ask your R5/R4 in
      the game"; the admin can remove such accounts.
    - Approval OFF: lands straight in the alliance.
  - **Already signed in → "Join [ICE] Wolves?"** → a join request (or straight in when
    approval is off).
- Seats are used when the account is made / the request is sent (so a declined spam
  request still costs a seat — leaders can cancel and remake a link).
- The group's 200-person cap still applies.
- Before signing up, the screen needs the alliance's name: the `chat-account` Edge
  Function gets a public `link_info` action (code → alliance name, tag, approval
  on/off, still valid?). The database stays closed to signed-out visitors (only
  `keepalive()` is public).

## 2. Ranks (R5 / R4 / member)

- R5 can: make/remove R4s, hand over R5 (the old R5 becomes R4), rename, set the
  group's settings, everything R4 can.
- R4 can: add friends to the group, remove members (not R4/R5), approve/decline join
  requests, make/cancel join links, pin, post announcements, delete members'
  messages in the group, mute members, verify in-game names, see the group's reports.
- Nobody can act on someone of equal or higher rank (R4 can't remove/mute another R4;
  only R5 can remove an R4, by first making them a member).
- Badges `R5` / `R4` next to names in groups; ✓ next to verified in-game names.

## 3. Announcements (leaders only)

- R5/R4 can send a message as an **📣 announcement** (a toggle in the message box).
- Announcements look different (a card), count as "meant for you" for every member
  (calm badge), and have **📋 Copy for game**.
- **Seen by 42 of 61** on announcements. Everyone sees the number; only R5/R4 can open
  the names (seen / not yet). (This is the one place read times are shared, and only
  as "seen it or not" for announcements.)
- An 📣 bar at the top of the group lists announcements (like the 📌 pin bar).
- Group setting **"Who can write"**: everyone (default) or **only R5/R4** — turns any
  group into a pure announcement channel. Members can still react.

## 4. In-game name, verified

- The existing "name shown in chats" becomes **In-game name** (as in WoS).
- R5/R4 of an alliance you are in (or an admin) can tick **Verified** — "this really
  is that player". Changing your in-game name removes the tick. Stops impersonators.

## 5. Welcome card

- R5 writes a welcome message (up to 1000 characters) in group settings.
- Each new member sees it as a card at the top of the group until they tap
  "Got it", with their rank and quick links (pinned art kit, set your in-game name).

## 6. Leaders moderate their own group

- **Delete** a member's message in the group, **mute** a member in the group (1 hour,
  1 day, 1 week, or until unmuted — they can read but not write or react), **remove**.
- **Reports** about messages in a group go to that group's R5/R4 first. The reporter
  can instead choose "Frostline admins". Leaders can **escalate** a report to the
  admins. The admin's Reports list shows: escalated group reports, reports sent
  straight to admins, and all one-to-one/member reports.

## 7. Admin

- New **Groups** tab: every group (name, R5, size); make/unmake **Alliance**, set tag.
- Members tab shows waiting/declined accounts (remove them there).

## Database (new migration)

- `conversations`: `is_alliance`, `alliance_tag`, `post_policy` (`everyone`|`leaders`),
  `welcome_text`.
- `conversation_members`: `muted_until`, `welcome_seen_at`.
- `messages`: `is_announcement`.
- `profiles`: `pending` (waiting account), `name_verified_at`, `name_verified_by`.
- `invites`: `requires_approval`; group links made by R5/R4 of an alliance (not only
  admins). The sign-up gate accepts a group code when its maker still ranks R4+ in
  that group and (the maker is an admin or the group is an alliance).
- New `join_requests` (group, person, code, status pending/approved/declined, who
  decided, when).
- `reports`: `group_id`, `to_admins`, `escalated_at`.
- `events.kind` adds `requests` (live "someone wants to join" for leaders).
- `require_member_id()` refuses waiting accounts ("Waiting for a leader to let you
  in"), so every existing function is closed to them automatically; the few they may
  use (`my_profile`, `my_join_requests`) don't go through it.
- New functions: `set_group_role`, `transfer_ownership`, `mute_member`,
  `set_group_settings`, `create_join_link`, `list_join_links`, `revoke_join_link`,
  `request_join`, `group_join_requests`, `decide_join_request`, `my_join_requests`,
  `verify_name`, `leader_delete_message`, `group_reports`, `resolve_group_report`,
  `escalate_report`, `dismiss_welcome`, `message_seen_by`, `get_announcements`,
  `admin_set_alliance`, `admin_list_groups`.
- Changed: `send_message` (announcement flag, who-can-write, mute), `react`/`pin`
  (mute), `add_group_members`/`remove_group_member` (rank rules), `chat_decorate`
  (announcement + seen count), `my_conversations` (alliance/tag/policy/welcome/
  waiting requests/muted), `conversation_people` (verified, muted), `report`,
  `admin_list_reports`, `set_display_name` (clears verification), the sign-up gate and
  new-user triggers.

## Not in Wave 2

Notifications (Wave 3), events/RSVP/polls (Wave 4), name maker/translate/recovery code
(Wave 5), one Frostline sign-in for everything (later).
