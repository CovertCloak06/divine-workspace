# Frostline vs other Whiteout Survival helper platforms

These pages were read on 2026-12-11 without signing in anywhere:

- **wostime.com**: 10 pages.
- **wosbot.com**: about 13 pages, plus its public demo at test.wosbot.com.
- **wosoracle.com**: 6 pages. Its terms forbid automated scraping, so reading stopped there.
- **The whiteout-project Discord bot**: its GitHub README and 19 wiki pages.

"Not seen" means it couldn't be confirmed either way. "Draft" means it is built but not live yet.

## What each one is

- **wostime.com**: a free stats site.
  - State, alliance and chief rankings, SvS history and transfer tools.
  - 69 event guides, a UTC calendar of game events and a state-age timeline.
  - A gift-code list, plus auto-claim for up to 5 Chief IDs per account.
- **wosbot.com**: a paid alliance dashboard and Discord bot.
  - Costs €7 a month for up to 100 members.
  - Member tracking by screenshot reading (OCR), rankings and SvS planning.
  - 9 free calculators in 29 languages and a text-art page with 685 designs.
  - A basic alliance chat, news posts, an event calendar with Discord alerts (UTC only), and "I am participating".
- **wosoracle.com**: free stats plus a paid "Oracle+".
  - SvS ratings and transfer tracking.
  - A paid alliance tracker with rally plans, Bear scores, Discord alerts, a 7×24 heat-map from game data, a time vote, a bear simulator and a prep planner.
  - Gift-code auto-redeem.
  - A sideloaded Android "Heal Tapper" app.
- **whiteout-project Discord bot**: a free, self-hosted Discord bot.
  - Gift-code auto-redeem for the whole alliance, with a shared code pool.
  - Event reminders for about 10 built-in cycles, with state rotation and schedule boards.
  - Attendance and no-shows by screenshot reading.
  - Minister slot booking with reminders by DM.
  - It needs Administrator rights in the Discord server.

## Feature by feature

| Feature | Frostline | wostime | wosbot | wosoracle | Discord bot |
|---|---|---|---|---|---|
| UTC clock + reset countdowns | **Yes** | Partial | Not seen | Partial | Partial |
| Game-wide event calendar and guides | Partial (alliance's own events) | **Yes** | Partial | Partial | Partial |
| Alliance's own event times in UTC + your time | **Yes** | Not seen | Partial (UTC only) | Not seen | **Yes** |
| Event reminders | **Yes** | Not seen | Yes (Discord) | Partial (paid, Discord) | **Yes** (Discord) |
| Reminders straight to the phone, no Discord | **Yes (only one)** | No | No | No | No |
| Each member picks own reminder times (several per event) and quiet hours | **Yes (only one)** | No | Not seen | Not seen | Partial (minister DMs) |
| Add to calendar (.ics) | **Yes (only one)** | Not seen | Not seen | Not seen | Not seen |
| Copy-ready text for game chat | **Yes (only one)** | Not seen | Partial (image) | Not seen | Not seen |
| Calculators | Partial (speedup/training) | Partial (transfer) | **Yes (9)** | Partial (paid sims) | Not seen |
| Gift-code list | Draft (member-shared) | **Yes** | Not seen | **Yes** | Yes |
| Gift-code auto-redeem | No (by choice) | Yes | Yes | Yes | Yes |
| Gift-code per-person state + crowd advice | Draft (**only one with crowd advice**) | Not seen | Not seen | Not seen | Partial (automatic results) |
| Polls / time votes | Draft | Not seen | Partial (participation) | Partial (paid) | Partial (minister apply) |
| Vote → event → reminders in one step | Draft (**only one**) | Not seen | Not seen | Not seen | Partial |
| Alliance chat (outside Discord) | **Yes (full)** | Not seen | Partial (one box) | Not seen | n/a |
| DMs and groups | **Yes** | Not seen | Not seen | Not seen | n/a |
| Leader announcements | **Yes** (seen-by, who can write) | Not seen | Yes | Not seen | Partial |
| Ranks, join approval, moderation | **Yes** | Not seen | Yes | Not seen | Yes |
| Activity / online chart | Draft (privacy floors) | Partial | **Yes** (game data) | Yes (paid, game data) | Partial |
| Power/member tracking, rankings, SvS data | No (by rule) | Yes | Yes | Yes | Yes |
| Attendance / no-shows | No | Not seen | Yes | Partial | **Yes** |
| Minister / appointment booking | No | Not seen | Partial | Not seen | **Yes** |
| Battle / map planners | No | Not seen | **Yes** | Partial | Not seen |
| Text art | **Yes** (300+, favorites, likes, curator, offline) | Not seen | **Yes** (685, badges) | Not seen | Not seen |
| Points / streaks / badges | Partial (likes) | Not seen | **Yes** | Partial | Not seen |
| Languages | English | 4 | 29 | 18 | English |
| Works offline (PWA) | **Yes** | Not seen | Not seen | Not seen | n/a |
| Cost / sign-in | Free; gallery and tools need no sign-in | Free | €7/month | Free + paid | Free, self-hosted |

## Where Frostline is already ahead

1. **Reminders go straight to each phone.** Every other one posts in Discord channels.
2. **Each member chooses their own reminders.** That means several times per event, quiet hours, and on/off per phone. Elsewhere the admin picks one timing for everyone.
3. **"Add to calendar" and "Copy for WoS" text.** Nobody else has these.
4. **Your own time zone shown everywhere.** wosbot and wostime are UTC-only.
5. **A full alliance chat.** It has reactions, replies, pins, drafts, unread markers, DMs, announcements with "seen by", "who can write" and a moderation log. wosbot has a single text box, and nobody else has chat outside Discord.
6. **Free.** The gallery and tools need no sign-in. wosbot is €7/month, wosoracle's tracker is paid, and the bot must be self-hosted with admin rights.
7. **Gift codes without collecting Chief IDs or automating the official site.** It also has crowd advice ("Worked for 12", "Check the spelling").
8. **Poll → event → reminders in one flow** (draft).
9. **A privacy-safe activity chart** (draft). Others build theirs from tracked game data, and paywall it.
10. **An offline gallery** with favorites, likes, flags and a curator editor.

## Gaps: what others have that Frostline doesn't

Most valuable first.

1. **Gift-code auto-redeem.** All four rivals have it.
   - It needs every member's Chief ID and state.
   - It means automating the official site, which may break the game's terms. A captcha can come back at any time.
   - It needs a server job running all the time, which is hard on a free plan.
   - **Recommendation:** don't build it. Close most of the gap with a push when a new code is shared, plus one-tap Copy + official page.
2. **Preset game event cycles**, with a "shift by a week" for your state. These cover Fortress, Frostfire Mine, Castle, SvS phases, Mercenary Prestige and more. Fits the rules; low risk.
3. **Event sign-ups ("I'm in": full, first half or second half).** A leaders-only no-show list could come with it. Fits the rules; low risk.
4. **Minister / SvS prep-day slot booking**, with reminders in your own time. Fits the rules, but ministers are state-wide, so it needs a state group. Medium effort.
5. **More calculators.** Our own cost tables only: rivals' terms forbid copying theirs. Medium effort, plus upkeep.
6. **Event guides and tips.** Content upkeep.
7. **A live "next events" board** pinned in chat. Cheap.
8. **Points, streaks, badges and art contributor credit.** Keep the curator step.
9. **Translations.** Alliances are often mixed-language. Upkeep.
10. **Don't chase:** power or member tracking, rankings, screenshot reading, battle simulators, or anything that automates the game. These break the owner's rules or the game's.

## Ideas nobody offers yet

1. **"I'm here" check-in from the start-of-event push.** Live count for everyone; names for leaders only.
2. **A push when a new gift code is shared**, plus one nudge before a code ends if you haven't marked it.
3. **Time votes pre-filled from the activity chart**, suggesting the top 3 hours. Then "Use this time" turns the winner into the event with reminders.
4. **Multi-zone "Copy for WoS"**, e.g. "20:00 UTC = 15:00 NY · 21:00 Berlin · 04:00 Manila", using the zones members actually use.
5. **Text-art banners attached to events**, copied together with the event text.
6. **A per-event checklist inside the 10-minute reminder**, edited by leaders.
7. **An R4 duty rota**, so only the person on duty gets a push.

## Worth checking

The whole site opens behind an "Adults only — 18+" gate. None of the others have one. If chat, events and reminders sit behind the same gate, sharing a join link with a mixed-age alliance could be awkward. Gating only the art that needs it may be better.
