# Wave 4 research (2026-12-10) — input for the Wave 4 plan

Gathered by a research agent from the web; game facts marked uncertain by the researcher stay uncertain. Re-check before relying on any cycle.

## Events and cycles
- **Bear Hunt / Bear Trap. Players say “Bear”, “Bear 1 / Bear 2”, “Trap 1 / Trap 2”; the official help centre calls it “Beast Hunting”** — Every 2 days per trap, at a UTC clock time the alliance picks. Sources give the trap cooldown as about 46–47.5 h, so ‘every 48 h at HH:MM UTC’ works.
  - Each hunt lasts 30 min. R4/R5 set it (official FAQ wording: ‘members above R4’). They can schedule it ahead in the Events menu or start it by hand. The open-source WoS Discord bot (whiteout-project, updated Dec 2026) treats it as an alliance-chosen time in 5-minute steps, with default reminders at 10, 5 and 0 min. The 13 Jan 2025 update added a second trap so an alliance can cover a second time zone. Trap 2 needs alliance Lv 6 and a state at least 10 days old (outof.games). The two traps cannot run at the same time. Since a Mar 2025 update, each player can join only one hunt per 2 calendar days; these are UTC days and reset at 00:00 UTC. Rallies cannot start in the last 5 minutes. Frostline can model it as two repeating series, Trap 1 and Trap 2.
- **Crazy Joe (“Joe”)** — Tuesday and Thursday of event weeks. Sources disagree on how often event weeks come: every 2 weeks (wostime) or every 4 weeks (community bot, whose next dates are Tue 15 and Thu 17 Dec 2026). R4/R5 pick the start time.
  - Alliance defence against 20 waves, about 40 min (the bot says 30 min). Waves 10 and 20 attack the Alliance HQ, so members must reinforce it. Waves 7, 14 and 17 only attack players who are online and give bonus points, so being there at the start time matters. R4/R5 either schedule a time (it starts by itself) or start it manually (mobi.gg Jul 2026, BlueStacks). The reward timing (next day 12:00 UTC) and ‘only the best run counts’ are not verified.
- **Foundry Battle (“Foundry”)** — Every 2 weeks, on the weeks between Frostfire Mine. The battle is on Sunday at a voted UTC slot. The community bot lists 02:00, 12:00, 14:00 and 19:00 UTC; its dates give the next battle as Sun 13 Dec 2026.
  - Official schedule: Voting for 2 days, where every member votes for the battle time. Then Registration for 2 days, where R4/R5 choose the time ‘based on the vote’ and pick up to 30 fighters plus 10 subs. Then Matchmaking for 2 days, using the voted time and alliance power. Then a 1-hour battle. Official FAQ: ‘The voting result is not final. Members above R4 have the final say on the event time.’ Only the top 20 alliances by power take part. Legion 1 and Legion 2 can fight at different times.
- **Canyon Clash (“Canyon”)** — Every 4 weeks (monthly). The battle day is disputed. The official help page says: vote Sat–Sun, register Mon–Tue, matchmaking Wed, battle Thursday. The community bot and several guides say the battle is on Saturday; the bot’s dates give Sat 26 Dec 2026. Check the in-game calendar.
  - 1-hour battle. An alliance can send up to 2 legions, which may sign up for different time slots and get separate rewards (official). The bot’s slots are 02:00, 12:00, 14:00, 19:00 and 21:00 UTC. 30 fighters plus 10 subs; top 20 alliances by power.
- **Frostfire Mine** — Every 2 weeks (official). The community bot puts it on Tuesday, next Tue 15 Dec 2026. Each player picks one UTC slot that day.
  - Solo event, 30-minute battle, Furnace 16 or higher. Sign-up opens 10 min before a slot on the same day; a player holds one slot and may switch. The official FAQ says 6 slots. Nov 2026 guides list 7: 02, 05, 11, 14, 16, 18 and 21 UTC (the bot has 03 instead of 02). There is no alliance time to set, so only personal reminders are needed.
- **Sunfire Castle Battle (“Castle”, “SFC”)** — Every 4 weeks on Saturday, starting 12:00 UTC. It alternates with SvS, 2 weeks apart (wostime: ‘every 2 weeks, alternates with SvS’). The bot’s dates give the next one as Sat 19 Dec 2026.
  - Official rules: the first alliance to hold the castle for 3 hours wins; otherwise the alliance that held it longest after 6 hours wins. A storm 2 h before the shield drops teleports players out of the red zone. The winning leader names a President within 10 h. Useful reminders: the teleport window and the battle start.
- **SvS / State of Power (“SvS”)** — Every 4 weeks. Prep phase Mon–Fri (5 days), then the battle on Saturday from 10:00 to 22:00 UTC, with the castle fight from 12:00 UTC. WoS Oracle shows the last one (season 47) ended Sat 5 Dec 2026. The next battle is Sat 2 Jan 2027, computed from the bot’s reference date, which matches the 5 Dec date.
  - Prep days: 1 City Construction, 2 Research (older guides call it Basic Skills Up), 3 Beast Slay, 4 Hero Development (troop training and speedups), 5 Power Boost. The castle fight happens in the state that lost the prep phase. The bot’s reminders are borders open, teleport window and battle start. Every state uses the same UTC times.
- **King of Icefield (“KOI”)** — Every 4 weeks for 7 days, alternating with SvS
  - An individual points event with daily themes. There is no alliance time to set; the useful reminder is the day change at 00:00 UTC.
- **Alliance Championship (“AC”)** — Weekly, from Monday 00:00 UTC to the next Monday 00:00 UTC
  - Sign-up runs Mon 00:00 to Wed 23:00 UTC and matchmaking Wed 23:00 to Thu 00:00. Then 5 automatic rounds against the other 5 alliances in the group; R4/R5 set the lanes before each round. The shop resets Mon 00:00 UTC (Heaven Guardian, Nov 2026). Needs Furnace 10 and a middle rank (official); at least 10 members must register. Nobody needs to be online, so the useful reminder is ‘register before Wed 23:00 UTC’.
- **Alliance Mobilization** — Every 4 weeks, 6 days (wostime)
  - Alliance task event. No set start time.
- **Alliance Showdown** — Every 4 weeks, about 6–6.5 days, right after SvS
  - Points event. Tundra Trade Route pairs with it (wostime). No set start time.
- **Fortress Battles (Strongholds / Forts)** — Weekly on Friday, in seasons of about 8 weeks
  - The community bot lists slots at 03:00, 09:00, 13:00, 14:00 and 17:00 UTC, each up to 2 h. Alliances register for a stronghold or fort and fight at that time. Details not verified.
- **Mercenary Prestige** — About every 3 weeks, in a 3-day window (community bot; wostime: ‘periodic 3-day PvE hunt’)
  - Leaders summon up to 5 mercenary bosses at times they choose (the bot uses 5-minute steps, about 1 h each). Like Bear and Joe, the leader sets the time. Not verified.
- **Hall of Chiefs (“HoC”)** — Every 2 weeks; young states run a 7-day cycle (wostime)
  - Individual event. No alliance time.
- **Tundra Arms League (“TAL”)** — Seasonal 2-week tournament. Week 1 knockout rounds Mon, Wed, Fri, Sun; week 2 rounds Tue, Thu, Sat.
  - At registration each legion picks 3 of 02:00, 07:00, 12:00, 14:00 and 19:00 UTC (one guide lists 02/07/09/12/14 instead). The game sets each match time from both sides’ picks. R4/R5 register up to 2 legions, each with 30 fighters plus 20 subs.
- **Daily reset** — Every day at 00:00 UTC. Game time is UTC for every state.
  - The Bear Hunt personal limit, daily missions and many shops count UTC days. The Century Games update of 4 Mar 2026 added a UTC/local-time switch to the scheduling mails of Bear Hunt, Canyon Clash, Foundry Battle, Tundra Arms League, Crazy Joe, Alliance Feast and Tyrant’s Gift. Those are the events whose times leaders set or vote on.
- **Alliance Feast / Tyrant’s Gift** — Unknown. These are leader-scheduled according to the Mar 2026 update, but I did not find their cycle.
  - Listed only because the game sends scheduling mails for them. Research them before offering presets.

## Gift codes
FORMAT (from code lists, Oct–Dec 2026)
- Letters and digits only, no spaces, case-sensitive, about 6–17 characters. Examples: THXTeacher, OFFICIALSTORE0709, WOS0919, 26FullMoon, K5aM8vzKq, YearoftheHorse.
- Case matters. The official site answers a wrong case with ‘Gift Code not found, this is case-sensitive!’. Look-alikes (O/0, I/l) are the usual typo.
- Some codes are reused: OFFICIALSTORE was issued several times. So a card belongs to the time it was posted, not just to the text.
- What Frostline should do:
  - Keep the code exactly as typed: trim it, never change the case.
  - Accept codes matching ^[A-Za-z0-9]{4,24}$.
  - Show the code in a monospace pill with 📋 Copy code.
  - Make cards on purpose (🎁 in the composer, or ‘Share a gift code’). Do not auto-detect codes in normal messages; they look like ordinary words.

HOW PLAYERS REDEEM
1. In the game: avatar (Chief profile) → Settings → Gift Code → paste → Redeem. Guides describe this box on Android; iPhone players are told to use the website.
2. Official website https://wos-giftcode.centurygame.com/ (‘Gift Code Center’):
   - Enter the Player ID (the number shown when you tap your avatar) and log in.
   - Enter the code, type the verification code (captcha) and press Confirm.
- Rewards always arrive as in-game mail. Each account can claim a code once.

Answers players get on the official site (quoted by guides):
- ‘Already claimed, unable to claim again.’
- ‘Expired, unable to claim.’
- ‘Gift Code not found, this is case-sensitive!’
- Some codes also have a limit on total claims.

The open-source WoS Discord bot uses these status names for the same service:
- SUCCESS and SAME TYPE EXCHANGE mean redeemed; RECEIVED means already redeemed.
- TIME_ERROR, CDK_NOT_FOUND and USAGE_LIMIT are problems of the code itself (a banner, not a per-person result).
- It also handles captcha failures and ‘TOO FREQUENT’ throttling.

EXPIRY
- End dates are never published.
- ‘Usually active only for few days’ (outof.games); ‘come and go quite quickly’ (Destructoid).
- On 10 Dec 2026, WosTime showed 2 active and 110 expired codes.

WHERE CODES SPREAD
- Official Discord, Facebook, X, Instagram and YouTube/livestreams, often for holidays and milestones.
- Code-list websites.
- Community Discords with auto-redeem bots (WSCO, whiteout-project bot).
- WosTime auto-claims codes into in-game mail for up to 5 linked Chief IDs; Out of Games has a redeemer too.
- Inside alliances, R4/R5 paste codes into alliance chat, where they are easy to miss and easy to mistype.

DO NOT AUTOMATE REDEMPTION IN FROSTLINE
- It needs Player IDs (game data), a captcha, and someone else’s service.
- The card is enough: the code, Copy, an ‘Open the official page’ link, and a one-line how-to (Android: Settings → Gift Code; iPhone: website + Player ID).

A USEFUL ‘PENDING’ STATE (recommendation)

1. Per person (the main value)
- Each member sees ‘⏳ Pending’ on every code they have not marked yet.
- One tap marks it: ‘✓ I got it’ or ‘✗ Didn’t work’, with a reason: Expired / Not found / Limit reached / Already had it.
- Saved on the account, so it is the same on every phone.
- Feeds a quiet menu row, ‘🎁 2 codes to redeem’ (not a red ‘for you’ count).
- Stops people re-trying codes they already used, and stops them missing codes.

2. Card-level status, worked out from those taps
- ‘New — nobody checked yet’, then ‘✓ Worked for 12’.
- ‘Probably expired’ once about 2–3 people report Expired or Limit reached and nobody succeeded after them.
- Or the poster’s optional ‘ends on’ date passes: show ‘Ended’, greyed out.
- With no date, after about 14 days: ‘May have expired’.
- Several ‘Not found’ reports: show ‘Check the spelling’.

3. Existing practice
- This matches WosTime’s labels: ‘Claim’ → ‘✓ Claimed’, ‘Verified Nov 23, 2026’, ‘Rewards pending confirmation’, ‘Recently Expired Codes’.

4. Free-plan cost
- One small row per (card, person), so at most 200 per card.
- Counts are a snapshot, fetched when the card is opened.
- Do not send a live signal per tap: each signal costs one Realtime message per member who is listening.

## Speedups and training maths
SPEEDUP ITEMS PLAYERS HOLD (check sizes in game)
- General: 1 min, 5 min, 1 h, 3 h, 8 h.
- Construction, Training, Research and Healing: 1 min, 5 min, 1 h.
- Source: altema.jp item list (Japanese fan wiki). The WSCO items database confirms some of these through chest contents: 5m/1h/3h General; 5m/1h Construction, Research and Training; 1h Healing.
- I could not confirm 10 min, 15 min, 30 min or 24 h sizes. Do not hard-code them: offer the confirmed sizes plus ‘other: d h m’.

RULES
- A speedup takes exactly its time off one running timer; buffs do not change it.
- General speedups work on any queue (build, research, training, healing). Typed speedups work only on their own queue, so training can use Training + General.
- Overshoot is lost. Event points count only the minutes actually applied; the Working Overtime guide gives 1 point per minute of construction or research speedups, and training/healing speedups score nothing there.
- Training Capacity Enhance (a 2 h item) raises troops per batch, not speed.

SIMPLE, CORRECT MATHS WITHOUT GAME DATA
Use the time the camp screen shows. It already includes every buff; Frost Command: ‘a displayed timer is not boosted twice’.

Inputs:
- T = time the camp shows for one batch
- B = troops in that batch
- N = troops you want
- your speedups, as count × size

Results:
- Time per troop: t = T ÷ B
- Batches: ⌈N ÷ B⌉
- Training time ≈ N × t (equals batches × T when every batch is full)
- Speedup time: S = Σ(count × size) over Training + General speedups
- Still to wait: max(0, N×t − S)
- Troops your speedups can finish: ⌊S ÷ t⌋
- ‘Speedups needed to finish now’ = what is left on the timer
- Show times as d h m (e.g. ‘2d 7h 15m’).
- Suggest an item mix: largest first while it fits, then the smallest item that covers the rest; show any waste.

Worked example:
- The camp shows 1h 40m for 400 troops, so 15 s per troop.
- 2,000 troops = 5 batches = 8h 20m.
- You have 3×1h Training + 2×1h General + 10×5m Training = 5h 50m.
- Result: 2h 30m still to wait, or enough speedups to finish 1,400 troops.

OPTIONAL ‘WHAT IF I ADD A BUFF’
- Community calculators (fluffy-woscalc source code, WOSBOT inputs) use time = base ÷ (1 + total bonus%), with bonuses simply added.
- Example bonuses: Minister of Education +50% training speed (Heaven Guardian); fan tools also list Vice President +10% and the President’s ‘Mobilize’ +30%; Daybreak Island decorations up to +20%.
- So: new time = shown time × (100 + b) ÷ (100 + b + extra), where b is your current training-speed %.
- This is the fan-tool convention, not an official formula, so label the result ‘about’.
- Assume a buff only helps batches started while it is active. That is the usual rule in this kind of game but not verified for WoS.

GAME DATA TO SKIP (owner rule)
- Base seconds per troop by tier: a fan calculator uses T1 12 s, T6 60 s, T10 152 s, T11 180 s, the same for all three troop types.
- Resource costs per troop.
- The camp timer makes both unnecessary.

WHAT SIMILAR SITES OFFER (no sign-in)
- WOSBOT ‘Troop Training Time’: inputs ‘Troops to train’, ‘Training capacity (per batch)’, ‘Base time per batch’, ‘Training speed bonus (%)’; outputs ‘Batches’, ‘Total time’, ‘Time saved by bonus’.
- WOSBOT ‘Upgrade Time & Speedups’: inputs base time, construction/research bonus %, ‘Speedups you own’; outputs ‘Real time (with bonus)’, ‘Remaining after your speedups’, ‘Speedups needed to finish now’.
- WOSBOT has 9 calculators in 29 languages. Its free tools page also has 450+ copy-paste ASCII art and name symbols, a direct competitor to the Frostline gallery.
- Frost Command and fluffy-woscalc add troop tiers and resource tables (game data).

FROSTLINE FIT
- A ☰ tool that needs no account and remembers the last numbers on the phone (localStorage, wrapped in try/catch).

## How alliances choose event times
HOW TIMES WORK IN THE GAME (facts)
- Game time is UTC. Guides say ‘server time (UTC)’; every state uses it; the daily reset is 00:00 UTC.
- The 4 Mar 2026 Century Games update added a UTC/local switch to the scheduling mails of Bear Hunt, Canyon Clash, Foundry Battle, Tundra Arms League, Crazy Joe, Alliance Feast and Tyrant’s Gift. Those are the events whose times leaders set or vote on.

The game has only a few built-in votes:
- Foundry (official schedule):
  - 2-day Voting Phase: ‘Every Alliance member can vote for the battle time they prefer.’
  - 2-day Registration: R4/R5 choose the time ‘based on the vote’.
  - Matchmaking uses the voted time.
  - Official FAQ: ‘The voting result is not final. Members above R4 have the final say on the event time.’
- Canyon Clash: voting Sat–Sun, registration Mon–Tue (official). Its 2 legions may take different slots.
- Tundra Arms League: each legion picks 3 of 5 UTC times; the game sets each match time from both sides’ picks.
- Bear Trap, Crazy Joe and Mercenary Prestige have no vote: R4/R5 just set the time. The second bear trap exists to cover another time zone.
- Frostfire Mine: each player picks one of 6–7 UTC slots.

Outside the game, alliances ask in alliance chat or Discord. I found no standard method.
- WoS Oracle’s paid Alliance Tracker shows ‘Bear Trap 1 time · 74/100 voted · 19:00 UTC 64% · 20:00 UTC 36%’. Next to it: a 7 days × 24 h ‘Play times, UTC, last 14 days’ chart (‘Peak 19:00–22:00 UTC · 68 active/24h’) and ‘Discord alerts 60m 30m 10m · R4 role’. That is close to the owner’s Wave 4 list, and Frostline would offer it free.
- A ‘Bear Trap Reminder’ Discord bot advertises time-zone support.

WHAT A FROSTLINE TIME VOTE NEEDS

Options:
- Each option is a UTC time, plus a day where relevant.
- Show every option as ‘19:00 UTC · 21:00 your time (Thu)’, with a clear mark when the day changes.
- Where the game fixes the slots, offer only those (Foundry 02/12/14/19 UTC, Canyon 02/12/14/19/21 UTC per the community bot; confirm in game). For Bear, Joe and Mercenary, allow free times in 5-minute steps.

Voting:
- Default ‘Tick every time you can make’ (multi-choice), which schedules better than one choice. Add ‘I can’t make any’.
- A ‘pick the top 2’ mode for Trap 1/Trap 2 or Legion 1/Legion 2: two winners for two time zones.
- Members can change their vote until the deadline.

Results:
- Turnout: ‘74 of 100 voted’, plus a bar and % per option; ties are flagged.
- Deadline presets: 1 h / 1 day / 2 days (default, like Foundry) / until closed. Polls close by themselves.
- Result card: ‘✅ Bear Trap 1 → 19:00 UTC’ with 📋 Copy for WoS.

Who decides:
- The vote is advice, as in the game; R5/R4 decide.
- ‘Use this time’ turns the winner into the event’s repeating cycle, so reminders follow it.

Who sees what:
- Members see counts.
- R5/R4 see names per option, like Seen-by; names go in <bdi>.

Rules:
- One vote per member, checked when they vote. Votes of people who left are dropped.
- Store one row per (poll, member): at most 200 per poll.
- Use public.rate_limit; suggested limits: 10 polls a day per leader, 60 votes an hour per member.
- In alliances, R5/R4 create polls. Ordinary groups could allow anyone; that is the owner’s call.

Free-plan cost:
- Each bump of chat_signals costs one Realtime message per member listening. Signalling every vote would cost about 200 votes × 200 listeners = 40,000 of the 2 million/month.
- Instead: fetch results when the card is on screen or opened, or signal at most once per poll every 30–60 s plus once at close.

Plain words: ‘Vote for a time’, ‘Game time (UTC) and your time’, ‘Closes in 1 day’, ‘You can change your vote’.

LEADERS’ ‘WHEN IS THE ALLIANCE USUALLY ONLINE’ CHART
- Frostline cannot see in-game activity (no game data), so the chart must say what it measures: ‘when members use Frostline’ (opening the chat or sending messages).
- Layout: 7 days × 24 UTC hours over the last 14–28 days, counting different members per hour. Add a peak line: ‘Most online: 19:00–22:00 UTC (21:00–00:00 your time)’.
- Privacy:
  - Aggregate only. Members already cannot see each other’s last-read times.
  - Leaders only.
  - Hide cells with fewer than about 3 people.
- Storage: one row per (alliance, member, UTC day) holding a 24-bit hour mask, so at most 200 × 28 rows per alliance. Update at most once an hour per member; prune daily with cron.
- Optional extra: members tick ‘hours I can usually play’, which gives an availability chart that also covers people who rarely open Frostline.

NO-ACCOUNT CLOCK (open to everyone)
- ‘Game time’: UTC now and your time.
- Countdowns to the daily reset (00:00 UTC) and to Monday 00:00 UTC (the AC/shop week).
- A converter: ‘19:00 UTC = 21:00 for you’.
- Show global events only as ‘usually’, from the community bot’s reference dates, marked ‘check in game’. Young states run different early cycles, so the alliance’s own events (set by R5/R4) are the real schedule.

STORE EVENTS AS REPEATING CYCLES
- Fields: start of one known occurrence (UTC), repeat every N seconds, duration, and optional extra offsets within a cycle (Crazy Joe: Tue plus 2 days).
- In SQL, add hours or seconds, not ‘days’: timestamptz + interval '1 day' follows the session time zone’s daylight-saving changes.
- In the browser, compute with epoch milliseconds and format UTC and local time with Intl.

## Notifications: Supabase free plan, Web Push, phones
SIMPLEST ROBUST PLUMBING (all on the free plan)
pg_cron runs every minute → a SQL function public.push_tick() → only if a reminder is due, pg_net sends one POST → an Edge Function (e.g. ‘chat-push’) → Web Push (VAPID, aes128gcm) → sw.js shows the notification.
- Supabase documents this cron + pg_net + Edge Function pattern (‘Scheduling Edge Functions’).
- A real 2026 project uses the same shape: osubb-app PR #754 runs a send-push function every minute behind a ‘where exists’ guard, claims queued rows with a 5-minute lease, retries after 1/2/4/8 min, deletes devices on 404/410 and prunes old rows daily.
- WoS Oracle sells exactly ‘alerts 60m/30m/10m’ in its paid tracker. The open-source WoS bot offers reminder sets of 30/10/5/0, 10/5/0, 5/0 and 5 min.

SUPABASE FREE PLAN (official docs, Dec 2026)

Cron (pg_cron):
- Install with `create extension pg_cron with schema pg_catalog`.
- Jobs can run every 1–59 seconds up to yearly. Second-based schedules need Postgres 15.1.1.61 or later.
- Recommended: at most 8 jobs running at once, each under 10 minutes.
- The cron.job_run_details history is never cleaned automatically. A one-minute job adds about 43k rows a month, so prune it daily.
- The official docs do not say which plans include it. Third-party guides say all plans, including Free. Confirm with a read-only list_extensions call before writing the migration.

pg_net:
- Asynchronous HTTP from SQL; the API is still beta.
- A request starts only after the transaction commits.
- POST only, with a JSON body. Default timeout is 2000 ms. Built for at most 200 requests per second.
- Responses are kept 6 hours in net._http_response.

Edge Functions on Free:
- 500,000 invocations a month.
- 256 MB memory; 2 s of CPU per request (waiting on network does not count).
- 150 s wall clock and 150 s idle timeout.
- Up to 100 functions and 100 secrets. Outbound ports 25 and 587 are blocked. npm: modules are supported.
- EdgeRuntime.waitUntil() lets the function reply at once and keep working in the background.

Other Free limits:
- Realtime: 2 million messages a month and 200 peak connections. Each database change counts once per listening client.
- Database 500 MB; egress 5 GB.

Pausing:
- Supabase pauses a Free project after a week with too little ‘user database activity’, and reminders stop with it.
- The docs do not say whether cron runs count as activity, so keep the Netlify daily keep-alive.

BUDGET FOR 200-PERSON ALLIANCES
- Example: both bear traps, everyone picks 60/30/10. That is at most 6 due minutes per 2 days per alliance and at most about 600 pushes per hunt day. The ‘only when due’ guard keeps invocations to about 100 a month per alliance.
- Without the guard, calling the function every minute costs 43,200 invocations a month (8.6% of the quota). That is why the guard matters.
- Each push needs ECDH + HKDF + AES-GCM work plus the signed VAPID token (cache the token). Send in batches of about 50–100 per invocation to stay under 2 s of CPU (my estimate).
- Storage is tiny: about 400 device rows, and queue rows pruned after 7 days.

WEB PUSH LIBRARY

Recommended: npm:web-push@3.6.7.
- This is the long-stable release (Jan 2024). Version 4.0.0 shipped in Nov 2026 as an ESM rewrite; that is too new to rely on.
- Use only generateRequestDetails(subscription, payload, {vapidDetails, TTL, urgency, topic}). It returns {endpoint, method:'POST', headers, body (a Buffer)}; send that with fetch().
- It accepts the standard base64url key pair (`web-push generate-vapid-keys --json`).
- Shown working in Supabase Edge Functions by 2025–26 projects (osubb-app PR #754, originalobjective.com Mar 2026).

Alternative: jsr:@negrel/webpush@0.5.0.
- Pure Web Crypto (Deno/Workers/Bun), implements RFC 8291 + RFC 8292, aes128gcm only.
- Wants keys in its own JWK JSON format, so convert from base64url (done in nfl-picks PR #21; a 410 comes back as an error with status 410).

Testability:
- The repo’s function tests import handler.ts directly in Node 22 (node --test). Node cannot resolve npm: or jsr: imports.
- So keep the library import in index.ts and pass a send() function into handle(req, env, deps). Tests inject a fake, as the chat-account tests already fake fetch.

VAPID KEYS
- We generate them once.
- Store VAPID_PRIVATE_KEY, VAPID_PUBLIC_KEY and VAPID_SUBJECT as Edge Function secrets through the Supabase connector (create_edge_function_secret) at deploy time, with the owner’s OK. The owner never pastes anything, and the private key never goes in the repo.
- The public key also goes in chat-api.js; it is public by design.
- The subject must be a mailto: or https URL. Apple answers anything else with 403 BadJwtToken, and Safari rejects https://localhost. Use https://frostline-art.netlify.app.
- The signed token (JWT) must expire within 24 h (web.dev advises 12 h). Apple asks not to refresh it more than once an hour, so cache it per push-service origin.
- Changing the keys breaks every subscription (Apple: VapidPkHashMismatch). Store a key version with each device; the app re-subscribes when it differs.

SENDING RULES
- Always set TTL; web-push’s default is 4 weeks. Use TTL = seconds until the event starts (at least 60), so a late reminder never appears after the start.
- Urgency: high. FCM documents that high-priority messages are delivered at once even in Doze, while normal ones may wait.
- Topic: at most 32 base64url characters (e.g. a hash of event + occurrence), so a newer reminder replaces an older one that is still waiting.
- Payload: Apple’s hard limit is 4 KB, which is also the minimum every push service must accept. Send about 200 bytes of JSON.
- Status codes:
  - 201: sent.
  - 404/410: subscription is dead; delete the device.
  - 413: payload too large.
  - 429: retry after the Retry-After time.
  - 400/403: a setup error; log it, don’t retry forever.
- Allow only known push hosts when a device subscribes: fcm.googleapis.com, updates.push.services.mozilla.com, *.push.apple.com, *.notify.windows.com. Otherwise a member could make the function POST to any host (the osubb review flagged this). Check Samsung Internet’s endpoint on a real phone.
- One row per (person, event, occurrence, minutes before), with a unique key. Claim rows with a lease (`for update skip locked`) and settle them afterwards, so overlapping runs never send twice.

DATABASE SIDE
- A cron job ‘* * * * *’ runs `select public.push_tick()` (SECURITY DEFINER, search_path='').
- push_tick() queues the reminders due now (each person’s picks among 60/30/10), safely if it runs twice.
- If anything is due, it calls net.http_post(function URL, header carrying a random token, timeout about 5000 ms).
  - The token is created inside the database in a private table (e.g. from gen_random_uuid()). It is never in the repo and never pasted.
- The function is deployed with verify_jwt=false, like chat-account. It passes the token to the RPC push_claim(token, limit), which it calls with the secret key; push_claim checks the token.
- The function replies 202 at once and sends inside EdgeRuntime.waitUntil.
- A daily cron job prunes the queue (7 days), cron.job_run_details (a few days) and dead devices.
- The plain-Postgres DB tests have no pg_cron or pg_net:
  - Guard that part of the migration (check pg_available_extensions).
  - Stub cron.schedule and net.http_post in tests/chat-db/prelude.sql. The stub can record calls, so a test can prove there is no HTTP call when nothing is due.

BROWSER AND SERVICE WORKER
- Per-device opt-in button: ‘Turn on reminders on this phone’.
  - In the tap handler, call Notification.requestPermission(), then pushManager.subscribe({userVisibleOnly: true, applicationServerKey}).
  - Then call the RPC push_subscribe(endpoint, p256dh, auth) to save the device.
  - Ask only after a tap, never on page load.
- sw.js today only handles install, activate and fetch. Add:
  - ‘push’: always call showNotification. If no notification is shown, Chrome shows its own generic one and Safari revokes permission.
  - ‘notificationclick’: focus or open the chat.
  - ‘pushsubscriptionchange’: subscribe again and save the new device.
- Let the service worker build the text from the payload (event name, start time in ISO, minutes before) with Intl, so each phone shows its own local time.
- Bump the service worker cache name.
- Add a rate-limited ‘Send me a test’ button to prove it works on the owner’s S24.

ANDROID CHROME
- Works in a browser tab and in the installed app.
- Android wakes the browser for a push even when it is closed (web.dev).
- Chrome needs its own Android notification permission.
- Notification Triggers (local scheduled notifications) never shipped: Chrome’s docs list the origin trial as complete and launch as not started. So reminders need server push.

iOS / iPadOS
- Web Push works only in a web app added to the Home Screen, iOS/iPadOS 16.4 or later.
- The manifest needs display ‘standalone’ or ‘fullscreen’; Frostline’s manifest already has standalone.
- Permission can only be requested from a tap; call subscribe() right in that tap handler.
- Invisible pushes are not allowed; Safari revokes permission if a push shows nothing.
- Notifications appear on the Lock Screen, in Notification Center and on a paired Apple Watch. The Badging API (navigator.setAppBadge) works.
- Servers must be able to reach *.push.apple.com. No Apple developer account is needed.
- In a Safari tab, show ‘Share → Add to Home Screen, then open Frostline from its icon’ instead of the button.

CALENDAR FALLBACK (no account, no server)
- ‘📅 Add to calendar’ builds an .ics file in the browser:
  - DTSTART in UTC (…Z)
  - RRULE, e.g. FREQ=DAILY;INTERVAL=2 for a bear trap, or FREQ=WEEKLY;INTERVAL=2;BYDAY=SU for Foundry
  - VALARM blocks with TRIGGER:-PT60M, -PT30M and -PT10M, ACTION:DISPLAY
  - a stable UID
- iPhone Calendar keeps the alarms.
- Google Calendar reportedly drops VALARMs on import and uses its own default reminders.
- Google Calendar for Android only gained .ics import in Oct 2025 (v2025.41, third-party report). Samsung Calendar is not verified; test on the S24.
- The Google ‘add event’ link (calendar.google.com/calendar/render?action=TEMPLATE&text=…&dates=YYYYMMDDTHHMMSSZ/…&recur=RRULE:…) cannot set reminders reliably, and the app’s deep link ignores recur.
- Calendar copies never update when leaders change a time. Say so next to the button.

## Sources
- https://wostime.com/
- https://wostime.com/events/
- https://wostime.com/gift-codes/
- https://wostime.com/timeline/
- https://www.wosbot.com/
- https://www.wosbot.com/tools
- https://wosoracle.com/
- https://centurygames.helpshift.com/hc/en/64-whiteout-survival/faq/6576-foundry-schedule
- https://centurygames.helpshift.com/hc/en/64-whiteout-survival/faq/6577-why-is-the-event-time-different-from-what-i-voted-for/
- https://centurygames.helpshift.com/hc/en/64-whiteout-survival/faq/7874-what-is-canyon-clash/
- https://centurygames.helpshift.com/hc/en/64-whiteout-survival/faq/6623-what-is-frostfire-mine/
- https://centurygames.helpshift.com/hc/en/64-whiteout-survival/faq/8013-when-does-crazy-joe-start/
- https://centurygames.helpshift.com/hc/en/64-whiteout-survival/faq/6557-when-does-beast-hunting-start/
- https://centurygames.helpshift.com/hc/en/64-whiteout-survival/faq/8015-castle-battle/
- https://centurygames.helpshift.com/hc/en/64-whiteout-survival/faq/6568-why-can-t-i-participate-in-the-event/
- https://www.centurygames.com/?p=4305
- https://outof.games/realms/whiteoutsurvival/guides/397-everything-you-need-to-know-about-bear-hunt-in-whiteout-survival/
- https://outof.games/realms/whiteoutsurvival/guides/498-tundra-arms-league-in-whiteout-survival/
- https://outof.games/realms/whiteoutsurvival/guides/421-how-to-redeem-a-gift-code-in-whiteout-survival/
- https://mobi.gg/en/tips/whiteout-survival-bear-trap
- https://mobi.gg/en/tips/crazy-joe-in-whiteout-survival
- https://mobi.gg/en/tips/whiteout-survival-foundry-battle/
- https://www.bluestacks.com/blog/game-guides/white-out-survival/wos-recurring-events-guide-en.html
- https://www.bluestacks.com/blog/game-guides/white-out-survival/wos-svs-guide-en.html
- https://www.bluestacks.com/blog/game-guides/white-out-survival/wos-crazy-joe-event-guide-en.html
- https://heaven-guardian.com/whiteout-survival-alliance-championship-guide/
- https://heaven-guardian.com/whiteout-survival-frostfire-mine-guide-strategy/
- https://heaven-guardian.com/whiteout-survival-boost-training-speed-capacity/
- https://heaven-guardian.com/whiteout-survival-working-overtime-event-guide/
- https://github.com/whiteout-project/bot
- https://raw.githubusercontent.com/whiteout-project/bot/main/cogs/notification_event_types.py
- https://raw.githubusercontent.com/whiteout-project/bot/main/cogs/notification_system.py
- https://raw.githubusercontent.com/whiteout-project/bot/main/cogs/gift_redemption_results.py
- https://www.pockettactics.com/whiteout-survival/codes
- https://wos-giftcode.centurygame.com/
- https://altema.jp/whiteoutsurvival/itemlist
- https://www.whiteoutsurvival-community.com/tools/wiki/items-db.html
- https://fluffy-woscalc.vercel.app
- https://frostcommand.store/calculators/troop-training
- https://supabase.com/docs/guides/cron
- https://supabase.com/docs/guides/cron/quickstart
- https://supabase.com/docs/guides/cron/install
- https://supabase.com/docs/guides/functions/schedule-functions
- https://supabase.com/docs/guides/database/extensions/pg_net
- https://supabase.com/docs/guides/functions/limits
- https://supabase.com/docs/guides/functions/background-tasks
- https://supabase.com/docs/guides/functions/pricing
- https://supabase.com/docs/guides/platform/billing-on-supabase
- https://supabase.com/docs/guides/platform/manage-your-usage/realtime-messages
- https://supabase.com/docs/guides/platform/free-project-pausing
- https://supabase.com/blog/supabase-cron
- https://jsr.io/@negrel/webpush
- https://www.negrel.dev/blog/deno-web-push-notifications/
- https://github.com/web-push-libs/web-push/blob/v3.6.7/README.md
- https://github.com/web-push-libs/web-push/releases
- https://registry.npmjs.org/web-push
- https://github.com/Alex-Bancila/osubb-app/pull/754
- https://github.com/caseyOptura/nfl-picks/pull/21
- https://www.originalobjective.com/blog/from-lovable-app-to-mobile-pwa-push-notifications-with-supabase
- https://webkit.org/blog/13878/web-push-for-web-apps-on-ios-and-ipados/
- https://developer.apple.com/documentation/usernotifications/sending-web-push-notifications-in-web-apps-and-browsers
- https://web.dev/articles/push-notifications-web-push-protocol
- https://web.dev/articles/push-notifications-faq
- https://developer.chrome.com/blog/push-notifications-on-the-open-web
- https://developer.chrome.com/docs/web-platform/notification-triggers
- https://firebase.google.com/docs/cloud-messaging/android/message-priority
- https://datatracker.ietf.org/doc/html/rfc8292
- https://raw.githubusercontent.com/InteractionDesignFoundation/add-event-to-calendar-docs/main/services/google.md
- https://jetstream.blog/?p=212004
- https://support.google.com/calendar/thread/9627602