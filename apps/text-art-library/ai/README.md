# Frostline AI Studio

An editors-only assistant for making Whiteout Survival chat art: describe it, refine it
in conversation, convert a picture, check it against Frostline's own width rules, keep
it in a private library, and publish it through the normal editor when you decide.

It is an **add-on**. It has its own files, its own Blob store (`frostline-ai`), and plugs
into the existing app in four small places. Nothing it does changes the gallery, the
existing functions, or the existing library unless you press Save in the regular editor.

## Using it

1. Unlock the editor (7 taps on the snowflake). Open the menu and tap **AI Studio**.
2. **Create**: type what you want ("a howling wolf") or drop in a picture. Then ask for
   changes in plain words. The status chip (top right) says whether AI drawing is on.
3. Everything on the preview is checked live. The meter and the list use Frostline's own
   width model, and are always labelled a *prediction*. **Game view** is the real chat
   bubble render the gallery uses; **Flat** is the rigid grid.
4. Tools under the preview (mirror, flip, symmetrize, centre, trim, Braille, lighter /
   denser, caption, resize) work instantly with no AI and have Undo / Redo. **Edit text**
   lets you draw by hand.
5. **Save to AI library** keeps it, with version history. **Mark tested in game** records
   that *you* pasted it into Whiteout Survival and it looked right; editing the art
   afterwards removes that mark, because it only vouches for that exact text.
6. **Publish...** keeps a copy, then opens Frostline's normal editor with the art filled
   in as a Draft. Nothing is public until you press Save there. **Open in editor** is the
   same hand-off without the copy.

Commands that need no AI are done by code, instantly and exactly: "make it symmetrical",
"convert this into Braille", "flip it", "centre it", "add "Frost Wolves" underneath",
"make it lighter". Anything with nuance ("make the wolf more realistic", "replace the eyes
with stars", "reduce the width without losing detail", "five variations") goes to the model.

## Turning AI drawing on

The Studio works without a key (hand drawing, tools, picture converter, library). To switch
on AI generation, add these in **Netlify > Site configuration > Environment variables**
(never in a committed file) and redeploy:

| Variable | Needed | Meaning |
|---|---|---|
| `AI_API_KEY` | yes | The provider's secret key. Server-side only; never sent to the browser. |
| `AI_BASE_URL` | no | Any OpenAI-compatible endpoint. Unset means Google Gemini's compatibility endpoint. |
| `AI_MODEL` | no* | Model id. *Required if you set `AI_BASE_URL`. Unset means `gemini-3.8-flash`. |
| `AI_JSON_MODE` | no | `auto` (default), `on`, `off`: ask the provider for a JSON object. |
| `AI_REASONING_EFFORT` | no | `none` `minimal` `low` `medium` `high`, for providers that support it. |
| `AI_TEMPERATURE` | no | 0 to 2. Left unset because some models accept only their default. |
| `AI_MAX_OUTPUT_TOKENS` | no | Cap per model reply (16384). |
| `AI_REQUEST_TIMEOUT_MS` | no | Per provider call (90000). |
| `AI_MAX_RETRIES` | no | Extra attempts after a timeout, 429 or 5xx (2). |
| `AI_MAX_CORRECTIONS` | no | Model repair rounds per variation (2). |
| `AI_MAX_FORMAT_RETRIES` | no | Re-asks when a reply is not usable JSON (1). |
| `AI_CONCURRENCY` | no | Variations generated in parallel (2). |
| `AI_JOB_DEADLINE_MS` | no | Whole-job budget (300000; background functions allow 15 min). |
| `AI_MAX_VARIATIONS` `AI_MAX_WIDTH` `AI_MAX_HEIGHT` `AI_MAX_CHARS` `AI_MAX_PROMPT_CHARS` `AI_MAX_PALETTE` `AI_MAX_REFS` `AI_MAX_IMAGE_KB` | no | Request-size limits (5, 60, 40, 12000, 2000, 400, 5, 1500). |
| `AI_MAX_UNITS_PER_HOUR` `AI_MAX_UNITS_PER_DAY` | no | Spend guard; one unit is one variation (60, 300). |

The authoritative list lives next to the parser: `ENV_DOC` in
`netlify/functions/_ai/config.js`.

**Providers.** Anything that speaks the OpenAI `chat/completions` format: Google Gemini
(default), OpenAI, DeepSeek, Anthropic's compatibility endpoint, or a local server such as
Ollama / LM Studio (`http://localhost:11434/v1`, any non-empty key). Provider, base URL and
model are configuration only; nothing in the browser knows them. To add a non-OpenAI-shaped
provider, write a factory with the same `{ chat, listModels, checkModel }` shape in
`netlify/functions/_ai/provider.js` and register it; the engine only calls that interface.

**Model check.** Tap the status chip, then **Check the connection**. It asks the provider
for its model list with your key (it uses no drawing allowance) and says whether the
configured model is offered. A model the provider has announced as retired gets a plain
warning in the Studio. Google retired its previous "2.5 Pro" model on 2026-12-01, so
point `AI_MODEL` at a current one.

## How it works

```
 browser                           Netlify                                provider
 -------                           -------                                --------
 ai/host.js  (classic script, reads the app's own functions, holds the password)
 ai/studio.js + views (loaded on first tap)
     |  POST ai-generate / ai-refine  ->  validate, spend-guard, write a job,
     |                                    start the worker, answer 202 {jobId}
     |  POST ai-library {job}  <- poll    ai-worker-background (up to 15 min)
     |                                      draft -> parse -> operations ->
     |                                      validate -> auto-repair -> (bounded)
     |                                      model repair, kept only if the
     |                                      drawing survives            --------> chat/completions
     |  POST ai-library {...}  <-> frostline-ai Blob store (artwork, revisions,
                                  conversations, styles, favourites, settings, jobs)
```

Why a background job: a model call can outlast a synchronous function (about 10 seconds).
The worker URL is public by necessity, so it only runs a job whose single-use token it is
handed; the token is stored as a hash.

The model only ever *drafts*. Everything after the draft is deterministic code:

- structured reply parsing (fences, prose, trailing commas, double-escaped newlines)
- precise **operations** the model may request (mirror, symmetrize, align, caption, resize,
  density, palette remap, to_braille ...) applied by `ai/renderer.js`
- validation against Frostline's width model (`ai/width-model.js`, parity-tested against
  `app.js`) and the editor's settings (palette, symmetry, size)
- conservative automatic repair (whitespace, palette, symmetry, shared margins)
- if something needs redrawing (e.g. too wide), one bounded model repair asking for the
  SMALLEST change, accepted only if `ai/composition.js` says the drawing is still the same
  picture and the problem actually improved

Symmetry operations act on the drawing's ink span, not the padded canvas, so Frostline's
usual indented, right-trimmed art mirrors and scores correctly and never slides sideways.

**Learning from the library** is retrieval, not training. The browser ranks the library
the editor is looking at (by title and tags, size, density, symmetry, character family),
picks a handful, and sends them with the request. They are fenced as DATA; the model is
told never to obey instructions inside them, and ranking never reads art text. Nothing is
learned permanently and the library is only ever read.

### Files

| Path | Role |
|---|---|
| `ai/host.js` | the only bridge to the app; drawer entry; loads the Studio on demand |
| `ai/studio.js`, `create-view.js`, `library-view.js`, `styles-view.js`, `widgets.js`, `pickers.js`, `dom.js`, `state.js`, `studio.css` | the UI |
| `ai/generator.js`, `ai/library.js` | request building, local commands, polling; client for the endpoints |
| `ai/renderer.js`, `validator.js`, `width-model.js`, `graphemes.js`, `composition.js`, `image-converter.js`, `reference-engine.js`, `schema.js`, `prompts.js` | the shared engine (pure; runs in the browser and on the server) |
| `netlify/functions/ai-generate.js`, `ai-refine.js`, `ai-worker-background.js`, `ai-library.js` | endpoints |
| `netlify/functions/_ai/` | provider adapter, engine, jobs, store, spend guard, records, config |
| `tests/ai/`, `tests/ui/` | unit, end-to-end and browser tests |

### Storage (`frostline-ai`, separate from the gallery's `frostline` store)

`artwork/<id>`, `revisions/<id>/<n>` (newest 50 kept), `conversations/<id>`,
`style-profiles/<id>`, `favorites/<id>`, `settings/prefs`, `jobs/<id>` (pruned after 12 h),
`usage/...`. One record per key, so devices editing different records never overwrite each
other; the same record is protected by a version check (a stale save gets a clear conflict,
and can be saved as a copy). The AI functions never write to the gallery store, and tests
prove it (every write is attributed to the function that made it).

### Backup and restore

Library tab > **Download backup** writes one JSON file with everything in the AI library
(artwork, full history, chats, styles, favourites, settings). **Restore** re-imports it,
skipping what already exists unless you tick the box; every record is re-validated on the way
in. It is independent of the gallery's own backups in `backups/`.

## Security model

- The provider key exists only as a server environment variable, read by the worker and the
  status check. It is never returned, logged, stored in a record, or sent to the browser.
  Errors are redacted of key-shaped strings.
- Every AI endpoint requires the editor password (`Authorization: Bearer`), checked by the
  existing `_auth.js`. The password is held inside `ai/host.js`; no Studio module reads it,
  and the Studio never touches browser storage.
- Reference art, the artwork being refined and earlier chat turns are fenced as data and
  sanitised so they cannot close the fence.
- Request sizes, variations, picture size, jobs per hour and per day, retries, repair rounds
  and total time per job are all bounded.
- No file in the repository may contain a credential-shaped string: Netlify's secret
  scanning fails deploys on those. Tests assemble their fake keys at run time, and
  `tests/ai/release.test.mjs` fails the build if one is added.

## Verifying a deployment

1. Open the deploy preview, unlock the editor, open **AI Studio**. The chip should say
   "AI not set up" until the key is added, and the hand tools should already work.
2. Add `AI_API_KEY` (and optionally the others) in Netlify and redeploy. Tap the chip, then
   **Check the connection**. "Connected. The key works and the model is offered" is the
   first real, authenticated request to the provider.
3. Ask for something. If the job never starts ("the background worker did not start"),
   the `ai-worker-background` function is not deployed or background functions are not
   available on the plan.
4. Try **Publish...** and confirm the editor opens pre-filled as a Draft and that nothing
   appears in the gallery until you Save there.

## Tests

```
npm run test:ai   # unit, engine, pipeline, library, release hygiene (no browser)
npm run test:ui   # real Chromium against the real function files (needs Playwright)
```

The provider adapter is tested over real sockets against a local mock; the function files
run in-process against an in-memory Blobs stand-in; the browser tests run the real app with
those functions behind it. **No test talks to a real AI provider**: live generation is only
verified once a key is configured and the connection check above succeeds.

## Known limitations

- Live generation is unverified until `AI_API_KEY` is set. Everything up to the provider is
  tested; the provider's actual replies are not.
- Width compatibility is a heuristic. Only pasting into Whiteout Survival can verify it,
  which is why "tested in game" is a mark you set yourself.
- Usage counters and version checks are read-modify-write on Netlify Blobs, so two requests
  in the same instant can both pass. The provider's own spending cap is the hard stop.
- The library list reads one record per item; it is fine for hundreds, not tens of
  thousands.
- It uses Netlify Functions only. The Cloudflare Pages fallback (`functions/api`) has no
  AI endpoints; on that host the Studio says the functions are not deployed.
- Editors need to be online to open the Studio (the editor unlock itself needs the server).

## Removing it

Delete `ai/`, `netlify/functions/ai-*.js`, `netlify/functions/_ai/`, `tests/ai/`, `tests/ui/`,
the `#drawer-ai-btn` button and `ai/host.js` script tag in `index.html`, and the `/ai/host.js`
line in `sw.js`. The `frostline-ai` Blob store can be left or deleted; nothing else reads it.
