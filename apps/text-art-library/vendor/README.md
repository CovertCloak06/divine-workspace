# Vendored libraries

| File | What | Source | License |
|------|------|--------|---------|
| `supabase-js-2.119.2.min.js` | Supabase browser client (UMD build, defines `window.supabase`) used by Frostline chat | npm `@supabase/supabase-js@2.119.2`, file `dist/umd/supabase.js` (unchanged) | MIT — `supabase-js-LICENSE.txt` |

SHA-256 of `supabase-js-2.119.2.min.js`:
`8816af04d9915dbba1882d6f84f0b402dc40268063a63d9c66d24f52f371c263`

It is served from this site (not a CDN) and only downloaded when someone opens chat,
or in the background for a member who is already signed in on that device.

To update: `npm pack @supabase/supabase-js@<version>`, copy `package/dist/umd/supabase.js`
here under the new version's name, update `LIB_URL` in `chat/chat-api.js`, this table and the hash.
