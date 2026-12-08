/* Frostline AI Studio — client for the AI library and generation endpoints.
 *
 * Thin and typed: each method is one call to /ai-library, /ai-generate or
 * /ai-refine through the host bridge (which holds the editor credentials). Also
 * assembles and restores the independent backup file, page by page, so no single
 * request or response is ever large.
 */

export class ApiError extends Error {
  constructor(code, message, status, data) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.data = data || {};
  }
}

export const BACKUP_FORMAT = 'frostline-ai-backup';

export function createApi(host) {
  async function send(name, body, opts) {
    let res;
    try {
      res = await host.post(name, body, opts);
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
      throw new ApiError('NETWORK', 'Could not reach the server. Check your connection and try again.', 0);
    }
    const { status, data } = res;
    if (status >= 200 && status < 300 && data && data.ok !== false) return data;
    if (status === 404 && !data.error) {
      throw new ApiError('NOT_DEPLOYED', 'The AI Studio functions are not deployed on this site.', 404, data);
    }
    if (status === 401) {
      throw new ApiError('UNAUTHORIZED', 'Your editor session is no longer valid. Lock and unlock the editor, then try again.', 401, data);
    }
    throw new ApiError(data.error || `HTTP_${status}`, data.message || `The request failed (HTTP ${status}).`, status, data);
  }
  const lib = (action, args, opts) => send('ai-library', { action, ...args }, opts);

  const api = {
    /* ---- status and generation ---- */
    status: (probe) => lib('status', { probe: probe === true }).then((d) => d.status),
    submit: (kind, body, opts) => send(kind === 'refine' ? 'ai-refine' : 'ai-generate', body, opts),
    job: (id, opts) => lib('job', { id }, opts).then((d) => d.job),

    /* ---- artwork ---- */
    list: (query) => lib('list', query || {}),
    get: (id) => lib('get', { id }),
    save: (artwork, expectedVersion, note) => lib('save', { artwork, expectedVersion, note }).then((d) => d.artwork),
    remove: (id) => lib('delete', { id }),
    duplicate: (id) => lib('duplicate', { id }).then((d) => d.artwork),
    favorite: (id, value) => lib('favorite', { id, value }),
    verify: (id, state, note, expectedVersion) => lib('verify', { id, state, note, expectedVersion }).then((d) => d.artwork),
    markPublished: (id, pieceId, expectedVersion) => lib('mark-published', { id, pieceId, expectedVersion }).then((d) => d.artwork),
    revisions: (id) => lib('revisions', { id }).then((d) => d.items),
    revision: (id, n) => lib('revision', { id, n }).then((d) => d.revision),
    restore: (id, n, expectedVersion) => lib('restore', { id, n, expectedVersion }).then((d) => d.artwork),

    /* ---- conversations, styles, settings ---- */
    conversations: () => lib('conversation-list').then((d) => d.items),
    conversation: (id) => lib('conversation-get', { id }).then((d) => d.conversation),
    appendTurns: (id, turns, extra) => lib('conversation-append', { id, turns, ...(extra || {}) }).then((d) => d.conversation),
    deleteConversation: (id) => lib('conversation-delete', { id }),
    profiles: () => lib('profile-list').then((d) => d.items),
    saveProfile: (profile, expectedVersion) => lib('profile-save', { profile, expectedVersion }).then((d) => d.profile),
    deleteProfile: (id) => lib('profile-delete', { id }),
    settings: () => lib('settings-get').then((d) => d.settings),
    saveSettings: (settings) => lib('settings-set', { settings }).then((d) => d.settings),
  };

  /* ---- independent backup ------------------------------------------------- */

  /* Builds the whole-library backup object (the caller downloads it). */
  api.exportBackup = async (onProgress = () => {}) => {
    const bundle = {
      format: BACKUP_FORMAT,
      version: 1,
      exportedAt: new Date().toISOString(),
      app: host.version(),
      artwork: [], revisions: {}, conversations: [], profiles: [], favorites: [], settings: {},
    };
    const sections = [['artwork', 'artwork'], ['conversations', 'conversations'], ['profiles', 'profiles'], ['favorites', 'favorites']];
    for (const [section, field] of sections) {
      let offset = 0;
      do {
        const r = await lib('export', { section, offset });
        bundle[field].push(...r.items);
        onProgress(`Exporting ${section}…`);
        offset = r.nextOffset;
      } while (offset != null);
    }
    bundle.settings = (await lib('export', { section: 'settings' })).items[0] || {};
    let n = 0;
    for (const a of bundle.artwork) {
      bundle.revisions[a.id] = (await lib('export', { section: 'revisions', id: a.id })).items;
      onProgress(`Exporting history ${++n} of ${bundle.artwork.length}…`);
    }
    return bundle;
  };

  /* Restores a backup object. Existing records are skipped unless overwrite. A page that fails
   * is counted (`failed`) and the restore carries on with the rest; only a lost session stops it. */
  api.importBackup = async (bundle, { overwrite = false, onProgress = () => {} } = {}) => {
    if (!bundle || bundle.format !== BACKUP_FORMAT || !Array.isArray(bundle.artwork)) {
      throw new ApiError('BAD_BACKUP', 'That file is not a Frostline AI Studio backup.', 0);
    }
    const total = { imported: 0, skipped: 0, rejected: 0, failed: 0 };
    const put = async (section, items, extra = {}) => {
      for (let i = 0; i < items.length; i += 25) {
        const page = items.slice(i, i + 25);
        try {
          const r = await lib('import', { section, items: page, overwrite, ...extra });
          total.imported += r.imported;
          total.skipped += r.skipped.length;
          total.rejected += r.rejected.length;
        } catch (err) {
          if (err instanceof ApiError && err.code === 'UNAUTHORIZED') throw err;       // every later page would fail the same way
          total.failed += page.length;
        }
        onProgress(`Restoring ${section}…`);
      }
    };
    await put('artwork', bundle.artwork);
    for (const [artworkId, items] of Object.entries(bundle.revisions || {})) {
      if (Array.isArray(items) && items.length) await put('revisions', items, { artworkId });
    }
    await put('conversations', bundle.conversations || []);
    await put('profiles', bundle.profiles || []);
    await put('favorites', bundle.favorites || []);
    if (bundle.settings && Object.keys(bundle.settings).length) await put('settings', [bundle.settings]);
    return total;
  };

  return api;
}
