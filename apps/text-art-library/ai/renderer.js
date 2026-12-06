/* Frostline AI Studio — deterministic character rendering engine.
 *
 * The language model decides WHAT to draw; this module does the precise,
 * repeatable work: mirroring, centering, resizing, palette remapping, density,
 * captions, composition. Nothing here calls a network or a model, so every
 * operation is testable and gives the same answer every time.
 *
 * Rules every function follows:
 *  - Works on graphemes (ai/graphemes.js), never UTF-16 units: combining marks,
 *    emoji ZWJ sequences, flags and modifiers are never split.
 *  - Preserves whitespace and indentation unless the operation is explicitly
 *    about them. Regular spaces, NBSP (U+00A0) and ideographic spaces (U+3000)
 *    are all kept as authored.
 *  - Width-aware operations use the existing Frostline model (width-model.js).
 *  - Pure: takes strings/arrays, returns new strings/arrays.
 */

/* This file is the public face of the renderer; the code lives in ai/render/. */

export { normalizeNewlines } from './graphemes.js';
export { toGrid, fromGrid, gridCellWidth, rowVisualWidth, isInk, padGrid } from './render/grid.js';
export { MIRROR_H, MIRROR_V, MIRROR_PAIRS, mirrorGlyph } from './render/glyph.js';
export { mirrorHorizontal, mirrorVertical, symmetryScore, symmetrize } from './render/symmetry.js';
export { alignRows, centerBlock, resizeCanvas, shiftArt, insertRow, deleteRow, duplicateRow, insertColumn, deleteColumn } from './render/layout.js';
export { substituteChars, ASCII_RAMP, BLOCK_RAMP, charDensity, inkRatio, adjustDensity, remapToPalette, toBraille } from './render/tone.js';
export { normalizeWhitespace, trimMargins, addCaption, composeHorizontal, composeVertical } from './render/compose.js';
export { OPERATION_NAMES, applyOperations } from './render/ops.js';
