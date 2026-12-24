/**
 * Detect browsers that block or randomize canvas pixel reads.
 *
 * Firefox with privacy.resistFingerprinting and Tor Browser return blank data
 * from getImageData() unless the user allows canvas access; Brave adds small
 * random noise. The editor's pixel tools (Levels, Color Balance, histogram,
 * masks, selections) then give blank or wrong results with no error. Drawing
 * one known colour and reading it back tells the two apart.
 */

const PROBE = [12, 34, 56, 255];

/** True when a read-back of a solid colour does not match what was drawn. */
export function probeCanvasReadback(doc = document) {
  try {
    const canvas = doc.createElement('canvas');
    canvas.width = 4;
    canvas.height = 4;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.fillStyle = `rgb(${PROBE[0]}, ${PROBE[1]}, ${PROBE[2]})`;
    ctx.fillRect(0, 0, 4, 4);
    const data = ctx.getImageData(0, 0, 4, 4).data;
    for (let i = 0; i < data.length; i += 4) {
      for (let c = 0; c < 4; c++) {
        if (data[i + c] !== PROBE[c]) return true;
      }
    }
    return false;
  } catch (_) {
    return true;
  }
}

let _warned = false;

/**
 * Show one warning per page load when canvas reads are protected. Reloading
 * after allowing canvas access re-runs the check.
 */
export function warnIfCanvasReadbackBlocked(showToast) {
  if (_warned) return;
  _warned = true;
  if (!probeCanvasReadback()) return;
  showToast(
    'Your browser protects canvas data, so pixel tools (Levels, Color Balance, '
    + 'histogram, masks) may give blank or wrong results. Allow canvas access '
    + 'for this site, then reload.',
    9000,
  );
}
