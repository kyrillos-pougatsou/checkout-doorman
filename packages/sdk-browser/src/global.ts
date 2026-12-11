import { SDK_VERSION, hostWindow } from './env.ts';
import { getEventToken, identify, init, ready } from './index.ts';

/**
 * Entry point of the static bundle served at `/_dm/v1/sdk.js`.
 *
 *   <script src="/_dm/v1/sdk.js" data-site-key="dm_pk_..." async></script>
 *
 * Installs `window.CheckoutDoorman` and, when the tag carries a site key,
 * starts collection straight away. Optional attributes: `data-endpoint`
 * (collector prefix; by default derived from the script URL) and, for pages
 * with a strict Content-Security-Policy, `data-worker-probe="off"`,
 * `data-frame-probe="off"` and `data-wasm-probe="off"`.
 */
function install(): void {
  try {
    const win = hostWindow();
    // Included twice: the first copy stays in charge.
    if (!win || win.CheckoutDoorman) return;
    win.CheckoutDoorman = Object.freeze({ init, ready, identify, getEventToken, version: SDK_VERSION });

    const script = win.document.currentScript;
    const siteKey = script && script.getAttribute('data-site-key');
    if (!siteKey) return;
    const fromSrc = /^(.+)\/v1\/sdk\.js(?:[?#].*)?$/.exec(script.getAttribute('src') || '');
    init({
      siteKey,
      endpoint: script.getAttribute('data-endpoint') || (fromSrc ? fromSrc[1] : undefined),
      workerProbe: script.getAttribute('data-worker-probe') !== 'off',
      frameProbe: script.getAttribute('data-frame-probe') !== 'off',
      wasmProbe: script.getAttribute('data-wasm-probe') !== 'off',
    });
  } catch (e) {
    // The page carries on without the SDK.
  }
}

install();
