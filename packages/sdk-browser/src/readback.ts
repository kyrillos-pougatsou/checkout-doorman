import { pause } from './env.ts';
import type { Host } from './env.ts';

/**
 * Reads RGBA bytes from the bound read framebuffer of a WebGL2 context
 * without stalling the pipeline: the pixels are copied into a pixel-pack
 * buffer on the GPU side and fetched once a fence reports the copy done.
 * A plain `readPixels` blocks the main thread until the GPU catches up (and
 * makes some browsers print a performance warning into the page's console).
 *
 * Resolves to null when the read-back could not be completed.
 */
export async function readPixelsAsync(gl: Host, width: number, height: number): Promise<Uint8Array | null> {
  const buffer = gl.createBuffer();
  let sync: Host = null;
  try {
    gl.bindBuffer(gl.PIXEL_PACK_BUFFER, buffer);
    gl.bufferData(gl.PIXEL_PACK_BUFFER, width * height * 4, gl.STREAM_READ);
    gl.readPixels(0, 0, width, height, gl.RGBA, gl.UNSIGNED_BYTE, 0);
    gl.bindBuffer(gl.PIXEL_PACK_BUFFER, null);
    sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
    gl.flush();
    for (let i = 0; ; i++) {
      await pause(i < 4 ? 0 : 4);
      const status = gl.clientWaitSync(sync, 0, 0);
      if (status === gl.ALREADY_SIGNALED || status === gl.CONDITION_SATISFIED) break;
      if (status === gl.WAIT_FAILED || i > 300 || gl.isContextLost()) return null;
    }
    const pixels = new Uint8Array(width * height * 4);
    gl.bindBuffer(gl.PIXEL_PACK_BUFFER, buffer);
    gl.getBufferSubData(gl.PIXEL_PACK_BUFFER, 0, pixels);
    gl.bindBuffer(gl.PIXEL_PACK_BUFFER, null);
    return gl.isContextLost() || gl.getError() ? null : pixels;
  } finally {
    try {
      if (sync) gl.deleteSync(sync);
      gl.deleteBuffer(buffer);
    } catch (e) {
      // A lost context has nothing left to release.
    }
  }
}
