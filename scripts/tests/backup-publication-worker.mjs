// Separate operator process. Only send scheduling points and public receipts
// back to the parent, never the TLS source URLs or child command lines.
import { once } from 'node:events';
import { downloadRepositoryBackup } from '../lib/repository-backup-download.mjs';

const [{ options, stop }] = await once(process, 'message');
const controller = new AbortController();
try {
  const result = await downloadRepositoryBackup({ ...options, signal: controller.signal,
    async onProgress(event) {
      if (event.phase !== 'publication' || event.event.phase !== stop) return;
      const command = once(process, 'message');
      process.send({ paused: stop });
      if ((await command)[0] === 'cancel') controller.abort();
    } });
  const { state, disposition, files_and_directory_synced, archive_readback_verified,
    lfs_readback_verified } = result.publication;
  process.send({ state, disposition, files_and_directory_synced, archive_readback_verified,
    lfs_readback_verified, checkpoint: result.checkpoint, bytes: result.streaming.total_payload_bytes_read });
} catch (error) {
  process.send({ code: error.code, state: error.publication_state });
  process.exitCode = 1;
} finally {
  process.disconnect();
}
