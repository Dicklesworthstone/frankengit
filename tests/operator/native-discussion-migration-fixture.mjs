// Full production archive capture and native migration inputs over existing
// loopback schema peers. This is not Rust-node authority or live migration proof.
import { join } from 'node:path';
import { exportDiscussionArchive } from '../../scripts/lib/forge-discussion-archive.mjs';
import { fixture as archiveFixture, data } from './discussion-archive-fixture.mjs';
import { discussionPeer } from './discussion-operator-fixture.mjs';
export { tenant, repository, actor, mutations } from './discussion-operator-fixture.mjs';

export function fixtureDiscussions(count = 2) {
  const originals = data();
  return Array.from({ length: count }, (_, index) => {
    const row = structuredClone(originals[index % 3 === 0 ? 0 : 1]);
    row.discussion.number = index + 1;
    return row;
  });
}
export async function setup(t, items = fixtureDiscussions(), configuration = {}) {
  const { source = {}, archive: archiveOptions = {}, offset = 1000 } = configuration;
  const f = await archiveFixture(t, { ...source, items });
  const archive = await exportDiscussionArchive({ ...f.options, ...archiveOptions });
  const dest = await discussionPeer(t), root = f.parent, archiveDir = f.options.workdir;
  const options = { ...dest.connection, workdir: join(root, 'migration') };
  const input = { ...options, archiveDir, archiveSha256: archive.archive_sha256, offset };
  const src = { ...f, async close() {
    f.server.closeAllConnections();
    if (f.server.listening) await new Promise((resolve, reject) => f.server.close(error => error ? reject(error) : resolve()));
  } };
  return { root, archiveDir, archive, src, dest, options, input, items };
}
