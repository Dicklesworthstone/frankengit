import test from 'node:test';
import assert from 'node:assert/strict';
import { captureGithubPulls,encodeGithubPulls,parseGithubPullCapture } from '../../scripts/lib/github-pull-source.mjs';
import { compileGithubPullImport,githubPullImportSelection } from '../../scripts/lib/github-pull-import-plan.mjs';
import { pullHash } from '../../scripts/operator/pull_command.mjs';
import { githubPeer,AT } from './github-pull-fixture.mjs';
export const target=()=>({endpoint:'https://destination.test/repo',scope:{tenant_id:'11'.repeat(16),repository_id:'22'.repeat(16),
  repository_incarnation:'33'.repeat(16),principal_id:'44'.repeat(16),object_format:'sha1'},number_start:'100',namespace:'refs/heads/import/github/'});
function restored(steps){const groups=[];let current;
 for(const step of steps.filter(s=>s.action==='comment')){
  const cut=step.fields.body.indexOf('\n\n'),[warning,header]=step.fields.body.slice(0,cut).split('\n');assert.match(warning,/not native approval/);
  const h=JSON.parse(header);if(h.part===1){current={header:h,parts:[]};groups.push(current);}assert.equal(h.part,current.parts.length+1);
  assert.equal(h.sha256,current.header.sha256);current.parts.push(step.fields.body.slice(cut+2));
 }
 return groups.map(g=>{assert.equal(g.parts.length,g.header.parts);const bytes=Buffer.from(g.parts.join(''));assert.equal(pullHash(bytes),g.header.sha256);return {kind:g.header.kind,record:JSON.parse(bytes)};});
}
test('compiles only native open/comment/close with exact historical refs and attribution',async t=>{
 const f=await githubPeer(t),c=(await captureGithubPulls(f.options)).capture,p=compileGithubPullImport(c,target());
 assert.deepEqual(p.steps.map(s=>s.action),['open','comment','comment','comment','comment']);assert.equal(p.mapping[0].destination,'100');
 assert.equal(p.steps[0].fields.body,c.pulls[0].pull.body);assert.equal(p.steps[0].fields.source_tip,c.pulls[0].pull.head.sha);
 assert.equal(p.steps[0].fields.source_ref,'refs/heads/import/github/pr-9/head');assert.equal(p.refs.length,2);
 assert.deepEqual(p.steps.filter(s=>s.action==='comment').map(s=>s.fields.expected_version),['0','1','2','3']);
 const r=restored(p.steps);assert.deepEqual(r.map(x=>x.record),[c.pulls[0].pull,c.pulls[0].discussion[0],c.pulls[0].reviews[0],c.pulls[0].inline[0]]);
 assert.equal(r[2].record.state,'APPROVED');assert.equal(p.steps.filter(s=>s.action==='approve'||s.action==='merge').length,0);
 assert.equal(p.captureSha256,pullHash(encodeGithubPulls(c)));assert.deepEqual(compileGithubPullImport(c,target()),p);
});
test('splits large review and diff provenance without changing BOM/CRLF/Unicode bytes',async t=>{
 const f=await githubPeer(t,{alter:s=>{if(s.kind==='reviews')s.value[0].body='\ufeff'+('雪\r\n'.repeat(10000));
  if(s.kind==='inline'){s.value[0].diff_hunk='💻'.repeat(15000);s.value[0].body='\ufeff\r\n';}}});
 const c=(await captureGithubPulls(f.options)).capture,p=compileGithubPullImport(c,target()),r=restored(p.steps);
 assert(p.steps.length>5);assert.deepEqual(r[2].record,c.pulls[0].reviews[0]);assert.deepEqual(r[3].record,c.pulls[0].inline[0]);
 assert(p.steps.every(s=>Buffer.byteLength(s.body)<=256*1024));
});
test('metadata-less body remains null in provenance but empty in native field',async t=>{
 const f=await githubPeer(t,{alter:s=>{if(s.kind==='pull')s.value.body=null;}}),c=(await captureGithubPulls(f.options)).capture;
 const p=compileGithubPullImport(c,target());assert.equal(p.steps[0].fields.body,'');assert.equal(restored(p.steps)[0].record.body,null);
});
for(const [name,changes,consent] of [['draft',{draft:true},{drafts:'as-ordinary'}],
 ['merged',{state:'closed',merged:true,closed_at:AT,merged_at:AT,merge_commit_sha:'d'.repeat(40)},{merged:'as-closed'}]])test(`${name} needs explicit destination lifecycle consent`,async t=>{
 const f=await githubPeer(t,{alter:s=>{if(s.kind==='pull')Object.assign(s.value,changes);}}),c=(await captureGithubPulls(f.options)).capture;
 assert.throws(()=>compileGithubPullImport(c,target()),/requires_consent/);const p=compileGithubPullImport(c,{...target(),...consent});
 assert.equal(p.steps.at(-1).action,name==='merged'?'close':'comment');if(name==='merged')assert.equal(p.steps.at(-1).fields.expected_version,'1');
});
test('native title/body limits refuse compilation rather than truncating captured source',async t=>{
 for(const [key,v] of [['title','x'.repeat(257)],['body','x'.repeat(65537)]]){
  const f=await githubPeer(t,{alter:s=>{if(s.kind==='pull')s.value[key]=v;}}),c=(await captureGithubPulls(f.options)).capture;
  assert.throws(()=>compileGithubPullImport(c,target()),/invalid_pull_text/);assert.equal(c.pulls[0].pull[key],v);
 }
});
test('exact u64 numbering and per-PR branch bases do not alias historical tips',async t=>{
 const f=await githubPeer(t,{pulls:[9,17],alter:s=>{if(s.kind==='pull'&&s.n===17)s.value.base.sha='c'.repeat(40);}}),c=(await captureGithubPulls(f.options)).capture;
 const p=compileGithubPullImport(c,{...target(),number_start:'18446744073709551614'});
 assert.deepEqual(p.mapping.map(r=>r.destination),['18446744073709551614','18446744073709551615']);assert.equal(new Set(p.refs.map(r=>r.ref)).size,4);
 assert.throws(()=>compileGithubPullImport(c,{...target(),number_start:'18446744073709551615'}),/u64/);
});
test('compile rejects unknown fields, authorization overrides, domain translation and limits',async t=>{
 const f=await githubPeer(t),c=(await captureGithubPulls(f.options)).capture;
 for(const delta of [{force:true},{source_actor:'admin'},{namespace:'refs/heads/'},{namespace:'refs/heads/../'},{namespace:'refs/tags/import/'},
  {number_start:100},{number_start:'01'},{scope:{...target().scope,object_format:'sha256'}},{merged:'merge'},{drafts:'ignore'},
  {max_steps:1},{max_request_bytes:1}])assert.throws(()=>compileGithubPullImport(c,{...target(),...delta}));
 const bad=structuredClone(c);bad.pulls[0].reviews[0].authority=true;assert.throws(()=>compileGithubPullImport(bad,target()));
 assert.deepEqual(parseGithubPullCapture(encodeGithubPulls(c)),c);assert.equal(githubPullImportSelection(target()).namespace,target().namespace);
});

test('native labels are opt-in, canonical and independently bounded during offline planning', async t => {
  const source = await githubPeer(t);
  const { capture } = await captureGithubPulls(source.options);
  const row = capture.pulls[0].pull;
  row.labels.push({ ...row.labels[0], id: '12', name: 'Area / UI' });
  const optIn = { ...target(), labels: 'native' };
  const plan = compileGithubPullImport(capture, optIn);
  assert.deepEqual(plan.steps[1].fields, { expected_version: '0', labels: ['Area / UI', 'bug'] });
  assert.deepEqual(restored(plan.steps)[0].record.labels, row.labels);
  assert.throws(() => compileGithubPullImport(capture, { ...target(), labels: false }), /label_profile/);
  for (const name of ['bug', '雪'.repeat(22)]) {
    row.labels[1].name = name;
    assert.throws(() => compileGithubPullImport(capture, optIn));
    assert.equal(compileGithubPullImport(capture, target()).steps.length, 5);
  }
  row.labels = [];
  assert.equal(compileGithubPullImport(capture, optIn).steps.length, 5);
});

test('live destination targets are explicit, pinned and limited to open PRs', async t => {
  const upstream = await githubPeer(t, { pulls: [9, 17], discussions: 0, reviews: 0, inlines: 0 });
  const { capture } = await captureGithubPulls(upstream.options);
  const map = { ref: 'refs/heads/main', destination: 'refs/heads/releases/trunk' };
  const selected = { ...target(), open_targets: [map] };
  const plan = compileGithubPullImport(capture, selected);
  assert.deepEqual(plan.existingTargets, [{ ref: map.destination, new_commit: 'b'.repeat(40) }]);
  assert.equal(plan.refs.length, 3);
  assert.deepEqual(plan.bootstrapRefs.map(row => row.ref), [9, 17].map(n =>
    'refs/heads/import/github/pr-' + n + '/head').sort());
  for (const step of plan.steps.filter(row => row.action === 'open')) {
    assert.equal(step.fields.target_ref, map.destination);
    assert.equal(step.fields.target_tip, 'b'.repeat(40));
    assert.equal(step.fields.source_tip, 'a'.repeat(40));
  }
  for (const invalid of [[], [map, map], [{ ...map, destination: 'refs/heads/import' }],
    [{ ...map, destination: target().namespace + 'pr-9/base' }], [{ ...map, destination: 'refs/tags/release' }]]) {
    assert.throws(() => githubPullImportSelection({ ...target(), open_targets: invalid }));
  }
  const last = capture.pulls[1].pull;
  last.base.sha = 'e'.repeat(40);
  assert.throws(() => compileGithubPullImport(capture, selected), /conflicting_open_target_tips/);
  last.base.ref = 'older';
  assert.throws(() => compileGithubPullImport(capture, selected), /unmapped_open_target/);
  last.state = 'closed';
  last.closed_at = AT;
  const mixed = compileGithubPullImport(capture, selected);
  assert.equal(mixed.mapping[1].target_ref, target().namespace + 'pr-17/base');
  assert.equal(mixed.bootstrapRefs.length, 3);
  assert.equal(mixed.existingTargets.length, 1);
});

test('same-repository heads use their native branch while fork, deleted and closed heads stay private', async t => {
  const upstream = await githubPeer(t, { pulls: [9, 17], discussions: 0, reviews: 0, inlines: 0 });
  const { capture } = await captureGithubPulls(upstream.options);
  const first = capture.pulls[0].pull, second = capture.pulls[1].pull;
  first.head.repo = { ...capture.source };
  const selection = { ...target(), open_heads: 'same-repository',
    open_targets: [{ ref: 'refs/heads/main', destination: 'refs/heads/trunk' }] };
  const plan = compileGithubPullImport(capture, selection);
  assert.equal(plan.mapping[0].source_ref, 'refs/heads/topic');
  assert.equal(plan.mapping[1].source_ref, target().namespace + 'pr-17/head');
  assert.deepEqual(plan.existingHeads, [{ ref: 'refs/heads/topic', new_commit: first.head.sha }]);
  assert.deepEqual(plan.bootstrapRefs, [{ ref: plan.mapping[1].source_ref, new_commit: second.head.sha }]);
  second.head.repo = null;
  assert.equal(compileGithubPullImport(capture, selection).mapping[1].source_ref, plan.mapping[1].source_ref);
  second.head.repo = { ...capture.source };
  second.head.sha = 'd'.repeat(40);
  assert.throws(() => compileGithubPullImport(capture, selection), /conflicting_open_branch_tips/);
  second.head.ref = 'trunk';
  assert.throws(() => compileGithubPullImport(capture, selection));
  second.head.ref = 'import/github/pr-9/head';
  assert.throws(() => compileGithubPullImport(capture, selection), /open_head_namespace/);
  first.state = second.state = 'closed';
  first.closed_at = second.closed_at = AT;
  const historical = compileGithubPullImport(capture, selection);
  assert.equal(historical.bootstrapRefs.length, 4);
  assert.deepEqual(historical.existingHeads, []);
});

test('source numbering preserves gaps and uses exact decimal offsets for every native command', async t => {
  const upstream = await githubPeer(t, { pulls: [9, 17] });
  const { capture } = await captureGithubPulls(upstream.options);
  const { number_start, ...base } = target();
  const selected = { ...base, numbering: 'source', labels: 'native' };
  const compiled = compileGithubPullImport(capture, selected);
  assert.deepEqual(compiled.mapping.map(r => [r.source, r.destination]), [[9, '9'], [17, '17']]);
  for (const step of compiled.steps) assert.equal(step.number, String(step.source_number));
  assert.deepEqual(compileGithubPullImport(capture, { ...selected, number_offset: '0' }), compiled);

  const exact = { ...selected, number_offset: '18446744073709551598' };
  assert.deepEqual(compileGithubPullImport(capture, exact).mapping.map(r => r.destination),
    ['18446744073709551607', '18446744073709551615']);
  assert.throws(() => compileGithubPullImport(capture, { ...exact, number_offset: '18446744073709551599' }), /u64/);
  for (const delta of [{ number_start }, { numbering: 'discard' }, { number_offset: '01' },
    { number_offset: -1 }, { number_offset: null }]) {
    assert.throws(() => githubPullImportSelection({ ...selected, ...delta }));
  }
  assert.throws(() => githubPullImportSelection({ ...target(), number_offset: '1' }));
  assert.throws(() => githubPullImportSelection(base));

  // Selection bytes from the consecutive-number format at ae11783.
  assert.equal(pullHash(Buffer.from(JSON.stringify(githubPullImportSelection(target())))),
    '4d3243dd71c2f62a1adc9d382546b82a7fa6471371b0d84242997a7e9a28696f');
});
