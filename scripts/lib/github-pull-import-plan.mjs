// Foreign aliases remain provenance. Every step goes through a native command.
import { pullFields,pullScope,pullU64,pullCommand,pullHash,preparePullWithIdentity,pullCanonical } from '../operator/pull_command.mjs';
import { outcomeEndpoint } from '../operator/transaction_outcome.mjs';
import { branch } from './branch-bootstrap-protocol.mjs';
import { githubPullCaptureBytes,parseGithubPullCapture,encodeGithubPulls,pullSourceNumber,githubPullFail as fail } from './github-pull-source.mjs';

export const GITHUB_PULL_IMPORT_SCHEMA='frankengit-github-pull-import-v1';
export const GITHUB_PULL_IMPORT_LIMITS=Object.freeze({steps:8192,requestBytes:64*1024*1024});
const L=GITHUB_PULL_IMPORT_LIMITS;
const byRef = (a, b) => Buffer.compare(Buffer.from(a.ref), Buffer.from(b.ref));

// An operator selects real target branches explicitly. Never infer one from a
// fork label, a source URL or a captured default branch.
function overlapsNamespace(ref, namespace) {
  return ref.startsWith(namespace) || namespace.startsWith(ref + '/');
}

function openTargets(rows, namespace) {
  if (!Array.isArray(rows) || !rows.length || rows.length > 4096) fail('open_target_map');
  const seen = new Set();
  return rows.map(row => {
    pullFields(row, ['ref', 'destination']);
    const ref = branch(row.ref), destination = branch(row.destination);
    if (seen.has(ref)) fail('duplicate_open_target');
    if (overlapsNamespace(destination, namespace)) fail('open_target_namespace');
    seen.add(ref);
    return { ref, destination };
  }).sort(byRef);
}

export function collectGithubBranchTips(tips, required, conflict = 'conflicting_open_target_tips') {
  for (const { ref, new_commit } of required) {
    if (tips.has(ref) && tips.get(ref) !== new_commit) fail(conflict);
    tips.set(ref, new_commit);
  }
}

export function githubPullImportSelection(raw){
  const required=['endpoint','scope','namespace'];
  pullFields(raw,[...required,'number_start','numbering','number_offset','merged','drafts','labels','open_targets','open_heads','max_steps','max_request_bytes'],required);
  const scope=pullScope(raw.scope),endpoint=outcomeEndpoint(raw.endpoint);
  let numbering;
  if (Object.hasOwn(raw, 'numbering')) {
    if (raw.numbering !== 'source' || Object.hasOwn(raw, 'number_start')) fail('destination_numbering');
    const offset = Object.hasOwn(raw, 'number_offset') ? pullU64(raw.number_offset) : '0';
    numbering = { numbering: 'source', number_offset: offset };
  } else {
    if (Object.hasOwn(raw, 'number_offset')) fail('destination_numbering');
    numbering = { number_start: pullU64(raw.number_start, 1n) };
  }
  if(scope.object_format!=='sha1')fail('destination_hash_domain');
  // This deliberately narrow generated-name namespace has no escaping or lossy
  // conversion of GitHub fork/ref labels. Actual commands use the native codec.
  if(typeof raw.namespace!=='string'||raw.namespace.length>900||!/^refs\/heads\/(?:[A-Za-z0-9_-]+\/)+$/.test(raw.namespace))fail('destination_namespace');
  const merged=raw.merged??'refuse',drafts=raw.drafts??'refuse';
  if(!['refuse','as-closed'].includes(merged)||!['refuse','as-ordinary'].includes(drafts))fail('lifecycle_consent');
  if (Object.hasOwn(raw, 'labels') && raw.labels !== 'native') fail('label_profile');
  if (Object.hasOwn(raw, 'open_heads') && raw.open_heads !== 'same-repository') fail('open_head_profile');
  // Keep the field order and bytes of previously prepared selections.
  return {endpoint,scope,...numbering,namespace:raw.namespace,merged,drafts,
    ...(raw.labels === 'native' ? { labels: 'native' } : {}),
    ...(raw.open_heads === 'same-repository' ? { open_heads: 'same-repository' } : {}),
    ...(Object.hasOwn(raw, 'open_targets') ? { open_targets: openTargets(raw.open_targets, raw.namespace) } : {}),
    max_steps:pullSourceNumber(raw.max_steps??L.steps,1,L.steps),
    max_request_bytes:pullSourceNumber(raw.max_request_bytes??L.requestBytes,1,L.requestBytes)};
}
// Both capture and inventory validators require sorted, unique positive source numbers.
export function githubPullDestinationNumber(selection, sourceNumber, index) {
  const number = selection.numbering === 'source'
    ? BigInt(sourceNumber) + BigInt(selection.number_offset)
    : BigInt(selection.number_start) + BigInt(index);
  return pullU64(number.toString(), 1n);
}

function parts(value){
  const bytes=Buffer.from(JSON.stringify(value)),result=[];
  for(let at=0;at<bytes.length;){let end=Math.min(at+32*1024,bytes.length);
    while(end<bytes.length&&(bytes[end]&0xc0)===0x80)end--;
    result.push(bytes.subarray(at,end).toString('utf8'));at=end;}
  return {parts:result,sha256:pullHash(bytes)};
}
// Capacity only: no identity is selected or persisted. Nonces, fingerprints and
// derived keys are fixed-width ASCII hex, so these scratch encodings have the
// exact byte length of real intents, including duplicated fields/form escaping.
export function githubPullImportRequestBytes(compiled,check=()=>{}){
  let bytes=0;
  for(const {number,action,fields} of compiled.steps){
    check();
    const intent=preparePullWithIdentity({endpoint:compiled.selection.endpoint,scope:compiled.selection.scope,
      number,action,fields},{nonce:'0'.repeat(32),credential_fingerprint:'0'.repeat(64)});
    bytes+=Buffer.byteLength(pullCanonical(intent));
    if(bytes>compiled.selection.max_request_bytes)fail('import_request_limit');
  }
  return bytes;
}
export function compileGithubPullImport(rawCapture,rawSelection){
  // Detach and fully validate source before any caller can mutate its nested data.
  const bytes=githubPullCaptureBytes(rawCapture),capture=parseGithubPullCapture(bytes),selection=githubPullImportSelection(rawSelection);
  const captureSha256=pullHash(bytes),steps=[],mapping=[],refs=[];let encodedBytes=0;
  const destinations = new Map(selection.open_targets?.map(row => [row.ref, row.destination]));
  const targetTips = new Map(), headTips = new Map();
  const add=(sourceNumber,number,action,fields)=>{
    if(steps.length===selection.max_steps)fail('import_step_limit');
    const command=pullCommand(number,action,fields,selection.scope.object_format);
    encodedBytes+=Buffer.byteLength(command.body);if(encodedBytes>selection.max_request_bytes)fail('import_request_limit');
    steps.push({source_number:sourceNumber,...command});
  };
  for(const [index,entry] of capture.pulls.entries()){
    const p=entry.pull,number=githubPullDestinationNumber(selection,p.number,index);
    if(p.merged&&selection.merged!=='as-closed')fail('merged_requires_consent');
    if(p.draft&&selection.drafts!=='as-ordinary')fail('draft_requires_consent');
    let source_ref=`${selection.namespace}pr-${p.number}/head`;
    const sourceRepo = p.head.repo;
    const usesLiveHead = p.state === 'open' && selection.open_heads === 'same-repository' &&
      sourceRepo?.id === capture.source.id && sourceRepo.full_name.toLowerCase() === capture.source.full_name.toLowerCase();
    if (usesLiveHead) {
      source_ref = branch(`refs/heads/${p.head.ref}`);
      if (overlapsNamespace(source_ref, selection.namespace)) fail('open_head_namespace');
      collectGithubBranchTips(headTips, [{ ref: source_ref, new_commit: p.head.sha }], 'conflicting_open_branch_tips');
    }
    let target_ref=`${selection.namespace}pr-${p.number}/base`;
    const usesLiveTarget = p.state === 'open' && selection.open_targets !== undefined;
    if (usesLiveTarget) {
      target_ref = destinations.get(`refs/heads/${p.base.ref}`);
      if (target_ref === undefined) fail('unmapped_open_target');
      collectGithubBranchTips(targetTips, [{ ref: target_ref, new_commit: p.base.sha }]);
    }
    const fields={source_ref,target_ref,source_tip:p.head.sha,target_tip:p.base.sha,title:p.title,body:p.body??''};
    add(p.number,number,'open',{expected_version:'0',...fields});
    if (selection.labels === 'native' && p.labels.length > 0) {
      add(p.number, number, 'set-labels', { expected_version: '0', labels: p.labels.map(label => label.name) });
    }
    if (!usesLiveHead) refs.push({ref:source_ref,new_commit:p.head.sha});
    if (!usesLiveTarget) refs.push({ref:target_ref,new_commit:p.base.sha});
    mapping.push({source:p.number,source_id:p.id,destination:number,source_state:p.merged?'merged':p.state,
      source_draft:p.draft,destination_state:p.state,source_ref,target_ref});
    let discussion=0;
    const observation=(kind,record)=>{
      const encoded=parts(record);
      for(const [part,payload] of encoded.parts.entries()){
        const header={schema:'frankengit-imported-github-observation-v1',capture_sha256:captureSha256,
          repository:capture.source,source_number:p.number,kind,source_id:record.id,
          encoding:'utf8-json-fragment',sha256:encoded.sha256,part:part+1,parts:encoded.parts.length};
        const body=`Imported GitHub ${kind}. Historical attribution only; not native approval, authority or audit history.\n${JSON.stringify(header)}\n\n${payload}`;
        add(p.number,number,'comment',{expected_version:String(discussion++),body});
      }
    };
    observation('pull-metadata',p);
    for(const row of entry.discussion)observation('discussion-comment',row);
    for(const row of entry.reviews)observation('review',row);
    for(const row of entry.inline)observation('inline-review-comment',row);
    if(p.state==='closed')add(p.number,number,'close',{expected_version:'1',...fields});
  }
  const existingTargets = [...targetTips].map(([ref, new_commit]) => ({ ref, new_commit })).sort(byRef);
  const existingHeads = [...headTips].map(([ref, new_commit]) => ({ ref, new_commit })).sort(byRef);
  // A stacked change can use one live branch as both a head and a base.
  collectGithubBranchTips(targetTips, existingHeads, 'conflicting_open_branch_tips');
  const bootstrapRefs = refs.sort(byRef);
  const requiredRefs = [...bootstrapRefs];
  for (const [ref, new_commit] of targetTips) requiredRefs.push({ ref, new_commit });
  requiredRefs.sort(byRef);
  return {selection,captureSha256,steps,mapping,refs:requiredRefs,bootstrapRefs,existingTargets,existingHeads,encodedBytes,stepsSha256:pullHash(encodeGithubPulls(steps))};
}
