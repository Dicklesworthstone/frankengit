#!/usr/bin/env node
// Explicit GitHub observations and native PR migration. Saved links grant no authority.
import { dirname, join } from 'node:path';
import { lstat, realpath } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';
import { prepareGithubPullImport,inspectGithubPullImport,executeGithubPullImport,githubPullBranchRequirements } from './lib/github-pull-import.mjs';
import { parsePullJson } from './operator/pull_command.mjs';
import { encode } from './lib/forge-pull-archive-store.mjs';
import { captureGithubPulls,parseGithubPullCapture,GITHUB_PULL_LIMITS,pullSourceNumber } from './lib/github-pull-source.mjs';
import { operatorPath,privateRecordPath,absentRecord,readPrivateOperatorFile,saveOperatorRecord,
  recordDigest,operatorJson,operatorError } from './lib/forge-operator-io.mjs';

const HELP=`usage: node scripts/migrate_github_pulls.mjs capture --repository OWNER/REPO --pull NUMBER [--pull NUMBER...] --out NEW_PRIVATE_FILE [--token-file PRIVATE_GITHUB_TOKEN]
       node scripts/migrate_github_pulls.mjs inspect-capture --capture PRIVATE_FILE --confirm CAPTURE_SHA256
       node scripts/migrate_github_pulls.mjs prepare --capture PRIVATE_FILE --capture-confirm CAPTURE_SHA256 --selection PRIVATE_JSON --workdir NEW_JOB --token-file NATIVE_TOKEN
       node scripts/migrate_github_pulls.mjs prepare-begin --capture PRIVATE_FILE --capture-confirm CAPTURE_SHA256 --selection PRIVATE_JSON --workdir NEW_PREPARATION --token-file NATIVE_TOKEN
       node scripts/migrate_github_pulls.mjs prepare-resume --workdir PREPARATION --confirm PREPARATION_SHA256 [--max-requests 1..8192]
       node scripts/migrate_github_pulls.mjs prepare-status --workdir PREPARATION --confirm PREPARATION_SHA256
       node scripts/migrate_github_pulls.mjs inspect|status --workdir JOB --confirm PLAN_SHA256
       node scripts/migrate_github_pulls.mjs run|recover --workdir JOB --confirm PLAN_SHA256 [--token-file NATIVE_TOKEN] [--ca-file PRIVATE_PEM] [--max-operations 1..8192]
       node scripts/migrate_github_pulls.mjs requirements --workdir JOB --confirm PLAN_SHA256 [--principal HEX32 --out NEW_BRANCH_SELECTION]
capture: [--max-requests 1..4096] [--max-read-bytes 1..268435456] [--max-source-retries 0..10]
Source retries default to 0; an explicit allowance is shared across both observations.
Only eligible source GET failures retry, within the original request/byte/deadline bounds.
run: [--retry-key ORIGINAL_PENDING_KEY]; all: [--timeout-ms 1..300000]
Two equal GitHub observations are NOT an atomic snapshot. Quiesce source edits.
Preparation retains original native open/comment/close requests; reviews become
attributed comments, never approvals. Source/destination credentials are independent.
Required Git objects and exact generated branches must be provisioned separately.
Restartable preparation is offline. Retain preparation_sha256 to resume/status;
only preparation_complete:true permits import_workdir and plan_sha256 to be
passed to the existing sender. The preparation and import-plan pins differ.
Resume/status need no source path or credential and never submit mutations.
Keep original capture/plan pins. Normal resumption recovers uncertainty, not resends.
Exit 0: success (inspect/status may report incomplete); 1: native refusal;
2: preflight refusal; 3: incomplete execution or bounded prepare-resume;
4: retained/uncertain custody or output.`;
function options(args){
  if(!Array.isArray(args)||args.length>230||args.some(v=>typeof v!=='string'||v.length>4096)||args.reduce((n,s)=>n+s.length,0)>32768)throw operatorError('github_pull_arguments');
  const operation=args[0],definitions={
    capture:[['--repository','--pull','--out'],['--token-file','--max-requests','--max-read-bytes','--max-source-retries']],
    'inspect-capture':[['--capture','--confirm'],[]],
    prepare:[['--capture','--capture-confirm','--selection','--workdir','--token-file'],[]],
    'prepare-begin':[['--capture','--capture-confirm','--selection','--workdir','--token-file'],[]],
    'prepare-resume':[['--workdir','--confirm'],['--max-requests']],
    'prepare-status':[['--workdir','--confirm'],[]],
    inspect:[['--workdir','--confirm'],[]],status:[['--workdir','--confirm'],[]],
    run:[['--workdir','--confirm'],['--token-file','--ca-file','--max-operations','--retry-key']],
    recover:[['--workdir','--confirm'],['--token-file','--ca-file','--max-operations']],
    requirements:[['--workdir','--confirm'],['--principal','--out']],
  };
  if(!Object.hasOwn(definitions,operation))throw operatorError('github_pull_command');
  const [required,optional]=definitions[operation],allowed=new Set([...required,...optional,'--timeout-ms']),flags=new Map(),numbers=[];
  for(let i=1;i<args.length;){const k=args[i++],v=args[i++];if(!allowed.has(k)||v===undefined||v.startsWith('--')||flags.has(k)&&k!=='--pull')throw operatorError('github_pull_arguments');
    if(k==='--pull')numbers.push(decimal(v));flags.set(k,v);}
  if(required.some(k=>!flags.has(k)))throw operatorError('github_pull_arguments');
  return {operation,flags,numbers,timeoutMs:pullSourceNumber(decimal(flags.get('--timeout-ms')??'300000'),1,300000)};
}
function decimal(v){if(!/^(0|[1-9][0-9]*)$/.test(v))throw operatorError('github_pull_decimal');return pullSourceNumber(Number(v));}
async function outsideWorktree(value){
  const path=operatorPath(value);
  // Keep the final component untouched for O_NOFOLLOW. Check both the spelling
  // supplied by the caller and its real parent, including parent symlinks.
  for(const parent of new Set([dirname(path),await realpath(dirname(path))])){
    for(let cursor=parent;;cursor=dirname(cursor)){
      if(cursor.split('/').includes('.git'))throw operatorError('github_pull_worktree');
      try{await lstat(join(cursor,'.git'));throw operatorError('github_pull_worktree');}catch(e){if(e.code!=='ENOENT')throw e;}
      if(dirname(cursor)===cursor)break;
    }
  }
  return path;
}
async function write(stream,value,maximumWait){
  const bytes=operatorJson(value);if(Buffer.byteLength(bytes)>1024*1024)throw operatorError('github_pull_output_limit');
  await new Promise((resolve,reject)=>{
    let settled=false;const finish=e=>{if(settled)return;settled=true;clearTimeout(timer);
      setImmediate(()=>{stream.removeListener?.('error',error);e?reject(e):resolve();});};
    const error=e=>finish(e),timer=setTimeout(()=>finish(operatorError('github_pull_output_deadline')),maximumWait);
    stream.once?.('error',error);try{stream.write(bytes,finish);}catch(e){finish(e);}
  });
}
export async function main(args,{stdout=process.stdout,stderr=process.stderr,signal}={}){
  const stop=new AbortController(),abort=()=>stop.abort(),combined=signal?AbortSignal.any([signal,stop.signal]):stop.signal;
  process.on('SIGTERM',abort);process.on('SIGINT',abort);
  let timer,result,pending,execution=false;
  try{
    if(args.length===1&&args[0]==='--help'){await write(stdout,{usage:HELP},10000);return 0;}
    const o=options(args),f=o.flags,deadline=performance.now()+o.timeoutMs;
    timer=setTimeout(abort,o.timeoutMs);
    const check=()=>{combined.throwIfAborted();if(performance.now()>=deadline)throw operatorError('github_pull_deadline');};
    const remaining=()=>{check();return Math.max(1,Math.ceil(deadline-performance.now()));};
    if(o.operation==='capture'){
      const path=await privateRecordPath(await outsideWorktree(f.get('--out')));await absentRecord(path);check();let token=null;
      if(f.has('--token-file')){
        const raw=await readPrivateOperatorFile(await outsideWorktree(f.get('--token-file')),256,check);
        try{token=raw.toString('utf8').replace(/\n$/,'');if(!/^[A-Za-z0-9_]{1,255}$/.test(token))throw operatorError('github_pull_token');}finally{raw.fill(0);}
      }
      const captured=await captureGithubPulls({repository:f.get('--repository'),numbers:o.numbers,token,signal:combined,timeoutMs:remaining(),
        ...(f.has('--max-requests')?{maxRequests:decimal(f.get('--max-requests'))}:{}),
        ...(f.has('--max-source-retries')?{maxSourceRetries:decimal(f.get('--max-source-retries'))}:{}),
        ...(f.has('--max-read-bytes')?{maxReadBytes:decimal(f.get('--max-read-bytes'))}:{})});
      pending={path,capture_sha256:captured.sha256};check();await saveOperatorRecord(path,captured.bytes,check);
      result={type:'github_pull_capture_saved',...pending,pulls:captured.capture.pulls.length,statistics:captured.statistics,
        consistency:captured.capture.consistency,atomic_snapshot:false,mutation_submitted:false};
    }else if(o.operation==='inspect-capture'){
      const bytes=await readPrivateOperatorFile(await outsideWorktree(f.get('--capture')),GITHUB_PULL_LIMITS.bytes,check),sha=recordDigest(bytes);
      if(!/^[0-9a-f]{64}$/.test(f.get('--confirm')??'')||sha!==f.get('--confirm'))throw operatorError('github_pull_pin');
      const capture=parseGithubPullCapture(bytes);check();result={type:'github_pull_capture_inspected',capture_sha256:sha,source:capture.source,
        pulls:capture.pulls.map(e=>({number:e.pull.number,state:e.pull.state,draft:e.pull.draft,merged:e.pull.merged,
          head:e.pull.head,base:e.pull.base,discussion:e.discussion.length,reviews:e.reviews.length,inline:e.inline.length})),
        consistency:capture.consistency,network_accessed:false,mutation_submitted:false};
    }else if(o.operation==='prepare'||o.operation==='prepare-begin'){
      const selected=parsePullJson(await readPrivateOperatorFile(await outsideWorktree(f.get('--selection')),1024*1024,check));
      const prepare=o.operation==='prepare'?prepareGithubPullImport:(await import('./lib/github-pull-preparation.mjs')).beginGithubPullPreparation;
      result=await prepare({workdir:operatorPath(f.get('--workdir')),captureFile:operatorPath(f.get('--capture')),
        captureConfirm:f.get('--capture-confirm'),selection:selected,tokenFile:operatorPath(f.get('--token-file')),timeoutMs:remaining(),signal:combined});
    }else if(o.operation==='prepare-resume'||o.operation==='prepare-status'){
      const {resumeGithubPullPreparation,inspectGithubPullPreparation}=await import('./lib/github-pull-preparation.mjs');
      const operation=o.operation==='prepare-resume'?resumeGithubPullPreparation:inspectGithubPullPreparation;
      result=await operation({workdir:operatorPath(f.get('--workdir')),confirm:f.get('--confirm'),
        ...(f.has('--max-requests')?{maxRequests:decimal(f.get('--max-requests'))}:{}),timeoutMs:remaining(),signal:combined});
    }else if(o.operation==='requirements'){
      const r=await githubPullBranchRequirements({workdir:operatorPath(f.get('--workdir')),confirm:f.get('--confirm'),principal:f.get('--principal'),timeoutMs:remaining(),signal:combined});
      if(r.selection) {
        if(!f.has('--out'))throw operatorError('github_pull_arguments');
        const path=await privateRecordPath(await outsideWorktree(f.get('--out')));await absentRecord(path);check();
        result={...r,selection_path:null};
        pending={path,requirements_sha256:r.requirements_sha256,plan_sha256:r.plan_sha256};
        await saveOperatorRecord(path,encode(r.selection),check);result.selection_path=path;
      }else result={...r,selection_path:null};
    }else if(o.operation==='inspect'){
      result=await inspectGithubPullImport({workdir:operatorPath(f.get('--workdir')),confirm:f.get('--confirm'),timeoutMs:remaining(),signal:combined});
    }else{
      execution=o.operation!=='status';
      result=await executeGithubPullImport({workdir:operatorPath(f.get('--workdir')),confirm:f.get('--confirm'),operation:o.operation,
        ...(f.has('--token-file')?{tokenFile:operatorPath(f.get('--token-file'))}:{}),...(f.has('--ca-file')?{caFile:operatorPath(f.get('--ca-file'))}:{}),
        ...(f.has('--retry-key')?{retryKey:f.get('--retry-key')}:{}),...(f.has('--max-operations')?{maxOperations:decimal(f.get('--max-operations'))}:{}),
        timeoutMs:remaining(),signal:combined});
    }
    await write(stdout,result,Math.min(10000,remaining()));
    if(o.operation==='prepare-resume')return result.preparation_complete?0:3;
    return execution?(result.complete?0:result.state==='refused'?1:3):0;
  }catch(error){
    const code=error.code==='github_pull_bootstrap_principal_required'?'github_pull_arguments':error.code;
    try{await write(stderr,{type:'github_pull_error',code:typeof code==='string'&&/^[A-Za-z0-9_]+$/.test(code)?code:'github_pull_operation_failed',
      ...(pending?{capture_progress:pending}:{}),...(error.import_progress?{import_progress:error.import_progress}:{}),
      ...(error.preparation_progress?{preparation_progress:error.preparation_progress}:{}),
      ...(result?{retained_result:result}:{}),mutation_submitted:execution?null:false,outcome_unknown:execution},10000);}catch{}
    return pending||result||error.import_progress?.directory_created||error.import_progress?.plan_verified||
      error.preparation_progress?.directory_created||error.preparation_progress?.preparation_verified?4:2;
  }finally{clearTimeout(timer);process.removeListener('SIGTERM',abort);process.removeListener('SIGINT',abort);}
}
// main drains owned work and bounds each write. A stalled pipe can still keep Node alive.
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)process.exit(await main(process.argv.slice(2)));
