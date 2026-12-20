import {open, opendir, lstat, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {checkedPath, readText, noFollow} from './files.js';
const LIMIT = 256 * 1024;
const exists = async p => {try {await lstat(p); return true;} catch (e) {if (e.code === 'ENOENT') return false; throw e;}};
export const hash = text => createHash('sha256').update(text).digest('hex');
const localText = (root, name) => readText(name, LIMIT, root);
function manifest(text) {
  const pkg = JSON.parse(text.replace(/^\uFEFF/, ''));
  const object = value => value && typeof value === 'object' && !Array.isArray(value);
  if (!object(pkg)) throw new Error('Invalid manifest.');
  const pending = [[pkg, 0]];
  while (pending.length) {
    const [value,depth] = pending.pop();
    if (depth > 64) throw new Error('Manifest too deep.');
    for (const [key,child] of Object.entries(value)) {
      if (['constructor','prototype','__proto__'].includes(key)) throw new Error('Invalid key.');
      if (child && typeof child === 'object') pending.push([child,depth+1]);
    }
  }
  for (const key of ['dependencies','devDependencies'])
    if (key in pkg && !object(pkg[key])) throw new Error('Invalid dependencies.');
  return pkg;
}
function addition(before) {
  const nl = before.includes('\r\n') ? '\r\n' : '\n';
  return (before && !before.endsWith('\n') ? nl : '')+['','# Local credentials','.env','.env.local',''].join(nl);
}
function needsIgnore(text) {
  return !text.split(/\r?\n/).some(line => ['.env','/.env'].includes(line.trim()));
}
export function previewPatch({id,file,beforeHash,exists,before}) {
  return {version:1,operation:'append',id,file,beforeHash,exists,delta:addition(before)};
}
function envKeys(text) {return [...text.matchAll(/^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=/gm)].map(m=>m[1]);}
export async function doctor(directory) {
  const root = await checkedPath(directory), findings = [], patches = [];
  const add = (id, title, detail, severity='warning') => findings.push({id,title,detail,severity});
  let entries=0;
  async function list(dir) {
    const files=[];
    for await (const file of await opendir(dir)) {
      if (++entries>20000) throw new Error('Too many directory entries.');
      files.push(file);
    }
    return files.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
  }
  const top=await list(root), names=top.map(e=>e.name);
  const locks = ['package-lock.json','yarn.lock','pnpm-lock.yaml','bun.lock','bun.lockb'].filter(n=>names.includes(n));
  if (locks.length > 1) add('mixed-lockfiles','Multiple package manager lockfiles',locks.join(', '));
  if (names.includes('package.json')) {
    const pkg = manifest(await localText(root,'package.json'));
    if (!locks.length) add('no-lockfile','No package manager lockfile','Commit a lockfile for reproducible CI installs.');
    if (!pkg.engines?.node && !names.includes('.nvmrc') && !names.includes('.node-version')) add('node-version','Node version is not documented','Declare engines.node or a runtime version file.');
    for (const script of ['test','build']) if (!pkg.scripts?.[script]) add(`script-${script}`,`No ${script} script`,`Check whether this project needs a ${script} script.`,'info');
    for (const [name,version] of Object.entries({...pkg.dependencies,...pkg.devDependencies})) if (typeof version==='string' && /^(?:\*|latest)$/.test(version) && /^(@[\w.-]+\/)?[\w.-]{1,214}$/.test(name)) add('floating-version',`Unbounded dependency: ${name}`,'Choose a compatible version and retain the lockfile.');
  }
  if (names.includes('.env.example')) {
    const required = envKeys(await localText(root,'.env.example'));
    const defined = names.includes('.env') ? envKeys(await localText(root,'.env')) : [];
    const present = new Set(defined);
    const missing = [...new Set(required)].filter(k=>!present.has(k));
    if (missing.length) add('env-missing','Missing environment variable declarations',missing.join(', '));
  }
  const ignore = names.includes('.gitignore') ? await localText(root,'.gitignore') : '';
  // Only a narrow, reviewable patch is automatic. Never invent secret values.
  if (needsIgnore(ignore)) {
    add('env-ignore','Local .env is not explicitly ignored','Add .env to .gitignore; already tracked files require separate review.');
    patches.push({id:'ignore-env',file:'.gitignore',before:ignore,after:ignore+addition(ignore),beforeHash:hash(ignore),exists:names.includes('.gitignore')});
  }
  // Bounded scan; skip dependencies, build output, VCS, secrets and symlinks.
  let scanned = 0;
  async function walk(dir, depth=0) {
    if (depth>5 || scanned>=500) return;
    for (const e of depth ? await list(dir) : top) {
      if (scanned>=500) return;
      if (e.isSymbolicLink() || e.name.startsWith('.') || ['node_modules','dist','build','vendor','coverage'].includes(e.name)) continue;
      const full=path.join(dir,e.name);
      if (e.isDirectory()) {await walk(full,depth+1); continue;}
      if (!e.isFile() || !/\.(?:[cm]?[jt]sx?|py|ya?ml|json|md|sh)$/.test(e.name)) continue;
      scanned++;
      const stat=await lstat(full); if(!stat.isFile() || stat.size>LIMIT) continue;
      let data;
      try { data=await readText(full,LIMIT,root); }
      catch (error) {
        if (error.code==='ERR_ENCODING_INVALID_ENCODED_DATA' || error.message==='Binary input.') continue;
        throw error;
      }
      const conflict=data.split(/\r?\n/).findIndex(s=>/^<{7} |^>{7} /.test(s));
      if(conflict>=0) add('conflict-marker','Unresolved conflict marker',`${path.relative(root,full)}:${conflict+1}`,'error');
    }
  }
  await walk(root);
  return {root,findings,patches,scanned,limits:'Scans up to 500 source files, 20000 directory entries, depth 5, 256 KiB per file. It does not validate secret values or execute project scripts.'};
}
export async function applyPatch(root, patch) {
  if(!patch || patch.id!=='ignore-env' || patch.file!=='.gitignore' ||
    typeof patch.exists!=='boolean' || typeof patch.beforeHash!=='string' ||
    !/^[a-f0-9]{64}$/.test(patch.beforeHash)) throw new Error('Unsupported patch.');
  const append = patch.version===1 && patch.operation==='append' && typeof patch.delta==='string';
  // Accept full legacy snapshots only when both match the current file and permitted edit.
  const fields = ['id','file','exists','beforeHash',...(append ? ['version','operation','delta'] : ['before','after'])];
  if(Object.keys(patch).length!==fields.length || !fields.every(key=>Object.hasOwn(patch,key)))
    throw new Error('Unsupported patch format.');
  root=await checkedPath(root);
  const target=path.join(root,patch.file), present=await exists(target);
  if(present!==patch.exists) throw new Error('File changed since preview.');
  const before=present?await localText(root,patch.file):'';
  if(hash(before)!==patch.beforeHash) throw new Error('File changed since preview.');
  const delta=addition(before);
  if(!needsIgnore(before) || (append ? patch.delta!==delta : patch.before!==before || patch.after!==before+delta))
    throw new Error('Patch content mismatch.');
  if(present) {
    const handle=await open(target,constants.O_RDWR | constants.O_APPEND | noFollow);
    try {
      const stat=await handle.stat();
      if(!stat.isFile() || stat.nlink!==1 || stat.size!==Buffer.byteLength(before))
        throw new Error('File changed since preview.');
      const original=Buffer.alloc(stat.size);
      const {bytesRead}=await handle.read(original,0,stat.size,0);
      if(bytesRead!==stat.size || hash(original)!==patch.beforeHash) throw new Error('File changed since preview.');
      await writeFile(target+'.devrescue.backup',original,{flag:'wx',mode:0o600});
      await handle.appendFile(delta);
    } finally { await handle.close(); }
  } else await writeFile(target,delta,{flag:'wx'});
  return {file:target,backup:present?target+'.devrescue.backup':null};
}

