import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,readFile,rm,symlink} from 'node:fs/promises';
import os from 'node:os';import path from 'node:path';
import {doctor,applyPatch,hash} from '../src/doctor.js';
test('environment checks expose names, never values; patch backs up and refuses stale files',async()=>{
 const root=await mkdtemp(path.join(os.tmpdir(),'devrescue-'));
 try{
 await writeFile(path.join(root,'.env.example'),'TOKEN=secret-value\nDB_URL=x\n');
 await writeFile(path.join(root,'.env'),'TOKEN=private-value\n');await writeFile(path.join(root,'.gitignore'),'node_modules/\n');
 await writeFile(path.join(root,'package.json'),'{"dependencies":{"x":"latest"}}');
 const report=await doctor(root);assert.ok(!JSON.stringify(report).includes('private-value'));assert.ok(!JSON.stringify(report).includes('secret-value'));
 assert.equal(report.findings.find(f=>f.id==='env-missing').detail,'DB_URL');
 await applyPatch(root,report.patches[0]);assert.equal(await readFile(path.join(root,'.gitignore.devrescue.backup'),'utf8'),'node_modules/\n');
 await assert.rejects(()=>applyPatch(root,report.patches[0]),/changed/);
 }finally{await rm(root,{recursive:true,force:true});}
});
test('doctor refuses symlinked sensitive files',async t=>{
 if(process.platform==='win32')return t.skip('symlink privileges vary on Windows');
 const root=await mkdtemp(path.join(os.tmpdir(),'devrescue-'));
 try{await symlink('/etc/passwd',path.join(root,'.env.example'));await assert.rejects(()=>doctor(root),/Symlink/);}finally{await rm(root,{recursive:true,force:true});}
});

import {link} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
test('rejects ambiguous manifest keys, deep JSON, binary and oversized configuration',async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'devrescue-config-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  for(const data of ['{"__proto__":{}}','{"constructor":1}','{"k":{"prototype":0}}','{"k":'+'['.repeat(70)+'0'+']'.repeat(70)+'}',Buffer.from([255]),'{}\0',' '.repeat(262144)+'{}']){
    await writeFile(path.join(root,'package.json'),data);
    await assert.rejects(doctor(root));
  }
});
test('preview omits existing data, backup is exclusive, hard links are never patched',async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'devrescue-fix-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const file=path.join(root,'.gitignore');
  const data='private-sentinel\r\n';
  await writeFile(file,data);
  for (const command of ['doctor','fix']) {
    const p=spawnSync(process.execPath,['bin/devrescue.js',command,root],{encoding:'utf8'});
    assert.equal(p.status,0);
    assert.doesNotMatch(p.stdout+p.stderr,/private-sentinel/);
  }
  const patch=(await doctor(root)).patches[0];
  assert.ok(patch.after.endsWith('.env.local\r\n'));
  await link(file,path.join(root,'other'));
  await assert.rejects(applyPatch(root,patch));
  assert.equal(await readFile(file,'utf8'),data);
  const nested=await mkdtemp(path.join(root,'backup-'));
  await writeFile(path.join(nested,'.gitignore'),data);
  await writeFile(path.join(nested,'.gitignore.devrescue.backup'),'existing');
  await assert.rejects(applyPatch(nested,patch),{code:'EEXIST'});
  assert.equal(await readFile(path.join(nested,'.gitignore'),'utf8'),data);
});
function runCli(...args) {
  const result=spawnSync(process.execPath,['bin/devrescue.js',...args],{encoding:'utf8'});
  assert.equal(result.status,0,result.stderr);
  return JSON.parse(result.stdout);
}
test('doctor and fix export the same round-trippable append v1 without snapshots',async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'devrescue-preview-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  for(const before of [null,'','private-rule/','private-rule/\n','private-rule/\r\n','\uFEFFprivate-rule/\n']){
    const dir=await mkdtemp(path.join(root,'case-')),file=path.join(dir,'.gitignore');
    if(before!==null)await writeFile(file,before);
    const [patch]=runCli('doctor',dir,'--json').patches;
    assert.deepEqual(runCli('fix',dir).patches,[patch]);
    assert.equal(patch.version,1);
    assert.equal(patch.operation,'append');
    assert.equal(patch.beforeHash,hash(before??''));
    assert.ok(!('before' in patch) && !('after' in patch));
    assert.doesNotMatch(JSON.stringify(patch),/private-rule/);
    assert.ok(patch.delta.endsWith(before?.includes('\r\n')?'.env.local\r\n':'.env.local\n'));
    const result=await applyPatch(dir,patch);
    assert.equal(await readFile(file,'utf8'),(before??'')+patch.delta);
    if(before===null)assert.equal(result.backup,null);
    else assert.equal(await readFile(result.backup,'utf8'),before);
    await assert.rejects(applyPatch(dir,patch),/changed/);
  }
});
test('rejects incompatible and tampered previews before any write, then applies the native fix',async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'devrescue-version-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const file=path.join(root,'.gitignore'),before='node_modules/\r\n';
  await writeFile(file,before);
  const [patch]=runCli('fix',root).patches;
  for(const changes of [{version:2},{version:'1'},{operation:'replace'},{delta:patch.delta+'extra\n'},
    {beforeHash:'0'.repeat(64)},{beforeHash:null},{exists:false},{after:patch.delta},{file:'other'},{id:'other'}])
    await assert.rejects(applyPatch(root,{...patch,...changes}));
  const [legacy]=(await doctor(root)).patches;
  await assert.rejects(applyPatch(root,{...legacy,before:'',after:patch.delta}),/mismatch/);
  await assert.rejects(applyPatch(root,{...legacy,after:'wrong'}),/mismatch/);
  assert.equal(await readFile(file,'utf8'),before);
  await assert.rejects(readFile(file+'.devrescue.backup'),{code:'ENOENT'});
  const result=runCli('fix',root,'--apply','ignore-env');
  assert.equal(await readFile(result.backup,'utf8'),before);
  assert.equal(await readFile(file,'utf8'),before+patch.delta);
  assert.deepEqual(runCli('fix',root).patches,[]);
});
test('a symlinked parent cannot redirect a scan',async t=>{
  if(process.platform==='win32')return t.skip('symlink privileges vary on Windows');
  const root=await mkdtemp(path.join(os.tmpdir(),'devrescue-dir-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  await symlink(root,path.join(root,'link'));
  await assert.rejects(doctor(path.join(root,'link')),/Symlink/);
});
