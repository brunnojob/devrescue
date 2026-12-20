import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,readFile,rm,symlink} from 'node:fs/promises';
import os from 'node:os';import path from 'node:path';
import {doctor,applyPatch} from '../src/doctor.js';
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
test('a symlinked parent cannot redirect a scan',async t=>{
  if(process.platform==='win32')return t.skip('symlink privileges vary on Windows');
  const root=await mkdtemp(path.join(os.tmpdir(),'devrescue-dir-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  await symlink(root,path.join(root,'link'));
  await assert.rejects(doctor(path.join(root,'link')),/Symlink/);
});
