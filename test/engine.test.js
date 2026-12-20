import {test} from 'node:test';
import assert from 'node:assert/strict';
import {analyze,sanitize,compare,markdown,MAX_BYTES,rules} from '../src/engine.js';
test('deduplicates exact compiler locations, keeps independent locations',()=>{
 const r=analyze('src/api.ts(45,7): error TS2322: mismatch\nsrc/api.ts(45,7): error TS2322: mismatch\nsrc/api.ts:46:2 error TS2322: mismatch');
 assert.equal(r.findings.length,2);assert.equal(r.findings[0].occurrences,2);assert.deepEqual(r.findings[0].location,{file:'src/api.ts',line:45,column:7});
});
test('Python traceback uses last frame without false DNS matches',()=>{
 const r=analyze('Traceback (most recent call last):\n  File "main.py", line 12, in <module>\nModuleNotFoundError: No module named \'requests\'');
 assert.equal(r.findings.length,1);assert.equal(r.findings[0].location.line,12);
});
test('secrets are removed before diagnostics and exports',()=>{
 const raw='password="super-secret"\nAuthorization: Bearer abc123\npostgresql://admin:pass@private/db\nghp_abc123\n\x1b[31mEADDRINUSE\x1b[0m';
 const clean=sanitize(raw);for(const secret of ['super-secret','abc123','admin:pass','\x1b'])assert.ok(!clean.includes(secret));
 assert.equal(analyze(raw).findings[0].id,'port');
});
test('all supported rule families have executable fixtures',()=>{
 const samples=['npm error ERESOLVE','npm ci requires lock sync','Missing script: test','Cannot find module x','ModuleNotFoundError: No module named x','ImportError: cannot import name x','error TS1234: x','EADDRINUSE','ENOSPC','OOMKilled','EACCES','Cannot connect to the Docker daemon','exec format error','password authentication failed','relation "foo" does not exist','ECONNREFUSED 5432','ENOTFOUND','CERT_HAS_EXPIRED','CONFLICT (content)','FAIL test'];
 assert.equal(samples.length,rules.length);samples.forEach((s,i)=>assert.ok(analyze(s).findings.some(f=>f.id===rules[i].id),rules[i].id));
});
test('unknown logs are not claimed healthy and oversized logs fail',()=>{
 assert.equal(analyze('Something unexpected happened').recognized,false);assert.throws(()=>analyze('x'.repeat(MAX_BYTES+1)),/2 MiB/);
});
test('comparison identifies added, absent and recurring signatures',()=>{
 const r=compare(analyze('EADDRINUSE\nENOSPC'),analyze('EADDRINUSE\nOOMKilled'));
 assert.equal(r.added[0].id,'memory');assert.equal(r.resolved[0].id,'disk');assert.equal(r.recurring[0].id,'port');
});

import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
function cli(args, input, env={}) {
  return spawnSync(process.execPath, [resolve('bin/devrescue.js'), ...args], {
    input, encoding:'utf8', timeout:5000,
    env:{...process.env, GITHUB_STEP_SUMMARY:'', DEVRESCUE_ACTION_PATH:'', ...env}
  });
}
for (const [a,b] of [['src/ação.ts','src/conexão.ts'],['src/[id].ts','src/[name].ts']]) {
  test(`TS2322: compare ${a} and ${b} privately at the same position`,t=>{
    const line = file => file+'(8,2): error TS2322: mismatch';
    const result=analyze([line(a),line(b),line(a)].join('\n'));
    assert.deepEqual(result.findings.map(f=>f.occurrences),[2,1]);
    assert.ok(result.findings.every(f=>f.location.file==='[path omitted]'));
    const before=analyze(line(a)), after=analyze(line(b));
    const diff=compare(before,after);
    assert.deepEqual([diff.added.length,diff.resolved.length,diff.recurring.length],[1,1,0]);
    assert.equal(compare(before,analyze(line(a))).recurring.length,1);
    assert.throws(()=>compare(JSON.parse(JSON.stringify(before)),after),/original logs/);
    const dir=mkdtempSync(join(tmpdir(),'devrescue-compare-'));
    t.after(()=>rmSync(dir,{recursive:true,force:true}));
    const paths=[join(dir,'before.log'),join(dir,'after.log')];
    writeFileSync(paths[0],line(a));writeFileSync(paths[1],line(b));
    const run=cli(['compare',...paths]);
    assert.equal(run.status,0,run.stderr);
    assert.deepEqual(JSON.parse(run.stdout),diff);
    for(const output of [run.stdout,JSON.stringify(result),markdown(result)])
      for(const file of [a,b])assert.ok(!output.includes(file));
  });
}
test('rejects binary, invalid UTF-8 and excessive input before matching',()=>{
  for (const text of ['a\0','PK\x03\x04', '\n'.repeat(60000), 'x'.repeat(16385)])
    assert.throws(()=>analyze(text));
  assert.equal(analyze('\n'.repeat(59999)).totalLines,60000);
  assert.equal(analyze('x'.repeat(16384)).recognized,false);
  assert.equal(analyze(('x'.repeat(16383)+'\n').repeat(128)).recognized,false);
  assert.equal(analyze(Array.from({length:250},(_,i)=>'a.ts:'+i+' ENOSPC').join('\n')).findings.length,200);
  for (const input of [Buffer.from([255]),Buffer.alloc(MAX_BYTES+1)]) {
    const r=cli(['analyze','-'],input);
    assert.equal(r.status,2);assert.equal(r.stdout,'');
  }
  assert.equal(cli(['analyze','-'],'relation '.repeat(1800)).status,0);
});
test('local JSON, Markdown, errors and summary contain no log excerpts or runner commands',()=>{
  const dir=mkdtempSync(join(tmpdir(),'devrescue-cli-'));
  try {
    const summary=join(dir,'summary');
    const log='ENOSPC private-sentinel <script>javascript: \x60\x60\x60\n- [x] forged\nAuthorization: Basic private-sentinel\nENV_NAME=private-sentinel\n    at internal.js:812:3\n::warning::private-sentinel\n-----BEGIN PRIVATE'+' KEY-----\nprivate-sentinel';
    const result=cli(['analyze','-','--json','--fail-on-findings'],log,{GITHUB_STEP_SUMMARY:summary});
    assert.equal(result.status,1);
    assert.equal(JSON.parse(result.stdout).sanitizedLog,'');
    assert.equal(result.stdout,cli(['analyze','-','--json'],log.replaceAll('\n','\r\n')).stdout);
    const md=cli(['analyze','-','--markdown'],log);
    assert.equal(md.status,0);
    assert.equal(readFileSync(summary,'utf8'),md.stdout);
    const bad=cli(['analyze',join(dir,'private-sentinel')]);
    assert.equal(bad.status,2);
    assert.doesNotMatch(result.stdout+md.stdout+bad.stderr,/private-sentinel|internal\.js|::warning|<script>|javascript:|forged|\x60\x60\x60/);
    assert.equal(cli(['--help']).status,0);
    assert.equal(cli(['--version']).stdout.trim(),'0.1.0');
    assert.equal(cli(['analyze','-','--fail-on-findings'],'').status,0);
    assert.equal(cli(['analyze','-','--json','--markdown'],'').status,2);
  } finally {rmSync(dir,{recursive:true,force:true});}
});
test('workspace containment and inert log names',()=>{
  const dir=mkdtempSync(join(tmpdir(),'devrescue-action-'));
  try {
    const file=join(dir,'$(echo inert); name.log');
    writeFileSync(file,'ENOSPC');
    const env={DEVRESCUE_ACTION_PATH:process.cwd(),GITHUB_WORKSPACE:dir};
    assert.equal(cli(['analyze',file],undefined,env).status,0);
    for(const bad of ['..\\outside','../outside','C:relative','\\\\host\\share',resolve('package.json')])
      assert.equal(cli(['analyze',bad],undefined,env).status,2);
  } finally {rmSync(dir,{recursive:true,force:true});}
});
test('local analysis does not call network APIs',async t=>{
  const deny=()=>assert.fail('Unexpected network call');
  t.mock.method(globalThis,'fetch',deny);
  t.mock.method((await import('node:net')).Socket.prototype,'connect',deny);
  assert.deepEqual(compare(analyze('ENOSPC'),analyze('ENOSPC')).added,[]);
});
