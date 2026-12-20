#!/usr/bin/env node
import {readText, appendSummary} from '../src/files.js';
import {analyze,compare,markdown,MAX_BYTES} from '../src/engine.js';
const args=process.argv.slice(2), command=args.shift();
process.stdout.on('error', error => {
  if (error.code !== 'EPIPE') process.exitCode = 2;
});
function options(flags, allowed) {
  if (flags.some(flag => !allowed.includes(flag)) || new Set(flags).size !== flags.length)
    throw new Error('Invalid options.');
}
async function input(file) {
  if (process.env.DEVRESCUE_ACTION_PATH) {
    if (!process.env.GITHUB_WORKSPACE || !file || file === '-') throw new Error('Expected workspace file.');
    return readText(file, MAX_BYTES, process.env.GITHUB_WORKSPACE);
  }
  if (file && file !== '-') return readText(file, MAX_BYTES);
  if (process.stdin.isTTY) throw new Error('Provide a log file or pipe input.');
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > MAX_BYTES) throw new Error('Log exceeds 2 MiB.');
    chunks.push(chunk);
  }
  return new TextDecoder('utf-8', {fatal:true}).decode(Buffer.concat(chunks));
}
try {
  if(command==='--version') console.log('0.1.0');
  else if(!command||['--help','help','-h'].includes(command)) {
    console.log(`DevRescue 0.1.0 — local troubleshooting, no paid API\n\nUsage:\n  devrescue analyze <log|-> [--json|--markdown] [--fail-on-findings]\n  devrescue compare <before.log> <after.log>\n  devrescue doctor [directory] [--json]\n  devrescue fix [directory] [--apply ignore-env]\n\nUTF-8 text only. 2 MiB, 60,000 lines, 16,384 UTF-16 units per line, 200 findings. Exit 0 success, 1 threshold, 2 invalid input or operation.\nCompare reads original logs. Omitted paths are matched privately.\nDoctor and fix preview append v1 patches. delta contains only the addition.\nOnly fix --apply ignore-env writes the change after validating the current file. No log-derived commands are executed.\nRedaction is best effort. Review reports before sharing.`);
  } else if(command==='analyze') {
    options(args.slice(args[0]?.startsWith('--')?0:1), ['--json','--markdown','--fail-on-findings']);
    if(args.includes('--json') && args.includes('--markdown')) throw new Error('Conflicting formats.');
    const report=analyze(await input(args[0]?.startsWith('--')?null:args[0]));
    const output=args.includes('--json')?JSON.stringify(report,null,2):markdown(report);
    console.log(output);
    if(process.env.GITHUB_STEP_SUMMARY)await appendSummary(process.env.GITHUB_STEP_SUMMARY,markdown(report)+'\n');
    if(args.includes('--fail-on-findings')&&report.findings.length)process.exitCode=1;
  } else if(command==='compare') {
    if(args.length!==2 || args.some(x=>x.startsWith('--')) || args.every(x=>x==='-'))throw new Error('Provide two log paths.');
    console.log(JSON.stringify(compare(analyze(await input(args[0])),analyze(await input(args[1]))),null,2));
  } else if(command==='doctor'||command==='fix') {
    const dir=args[0]&&!args[0].startsWith('--')?args.shift():'.';
    if(command==='doctor') options(args,['--json']);
    else if(args.length && (args.length!==2 || args[0]!=='--apply' || args[1]!=='ignore-env'))
      throw new Error('Unsupported fix.');
    const {doctor,previewPatch,applyPatch}=await import('../src/doctor.js');
    const report=await doctor(dir);
    const patches=report.patches.map(previewPatch);
    if(command==='fix') {
      const id=args[1];
      if(id){const patch=patches.find(p=>p.id===id);if(!patch)throw new Error('No eligible patch.');console.log(JSON.stringify(await applyPatch(report.root,patch)));}
      else console.log(JSON.stringify({message:'Preview only. Review before applying.',patches},null,2));
    } else console.log(JSON.stringify({...report,patches},null,2));
  } else throw new Error('Unknown command.');
} catch {
  console.error('DevRescue: invalid options, unavailable file or invalid input. See --help.');
  process.exitCode=2;
}
