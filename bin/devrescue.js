#!/usr/bin/env node
import {parseArgs} from 'node:util';
import {readText, appendSummary, writeReport} from '../src/files.js';
import {analyze,compare,markdown,sarif,junit,limitReport,summaryLine,stripAnsi,redact,MAX_BYTES} from '../src/engine.js';
const args=process.argv.slice(2);
let command=args.shift();
// `npm test 2>&1 | devrescue`, `devrescue -` and `devrescue --stdin` are
// shorthand for analyzing piped stdin; bare interactive use shows help.
const implicitInput = !command && !process.stdin.isTTY && !process.env.DEVRESCUE_ACTION_PATH;
if (implicitInput) command='analyze';
else if (command==='-' || command==='--stdin') { args.unshift(command); command='analyze'; }
const usage=`DevRescue 0.1.0 — local troubleshooting, no paid API

Usage:
  devrescue analyze [log|-] [--stdin] [--json|--markdown|--summary-only|--format sarif|junit] [--output <file>] [--redact] [--fail-on-findings|--exit-on-error] [--top <N>] [--no-color]
  devrescue compare <before.log> <after.log> [--no-color]
  devrescue doctor [directory] [--json] [--json-version 1|2] [--no-color]
  devrescue fix [directory] [--json-version 1|2 | --apply ignore-env] [--no-color]

Pipe a log straight in, no temp file needed:
  npm test 2>&1 | devrescue
  npm test 2>&1 | devrescue analyze --stdin
With no log file, analyze reads piped stdin; '-' and --stdin say so explicitly.
--output writes the report as UTF-8 to a new file instead of stdout, creating missing parent directories.
--redact masks bearer tokens, API keys, passwords and email addresses in every exported report format.
--exit-on-error is an alias of --fail-on-findings: exit 1 when at least one failure signature matched, 0 otherwise.

UTF-8 text only. 2 MiB, 60,000 lines, 16,384 UTF-16 units per line, 200 findings. Exit 0 success, 1 threshold, 2 invalid input or operation.
Compare reads original logs. Omitted paths are matched privately.
Doctor and fix previews keep the original JSON by default. Use --json-version 2 for an append preview without the existing file contents.
Only fix --apply ignore-env writes the change after validating the current file. No log-derived commands are executed.
Output is plain text: --no-color, NO_COLOR, or a non-TTY stdout disables ANSI colors, and ANSI escapes are stripped from input logs.
Redaction is best effort. Review reports before sharing.`;
process.stdout.on('error', error => {
  if (error.code !== 'EPIPE') process.exitCode = 2;
});
let noColor = false;
function print(output) {
  const plain = noColor || 'NO_COLOR' in process.env || !process.stdout.isTTY;
  console.log(plain ? stripAnsi(output) : output);
}
function options(flags, allowed) {
  if (flags.some(flag => !allowed.includes(flag)) || new Set(flags).size !== flags.length)
    throw new Error('Invalid options.');
}
const missingLog = new Error('Provide a log file or pipe input.');
async function input(file) {
  if (process.env.DEVRESCUE_ACTION_PATH) {
    if (!process.env.GITHUB_WORKSPACE || !file || file === '-') throw new Error('Expected workspace file.');
    return readText(file, MAX_BYTES, process.env.GITHUB_WORKSPACE);
  }
  if (file && file !== '-') return readText(file, MAX_BYTES);
  if (process.stdin.isTTY) throw missingLog;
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
    console.log(usage);
  } else if(command==='analyze') {
    const file = args[0] && !args[0].startsWith('--') ? args.shift() : null;
    const {values, tokens} = parseArgs({args, options: {
      json: {type:'boolean'}, markdown: {type:'boolean'}, 'summary-only': {type:'boolean'}, format: {type:'string'}, top: {type:'string'},
      'fail-on-findings': {type:'boolean'}, 'exit-on-error': {type:'boolean'}, 'no-color': {type:'boolean'}, stdin: {type:'boolean'}, output: {type:'string'}, redact: {type:'boolean'},
    }, tokens:true});
    options(tokens.map(token => token.name), ['json','markdown','summary-only','format','top','fail-on-findings','exit-on-error','no-color','stdin','output','redact']);
    noColor = Boolean(values['no-color']);
    if (values.stdin && file && file !== '-') throw new Error('--stdin conflicts with a log file.');
    if (values.format !== undefined && !['sarif', 'junit'].includes(values.format)) throw new Error('Unknown format.');
    if ([values.json, values.markdown, values['summary-only'], values.format].filter(Boolean).length > 1)
      throw new Error('Conflicting formats.');
    const top = Number(values.top);
    if (values.top !== undefined && (!/^\d+$/.test(values.top) || !Number.isSafeInteger(top) || top < 1))
      throw new Error('--top expects a positive integer.');
    const log = await input(file);
    if (implicitInput && !log) {
      print(usage);
    } else {
      const full = analyze(log);
      const limited = values.top === undefined ? full : limitReport(full, top);
      const report = values.redact ? redact(limited) : limited;
      const output = values['summary-only'] ? summaryLine(report)
        : values.format === 'sarif' ? JSON.stringify(sarif(report),null,2)
        : values.format === 'junit' ? junit(report)
        : values.json ? JSON.stringify(report,null,2) : markdown(report);
      if (values.output === undefined) print(output);
      else {
        // input() has already required GITHUB_WORKSPACE when running as the Action.
        const workspace = process.env.DEVRESCUE_ACTION_PATH ? process.env.GITHUB_WORKSPACE : null;
        await writeReport(values.output, stripAnsi(output) + '\n', workspace);
        console.error(`DevRescue: report written to ${values.output}`);
      }
      if(process.env.GITHUB_STEP_SUMMARY)await appendSummary(process.env.GITHUB_STEP_SUMMARY,markdown(report)+'\n');
      if((values['fail-on-findings']||values['exit-on-error'])&&full.findings.length)process.exitCode=1;
    }
  } else if(command==='compare') {
    const files = args.filter(x => x !== '--no-color');
    if(args.length - files.length > 1) throw new Error('Invalid options.');
    noColor = files.length !== args.length;
    if(files.length!==2 || files.some(x=>x.startsWith('--')) || files.every(x=>x==='-'))throw new Error('Provide two log paths.');
    print(JSON.stringify(compare(analyze(await input(files[0])),analyze(await input(files[1]))),null,2));
  } else if(command==='doctor'||command==='fix') {
    const dir=args[0]&&!args[0].startsWith('--')?args.shift():'.';
    const {values, tokens}=parseArgs({args,options: {
      'json-version':{type:'string'}, 'no-color':{type:'boolean'},
      ...(command==='doctor'?{json:{type:'boolean'}}:{apply:{type:'string'}}),
    },tokens:true});
    options(tokens.map(token=>token.name), ['json-version','json','apply','no-color']);
    noColor = Boolean(values['no-color']);
    const version=values['json-version'] ?? '1';
    if (!['1','2'].includes(version) || (values.apply!==undefined &&
      (values.apply!=='ignore-env' || values['json-version']!==undefined))) throw new Error('Unsupported fix or JSON version.');
    const {doctor,previewPatch,applyPatch}=await import('../src/doctor.js');
    const report=await doctor(dir);
    if (values.apply) {
      const patch=report.patches.find(p=>p.id===values.apply);
      if (!patch) throw new Error('No eligible patch.');
      print(JSON.stringify(await applyPatch(report.root,patch)));
    } else {
      const preview=command==='doctor'?report:{message:'Preview only. Review before applying.',patches:report.patches};
      const output=version==='2'?{schemaVersion:2,...preview,patches:preview.patches.map(previewPatch)}:preview;
      print(JSON.stringify(output,null,2));
    }
  } else throw new Error('Unknown command.');
} catch (error) {
  if (error === missingLog && command === 'analyze') console.error(usage);
  else console.error('DevRescue: invalid options, unavailable file or invalid input. See --help.');
  process.exitCode=2;
}
