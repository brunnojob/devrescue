import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import path from 'node:path';

export async function checkedPath(file, workspace, allowMissing = false) {
  if (!file || /[\x00-\x1f\x7f]/.test(file) || file.split(/[\\/]/).includes('..') ||
      /^(?:[\\/]{2}|[A-Za-z]:(?![\\/]))/.test(file) ||
      (process.platform !== 'win32' && /^(?:[A-Za-z]:|\\)/.test(file)) ||
      (process.platform === 'win32' && file.replace(/^[A-Za-z]:/, '').includes(':')))
    throw new Error('Unsafe path.');
  const target = path.resolve(workspace || '.', file);
  if (workspace) {
    const relative = path.relative(workspace, target);
    if (path.isAbsolute(relative) || relative === '..' || relative.startsWith('..' + path.sep))
      throw new Error('Path escapes workspace.');
  }
  for (let p = target; p !== path.dirname(p); p = path.dirname(p)) {
    if (process.platform === 'darwin' && p !== target && ['/var', '/tmp', '/etc'].includes(p)) continue;
    try {
      if ((await lstat(p)).isSymbolicLink()) throw new Error('Symlink paths are not supported.');
    } catch (error) {
      if (!(allowMissing && p === target && error.code === 'ENOENT')) throw error;
    }
  }
  return target;
}

export const noFollow = (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0);
export async function readText(file, limit, workspace) {
  const target = await checkedPath(file, workspace);
  if (!(await lstat(target)).isFile()) throw new Error('Expected regular file.');
  const handle = await open(target, constants.O_RDONLY | noFollow);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > limit) throw new Error('Invalid file or size.');
    const bytes = Buffer.allocUnsafe(Math.min(stat.size, limit) + 1);
    let length = 0;
    while (length < bytes.length) {
      const {bytesRead} = await handle.read(bytes, length, bytes.length - length, null);
      if (!bytesRead) break;
      length += bytesRead;
    }
    if (length !== stat.size) throw new Error('File changed during read.');
    const text = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(bytes.subarray(0,length));
    if (text.includes('\0')) throw new Error('Binary input.');
    return text;
  } finally { await handle.close(); }
}

export async function appendSummary(file, text) {
  const target = await checkedPath(file, null, true);
  try {
    if (!(await lstat(target)).isFile()) throw new Error('Invalid summary file.');
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
  const handle = await open(target, constants.O_APPEND | constants.O_WRONLY | constants.O_CREAT | noFollow, 0o600);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1) throw new Error('Invalid summary file.');
    await handle.appendFile(text);
  } finally { await handle.close(); }
}
