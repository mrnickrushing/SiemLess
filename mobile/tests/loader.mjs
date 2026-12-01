import { readFile } from 'node:fs/promises';
import ts from 'typescript';
export const resolve = (s, c, next) => next(s.startsWith('./') && !/\.\w+$/.test(s) ? s + '.ts' : s, c);
export const load = async (url, c, next) => (url.endsWith('.ts')
  ? { format: 'module', shortCircuit: true, source: ts.transpileModule(await readFile(new URL(url), 'utf8'), { compilerOptions: { module: 'ESNext', target: 'ES2022' } }).outputText } : next(url, c));
