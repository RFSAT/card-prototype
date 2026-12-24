// Joins the modules and page.html into one self-contained file.
import { readFileSync, writeFileSync } from 'node:fs';
const rd = p => readFileSync(new URL(p, import.meta.url), 'utf8');
const js = ['protocol', 'bank', 'card'].map(n => `// ---- ${n}.js\n` + rd(`../src/${n}.js`).replace(/^import .*\n/gm, '').replace(/^export \{.*\n/gm, '').replace(/^export /gm, '')).join('\n');
writeFileSync(new URL('./card-prototype.html', import.meta.url), rd('./page.html').replace('/*MODULES*/', () => js));
