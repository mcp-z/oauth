import assert from 'assert';
import { readFileSync } from 'fs';
import path from 'path';

// Tests run from the package root.
const read = (relative: string): string => readFileSync(path.join(process.cwd(), relative), 'utf8');

describe('unit/readme-example', () => {
  it('shows the Better Auth example the tests run, as it is', () => {
    const example = read('test/lib/better-auth-service.ts').replace(/\r\n/g, '\n').trimEnd();
    const readme = read('README.md').replace(/\r\n/g, '\n');
    assert.ok(readme.includes(`\`\`\`ts\n${example}\n\`\`\``), 'README.md no longer contains test/lib/better-auth-service.ts verbatim');
  });
});
