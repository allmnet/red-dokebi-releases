import { browserProtocolLine } from './browser-adapter';

async function main() {
    let input = '';
    process.stdin.setEncoding('utf8');
    for await (const chunk of process.stdin) input += chunk;
    const line = input.split(/\r?\n/).find((item) => item.trim().length > 0) ?? '';
    process.stdout.write(`${await browserProtocolLine(line)}\n`);
}

void main();
