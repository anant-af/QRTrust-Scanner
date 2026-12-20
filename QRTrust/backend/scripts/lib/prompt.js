'use strict';

/**
 * Sequential prompter for CLI scripts.
 *
 *  - TTY: characters are read in raw mode (no echo), one at a time even when a
 *    whole line is pasted in a single chunk; Backspace edits; Ctrl+C aborts
 *    (exit 130); Enter / Ctrl+D submit. The stdin listener is removed after
 *    every prompt.
 *  - Non-TTY (piped): stdin is read through ONE readline interface for the
 *    whole run and lines are served in order, so several prompts work with
 *    piped input. EOF yields null.
 */

const readline = require('node:readline');

function askTty(prompt) {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    process.stdout.write(prompt);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let buf = '';

    function cleanup() {
      stdin.off('data', onData);
      stdin.setRawMode(false);
      stdin.pause();
    }
    function onData(chunk) {
      for (const c of chunk) {
        if (c === '\u0003') {                       // Ctrl+C
          cleanup();
          process.stdout.write('\n');
          process.exit(130);
        }
        if (c === '\r' || c === '\n' || c === '\u0004') {
          cleanup();
          process.stdout.write('\n');
          resolve(buf);
          return;
        }
        if (c === '\u007f' || c === '\b') buf = buf.slice(0, -1);
        else if (c >= ' ') buf += c;
      }
    }
    stdin.on('data', onData);
  });
}

function makePrompter() {
  if (process.stdin.isTTY) return { ask: askTty, close() {} };

  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  const queue = [];
  const waiters = [];
  let ended = false;
  rl.on('line', (line) => {
    const w = waiters.shift();
    if (w) w(line); else queue.push(line);
  });
  rl.on('close', () => {
    ended = true;
    waiters.splice(0).forEach((w) => w(null));
  });

  return {
    ask(prompt) {
      process.stdout.write(prompt);
      return new Promise((resolve) => {
        if (queue.length > 0) return resolve(queue.shift());
        if (ended) return resolve(null);
        waiters.push(resolve);
        return undefined;
      });
    },
    close() { rl.close(); },
  };
}

module.exports = { makePrompter };
