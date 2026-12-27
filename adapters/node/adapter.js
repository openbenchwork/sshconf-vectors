#!/usr/bin/env node
// CLI adapter for the npm package `ssh2-config` (nak2k/node-ssh2-config 0.1.0).
//
// Single request:
//   node adapter.js --config /path/home/.ssh/config --home /path/home \
//     --host alpha --keys user,port [--local-user ubuntu]
// Batch (JSON Lines on stdin, one response line per request):
//   node adapter.js --batch < requests.jsonl
//
// Response: {"ok": true, "library": "ssh2-config", "version": "0.1.0",
//            "options": {"user": ["alice"]}, "unsupported": []}
// or {"ok": false, "library": "ssh2-config", "version": "0.1.0", "error": "..."}
'use strict';

const path = require('path');
const fs = require('fs');

const LIBRARY = 'ssh2-config';
const VERSION = '0.1.0';

function loadLibrary() {
  const candidate = process.env.SSH2_CONFIG_PATH ||
    path.join(__dirname, 'node_modules', 'ssh2-config');
  return require(candidate);
}

const sshConfig = loadLibrary();

function scalar(value) {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value === 'boolean') {
    return value ? 'yes' : 'no';
  }
  return String(value);
}

function flatten(value, out) {
  if (value === null || value === undefined) {
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      flatten(item, out);
    }
    return;
  }
  const text = String(value).trim();
  if (text !== '') {
    out.push(text);
  }
}

function asValues(value, split) {
  if (value === null || value === undefined) {
    return [];
  }
  if (Array.isArray(value)) {
    // LocalForward is [bind, whitespace, target]; SendEnv is nested [[null, token], ...].
    const parts = [];
    flatten(value, parts);
    if (split) {
      return parts.join(' ').split(/\s+/).filter(Boolean);
    }
    const joined = parts.join(' ');
    return joined ? [joined] : [];
  }
  const text = scalar(value);
  if (text === null) {
    return [];
  }
  const trimmed = text.trim();
  if (trimmed === '') {
    return [];
  }
  return split ? trimmed.split(/\s+/).filter(Boolean) : [trimmed];
}

function runOne(req) {
  const keys = req.keys || [];
  if (req.home) {
    process.env.HOME = req.home;
  }
  try {
    // userSpecificFile bypasses ~/.ssh/config and /etc/ssh/ssh_config.
    const result = sshConfig.sync({ host: req.host, userSpecificFile: req.config });
    const lowered = {};
    for (const [key, value] of Object.entries(result)) {
      lowered[key.toLowerCase()] = value;
    }
    const options = {};
    for (const key of keys) {
      const lkey = String(key).toLowerCase();
      if (Object.prototype.hasOwnProperty.call(lowered, lkey)) {
        const values = asValues(lowered[lkey], lkey === 'sendenv');
        if (values.length > 0) {
          options[lkey] = values;
        }
      }
    }
    return { ok: true, library: LIBRARY, version: VERSION, options, unsupported: [] };
  } catch (err) {
    return { ok: false, library: LIBRARY, version: VERSION, error: String(err && err.message ? err.message : err) };
  }
}

function parseArgs(argv) {
  const args = { keys: [], localUser: 'ubuntu' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--batch') args.batch = true;
    else if (a === '--config') args.config = argv[++i];
    else if (a === '--home') args.home = argv[++i];
    else if (a === '--host') args.host = argv[++i];
    else if (a === '--keys') args.keys = argv[++i].split(',').filter(Boolean);
    else if (a === '--local-user') args.localUser = argv[++i];
    else if (a === '--version') args.version = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.version) {
    process.stdout.write(`${LIBRARY} ${VERSION} node ${process.version}\n`);
    return 0;
  }
  if (args.batch) {
    const data = fs.readFileSync(0, 'utf8');
    for (const line of data.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const req = JSON.parse(trimmed);
      process.stdout.write(JSON.stringify(runOne(req)) + '\n');
    }
    return 0;
  }
  if (!args.config || !args.host) {
    process.stderr.write('--config and --host are required without --batch\n');
    return 2;
  }
  const home = args.home || path.dirname(path.dirname(path.resolve(args.config)));
  const result = runOne({ config: args.config, home, host: args.host, keys: args.keys, local_user: args.localUser });
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  return result.ok ? 0 : 1;
}

process.exitCode = main();
