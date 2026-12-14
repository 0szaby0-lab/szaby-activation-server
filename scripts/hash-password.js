'use strict';

/**
 * Admin jelszó hash generálása az ADMIN_PASSWORD_HASH környezeti változóhoz.
 *
 * Használat:
 *   node scripts/hash-password.js "a-jelszavad"
 * vagy biztonságosabban (nem kerül a shell historyba):
 *   echo -n "a-jelszavad" | node scripts/hash-password.js
 */
const { hashPasswordScrypt } = require('../src/app');

async function readStdin() {
  let data = '';
  for await (const chunk of process.stdin) data += chunk;
  return data.replace(/\r?\n$/, '');
}

async function main() {
  const password = process.argv[2] || (await readStdin());
  if (!password) {
    console.error('Használat: node scripts/hash-password.js "a-jelszavad"');
    process.exit(1);
  }
  console.log(hashPasswordScrypt(password));
}

main();
