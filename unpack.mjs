// 解開排程要用的程式（job.enc → job/）
// 鑰匙是排程第一次執行時在 GitHub 裡自己產生的：私密的那半只存在 Actions 的快取，公開的那半是 job.pub（更新程式時用它加密）
// 鑰匙萬一不見：這支會重新產生一把，把新的公開鑰匙印在紀錄裡並停下來；用它重新加密 job.enc、更新 job.pub 就好
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { createDecipheriv, createPublicKey, generateKeyPairSync, privateDecrypt, constants } from 'node:crypto';

const K = '.jobkey/key.pem', has = f => fs.existsSync(f), out = s => { if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, s + '\n'); };
const pubOf = f => createPublicKey(fs.readFileSync(f)).export({ type: 'spki', format: 'pem' }).trim();
if (!has(K)) {
  fs.mkdirSync('.jobkey', { recursive: true });
  fs.writeFileSync(K, generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey.export({ type: 'pkcs8', format: 'pem' })); out('newkey=true');
}
const want = has('job.pub') ? fs.readFileSync('job.pub', 'utf8').trim() : '';
if (pubOf(K) !== want || !has('job.enc')) { console.log('公開鑰匙：\n' + pubOf(K)); console.log('::error::job.enc 要用上面這把公開鑰匙重新加密'); process.exit(1); }

// 2 位元組長度 + 用公開鑰匙包起來的一次性金鑰 + 12 位元組 iv + 16 位元組驗證碼 + AES-256-GCM 密文
function open(f) {
  const b = fs.readFileSync(f), n = 2 + b.readUInt16BE(0), k = privateDecrypt({ key: fs.readFileSync(K), padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, b.subarray(2, n));
  const d = createDecipheriv('aes-256-gcm', k, b.subarray(n, n + 12)); d.setAuthTag(b.subarray(n + 12, n + 28)); return Buffer.concat([d.update(b.subarray(n + 28)), d.final()]);
}
const files = JSON.parse(zlib.gunzipSync(open('job.enc')).toString('utf8'));
for (const [f, t] of Object.entries(files)) { const p = path.join('job', f); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, t); }
console.log(`解開 ${Object.keys(files).length} 個檔`);
