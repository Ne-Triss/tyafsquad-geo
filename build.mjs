// SPDX-License-Identifier: GPL-3.0-only
// Preserve complete protobuf records, including attributes and inverse-match flags.
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';

import { compare, prepareGeoIP, readVerified, wanted } from './guard.mjs';
const source = 'runetfreedom/russia-v2ray-rules-dat';
const hash = data => createHash('sha256').update(data).digest('hex');
const curl = (...args) => execFileSync('curl', ['-fsSL','--proto','=https',
  '--retry','3','--connect-timeout','20','--max-time','180','--max-filesize','167772160', ...args], {encoding:'utf8'});

async function releaseCommit() {
  // Resolve once via Git, without a REST API quota or a token.
  const url='https://github.com/'+source+'.git';
  for(let attempt=1; ; attempt++) {
    let result;
    try {
      result=execFileSync('git',['-c','credential.helper=','ls-remote','--refs',
        '--exit-code',url,'refs/heads/release'],{
        encoding:'utf8',timeout:30000,maxBuffer:4096,
        env:{...process.env,GIT_TERMINAL_PROMPT:'0'}
      });
    } catch(error) {
      if(attempt>=3 || error.status===2 || error.code==='ENOENT') throw error;
      console.warn('Git lookup failed, retrying');
      await delay(2000*attempt);
      continue;
    }
    const ref=/^([a-f0-9]{40})\trefs\/heads\/release\r?\n?$/.exec(result);
    assert(ref,'Expected exactly one Git release branch');
    return ref[1];
  }
}

function extract(data, keys) {
  let pos = 0;
  function integer(end) {
    let n=0;
    for (let shift=0; shift<35; shift+=7) {
      assert(pos < end, 'Truncated varint');
      const byte = data[pos++];
      n += (byte & 127) * 2 ** shift;
      if (byte < 128) return n;
    }
    throw Error('Invalid field length');
  }
  function boundary(end) {
    const n=integer(end);
    assert(n <= end-pos, 'Truncated field');
    return pos+n;
  }
  const picked=new Map();
  while(pos < data.length) {
    const start=pos;
    assert.equal(integer(data.length),10,'Expected a GeoSite/GeoIP entry');
    const end=boundary(data.length);
    assert.equal(integer(end),10,'Expected a country code');
    const nameEnd=boundary(end);
    const key=data.toString('utf8',pos,nameEnd).toLowerCase();
    pos=nameEnd;
    if (keys.includes(key)) {
      assert(!picked.has(key),'Duplicate '+key);
      let count=0;
      while(pos<end) {
        const tag=integer(end);
        switch(tag%8) {
          case 0: integer(end); break;
          case 1: pos+=8; break;
          case 2: {
            const next=boundary(end);
            if(tag===18) { assert(next>pos,'Empty entry '+key); count++; }
            pos=next;
            break;
          }
          case 5: pos+=4; break;
          default: throw Error('Unexpected wire type in '+key);
        }
        assert(pos<=end,'Truncated '+key);
      }
      assert(count>0,'Empty category '+key);
      if (key==='ru-blocked') assert(count>=1000,'Suspiciously short ru-blocked');
      picked.set(key,{record:data.subarray(start,end),count});
    }
    pos=end;
  }
  for(const key of keys) assert(picked.has(key),'Missing '+key);
  return {bytes:Buffer.concat(keys.map(k=>picked.get(k).record)),
          counts:Object.fromEntries(keys.map(k=>[k,picked.get(k).count]))};
}

const local=process.argv[2]==='--online' ? undefined : process.argv[2];
const work=local || mkdtempSync(join(tmpdir(),'geo-lite-'));
const dest=process.argv[3] || 'candidate';
try {
  const sha=(local ? readFileSync(join(work,'rev.txt'),'utf8').trim()
    : await releaseCommit());
  assert.match(sha,/^[a-f0-9]{40}$/);
  console.log('Upstream',source,sha);
  const files={};
  for (const [kind,keys] of Object.entries(wanted)) {
    const file=kind+'.dat';
    if (!local) for(const name of [file+'.sha256sum',file]) {
      curl('-o',join(work,name),'https://raw.githubusercontent.com/'+source+'/'+sha+'/'+name);
    }
    const input=readFileSync(join(work,file));
    const sum=readFileSync(join(work,file+'.sha256sum'),'utf8').trim().split(/\s+/);
    assert.equal(sum[0],hash(input),'Checksum mismatch for '+file);
    if(sum[1]) assert.equal(sum[1],file);
    const raw=extract(input,keys);
    const baseline=readVerified('dist',kind);
    const {bytes,held}=kind==='geoip' ? prepareGeoIP(baseline,raw.bytes) : {bytes:raw.bytes,held:[]};
    compare(kind,baseline,bytes);
    const output=extract(bytes,keys);
    assert.deepEqual(output.bytes,bytes);
    if(!held.length) assert.deepEqual(output.counts,raw.counts);
    if(held.length) {
      console.warn('::warning title=GeoIP RU IPv6::Kept previous coverage for '+held.length+
        ' IPv6 blocks. See the build log for the list.');
      console.log('RU IPv6 held:',held.join(', '));
    }
    console.log(file,input.length,'->',bytes.length,output.counts);
    files[file]=bytes;
    files[file+'.sha256']=hash(bytes);
  }
  mkdirSync(dest,{recursive:true});
  for(const [name,data] of Object.entries(files)) writeFileSync(join(dest,name),data);
} finally {
  if(!local) rmSync(work,{recursive:true,force:true});
}
