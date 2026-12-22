// SPDX-License-Identifier: GPL-3.0-only
// Preserve complete protobuf records, including attributes and inverse-match flags.
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';

const source = 'runetfreedom/russia-v2ray-rules-dat';
const wanted = {
  geosite: ['private','ru-available-only-inside','category-ads-and-telemetry',
    'youtube','tiktok','telegram','discord','whatsapp','category-ai-!cn','ru-blocked'],
  geoip: ['private','ru','telegram','ru-blocked']
};
const hash = data => createHash('sha256').update(data).digest('hex');
const curl = (...args) => execFileSync('curl', ['-fsSL','--proto','=https',
  '--retry','3','--connect-timeout','20','--max-time','180', ...args], {encoding:'utf8'});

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

const local=process.argv[2];
const work=local || mkdtempSync(join(tmpdir(),'geo-lite-'));
const dest=process.argv[3] || 'dist';
try {
  const sha=(local ? readFileSync(join(work,'rev.txt'),'utf8').trim()
    : JSON.parse(curl('https://api.github.com/repos/'+source+'/commits/release')).sha);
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
    const {bytes,counts}=extract(input,keys);
    assert(bytes.length<8*1024*1024,'Unexpected file growth: '+file);
    assert.deepEqual(extract(bytes,keys).counts,counts);
    console.log(file,input.length,'->',bytes.length,counts);
    files[file]=bytes;
    files[file+'.sha256']=hash(bytes);
  }
  mkdirSync(dest,{recursive:true});
  for(const [name,data] of Object.entries(files)) writeFileSync(join(dest,name),data);
} finally {
  if(!local) rmSync(work,{recursive:true,force:true});
}
