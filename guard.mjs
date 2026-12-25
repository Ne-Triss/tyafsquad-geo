// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

// Require explicitly reviewed domain suffixes in each list.
const sentinels = {
  private: ['localhost','lan'],
  'ru-available-only-inside': ['gosuslugi.ru','rzd.ru'],
  'category-ads-and-telemetry': ['mc.yandex.ru','vk-analytics.ru'],
  youtube: ['youtube.com','googlevideo.com'], tiktok: ['tiktok.com'],
  telegram: ['telegram.org'], discord: ['discord.com'], whatsapp: ['whatsapp.com'],
  'category-ai-!cn': ['chatgpt.com','claude.ai'],
  'ru-blocked': ['instagram.com','x.com']
};
// Minimum prefix length by family. Private has legitimate reserved /3 and /7.
const limits = {private:[3,7], ru:[12,28], telegram:[19,31], 'ru-blocked':[13,28]};
export const wanted = {geosite:Object.keys(sentinels), geoip:Object.keys(limits)};
const sha = data => createHash('sha256').update(data).digest('hex');

// Only length-delimited fields and non-negative small integer fields occur here.
function* fields(buf) {
  let pos=0;
  function integer() {
    let n=0;
    for(let shift=0;shift<35;shift+=7) {
      assert(pos<buf.length,'Truncated protobuf');
      const b=buf[pos++];
      n+=(b&127)*2**shift;
      if(b<128) return n;
    }
    throw Error('Oversized integer');
  }
  while(pos<buf.length) {
    const tag=integer(), n=integer();
    if(tag%8===0) { yield [tag,n]; continue; }
    assert(tag%8===2 && n<=buf.length-pos,'Invalid length or type');
    yield [tag,buf.subarray(pos,pos+n)];
    pos+=n;
  }
}

function inspect(buf,kind) {
  const groups=new Map();
  for(const [tag,record] of fields(buf)) {
    assert.equal(tag,10);
    const it=fields(record);
    const [label,code]=it.next().value;
    assert.equal(label,10);
    const key=code.toString().toLowerCase();
    assert(wanted[kind].includes(key) && !groups.has(key),'Unexpected or duplicate category');
    const g={count:0,values:new Set(),special:new Set(),size:record.length};
    groups.set(key,g);
    for(const [field,item] of it) {
      // Reject inverse_match, unknown flags and empty entries.
      assert(field===18 && item.length>0, 'Unexpected category flag in '+key);
      const parts=[...fields(item)];
      const domain=kind==='geosite';
      const first=domain?8:10, second=domain?18:16;
      assert(parts.length>=2 && parts[0][0]===first && parts[1][0]===second,
        'Invalid record or default route in '+key);
      const a=parts[0][1], b=parts[1][1];
      let value;
      if(domain) {
        const name=b.toString();
        assert([1,2,3].includes(a) && parts.slice(2).every(p=>p[0]===26),'Invalid domain match');
        value=a+' '+name;
        if(a===1 || !name.includes('.')) g.special.add(value);
        if(a!==1) assert(/^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$/i.test(name)
          && name.length<=253,'Invalid domain in '+key);
      } else {
        const len=a.length;
        assert(parts.length===2 && [4,16].includes(len),'Invalid address');
        assert(b>=limits[key][len===4?0:1] && b<=len*8,'Unsafe prefix in '+key);
        for(let bit=b;bit<len*8;bit++)
          assert(!(a[bit>>3] & (128>>(bit%8))),'Non-canonical prefix in '+key);
        value=a.toString('hex')+'/'+b;
        if(key==='private' || b<(len===4?16:32)) g.special.add(value);
      }
      g.values.add(value);
      g.count++;
    }
    assert(g.count>0,'Empty category '+key);
    if(kind==='geosite') for(const s of sentinels[key])
      assert(g.values.has('2 '+s),'Missing domain suffix '+s+' in '+key);
    if(kind==='geoip' && key==='telegram')
      assert(g.values.has('959aa000/20'),'Missing Telegram range');
  }
  assert.equal(groups.size,wanted[kind].length);
  return groups;
}

export function compare(kind,baseline,candidate) {
  assert(candidate.length>0 && candidate.length<=8*1024*1024,'Size outside limits');
  const before=inspect(baseline,kind), after=inspect(candidate,kind);
  for(const [key,g] of after) {
    const old=before.get(key);
    for(const field of ['count','size'])
      assert(Math.abs(g[field]-old[field])<=old[field]*0.20,
        key+': change over 20% in '+field);
    const diff=(a,b)=>{let n=0; for(const v of a) if(!b.has(v)) n++;return n};
    assert(diff(g.values,old.values)+diff(old.values,g.values)<=Math.max(2,old.values.size*0.25),
      key+': excessive replacement');
    // One reviewed transition from f276a7b to upstream f6b7fe9. Both full
    // GeoIP files must match. Remove this exception immediately after publication.
    const reviewed=kind==='geoip' && key==='ru'
      && sha(baseline)==='e0d49951e8fccd1539317b38cdc114f806f7f3008beff8e88f311461a215ec9a'
      && sha(candidate)==='a9570b3b6940b4334478063a099ccf5239ce3ffa39538dd360dc4c8d4fa29ba9';
    if(reviewed) console.log('Verified reviewed GeoIP RU transition f276a7b -> f6b7fe9');
    else assert.deepEqual(g.special,old.special,key+': change in regex, single label or broad network');
  }
}

export function readVerified(dir,kind) {
  const file=join(dir,kind+'.dat');
  const bytes=readFileSync(file);
  assert.equal(sha(bytes),readFileSync(file+'.sha256','utf8'),'Hash mismatch in '+file);
  return bytes;
}
