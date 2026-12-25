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
    const g={count:0,values:new Set(),special:new Set(),size:record.length,record};
    if(kind==='geoip' && key==='ru') {
      g.code=code;
      g.v4=[];
      g.v6=new Map();
    }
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
        if(key==='ru' && len===16) {
          // A validated RU prefix fits entirely inside one /28.
          const block=a.readUInt32BE(0)>>>4;
          if(!g.v6.has(block)) g.v6.set(block,[]);
          const start=BigInt('0x'+a.toString('hex'));
          g.v6.get(block).push({start,end:start+(1n<<BigInt(128-b)),item});
        } else {
          if(key==='ru') g.v4.push(item);
          if(key==='private' || b<(len===4?16:32)) g.special.add(value);
        }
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

// A /28 contains eight aligned /31 networks. Merge overlapping and adjacent
// half-open intervals before checking coverage, including split /32s.
function protectedMask(rows=[]) {
  const width=1n<<97n;
  let first=0n, end=0n, mask=0;
  for(const row of [...rows].sort((a,b)=>a.start<b.start?-1:a.start>b.start?1:0)) {
    if(row.start>end) first=row.start;
    if(row.end<=end) continue;
    end=row.end;
    // At most eight iterations per interval, irrespective of address count.
    for(let i=(first+width-1n)/width;i<end/width;i++) mask|=1<<Number(i&7n);
  }
  return mask;
}

function assess(kind,baseline,candidate) {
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
    assert.deepEqual(g.special,old.special,key+': change in regex, single label or broad network');
  }
  const held=[];
  if(kind==='geoip') {
    const a=before.get('ru').v6, b=after.get('ru').v6;
    for(const block of new Set([...a.keys(),...b.keys()]))
      if(protectedMask(a.get(block))!==protectedMask(b.get(block))) held.push(block);
  }
  return {before,after,held};
}

// Verification always rejects unfiltered changes, including in the publish job.
export function compare(kind,baseline,candidate) {
  const {held}=assess(kind,baseline,candidate);
  assert.equal(held.length,0,'ru: unreviewed broad network change in IPv6');
}

// Reframe only length-delimited protobuf fields. Preserve the CIDR payloads.
function frame(tag,bytes) {
  const header=[tag];
  let n=bytes.length;
  while(n>=128) {header.push(128|(n&127));n>>>=7;}
  header.push(n);
  return Buffer.concat([Buffer.from(header),bytes]);
}

export function prepareGeoIP(baseline,candidate) {
  const {before,after,held}=assess('geoip',baseline,candidate);
  if(!held.length) return {bytes:candidate,held:[]};
  const ru=after.get('ru'), old=before.get('ru');
  for(const block of held) ru.v6.set(block,old.v6.get(block) || []);
  // Avoid publishing a reorder when the filtered RU list is unchanged.
  const entries=g=>[...g.v4,...[...g.v6.values()].flat().map(x=>x.item)].sort(Buffer.compare);
  const current=entries(ru), previous=entries(old);
  ru.record=current.length===previous.length && current.every((x,i)=>x.equals(previous[i]))
    ? old.record : Buffer.concat([frame(10,ru.code),...current.map(x=>frame(18,x))]);
  const bytes=Buffer.concat([...after.values()].map(g=>frame(10,g.record)));
  compare('geoip',baseline,bytes);
  const labels=held.map(block=>(block>>>12).toString(16)+':'+((block&4095)<<4).toString(16)+'::/28');
  return {bytes,held:labels.sort()};
}

export function readVerified(dir,kind) {
  const file=join(dir,kind+'.dat');
  const bytes=readFileSync(file);
  assert.equal(sha(bytes),readFileSync(file+'.sha256','utf8'),'Hash mismatch in '+file);
  return bytes;
}
