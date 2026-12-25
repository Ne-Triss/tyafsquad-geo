// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { compare, readVerified } from './guard.mjs';

const site=readVerified('dist','geosite');
const ip=readVerified('dist','geoip');
function replace(data,needle,replacement) {
  const pos=data.indexOf(needle);
  assert(pos>=0 && needle.length===replacement.length);
  const copy=Buffer.from(data);
  copy.set(replacement,pos);
  return copy;
}

test('published files pass',()=>{
  compare('geosite',site,site);
  compare('geoip',ip,ip);
});
test('reject truncated files',()=>{
  for(const [k,d] of [['geosite',site],['geoip',ip]])
    assert.throws(()=>compare(k,d,d.subarray(0,-1)),/Invalid length/);
});
test('reject unknown or missing category',()=>{
  const edited=replace(site,Buffer.from('YOUTUBE'),Buffer.from('BADLIST'));
  assert.throws(()=>compare('geosite',site,edited),/Unexpected/);
});
test('reject missing YouTube suffix',()=>{
  const edited=replace(site,Buffer.from('\x12\x0byoutube.com'),Buffer.from('\x12\x0byoutubx.com'));
  assert.throws(()=>compare('geosite',site,edited),/Missing domain/);
});
test('reject an added regex',()=>{
  const edited=replace(site,Buffer.from('\x08\x02\x12\x08youtu.be'),Buffer.from('\x08\x01\x12\x08youtu.be'));
  assert.throws(()=>compare('geosite',site,edited),/regex/);
});
test('reject replacing a Telegram route with a default route',()=>{
  const old=Buffer.from('0a04959aa0001014','hex');
  const edited=replace(ip,old,Buffer.from('0a04000000001000','hex'));
  assert.throws(()=>compare('geoip',ip,edited),/Unsafe prefix/);
});
test('reject a changed broad RU prefix even if its length is permitted',()=>{
  // Narrow one existing /29 by a single bit, leaving record lengths intact.
  const start=ip.indexOf(Buffer.from('0a02525512','hex'));
  const end=ip.indexOf(Buffer.from('0a0854454c454752414d','hex'),start);
  assert(start>=0 && end>start);
  const record=Buffer.from('12140a10','hex');
  for(let pos=start;(pos=ip.indexOf(record,pos))>=0 && pos<end;pos++) {
    if(ip[pos+20]!==16 || ip[pos+21]!==29) continue;
    const changed=Buffer.from(ip);
    changed[pos+21]=30;
    assert.throws(()=>compare('geoip',ip,changed),/broad network/);
    return;
  }
  assert.fail('Expected a broad IPv6 prefix in RU');
});
test('reject a sharp change even if all sentinels survive',()=>{
  // Copy a complete Telegram CIDR three times within a small test baseline.
  const rec=Buffer.from('12080a04959aa0001014','hex');
  const pos=ip.indexOf(rec);
  const name=ip.lastIndexOf(Buffer.from('TELEGRAM'),pos);
  assert(pos>0 && name>4);
  const bytes=ip[name-4]===10 ? 1 : 2;
  const field=name-2-bytes;
  assert.equal(ip[field-1],10);
  const old=bytes===2 ? (ip[field]&127)+128*ip[field+1] : ip[field];
  const n=old+3*rec.length;
  const len=Buffer.from(n<128?[n]:[(n&127)|128,n>>7]);
  const edited=Buffer.concat([ip.subarray(0,field),len,ip.subarray(field+bytes,pos),rec,rec,rec,ip.subarray(pos)]);
  assert.throws(()=>compare('geoip',ip,edited),/change over 20%/);
});
