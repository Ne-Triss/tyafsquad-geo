// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { compare, prepareGeoIP, readVerified } from './guard.mjs';

const site=readVerified('dist','geosite');
const ip=readVerified('dist','geoip');

// Small, independent GeoIP fixtures. Keep enough ordinary RU entries that
// splitting a /31 does not hit the separate category-wide churn threshold.
function fixture(v6,octet=1,privatePrefix=8) {
  function field(tag,data) {
    const n=data.length;
    assert(n<16384);
    return Buffer.concat([Buffer.from(n<128?[tag,n]:[tag,128|(n&127),n>>7]),data]);
  }
  const cidr=(addr,bits)=>field(18,Buffer.concat([field(10,Buffer.from(addr)),Buffer.from([16,bits])]));
  const group=(key,items)=>field(10,Buffer.concat([field(10,Buffer.from(key)),...items]));
  return Buffer.concat([
    group('PRIVATE',[cidr([10,0,0,0],privatePrefix)]),
    group('RU',[
      ...Array.from({length:24},(_,i)=>cidr([192,i,i?0:octet,0],24)),
      ...v6.map(([block,bits])=>cidr([32,1,13,block,...Array(12).fill(0)],bits))
    ]),
    group('TELEGRAM',[cidr([149,154,160,0],20)]),
    group('RU-BLOCKED',[cidr([192,0,2,0],24)])
  ]);
}
test('equivalent IPv6 split and aggregation retain protection across releases',()=>{
  const wide=fixture([[0,31]]), split=fixture([[1,32],[0,32]]);
  for(const [a,b] of [[wide,split],[split,wide]]) {
    assert.deepEqual(prepareGeoIP(a,b),{bytes:b,held:[]});
    compare('geoip',a,b);
  }
  assert.throws(()=>compare('geoip',split,fixture([[0,32]])),/broad network/);
});
test('a disputed /28 retains only its known entries while IPv4 and other IPv6 advance',()=>{
  const old=fixture([[0,29],[16,32]]);
  const next=fixture([[0,30],[17,32]],2);
  const safe=fixture([[0,29],[17,32]],2);
  const result=prepareGeoIP(old,next);
  assert.deepEqual(result.held,['2001:d00::/28']);
  assert.deepEqual(result.bytes,safe);
  compare('geoip',old,result.bytes);
  assert.throws(()=>compare('geoip',old,next),/broad network/);
  assert.deepEqual(prepareGeoIP(safe,next),result);
});
test('new broad ranges, removals and transfers of equal size are held',()=>{
  const old=fixture([[0,29]]);
  for(const rows of [[],[[0,29],[16,29]],[[8,29]],[[16,29]],[[0,32],[0,32]]]) {
    const next=fixture(rows);
    assert.throws(()=>compare('geoip',old,next),/broad network/);
    assert.deepEqual(prepareGeoIP(old,next).bytes,old);
  }
});
test('ordinary IPv6 updates pass without warnings',()=>{
  const old=fixture([[0,32]]), next=fixture([[1,32]]);
  assert.deepEqual(prepareGeoIP(old,next),{bytes:next,held:[]});
});
test('holding IPv6 never excuses malformed data, private changes or excessive churn',()=>{
  const old=fixture([[0,29]]);
  assert.throws(()=>prepareGeoIP(old,fixture([[0,27]])),/Unsafe prefix/);
  assert.throws(()=>prepareGeoIP(old,fixture([[1,29]])),/Non-canonical/);
  assert.throws(()=>prepareGeoIP(old,fixture([[0,30]],1,9)),/private:/);
  assert.throws(()=>prepareGeoIP(old,fixture([[0,30]]).subarray(0,-1)),/Invalid length/);
  assert.throws(()=>prepareGeoIP(old,fixture(Array(12).fill([0,30]))),/over 20%/);
});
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
  // Use fixed examples: the published data need not contain a /29 forever.
  const old=fixture([[0,29]]);
  assert.throws(()=>compare('geoip',old,fixture([[0,30]])),/broad network/);
  const broad4=replace(fixture([[0,30]]),Buffer.from([192,0,1,0,16,24]),
    Buffer.from([192,0,0,0,16,15]));
  assert.throws(()=>prepareGeoIP(old,broad4),/ru: change/);
});
test('a hole at the end of a split range is not equivalent to full coverage',()=>{
  const old=fixture([[0,31]]);
  const partial=fixture([[0,32],[1,33]]);
  assert.deepEqual(prepareGeoIP(old,partial).bytes,old);
  assert.throws(()=>compare('geoip',old,partial),/broad network/);
  const redundant=fixture([[0,31],[0,32],[0,32]]);
  assert.deepEqual(prepareGeoIP(old,redundant).held,[]);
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
