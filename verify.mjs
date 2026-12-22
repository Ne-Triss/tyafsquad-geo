// SPDX-License-Identifier: GPL-3.0-only
import { compare, readVerified, wanted } from './guard.mjs';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { writeFileSync, readdirSync, lstatSync } from 'node:fs';
import assert from 'node:assert/strict';

const dir=resolve(process.argv[2] || 'dist');
const binary=process.argv[3];
const names=['geoip.dat','geoip.dat.sha256','geosite.dat','geosite.dat.sha256'];
assert.deepEqual(readdirSync(dir).sort(),names);
for(const name of names) assert(lstatSync(resolve(dir,name)).isFile());
for(const kind of Object.keys(wanted)) {
  compare(kind, readVerified('dist',kind), readVerified(dir,kind));
}
if(binary) {
  const rules=[];
  for(const [kind,keys] of Object.entries(wanted)){
    const field=kind==='geosite'?'domain':'ip';
    for(const key of keys) rules.push({type:'field',[field]:[kind+':'+key],outboundTag:'check'});
  }
  const config=resolve('xray-test.json');
  writeFileSync(config,JSON.stringify({routing:{rules},outbounds:[{protocol:'freedom',tag:'check'}]}));
  execFileSync(resolve(binary),['run','-test','-config',config],{
    stdio:'inherit',timeout:45000,cwd:dir,
    env:{XRAY_LOCATION_ASSET:dir,PATH:process.env.PATH,...(process.platform==='win32'?{SystemRoot:process.env.SystemRoot}:{})}
  });
}
console.log('Verified both databases and all selected categories');
