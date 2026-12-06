const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const M = require('../internal/management/static/model.js');
test('reused catalog adds real suffixes and coverage without creating routing rules', () => {
  const context = vm.createContext({});
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../internal/management/static/presets.js'),'utf8'),context);
  const presets = JSON.parse(JSON.stringify(context.SDWAN_POLICY_PRESETS.items));
  assert.equal(presets.length,8);
  const config = {applications:[], policies:[{id:'retained',match:{source_scope:'client'}}]};
  for (const preset of presets) {
    const result = M.addPreset(config,preset);
    assert.deepEqual(result.applications[0].domains.suffix,preset.domains);
    assert.ok(result.applications[0].coverage);
    assert.match(result.applications[0].source,/2026-10-12/);
    assert.deepEqual(result.policies,config.policies);
    assert.equal(config.applications.length,0);
    assert.throws(()=>M.addPreset(result,preset),/已有/);
  }
});
test('editing one field retains the full policy and AND source predicate', () => {
  const original={id:'before',match:{source_scope:'client',applications:['video'],regions:['JP']},action:{egress_group:'strict'},terminal:true};
  const updated=M.update(original,[['id','ID'] ],{id:'after'});
  assert.equal(updated.id,'after');
  assert.deepEqual(updated.match,original.match);
  assert.deepEqual(updated.action,original.action);
  assert.equal(original.id,'before');
});
test('reference editor rejects material and integer editor rejects unsafe numbers', () => {

  assert.equal(M.parse('','zeroNumber'),0);
  assert.deepEqual(M.parse('password=secret://lab/proxy','refs'),{password:'secret://lab/proxy'});
  for(const value of ['password=inline-material','password=secret://../escape','uuid='])assert.throws(()=>M.parse(value,'refs'));
  for(const value of ['1.2','Infinity','9007199254740992'])assert.throws(()=>M.parse(value,'number'));
});
