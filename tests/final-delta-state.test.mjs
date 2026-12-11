// Dedicated SQL state regressions; no HTTP or real credentials.
import assert from "node:assert/strict";
import {AntiReplayDO} from "../cloudflare/worker.js";
import {mockNamespace} from "./helpers.mjs";
const now=Math.floor(Date.now()/1000), backing={},ns=mockNamespace(AntiReplayDO,backing),stub=ns.get("test");
const post=async(path,d)=>stub.fetch("https://anti-replay.internal/"+path,{method:"POST",body:JSON.stringify(d)});
const base={mission_id:"m",authorization_id:"a",run_id:"r",sandbox_id:"s",exec_id:"e",plan_digest:"p",config_digest:"c",revision_sha:"v",actions:["A_PASSWORD_LOGIN","A_AUTH_USER"],descriptors_digest:"d",agora:now,exp:now+60};
const sess={...base,identity:"A",user_id:"u",session_id:"session",token_hash:"token",refresh_hash:"refresh"};
const bind={...sess,kind:"token",hash:"token"};
const claim=(i)=>({...base,action:base.actions[i],sequence_index:i,jti:"j"+i,intention_digest:"f".repeat(64),session_binding:i===1?bind:null});
assert.equal((await post("reserve",base)).status,200);
assert.equal((await post("reserve",base)).status,409);
assert.equal((await post("claim",claim(0))).status,200);
assert.equal((await post("session-register",sess)).status,200);
assert.equal((await post("claim",claim(1))).status,409);
assert.equal((await post("transition",{...claim(0),to:"completed",eligible:true,receipt_envelope:"synthetic",receipt_signature:"synthetic"})).status,200);
assert.equal(backing.reservations.get("m").next_idx,1);
assert.equal((await post("claim",claim(1))).status,200);
assert.equal((await post("transition",{...claim(1),to:"uncertain"})).status,200);
assert.equal(backing.reservations.get("m").blocked,1);

assert.equal((await (await post("session-check",bind)).json()).ok,true);
for(const k of ["mission_id","authorization_id","run_id","sandbox_id","exec_id","user_id","session_id"]){
 assert.equal((await (await post("session-check",{...bind,[k]:"wrong"})).json()).ok,false);
}
console.log("exclusive reservation, predecessor and full session binding PASS");
