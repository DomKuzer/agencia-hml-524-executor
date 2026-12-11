// SQLite in-memory only; transaction rollback is real. No provider access.
import { DatabaseSync } from "node:sqlite";
export function mockNamespace(AntiReplayDO, backing={}, env={}) {
  const db=backing.db??=new DatabaseSync(":memory:");
  const sql={exec(q,...p){
    if(q.startsWith("CREATE")){db.exec(q);return {toArray:()=>[]};}
    const st=db.prepare(q);
    if(/^SELECT|RETURNING/i.test(q)||/RETURNING/i.test(q)) {const rows=st.all(...p);return {toArray:()=>rows};}
    st.run(...p);return {toArray:()=>[]};
  }};
  const ctx={storage:{sql,transactionSync(fn){db.exec("BEGIN IMMEDIATE");try{const r=fn();db.exec("COMMIT");return r;}catch(e){db.exec("ROLLBACK");throw e;}}}};
  new AntiReplayDO(ctx,env);
  for(const [prop,table,key] of [["claims","mission_claims","claim_key"],["reservations","mission_reservations","mission_id"],["sessions","sessions","token_hash"],["authorizations","mission_authorizations","authorization_id"]]){
    if(!Object.getOwnPropertyDescriptor(backing,prop))Object.defineProperty(backing,prop,{get:()=>new Map(db.prepare("SELECT * FROM "+table).all().map(r=>[r[key],r]))});
  }
  return {backing,idFromName:n=>n,get:()=>({fetch:(url,init)=>new AntiReplayDO(ctx,env).fetch(new Request(url,init))})};
}
