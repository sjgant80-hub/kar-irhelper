// cell.mjs — IR Helper's three answers for the birth check (seed.json, genome/).
//
// judge  IR Helper's own log check (ir.mjs, verifyLog). An incident record (the hash-chained log of every scope
//        check, collection, approval and refusal) is verified when the kernel finds every entry's number, link and
//        hash intact, and, when a recorded anchor hash is given, that anchor still in the chain; unverified when
//        it does not. The birth check's cases are the kernel's own log test: three entries (scope, collect,
//        approve) verify; the same log with the collection entry edited after the fact (4 commands made 5) does
//        not. Refused when the input is not a record: no log, an empty log, or an anchor that is not text.
// lane   an incident response the kernel would start: a written authorization (who, when, why, which hosts, until
//        when) that names this host and is current at the moment given (checkScope says ok). A host it does not
//        name, or a lapsed or incomplete authorization, is out of lane and goes to Kar: no authorization, no run.
import { checkScope, verifyLog } from '../ir.mjs';

const isObj = (v) => v !== null && typeof v === 'object';
const isAnchor = (a) => a === undefined || typeof a === 'string';

export async function judge(input) {
  if (!isObj(input) || !Array.isArray(input.log) || input.log.length === 0 || !isAnchor(input.anchor)) return 'refused';
  return verifyLog(input.log, input.anchor).ok === true ? 'verified' : 'unverified';
}

export async function inLane(input) {
  return isObj(input) && checkScope(input.scope, input.host, input.now).ok === true;
}

// health: IR Helper cannot see its page's visitors or its callers from inside the repository, so it says so
export async function health() {
  return { used: null, dependedOn: null, lastEarned: null };
}
